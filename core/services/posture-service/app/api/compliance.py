"""Compliance API (4.3): benchmark scans and imports, framework status, the scope of a framework, what
people record on a control, and snapshots.

Reads: any caller the gateway let through for posture GET, narrowed to the hosts the
caller may see. Writes: a fleet admin on the REAL role, with a critical audit row
first. What a status means is in libs/compliance and docs/COMPLIANCE.md.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from datetime import UTC, date, datetime, timedelta

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from libs import compliance
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from .. import audit, benchmarks, clients, compliance_engine as engine, feedbundle, feeds, scan_engine
from ..config import get_settings
from ..database import get_session
from ..deps import Caller, get_caller, require_fleet_admin
from ..models import BenchmarkRun, ComplianceRecord, ComplianceScan, ComplianceSchedule, ComplianceScope, ComplianceSnapshot
from .findings import _save_upload

router = APIRouter(prefix="/posture/compliance", tags=["posture-compliance"])
_ODD = re.compile(r"[^A-Za-z0-9_.-]")
_HOST_ID = re.compile(r"[A-Za-z0-9_-]{1,36}\Z")
_CIS_KEY = re.compile(r"cis:[A-Za-z0-9_.-]{1,140}:[A-Za-z0-9_.-]{1,140}\Z")


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).isoformat()


async def _audit(request: Request, caller: Caller, action: str, rtype: str, rid: str, details: dict) -> None:
    try:
        await audit.log_action(user_id=caller.user_id, username=caller.username, action=action, resource_type=rtype,
                               resource_id=rid[:36], details=details, ip_address=caller.ip[:64], result="success",
                               critical=True)
    except audit.AuditWriteError as exc:
        raise HTTPException(status_code=503, detail="the change could not be recorded in the audit log and was not made") from exc
    request.state.audited = True


def cis_key(run: BenchmarkRun) -> str | None:
    """The framework a CIS profile run belongs to. None for any other profile: its rules
    may name CIS sections too, but it was not a scan against the CIS benchmark."""
    if run.level is None or not run.profile_title.upper().startswith("CIS "):
        return None
    bench = _ODD.sub("_", run.benchmark_id.split("content_benchmark_")[-1])[:140]
    return f"cis:{bench}:{_ODD.sub('_', run.profile_id.split('content_profile_')[-1])[:140]}"


HIDDEN = "Shown only to people who can see every host."


def _run_out(r: BenchmarkRun, current: bool) -> dict:
    return {"id": r.id, "host_id": r.host_id, "hostname": r.hostname, "benchmark_id": r.benchmark_id,
            "benchmark_version": r.benchmark_version, "profile_id": r.profile_id, "profile_title": r.profile_title,
            "level": r.level, "tool": r.tool, "target": r.target, "evaluated_at": _iso(r.evaluated_at), "counts": r.counts,
            "fresh": engine.fresh(r), "current": current, "framework": cis_key(r), "imported_by_name": r.imported_by_name,
            "imported_at": _iso(r.imported_at)}


def _record_out(r: ComplianceRecord, full: bool = True) -> dict:
    """full=False: for somebody who sees only some of the hosts. The words may name the others."""
    late = r.state in ("active", "pending") and r.valid_until is not None and r.valid_until < engine.today()
    return {"id": r.id, "framework": r.framework, "control_id": r.control_id, "title": r.title, "kind": r.kind,
            "state": "expired" if late else r.state, "text": r.text if full or r.kind == "owner" else HIDDEN,
            "evidence": r.evidence if full else "", "valid_until": r.valid_until,
            "created_by": r.created_by, "created_by_name": r.created_by_name, "created_at": _iso(r.created_at),
            "decided_by_name": r.decided_by_name, "decided_note": r.decided_note if full else "", "decided_at": _iso(r.decided_at),
            "ended_by_name": r.ended_by_name, "ended_at": _iso(r.ended_at)}


def _summary(key: str, label: str, kind: str, scope: engine.Scope, per: dict[str, dict], level: int | None = None) -> dict:
    states = [v["status"] for v in per.values()]
    return {"key": key, "label": label, "kind": kind, "level": level, "controls": len(states),
            "counts": {s: states.count(s) for s in compliance.STATUSES}, "score": compliance.score(states),
            "hosts_in_scope": len(scope.hosts), "group_ids": scope.group_ids}


class _View:
    """The current runs and scopes one request works with."""

    def __init__(self, session: AsyncSession, allowed: set[str] | None):
        self.session, self.allowed = session, allowed
        self.runs: list[BenchmarkRun] = []
        self.cis: dict[str, list[BenchmarkRun]] = {}
        self.scopes: dict[str, engine.Scope] = {}
        self.contents: dict[str, list[engine.RuleInfo]] = {}
        self.found: engine.Facts | None = None
        self.records: engine.Records = {}

    async def load(self) -> _View:
        self.runs = await engine.current_runs(self.session, self.allowed)
        for r in self.runs:
            key = cis_key(r)
            if key:
                self.cis.setdefault(key, []).append(r)
        self.scopes = await engine.scopes(self.session, [*compliance.frameworks(), *sorted(self.cis)], self.allowed)
        for key, runs in self.cis.items():
            s = self.scopes[key]
            if not s.group_ids:     # a benchmark fits one distribution: without groups, only the hosts scanned with it
                s.hosts = {h: n for h, n in s.hosts.items() if h in {r.host_id for r in runs}}
        self.contents = await engine.contents_of(self.session, self.runs)
        self.records = await engine.records_in_force(self.session)
        return self

    def evaluate(self, key: str) -> tuple[dict, dict[str, dict]]:
        """(control -> host -> hits, control -> status). Pure computing: call it in a thread."""
        scope = self.scopes[key]
        if key in self.cis:
            per = engine.by_control(engine.facts(self.cis[key], self.contents), scope, None)
            controls = dict.fromkeys(sorted(per), "full")
            return per, self._with_records(key, engine.evaluate(per, scope, controls), controls)
        if self.found is None:
            self.found = engine.facts(self.runs, self.contents)
        per = engine.by_control(self.found, scope, key)
        controls = {c["id"]: c["coverage"] for c in compliance.frameworks()[key]["controls"].values()}
        return per, self._with_records(key, engine.evaluate(per, scope, controls), controls)

    def _with_records(self, key: str, per: dict[str, dict], controls: dict[str, str]) -> dict[str, dict]:
        scope = self.scopes[key]
        lost = bool(scope.group_ids) and not scope.hosts
        for cid, v in per.items():
            v["scan_status"] = v["status"]
            v["status"] = compliance.with_records(v["status"], set(self.records.get(key, {}).get(cid, ())), lost and controls[cid] != "manual")
        return per

    def detail(self, key: str) -> dict:
        """What GET /frameworks/{key} answers. Pure computing: call it in a thread."""
        hits, per = self.evaluate(key)
        if key in self.cis:
            controls = []
            for i in per:
                rule = _rule_of(hits[i])
                controls.append({"id": i, "title": rule.title, "group": rule.links.get("cis", [("", "")])[0][0], "coverage": "full",
                                 "severity": rule.severity, **per[i]})
            controls.sort(key=lambda c: ([int(x) for x in c["group"].split(".")] if c["group"] else [999], c["id"]))
        else:
            controls = [{**{k: c[k] for k in ("id", "title", "group", "coverage")}, "severity": None, **per[c["id"]]}
                        for c in compliance.frameworks()[key]["controls"].values()]
        mine = self.records.get(key, {})
        for c in controls:
            c["records"] = [_record_out(r, self.allowed is None) for _, r in sorted(mine.get(c["id"], {}).items())]
        return {**self.summary(key, per), "items": controls}

    def label(self, key: str) -> str:
        return self.cis[key][-1].profile_title if key in self.cis else compliance.frameworks()[key]["label"]

    def summary(self, key: str, per: dict[str, dict]) -> dict:
        cis = key in self.cis
        return _summary(key, self.label(key), "benchmark" if cis else "standard", self.scopes[key], per,
                        self.cis[key][-1].level if cis else None)


def _rule_of(hosts: dict[str, list[engine.Hit]]) -> engine.RuleInfo:
    """Hosts may have been scanned with different versions of the content: the first host's wording is shown."""
    return hosts[min(hosts)][0].rule


async def _view(caller: Caller, session: AsyncSession, key: str | None = None) -> _View:
    v = await _View(session, await clients.visible_host_ids(caller)).load()
    if key is not None and key not in v.scopes:
        raise HTTPException(status_code=404, detail="framework not found")
    return v


@router.get("/frameworks")
async def list_frameworks(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    """Every framework with its status counts. Each scanned CIS profile is one of its own."""
    v = await _view(caller, session)
    keys = [*sorted(v.cis), *compliance.frameworks()]
    items = await asyncio.to_thread(lambda: [v.summary(k, v.evaluate(k)[1]) for k in keys])
    return {"items": items, "max_age_days": compliance.MAX_AGE_DAYS}


@router.get("/frameworks/{key}")
async def get_framework(key: str, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    v = await _view(caller, session, key)
    return await asyncio.to_thread(v.detail, key)


@router.get("/frameworks/{key}/controls/{control_id}")
async def get_control(key: str, control_id: str, caller: Caller = Depends(get_caller),
                      session: AsyncSession = Depends(get_session)):
    """The rules behind one control, host by host, the hosts in scope without a result, and everything recorded on it."""
    v = await _view(caller, session, key)
    scope = v.scopes[key]
    hits, per = await asyncio.to_thread(v.evaluate, key)
    hosts = hits.get(control_id, {})
    if key in v.cis:
        if not hosts:
            raise HTTPException(status_code=404, detail="control not found")
        title, coverage = _rule_of(hosts).title, "full"
    else:
        c = compliance.frameworks()[key]["controls"].get(control_id)
        if c is None:
            raise HTTPException(status_code=404, detail="control not found")
        title, coverage = c["title"], c["coverage"]
    rules: dict[str, dict] = {}
    for host_id in sorted(hosts):
        for hit in hosts[host_id]:
            rule = rules.setdefault(hit.rule.rule_id, {"rule_id": hit.rule.rule_id, "title": hit.rule.title,
                                                       "severity": hit.rule.severity, "refs": [], "hosts": []})
            for cid, ref in hit.rule.links.get(key, ()):
                if cid == control_id and ref and ref not in rule["refs"]:
                    rule["refs"].append(ref)
            rule["hosts"].append({"host_id": host_id, "hostname": scope.hosts[host_id], "result": hit.result, "fresh": hit.fresh,
                                  "run_id": hit.run_id})
    history = (await session.execute(select(ComplianceRecord).where(
        ComplianceRecord.framework == key, ComplianceRecord.control_id == control_id)
        .order_by(ComplianceRecord.created_at.desc(), ComplianceRecord.id.desc()).limit(200))).scalars().all()
    return {"framework": key, "id": control_id, "title": title, "coverage": coverage, **per[control_id],
            "kinds": compliance.RECORD_KINDS["benchmark" if key in v.cis else "standard"], "records": [_record_out(r, v.allowed is None) for r in history],
            "hosts_in_scope": len(scope.hosts), "rules": [rules[r] for r in sorted(rules)],
            "hosts_without_result": [{"host_id": h, "hostname": n} for h, n in scope.hosts.items() if h not in hosts][:500]}


class ScopeIn(BaseModel):
    group_ids: list[str] = Field(max_length=500)


@router.put("/frameworks/{key}/scope")
async def set_scope(key: str, payload: ScopeIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                    session: AsyncSession = Depends(get_session)):
    """Which host groups (and their child groups) the framework applies to. Empty = the default."""
    if key not in compliance.frameworks() and not _CIS_KEY.match(key):
        raise HTTPException(status_code=404, detail="framework not found")
    ids = sorted(set(payload.group_ids))
    if any(not i or len(i) > 36 for i in ids):
        raise HTTPException(status_code=400, detail="group_ids must be host group ids")
    await _lock(session)
    before = sorted((await session.execute(select(ComplianceScope.group_id).where(ComplianceScope.framework == key))).scalars().all())
    # A group already saved may have been deleted since; only a new id must exist.
    if new := set(ids) - set(before):
        if new - {str(g.get("id")) for g in await clients.host_groups()}:
            raise HTTPException(status_code=400, detail="group_ids must be host group ids")
    await _audit(request, caller, "posture.compliance.scope", "compliance", key, {"framework": key, "before": before, "after": ids})
    await session.execute(delete(ComplianceScope).where(ComplianceScope.framework == key))
    session.add_all(ComplianceScope(framework=key, group_id=i, created_by=caller.user_id, created_by_name=caller.username) for i in ids)
    await session.commit()
    return {"framework": key, "group_ids": ids}


# ── what people record on a control ──────────────────────────────────────────

class RecordIn(BaseModel):
    kind: str = Field(pattern="^(owner|not_applicable|attestation|exception)$")
    text: str = Field(min_length=1, max_length=2000)
    evidence: str = Field(default="", max_length=2000)
    valid_until: str | None = None


class DecisionIn(BaseModel):
    approve: bool
    note: str = Field(default="", max_length=1000)


def _last_day(value: str | None) -> str:
    """A date from today to MAX_RECORD_DAYS ahead: nothing recorded here holds without a new look at it."""
    first = datetime.now(UTC).date()
    try:
        day = date.fromisoformat(value) if value and re.match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z", value) else None
    except ValueError:
        day = None
    if day is None or not first <= day <= first + timedelta(days=compliance.MAX_RECORD_DAYS):
        raise HTTPException(status_code=400, detail=f"valid_until must be a date (YYYY-MM-DD) within the next {compliance.MAX_RECORD_DAYS} days")
    return day.isoformat()


async def _lock(session: AsyncSession) -> None:
    """One change to the records or the scopes at a time (PostgreSQL)."""
    if session.bind.dialect.name == "postgresql":
        await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": 7_430_002})


async def _end(session: AsyncSession, r: ComplianceRecord, state: str, caller: Caller) -> None:
    """Ends the records of the same control and kind that are in `state`."""
    await session.execute(update(ComplianceRecord).where(
        ComplianceRecord.framework == r.framework, ComplianceRecord.control_id == r.control_id, ComplianceRecord.kind == r.kind,
        ComplianceRecord.state == state, ComplianceRecord.id != r.id)
        .values(state="ended", ended_by_name=caller.username, ended_at=datetime.now(UTC)).execution_options(synchronize_session=False))


def _audit_of(r: ComplianceRecord) -> dict:
    return {"record_id": r.id, "framework": r.framework, "control": r.control_id, "kind": r.kind, "text": r.text[:500],
            "evidence": r.evidence[:500], "valid_until": r.valid_until}


@router.post("/frameworks/{key}/controls/{control_id}/records", status_code=status.HTTP_201_CREATED)
async def add_record(key: str, control_id: str, payload: RecordIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                     session: AsyncSession = Depends(get_session)):
    """Replaces the record of the same kind. An exception and "not applicable" count once another admin approved them."""
    v = await _view(caller, session, key)
    if key in v.cis:
        rules = {x.rule_id: x.title for r in v.cis[key] for x in v.contents.get(r.content_id, [])}
        kinds, title = compliance.RECORD_KINDS["benchmark"], rules.get(control_id)
    else:
        kinds, title = compliance.RECORD_KINDS["standard"], compliance.frameworks()[key]["controls"].get(control_id, {}).get("title")
    if title is None:
        raise HTTPException(status_code=404, detail="control not found")
    if payload.kind not in kinds:
        raise HTTPException(status_code=400, detail="a CIS rule is proven by scans: it can have an owner or an exception")
    words, evidence = payload.text.strip(), payload.evidence.strip()
    if not words:
        raise HTTPException(status_code=400, detail="text must not be empty")
    if payload.kind == "owner" and len(words) > 200:
        raise HTTPException(status_code=400, detail="an owner is a person or a team, in at most 200 characters")
    if payload.kind == "attestation" and not evidence:
        raise HTTPException(status_code=400, detail="an attestation needs its evidence: where can an auditor see it?")
    until = None if payload.kind == "owner" else _last_day(payload.valid_until)
    state = "pending" if payload.kind in compliance.NEEDS_APPROVAL else "active"
    r = ComplianceRecord(id=str(uuid.uuid4()), framework=key, control_id=control_id, title=title[:500], kind=payload.kind, state=state, text=words,
                         evidence=evidence, valid_until=until, created_by=caller.user_id, created_by_name=caller.username)
    await _lock(session)
    await _audit(request, caller, "posture.compliance.record", "compliance", key, {**_audit_of(r), "state": state})
    await _end(session, r, state, caller)
    session.add(r)
    await session.commit()
    return _record_out(r)


@router.get("/records")
async def list_records(state: str | None = Query(default=None, pattern="^(pending|active|rejected|ended)$"),
                       caller: Caller = Depends(require_fleet_admin), session: AsyncSession = Depends(get_session)):
    """Newest first. state=pending: what waits for a second admin. For fleet admins: it spans every framework,
    also CIS profiles of hosts that another caller may not see."""
    q = select(ComplianceRecord).order_by(ComplianceRecord.created_at.desc(), ComplianceRecord.id.desc()).limit(500)
    if state:
        q = q.where(ComplianceRecord.state == state)
    return {"items": [_record_out(r) for r in (await session.execute(q)).scalars().all()]}


async def _open_record(session: AsyncSession, record_id: str, states: tuple[str, ...]) -> ComplianceRecord:
    await _lock(session)
    r = await session.get(ComplianceRecord, record_id, with_for_update=True)
    if r is None:
        raise HTTPException(status_code=404, detail="record not found")
    if r.state not in states:
        raise HTTPException(status_code=409, detail=f"this record is already {r.state}")
    return r


@router.post("/records/{record_id}/decision")
async def decide_record(record_id: str, payload: DecisionIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                        session: AsyncSession = Depends(get_session)):
    r = await _open_record(session, record_id, ("pending",))
    if r.created_by == caller.user_id:
        raise HTTPException(status_code=403, detail="another admin has to decide: you asked for this yourself")
    if payload.approve and r.valid_until is not None and r.valid_until < engine.today():
        raise HTTPException(status_code=409, detail="its last day has passed: it has to be asked for again")
    await _audit(request, caller, "posture.compliance.decide", "compliance", r.framework,
                 {**_audit_of(r), "approved": payload.approve, "note": payload.note[:500], "requested_by": r.created_by_name})
    if payload.approve:
        await _end(session, r, "active", caller)
    r.state = "active" if payload.approve else "rejected"
    r.decided_by, r.decided_by_name, r.decided_note, r.decided_at = caller.user_id, caller.username, payload.note, datetime.now(UTC)
    await session.commit()
    return _record_out(r)


@router.delete("/records/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
async def end_record(record_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                     session: AsyncSession = Depends(get_session)):
    """It stops counting. It stays in the history of the control."""
    r = await _open_record(session, record_id, ("pending", "active"))
    await _audit(request, caller, "posture.compliance.end_record", "compliance", r.framework, _audit_of(r))
    r.state, r.ended_by_name, r.ended_at = "ended", caller.username, datetime.now(UTC)
    await session.commit()


# ── snapshots ────────────────────────────────────────────────────────────────

class SnapshotIn(BaseModel):
    note: str = Field(default="", max_length=1000)


def _snapshot_out(r: ComplianceSnapshot) -> dict:
    return {"id": r.id, "framework": r.framework, "label": r.label, "note": r.note, "created_by_name": r.created_by_name,
            "created_at": _iso(r.created_at), **{k: r.summary[k] for k in ("controls", "counts", "score", "hosts_in_scope")}}


@router.get("/frameworks/{key}/snapshots")
async def list_snapshots(key: str, caller: Caller = Depends(require_fleet_admin), session: AsyncSession = Depends(get_session)):
    """For fleet admins: a snapshot names every host in scope."""
    rows = (await session.execute(select(ComplianceSnapshot).options(defer(ComplianceSnapshot.items)).where(ComplianceSnapshot.framework == key)
                                  .order_by(ComplianceSnapshot.created_at.desc(), ComplianceSnapshot.id.desc()).limit(200))).scalars().all()
    return {"items": [_snapshot_out(r) for r in rows]}


@router.post("/frameworks/{key}/snapshots", status_code=status.HTTP_201_CREATED)
async def take_snapshot(key: str, payload: SnapshotIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                        session: AsyncSession = Depends(get_session)):
    v = await _view(caller, session, key)
    d = await asyncio.to_thread(v.detail, key)
    items = d.pop("items")
    hosts = v.scopes[key].hosts
    d["hosts"] = [{"host_id": h, "hostname": n} for h, n in hosts.items()]
    d["scans"] = [{"hostname": hosts[r.host_id], "profile": r.profile_title, "evaluated_at": _iso(r.evaluated_at), "sha256": r.sha256,
                   "fresh": engine.fresh(r)} for r in v.cis.get(key, v.runs) if r.host_id in hosts]
    row = ComplianceSnapshot(id=str(uuid.uuid4()), framework=key, label=d["label"][:300], note=payload.note.strip(), summary=d, items=items,
                             created_by=caller.user_id, created_by_name=caller.username, created_at=datetime.now(UTC))
    await _audit(request, caller, "posture.compliance.snapshot", "compliance", key,
                 {"snapshot_id": row.id, "framework": key, "counts": d["counts"], "note": row.note[:500]})
    session.add(row)
    await session.commit()
    return _snapshot_out(row)


@router.get("/snapshots/{snapshot_id}")
async def get_snapshot(snapshot_id: str, caller: Caller = Depends(require_fleet_admin), session: AsyncSession = Depends(get_session)):
    row = await session.get(ComplianceSnapshot, snapshot_id)
    if row is None:
        raise HTTPException(status_code=404, detail="snapshot not found")
    return {**_snapshot_out(row), "hosts": row.summary["hosts"], "scans": row.summary["scans"], "items": row.items}


# ── benchmark runs ───────────────────────────────────────────────────────────

@router.get("/benchmarks")
async def list_runs(host_id: str | None = Query(default=None, max_length=36), caller: Caller = Depends(get_caller),
                    session: AsyncSession = Depends(get_session)):
    allowed = await clients.visible_host_ids(caller)
    current = {r.id for r in await engine.current_runs(session, allowed)}
    q = select(BenchmarkRun).order_by(BenchmarkRun.evaluated_at.desc(), BenchmarkRun.hostname, BenchmarkRun.profile_id, BenchmarkRun.id)
    if host_id:
        q = q.where(BenchmarkRun.host_id == host_id)
    if allowed is not None:
        q = q.where(BenchmarkRun.host_id.in_(sorted(allowed) or [""]))
    return {"items": [_run_out(r, r.id in current) for r in (await session.execute(q.limit(500))).scalars().all()]}


@router.post("/benchmarks/import", status_code=status.HTTP_201_CREATED)
async def import_run(request: Request, file: UploadFile = File(...), host_id: str = Form(..., min_length=1, max_length=36),
                     caller: Caller = Depends(require_fleet_admin), session: AsyncSession = Depends(get_session)):
    """One OpenSCAP result file (XCCDF results or ARF) of one host. The same file again changes nothing."""
    host = await clients.inventory_host(host_id) if _HOST_ID.match(host_id) else None
    if host is None:
        raise HTTPException(status_code=400, detail=f"host_id {host_id} is not an inventory host")
    host = {**host, "id": host_id}
    work = feeds.new_work_dir()
    upload = work.with_suffix(".xccdf")
    try:
        sha, size = await _save_upload(file, upload, get_settings().posture_scan_max_bytes)

        def read() -> benchmarks.Report:
            with open(upload, "rb") as f:
                rep = benchmarks.parse(f)
            benchmarks.check_applies(rep)
            return rep
        try:
            rep = await asyncio.to_thread(read)
        except benchmarks.BenchmarkError as exc:
            request.state.audit["details"] = {"host_id": host_id, "sha256": sha, "reason": str(exc)[:500]}
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        dup = await engine.find_run(session, host_id, sha)
        if dup is None:
            await _audit(request, caller, "posture.compliance.import", "host", host_id,
                         {"filename": (file.filename or "")[:200], "sha256": sha, "size": size, "benchmark": rep.benchmark_id[:200],
                          "profile": rep.profile_id[:200], "reported_host": rep.target, "evaluated_at": rep.evaluated_at.isoformat(),
                          "counts": rep.counts})
        try:
            run = await engine.store(session, rep, host, sha, caller.user_id, caller.username)
            await session.commit()
        except IntegrityError as exc:
            raise HTTPException(status_code=409, detail="the same content is being imported by another request; try again") from exc
        if await engine.find_run(session, host_id, sha) is None:
            raise HTTPException(status_code=409, detail="this scan is older than the five newest ones of this host and profile, and was not kept")
        current = any(r.id == run.id for r in await engine.current_runs(session, {host_id}))
        name = (host.get("name") or "").split(".")[0].lower()
        return {**_run_out(run, current), "duplicate": dup is not None,
                "host_mismatch": bool(rep.target) and rep.target.split(".")[0].lower() != name and rep.target != host.get("ip")}
    finally:
        upload.unlink(missing_ok=True)
        feedbundle.remove_tree(work)


@router.delete("/benchmarks/{run_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_run(run_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                     session: AsyncSession = Depends(get_session)):
    """Takes back a scan that was imported for the wrong host, or whose profile no longer matters."""
    run = await session.get(BenchmarkRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="scan not found")
    await _audit(request, caller, "posture.compliance.delete_scan", "host", run.host_id,
                 {"run_id": run.id, "hostname": run.hostname, "sha256": run.sha256, "benchmark": run.benchmark_id[:200],
                  "profile": run.profile_id[:200], "evaluated_at": _iso(run.evaluated_at), "counts": run.counts})
    await engine.drop_runs(session, [run.id])
    await session.commit()


# ── scans that SeyalRun runs itself ──────────────────────────────────────────

class ScansIn(BaseModel):
    host_ids: list[str] = Field(default_factory=list, max_length=1000)
    group_ids: list[str] = Field(default_factory=list, max_length=500)
    level: int = Field(ge=1, le=2)


class ScheduleIn(BaseModel):
    enabled: bool
    level: int = Field(ge=1, le=2)
    group_ids: list[str] = Field(max_length=500)
    every_days: int = Field(ge=1, le=90)
    hour: int = Field(ge=0, le=23)


def _scan_out(s: ComplianceScan) -> dict:
    return {"id": s.id, "host_id": s.host_id, "hostname": s.hostname, "level": s.level, "trigger": s.trigger, "status": s.status,
            "error": s.error, "not_before": _iso(s.not_before), "job_run_id": s.job_run_id, "run_id": s.run_id,
            "requested_by_name": s.requested_by_name, "created_at": _iso(s.created_at), "started_at": _iso(s.started_at),
            "finished_at": _iso(s.finished_at)}


def _schedule_out(s: ComplianceSchedule | None) -> dict:
    """Never saved: off, with what the form should suggest."""
    d = {"enabled": False, "level": 2, "group_ids": [], "every_days": 7, "hour": 3, "next_run_at": None,
         "updated_by_name": None, "updated_at": None} if s is None else {
         "enabled": s.enabled, "level": s.level, "group_ids": s.group_ids, "every_days": s.every_days, "hour": s.hour,
         "next_run_at": _iso(s.next_run_at), "updated_by_name": s.updated_by_name, "updated_at": _iso(s.updated_at)}
    return {**d, "timezone": get_settings().posture_policy_check_timezone or "UTC"}


def _ids(ids: list[str], what: str) -> list[str]:
    if any(not i or len(i) > 36 for i in ids):
        raise HTTPException(status_code=400, detail=f"{what}_ids must be host{' group' if what == 'group' else ''} ids")
    return sorted(set(ids))


@router.get("/scans")
async def list_scans(host_id: str | None = Query(default=None, max_length=36), caller: Caller = Depends(get_caller),
                     session: AsyncSession = Depends(get_session)):
    """Newest first: what waits, runs, and how it ended. The results are under /benchmarks."""
    allowed = await clients.visible_host_ids(caller)
    q = select(ComplianceScan).order_by(ComplianceScan.created_at.desc(), ComplianceScan.id.desc()).limit(500)
    if allowed is not None:
        q = q.where(ComplianceScan.host_id.in_(sorted(allowed) or [""]))
    if host_id:
        q = q.where(ComplianceScan.host_id == host_id)
    return {"items": [_scan_out(s) for s in (await session.execute(q)).scalars().all()]}


@router.post("/scans", status_code=status.HTTP_201_CREATED)
async def start_scans(payload: ScansIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                      session: AsyncSession = Depends(get_session)):
    """One scan per host. Hosts that already wait for one, or are no enabled Linux host, are named in the answer."""
    host_ids, group_ids = _ids(payload.host_ids, "host"), _ids(payload.group_ids, "group")
    if not host_ids and not group_ids:
        raise HTTPException(status_code=400, detail="name the hosts or the host groups to scan")
    hosts, unfit = await scan_engine.targets(host_ids, group_ids)
    if not hosts:
        raise HTTPException(status_code=400, detail="none of these is an enabled Linux host")
    await scan_engine.lock(session)
    rows, busy = await scan_engine.enqueue(session, hosts, level=payload.level, trigger="manual", by_id=caller.user_id,
                                           by_name=caller.username, step=scan_engine.MANUAL_STAGGER)
    await _audit(request, caller, "posture.compliance.scan", "compliance", "", {
        "level": payload.level, "group_ids": group_ids, "hosts": len(rows), "hostnames": [r.hostname for r in rows][:200],
        "already_waiting": len(busy), "not_scannable": unfit[:200]})
    await session.commit()
    return {"items": [_scan_out(r) for r in rows], "already_waiting": busy, "not_scannable": unfit}


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_scan(scan_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                      session: AsyncSession = Depends(get_session)):
    """Takes back a scan that automation-service does not have yet. One that waits for approval there could still be
    approved and run, so it ends by being rejected there."""
    scan = (await session.execute(select(ComplianceScan).where(ComplianceScan.id == scan_id).with_for_update())).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if scan.status == "awaiting_approval":
        raise HTTPException(status_code=409, detail="this scan waits for approval: reject its run under Approvals")
    if scan.status != "scheduled":
        raise HTTPException(status_code=409, detail=f"this scan is already {scan.status}")
    await _audit(request, caller, "posture.compliance.cancel_scan", "host", scan.host_id,
                 {"scan_id": scan.id, "hostname": scan.hostname, "level": scan.level, "status": scan.status})
    scan.status, scan.error, scan.finished_at = "cancelled", f"cancelled by {caller.username}"[:4000], datetime.now(UTC)
    await session.commit()


@router.get("/schedule")
async def get_schedule(caller: Caller = Depends(require_fleet_admin), session: AsyncSession = Depends(get_session)):
    return _schedule_out(await session.get(ComplianceSchedule, scan_engine.SCHEDULE_ID))


@router.put("/schedule")
async def set_schedule(payload: ScheduleIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                       session: AsyncSession = Depends(get_session)):
    """Scans started by it run in the name of whoever saved it last. No groups: every enabled Linux host."""
    values = {**payload.model_dump(), "group_ids": _ids(payload.group_ids, "group")}
    await scan_engine.lock(session)
    row = await session.get(ComplianceSchedule, scan_engine.SCHEDULE_ID)
    before = {k: getattr(row, k) for k in values} if row is not None else None
    await _audit(request, caller, "posture.compliance.schedule", "compliance", "schedule", {"before": before, "after": values})
    at = datetime.now(UTC)
    if row is None:
        row = ComplianceSchedule(id=scan_engine.SCHEDULE_ID)
        session.add(row)
    for k, v in values.items():
        setattr(row, k, v)
    row.next_run_at = scan_engine.next_run(at, row.hour, scan_engine._zone()) if row.enabled else None
    row.updated_by, row.updated_by_name, row.updated_at = caller.user_id, caller.username, at
    await session.commit()
    return _schedule_out(row)
