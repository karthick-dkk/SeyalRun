"""Compliance API (4.3): benchmark imports, framework status, the scope of a framework.

Reads: any caller the gateway let through for posture GET, narrowed to the hosts the
caller may see. Writes: a fleet admin on the REAL role, with a critical audit row
first. What a status means is in libs/compliance and docs/COMPLIANCE.md.
"""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from libs import compliance
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, benchmarks, clients, compliance_engine as engine, feedbundle, feeds
from ..config import get_settings
from ..database import get_session
from ..deps import Caller, get_caller, require_fleet_admin
from ..models import BenchmarkRun, ComplianceScope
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


def _run_out(r: BenchmarkRun, current: bool) -> dict:
    return {"id": r.id, "host_id": r.host_id, "hostname": r.hostname, "benchmark_id": r.benchmark_id,
            "benchmark_version": r.benchmark_version, "profile_id": r.profile_id, "profile_title": r.profile_title,
            "level": r.level, "tool": r.tool, "target": r.target, "evaluated_at": _iso(r.evaluated_at), "counts": r.counts,
            "fresh": engine.fresh(r), "current": current, "framework": cis_key(r), "imported_by_name": r.imported_by_name,
            "imported_at": _iso(r.imported_at)}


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
        return self

    def evaluate(self, key: str) -> tuple[dict, dict[str, dict]]:
        """(control -> host -> hits, control -> status). Pure computing: call it in a thread."""
        scope = self.scopes[key]
        if key in self.cis:
            per = engine.by_control(engine.facts(self.cis[key], self.contents), scope, None)
            return per, engine.evaluate(per, scope, dict.fromkeys(sorted(per), "full"))
        if self.found is None:
            self.found = engine.facts(self.runs, self.contents)
        per = engine.by_control(self.found, scope, key)
        return per, engine.evaluate(per, scope, {c["id"]: c["coverage"] for c in compliance.frameworks()[key]["controls"].values()})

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
    hits, per = await asyncio.to_thread(v.evaluate, key)
    if key in v.cis:
        controls = []
        for i in per:
            rule = _rule_of(hits[i])
            controls.append({"id": i, "title": rule.title, "group": rule.links.get("cis", [("", "")])[0][0], "coverage": "full",
                             "severity": rule.severity, **per[i]})
        controls.sort(key=lambda c: ([int(x) for x in c["group"].split(".")] if c["group"] else [999], c["id"]))
    else:
        controls = [{**{k: c[k] for k in ("id", "title", "group", "coverage")}, "severity": None, **per[c["id"]]}
                    for c in compliance.frameworks()[key]["controls"].values()]
    return {**v.summary(key, per), "items": controls}


@router.get("/frameworks/{key}/controls/{control_id}")
async def get_control(key: str, control_id: str, caller: Caller = Depends(get_caller),
                      session: AsyncSession = Depends(get_session)):
    """The rules behind one control, host by host, and the hosts in scope without a result."""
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
    return {"framework": key, "id": control_id, "title": title, "coverage": coverage, **per[control_id],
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
    before = sorted((await session.execute(select(ComplianceScope.group_id).where(ComplianceScope.framework == key))).scalars().all())
    await _audit(request, caller, "posture.compliance.scope", "compliance", key, {"framework": key, "before": before, "after": ids})
    await session.execute(delete(ComplianceScope).where(ComplianceScope.framework == key))
    session.add_all(ComplianceScope(framework=key, group_id=i, created_by=caller.user_id, created_by_name=caller.username) for i in ids)
    await session.commit()
    return {"framework": key, "group_ids": ids}


# ── benchmark runs ───────────────────────────────────────────────────────────

@router.get("/benchmarks")
async def list_runs(host_id: str | None = Query(default=None, max_length=36), caller: Caller = Depends(get_caller),
                    session: AsyncSession = Depends(get_session)):
    allowed = await clients.visible_host_ids(caller)
    current = {r.id for r in await engine.current_runs(session, allowed)}
    q = select(BenchmarkRun).order_by(BenchmarkRun.evaluated_at.desc(), BenchmarkRun.id)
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
                return benchmarks.parse(f)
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
