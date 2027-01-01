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
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, benchmarks, clients, compliance_engine as engine, feedbundle, feeds
from ..config import get_settings
from ..database import get_session
from ..deps import Caller, get_caller, require_fleet_admin
from ..models import BenchmarkRun, ComplianceScope
from .findings import _save_upload

router = APIRouter(prefix="/posture/compliance", tags=["posture-compliance"])
_ODD = re.compile(r"[^A-Za-z0-9_.-]")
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
        return self

    async def rows(self, key: str, controls: list[str] | None = None) -> list[dict]:
        if key in self.cis:
            return await engine.rule_results(self.session, self.cis[key])
        return await engine.rule_results(self.session, self.runs, key, controls)

    def evaluate(self, key: str, rows: list[dict]) -> dict[str, dict]:
        if key in self.cis:
            return engine.statuses(rows, self.scopes[key], dict.fromkeys(sorted({r["rule_id"] for r in rows}), "full"), "rule_id")
        controls = {c["id"]: c["coverage"] for c in compliance.frameworks()[key]["controls"].values()}
        return engine.statuses(rows, self.scopes[key], controls)

    def label(self, key: str) -> str:
        return self.cis[key][-1].profile_title if key in self.cis else compliance.frameworks()[key]["label"]

    def summary(self, key: str, per: dict[str, dict]) -> dict:
        cis = key in self.cis
        return _summary(key, self.label(key), "benchmark" if cis else "standard", self.scopes[key], per,
                        self.cis[key][-1].level if cis else None)


async def _view(caller: Caller, session: AsyncSession, key: str | None = None) -> _View:
    v = await _View(session, await clients.visible_host_ids(caller)).load()
    if key is not None and key not in v.scopes:
        raise HTTPException(status_code=404, detail="framework not found")
    return v


@router.get("/frameworks")
async def list_frameworks(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    """Every framework with its status counts. Each scanned CIS profile is one of its own."""
    v = await _view(caller, session)
    items = []
    for key in [*sorted(v.cis), *compliance.frameworks()]:
        items.append(v.summary(key, v.evaluate(key, await v.rows(key))))
    return {"items": items, "max_age_days": compliance.MAX_AGE_DAYS}


@router.get("/frameworks/{key}")
async def get_framework(key: str, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    v = await _view(caller, session, key)
    rows = await v.rows(key)
    per = v.evaluate(key, rows)
    if key in v.cis:
        meta = {r["rule_id"]: r for r in rows}
        sections: dict[str, str] = {}
        for r in await engine.rule_results(session, v.cis[key], "cis"):
            sections.setdefault(r["rule_id"], r["control_id"])
        controls = [{"id": i, "title": meta[i]["title"], "group": sections.get(i, ""), "coverage": "full",
                     "severity": meta[i]["severity"], **per[i]} for i in per]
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
    if key in v.cis:
        rows = [r for r in await v.rows(key) if r["rule_id"] == control_id]
        if not rows:
            raise HTTPException(status_code=404, detail="control not found")
        title, coverage = rows[0]["title"], "full"
    else:
        c = compliance.frameworks()[key]["controls"].get(control_id)
        if c is None:
            raise HTTPException(status_code=404, detail="control not found")
        title, coverage, rows = c["title"], c["coverage"], await v.rows(key, [control_id])
    rows = [r for r in rows if r["host_id"] in scope.hosts]
    per = engine.statuses(rows, scope, {control_id: coverage}, "rule_id" if key in v.cis else "control_id")[control_id]
    rules: dict[str, dict] = {}
    for r in rows:
        rule = rules.setdefault(r["rule_id"], {"rule_id": r["rule_id"], "title": r["title"], "severity": r["severity"],
                                               "refs": [], "hosts": {}})
        if r["ref"] and r["ref"] not in rule["refs"]:
            rule["refs"].append(r["ref"])
        rule["hosts"][r["host_id"]] = {"host_id": r["host_id"], "hostname": scope.hosts[r["host_id"]], "result": r["result"],
                                       "fresh": r["fresh"], "run_id": r["run_id"]}
    seen = {r["host_id"] for r in rows}
    return {"framework": key, "id": control_id, "title": title, "coverage": coverage, **per, "hosts_in_scope": len(scope.hosts),
            "rules": [{**r, "hosts": list(r["hosts"].values())} for r in rules.values()],
            "hosts_without_result": [{"host_id": h, "hostname": n} for h, n in scope.hosts.items() if h not in seen][:500]}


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
    host = await clients.inventory_host(host_id)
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
        run = await engine.store(session, rep, host, sha, caller.user_id, caller.username)
        await session.commit()
        current = any(r.id == run.id for r in await engine.current_runs(session, {host_id}))
        name = (host.get("name") or "").split(".")[0].lower()
        return {**_run_out(run, current), "duplicate": dup is not None,
                "host_mismatch": bool(rep.target) and rep.target.split(".")[0].lower() != name and rep.target != host.get("ip")}
    finally:
        upload.unlink(missing_ok=True)
        feedbundle.remove_tree(work)
