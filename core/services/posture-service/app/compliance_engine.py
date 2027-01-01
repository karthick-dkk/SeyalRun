"""Compliance: storing benchmark runs and working out control status from them."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta

from libs import compliance
from sqlalchemy import delete, func, insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from . import clients
from .benchmarks import Report
from .models import BenchmarkContent, BenchmarkResult, BenchmarkRule, BenchmarkRuleControl, BenchmarkRun, ComplianceScope

KEEP_RUNS = 5           # per host + benchmark + profile
_BATCH = 1000


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def content_sha(rep: Report) -> str:
    body = [rep.benchmark_id, [[r.rule_id, r.title, r.severity, [list(c) for c in r.controls]] for r in rep.rules]]
    return hashlib.sha256(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


async def _content(session: AsyncSession, rep: Report) -> str:
    sha = content_sha(rep)
    found = (await session.execute(select(BenchmarkContent.id).where(BenchmarkContent.sha256 == sha))).scalar_one_or_none()
    if found:
        return found
    row = BenchmarkContent(sha256=sha, benchmark_id=rep.benchmark_id)
    session.add(row)
    await session.flush()
    rules = [BenchmarkRule(content_id=row.id, rule_id=r.rule_id, title=r.title, severity=r.severity) for r in rep.rules]
    session.add_all(rules)
    await session.flush()
    links = [{"rule_pk": pk.id, "framework": fw, "control_id": cid, "ref": ref}
             for pk, r in zip(rules, rep.rules, strict=True) for fw, cid, ref in r.controls]
    for i in range(0, len(links), _BATCH):
        await session.execute(insert(BenchmarkRuleControl), links[i:i + _BATCH])
    return row.id


async def find_run(session: AsyncSession, host_id: str, sha: str) -> BenchmarkRun | None:
    return (await session.execute(select(BenchmarkRun).where(
        BenchmarkRun.host_id == host_id, BenchmarkRun.sha256 == sha))).scalar_one_or_none()


async def store(session: AsyncSession, rep: Report, host: dict, sha: str, user_id: str, username: str) -> BenchmarkRun:
    """Adds the run; the caller commits. Serialised, so two imports cannot both create one content row."""
    if session.bind.dialect.name == "postgresql":
        await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": 7_430_001})
    dup = await find_run(session, host["id"], sha)
    if dup is not None:
        return dup
    cid = await _content(session, rep)
    run = BenchmarkRun(host_id=host["id"], hostname=(host.get("name") or "")[:255], content_id=cid, benchmark_id=rep.benchmark_id,
                       benchmark_version=rep.benchmark_version, profile_id=rep.profile_id, profile_title=rep.profile_title,
                       level=rep.level, tool=rep.tool, target=rep.target, evaluated_at=rep.evaluated_at, sha256=sha,
                       counts=rep.counts, imported_by=user_id, imported_by_name=username)
    session.add(run)
    await session.flush()
    pks = dict((await session.execute(select(BenchmarkRule.rule_id, BenchmarkRule.id)
                                      .where(BenchmarkRule.content_id == cid))).tuples().all())
    rows = [{"run_id": run.id, "rule_pk": pks[r.rule_id], "result": r.result} for r in rep.rules]
    for i in range(0, len(rows), _BATCH):
        await session.execute(insert(BenchmarkResult), rows[i:i + _BATCH])
    old = (await session.execute(select(BenchmarkRun.id).where(
        BenchmarkRun.host_id == run.host_id, BenchmarkRun.benchmark_id == run.benchmark_id, BenchmarkRun.profile_id == run.profile_id)
        .order_by(BenchmarkRun.evaluated_at.desc(), BenchmarkRun.id).offset(KEEP_RUNS))).scalars().all()
    await drop_runs(session, list(old))
    return run


async def drop_runs(session: AsyncSession, ids: list[str]) -> None:
    """The runs, and any rule content no other run uses."""
    if not ids:
        return
    await session.execute(delete(BenchmarkResult).where(BenchmarkResult.run_id.in_(ids)))
    await session.execute(delete(BenchmarkRun).where(BenchmarkRun.id.in_(ids)))
    unused = (await session.execute(select(BenchmarkContent.id).where(
        BenchmarkContent.id.not_in(select(BenchmarkRun.content_id))))).scalars().all()
    if unused:
        rules = select(BenchmarkRule.id).where(BenchmarkRule.content_id.in_(unused))
        await session.execute(delete(BenchmarkRuleControl).where(BenchmarkRuleControl.rule_pk.in_(rules)))
        await session.execute(delete(BenchmarkRule).where(BenchmarkRule.content_id.in_(unused)))
        await session.execute(delete(BenchmarkContent).where(BenchmarkContent.id.in_(unused)))


async def forget_host(session: AsyncSession, host_id: str) -> int:
    ids = list((await session.execute(select(BenchmarkRun.id).where(BenchmarkRun.host_id == host_id))).scalars().all())
    await drop_runs(session, ids)
    return len(ids)


async def current_runs(session: AsyncSession, allowed: set[str] | None) -> list[BenchmarkRun]:
    """The newest run per host + benchmark + profile, oldest first."""
    rows = (await session.execute(select(BenchmarkRun).order_by(BenchmarkRun.evaluated_at, BenchmarkRun.id))).scalars().all()
    newest = {(r.host_id, r.benchmark_id, r.profile_id): r for r in rows if allowed is None or r.host_id in allowed}
    return sorted(newest.values(), key=lambda r: (_aware(r.evaluated_at), r.id))


def fresh(run: BenchmarkRun, now: datetime | None = None) -> bool:
    return _aware(run.evaluated_at) >= (now or datetime.now(UTC)) - timedelta(days=compliance.MAX_AGE_DAYS)


class Scope:
    """The hosts one framework applies to, already narrowed to what the caller sees."""

    def __init__(self, hosts: dict[str, str], group_ids: list[str], total: int):
        self.hosts, self.group_ids, self.total = hosts, group_ids, total


async def scopes(session: AsyncSession, keys: list[str], allowed: set[str] | None) -> dict[str, Scope]:
    from .policy_engine import eligible

    groups: dict[str, list[str]] = {}
    for s in (await session.execute(select(ComplianceScope).where(ComplianceScope.framework.in_(keys or [""]))
                                    .order_by(ComplianceScope.group_id))).scalars().all():
        groups.setdefault(s.framework, []).append(s.group_id)
    linux = {h["id"]: h.get("name") or h["id"] for h in await clients.inventory_hosts() if eligible(h)}
    out = {}
    for k in keys:
        ids = set(linux)
        if k in groups:
            ids &= set(await clients.hosts_in_groups(set(groups[k])))
        seen = ids if allowed is None else ids & allowed
        out[k] = Scope({h: linux[h] for h in sorted(seen)}, groups.get(k, []), len(ids))
    return out


async def rule_results(session: AsyncSession, runs: list[BenchmarkRun], framework: str | None = None,
                       controls: list[str] | None = None) -> list[dict]:
    """One row per host + rule (+ control when a framework is given): a rule that two
    current runs of a host both report counts once, from the newer scan."""
    by_id = {r.id: (n, r) for n, r in enumerate(runs)}
    if not by_id:
        return []
    q = select(BenchmarkResult.run_id, BenchmarkRule.rule_id, BenchmarkRule.title, BenchmarkRule.severity, BenchmarkResult.result,
               *((BenchmarkRuleControl.control_id, BenchmarkRuleControl.ref) if framework else ())).join(
                   BenchmarkRule, BenchmarkRule.id == BenchmarkResult.rule_pk).where(BenchmarkResult.run_id.in_(list(by_id)))
    if framework:
        q = q.join(BenchmarkRuleControl, BenchmarkRuleControl.rule_pk == BenchmarkRule.id).where(
            BenchmarkRuleControl.framework == framework)
        if controls is not None:
            q = q.where(BenchmarkRuleControl.control_id.in_(controls))
    best: dict[tuple, tuple[int, dict]] = {}
    for row in (await session.execute(q)).mappings():
        n, run = by_id[row["run_id"]]
        cid, ref = (row["control_id"], row["ref"]) if framework else ("", "")
        key = (run.host_id, row["rule_id"], cid, ref)
        if key not in best or best[key][0] < n:
            best[key] = (n, {"host_id": run.host_id, "run_id": run.id, "rule_id": row["rule_id"], "title": row["title"],
                             "severity": row["severity"], "result": row["result"], "control_id": cid, "ref": ref,
                             "fresh": fresh(run)})
    return [v for _, v in sorted(best.values(), key=lambda x: (x[1]["rule_id"], x[1]["host_id"], x[1]["control_id"], x[1]["ref"]))]


def statuses(rows: list[dict], scope: Scope, controls: dict[str, str], key: str = "control_id") -> dict[str, dict]:
    """control id -> {status, hosts_assessed, hosts_failing}. controls: id -> coverage."""
    per: dict[str, dict[str, list[dict]]] = {}
    for r in rows:
        if r["host_id"] in scope.hosts:
            per.setdefault(r[key], {}).setdefault(r["host_id"], []).append(r)
    out = {}
    for cid, coverage in controls.items():
        hosts = {h: compliance.host_status([r["result"] for r in rs], all(r["fresh"] for r in rs)) for h, rs in per.get(cid, {}).items()}
        out[cid] = {"status": compliance.control_status(coverage, hosts, len(scope.hosts)),
                    "hosts_assessed": len(hosts), "hosts_failing": list(hosts.values()).count("failing")}
    return out


async def run_total(session: AsyncSession) -> int:
    return (await session.execute(select(func.count()).select_from(BenchmarkRun))).scalar_one()
