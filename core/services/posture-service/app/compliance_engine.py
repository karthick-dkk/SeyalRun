"""Compliance: storing benchmark runs and working out control status from them."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

from libs import compliance
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from . import clients
from .benchmarks import Report
from .models import BenchmarkContent, BenchmarkRun, ComplianceRecord, ComplianceScope

KEEP_RUNS = 5           # per host + benchmark + profile
MAX_CACHED = 64         # mapped contents kept in memory
LETTERS = {"pass": "p", "fail": "f", "error": "e", "unknown": "u", "notapplicable": "n", "notchecked": "c", "informational": "i"}
_RESULT = {v: k for k, v in LETTERS.items()}


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def content_rules(rep: Report) -> list:
    return [[r.rule_id, r.title, r.severity, r.refs] for r in rep.rules]


def content_sha(benchmark_id: str, rules: list) -> str:
    return hashlib.sha256(json.dumps([benchmark_id, rules], ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


async def _content(session: AsyncSession, rep: Report) -> str:
    rules = content_rules(rep)
    sha = content_sha(rep.benchmark_id, rules)
    found = (await session.execute(select(BenchmarkContent.id).where(BenchmarkContent.sha256 == sha))).scalar_one_or_none()
    if found:
        return found
    row = BenchmarkContent(sha256=sha, benchmark_id=rep.benchmark_id, rules=rules)
    session.add(row)
    await session.flush()
    return row.id


async def find_run(session: AsyncSession, host_id: str, sha: str) -> BenchmarkRun | None:
    return (await session.execute(select(BenchmarkRun).where(
        BenchmarkRun.host_id == host_id, BenchmarkRun.sha256 == sha))).scalar_one_or_none()


async def _lock(session: AsyncSession) -> None:
    if session.bind.dialect.name == "postgresql":
        await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": 7_430_001})


async def store(session: AsyncSession, rep: Report, host: dict, sha: str, user_id: str, username: str) -> BenchmarkRun:
    """Adds the run; the caller commits. Serialised on PostgreSQL, so two imports
    cannot both create one content row; on MySQL the second one fails on the unique key (409)."""
    await _lock(session)
    dup = await find_run(session, host["id"], sha)
    if dup is not None:
        return dup
    cid = await _content(session, rep)
    run = BenchmarkRun(host_id=host["id"], hostname=(host.get("name") or "")[:255], content_id=cid, benchmark_id=rep.benchmark_id,
                       benchmark_version=rep.benchmark_version, profile_id=rep.profile_id, profile_title=rep.profile_title,
                       level=rep.level, tool=rep.tool, target=rep.target, evaluated_at=rep.evaluated_at, sha256=sha,
                       counts=rep.counts, results="".join(LETTERS[r.result] for r in rep.rules), imported_by=user_id, imported_by_name=username)
    session.add(run)
    await session.flush()
    old = (await session.execute(select(BenchmarkRun.id).where(
        BenchmarkRun.host_id == run.host_id, BenchmarkRun.benchmark_id == run.benchmark_id, BenchmarkRun.profile_id == run.profile_id)
        .order_by(BenchmarkRun.evaluated_at.desc(), BenchmarkRun.id.desc()).offset(KEEP_RUNS))).scalars().all()
    await drop_runs(session, list(old))
    return run


async def drop_runs(session: AsyncSession, ids: list[str]) -> None:
    """The runs, and any rule content no other run uses."""
    if not ids:
        return
    await _lock(session)        # a scan stored meanwhile could rely on content that is about to go
    await session.execute(delete(BenchmarkRun).where(BenchmarkRun.id.in_(ids)))
    unused = (await session.execute(select(BenchmarkContent.id).where(
        BenchmarkContent.id.not_in(select(BenchmarkRun.content_id))))).scalars().all()
    if unused:
        await session.execute(delete(BenchmarkContent).where(BenchmarkContent.id.in_(unused)))


async def forget_host(session: AsyncSession, host_id: str) -> int:
    ids = list((await session.execute(select(BenchmarkRun.id).where(BenchmarkRun.host_id == host_id))).scalars().all())
    await drop_runs(session, ids)
    return len(ids)


async def current_runs(session: AsyncSession, allowed: set[str] | None) -> list[BenchmarkRun]:
    """The newest run per host + benchmark + profile, oldest first."""
    q = select(BenchmarkRun).order_by(BenchmarkRun.evaluated_at, BenchmarkRun.id)
    if allowed is not None:
        q = q.where(BenchmarkRun.host_id.in_(sorted(allowed) or [""]))
    newest = {(r.host_id, r.benchmark_id, r.profile_id): r for r in (await session.execute(q)).scalars().all()}
    return sorted(newest.values(), key=lambda r: (_aware(r.evaluated_at), r.id))


def fresh(run: BenchmarkRun, now: datetime | None = None) -> bool:
    return _aware(run.evaluated_at) >= (now or datetime.now(UTC)) - timedelta(days=compliance.MAX_AGE_DAYS)


def today() -> str:
    return datetime.now(UTC).date().isoformat()


Records = dict[str, dict[str, dict[str, ComplianceRecord]]]     # framework -> control id -> kind -> record


async def records_in_force(session: AsyncSession) -> Records:
    """Active and not past their last day. Of two of one kind the newer counts."""
    rows = (await session.execute(select(ComplianceRecord).where(ComplianceRecord.state == "active")
                                  .order_by(ComplianceRecord.created_at, ComplianceRecord.id))).scalars().all()
    out: Records = {}
    for r in rows:
        if r.valid_until is None or r.valid_until >= today():
            out.setdefault(r.framework, {}).setdefault(r.control_id, {})[r.kind] = r
    return out


class Scope:
    """The hosts one framework applies to, already narrowed to what the caller sees."""

    def __init__(self, hosts: dict[str, str], group_ids: list[str]):
        self.hosts, self.group_ids = hosts, group_ids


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
        out[k] = Scope({h: linux[h] for h in sorted(seen)}, groups.get(k, []))
    return out


@dataclass(frozen=True)
class RuleInfo:
    rule_id: str
    title: str
    severity: str
    links: dict[str, list[tuple[str, str]]]     # framework -> [(control id, reference)]; "cis" -> sections


class Hit(NamedTuple):
    """The result of one rule on one host."""

    rule: RuleInfo
    result: str
    run_id: str
    fresh: bool


Facts = dict[str, dict[str, Hit]]       # host id -> rule id -> Hit
_contents: dict[str, list[RuleInfo]] = {}      # a content row never changes, so its mapping is kept


def rule_info(rules: list) -> list[RuleInfo]:
    out = []
    for rule_id, title, severity, refs in rules:
        links: dict[str, list[tuple[str, str]]] = {}
        for fw, control, ref in compliance.map_rule(rule_id, refs):
            links.setdefault(fw, []).append((control, ref))
        out.append(RuleInfo(rule_id, title, severity, links))
    return out


async def contents_of(session: AsyncSession, runs: list[BenchmarkRun]) -> dict[str, list[RuleInfo]]:
    need = {r.content_id for r in runs}
    have = {k: _contents[k] for k in need if k in _contents}
    missing = sorted(need - have.keys())
    if missing:
        for cid, rules in (await session.execute(select(BenchmarkContent.id, BenchmarkContent.rules).where(
                BenchmarkContent.id.in_(missing)))).tuples().all():
            have[cid] = _contents[cid] = rule_info(rules)
        while len(_contents) > MAX_CACHED:
            _contents.pop(next(iter(_contents)))
    return have


def facts(runs: list[BenchmarkRun], have: dict[str, list[RuleInfo]]) -> Facts:
    """runs: oldest first. A rule that two current runs of a host both report counts once,
    from the newer scan."""
    now = datetime.now(UTC)
    out: Facts = {}
    for run in runs:
        ok, host = fresh(run, now), out.setdefault(run.host_id, {})
        for rule, letter in zip(have.get(run.content_id, []), run.results, strict=False):
            host[rule.rule_id] = Hit(rule, _RESULT.get(letter, "unknown"), run.id, ok)
    return out


def by_control(found: Facts, scope: Scope, framework: str | None) -> dict[str, dict[str, list[Hit]]]:
    """control id -> host id -> hits, for the hosts in scope. framework None: every rule is its own control."""
    per: dict[str, dict[str, list[Hit]]] = {}
    for host in scope.hosts:
        for rule_id, hit in found.get(host, {}).items():
            ids = [rule_id] if framework is None else dict.fromkeys(c for c, _ in hit.rule.links.get(framework, ()))
            for cid in ids:
                per.setdefault(cid, {}).setdefault(host, []).append(hit)
    return per


def _host_status(hits: list[Hit]) -> str:
    if compliance.host_status([x.result for x in hits if x.fresh], True) == "failing":
        return "failing"
    return compliance.host_status([x.result for x in hits], all(x.fresh for x in hits))


def evaluate(per: dict[str, dict[str, list[Hit]]], scope: Scope, controls: dict[str, str]) -> dict[str, dict]:
    """control id -> {status, hosts_assessed, hosts_failing}. controls: id -> coverage."""
    out = {}
    for cid, coverage in controls.items():
        hosts = {h: _host_status(hits) for h, hits in per.get(cid, {}).items()}
        out[cid] = {"status": compliance.control_status(coverage, hosts, len(scope.hosts)),
                    "hosts_assessed": len(hosts), "hosts_failing": list(hosts.values()).count("failing")}
    return out
