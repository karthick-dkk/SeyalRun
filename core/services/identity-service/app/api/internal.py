"""Internal endpoints — called by api-gateway / future terminal-service, never exposed to the host."""

from __future__ import annotations

import ipaddress
import logging

import httpx
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from libs.servicetoken import mint

from ..audit import log_action
from ..config import get_settings
from ..database import get_session
from ..deps import require_service_token, zabbix_settings_caller
from ..models import (
    ZAApiToken,
    ZAAuditLog,
    ZAAuthorization,
    ZACommandFilter,
    ZACommandGroup,
    ZALoginAcl,
    ZARole,
    ZAUser,
    ZAUserGroupMember,
    ZAUserRole,
)
from ..schemas import TokenVerifyRequest, TokenVerifyResponse
from ..security import verify_pat

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/internal", tags=["internal"], dependencies=[Depends(require_service_token)])


# ── Many-to-many authorization helpers (v1.1) ────────────────────────────────

async def _user_is_admin(session: AsyncSession, user: ZAUser) -> bool:
    """Effective-role authz-bypass check (group-aware). Only superadmin/admin bypass
    the mandatory za_authorization resource gate; every other role is default-deny."""
    from ..rbacresolve import effective_roles
    from libs.rbaccore import bypasses_authz
    return bypasses_authz(await effective_roles(session, user.id))


def _authz_matches_principal(authz: ZAAuthorization, user_id: str, group_ids: set[str]) -> bool:
    users = set(authz.user_ids or [])
    if authz.user_id:
        users.add(authz.user_id)
    if user_id in users:
        return True
    ugroups = set(authz.user_group_ids or [])
    if authz.user_group_id:
        ugroups.add(authz.user_group_id)
    return bool(ugroups & group_ids)


def _authz_hosts(authz: ZAAuthorization) -> set[str]:
    hs = set(authz.host_ids or [])
    if authz.host_id:
        hs.add(authz.host_id)
    return hs


async def _hosts_in_groups(group_ids: set[str]) -> set[str]:
    """Which hosts belong to these groups — asked of inventory, which owns it.

    Authorization lives here but group MEMBERSHIP lives in inventory-service, and
    both directions of that gap were guessed rather than resolved: host-ids never
    expanded groups (so a grant made through a host group authorized nothing) and
    resolve treated "this authorization names a group" as "it covers this host"
    (so it matched hosts in no granted group).

    Fails CLOSED. If inventory is unreachable this returns nothing, which means a
    group-derived grant stops applying rather than applying to everything — an
    outage must not widen access.
    """
    if not group_ids:
        return set()
    found = await _group_members_or_none(group_ids)
    if found is None:
        logger.warning("host-group expansion failed — group grants will not apply",
                       extra={"group_count": len(group_ids)})
        return set()
    return found


async def _group_members_or_none(group_ids: set[str]) -> set[str] | None:
    """Hosts in these groups and every group below them, or None when inventory
    could not answer. Callers pick their own safe side of a failure: a grant
    must narrow (see _hosts_in_groups), a deny filter must keep applying (see
    internal_command_filters)."""
    settings = get_settings()
    token = mint("identity-service", "inventory-service", settings.service_jwt_secret)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                f"{settings.inventory_service_url}/api/v1/internal/host-group-members",
                params={"group_ids": ",".join(sorted(group_ids))},
                headers={"X-Service-Token": token},
            )
            resp.raise_for_status()
            return set(resp.json().get("host_ids") or [])
    except Exception:
        return None


def _authz_host_groups(authz: ZAAuthorization) -> set[str]:
    hg = set(authz.host_group_ids or [])
    if authz.host_group_id:
        hg.add(authz.host_group_id)
    return hg


def _authz_tag_selectors(authz: ZAAuthorization) -> set[str]:
    """The rule's tag selectors (canonical, libs/hosttags). NULL on rows from
    before identity migration 025."""
    return {sel for sel in (getattr(authz, "host_tag_selectors", None) or []) if sel}


async def _hosts_by_tags(selectors: set[str], host_id: str | None = None) -> dict[str, set[str]]:
    """{selector: host ids whose EFFECTIVE tags match it} — asked of inventory,
    which owns tags and the tree they are inherited through.

    Fails CLOSED exactly like _hosts_in_groups: inventory unreachable means every
    selector covers nothing, so a tag grant (login or view) stops applying rather
    than applying to everything. ``host_id`` narrows the question to one host
    (the connect path)."""
    if not selectors:
        return {}
    found = await _tag_members_or_none(selectors, host_id)
    if found is None:
        logger.warning("host-tag expansion failed — tag grants will not apply",
                       extra={"selector_count": len(selectors)})
        return {sel: set() for sel in selectors}
    return found


async def _tag_members_or_none(selectors: set[str], host_id: str | None = None) -> dict[str, set[str]] | None:
    settings = get_settings()
    token = mint("identity-service", "inventory-service", settings.service_jwt_secret)
    params: list[tuple[str, str]] = [("selectors", sel) for sel in sorted(selectors)]
    if host_id:
        params.append(("host_id", host_id))
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                f"{settings.inventory_service_url}/api/v1/internal/host-tag-members",
                params=params,
                headers={"X-Service-Token": token},
            )
            resp.raise_for_status()
            by_sel = resp.json().get("selectors") or {}
            # Only the selectors asked about, each exactly as stored on the rule: a
            # spelling inventory did not echo back covers nothing.
            return {sel: set(by_sel.get(sel) or []) for sel in selectors}
    except Exception:
        return None


def _union_best_rank_actions(ranked_actions: list[tuple[int, list[str]]]) -> list[str]:
    """Union the actions of every rule at the LOWEST (best) rank, order-preserving.

    The security property lives here. Rules at the same rank are peers of equal
    specificity, so combining their actions is faithful to the admin's intent and
    cannot change a deterministic outcome (same-rank order was arbitrary). Rules
    at a WORSE rank contribute nothing — a broader group grant (rank 2/3) is fully
    shadowed by any direct rule (rank 0/1), so a narrow direct rule still restricts
    a user below their group's access. That shadowing is the ONLY way this differs
    from a naive union-everything, and it is exactly what keeps this from widening
    an intentional restriction.
    """
    if not ranked_actions:
        return []
    best = min(rank for rank, _ in ranked_actions)
    out: list[str] = []
    for rank, actions in ranked_actions:
        if rank != best:
            continue
        for act in actions or []:
            if act not in out:
                out.append(act)
    return out


class AuditEntry(BaseModel):
    user_id: str | None = None
    username: str = ""
    action: str
    resource_type: str = ""
    resource_id: str = ""
    details: dict = {}
    ip_address: str = ""
    session_id: str | None = None
    result: str | None = None


class DispatchAlertRequest(BaseModel):
    user_id: str
    severity: str = "info"  # info | medium | critical
    subject: str
    body: str


@router.post("/notifications/dispatch-alert")
async def dispatch_alert(payload: DispatchAlertRequest, session: AsyncSession = Depends(get_session)):
    """Called by automation-service after creating a user-targeted in-app
    notification — mails it out too, for any group the user belongs to that
    has policies.notifications_enabled and a min_severity at or below this
    notification's severity. Best-effort: a broken mail config or a bad
    recipient must never surface back to the caller (the in-app notification
    already succeeded independently of this)."""
    from ..grouppolicy import notify_recipients
    from ..mailer import MailError, send_mail

    emails = await notify_recipients(session, payload.user_id, payload.severity)
    sent, failed = [], []
    for addr in emails:
        try:
            await send_mail(session, addr, payload.subject, payload.body)
            sent.append(addr)
        except MailError:
            failed.append(addr)
    return {"sent": sent, "failed": failed}


class MailSendRequest(BaseModel):
    to: list[str]
    subject: str
    body: str
    html: str | None = None
    reply_to: str | None = None


@router.post("/mail/send")
async def internal_mail_send(payload: MailSendRequest, session: AsyncSession = Depends(get_session)):
    """Outbound mail for other services (posture-service change requests). The
    caller builds the message; this only delivers it with the platform's mail
    settings. Best-effort per recipient: one bad address never blocks the rest."""
    import asyncio

    from ..mailer import MailError, get_mail_settings, send_mail_with_settings

    to = list(dict.fromkeys(a.strip() for a in payload.to if a and "@" in a and "\n" not in a))[:200]
    if not to:
        return {"sent": [], "failed": [], "configured": True}
    cfg = await get_mail_settings(session)
    if not cfg.enabled or not cfg.provider:
        return {"sent": [], "failed": to, "configured": False}
    results: dict[str, bool] = {}

    async def _one(addr: str) -> None:
        try:
            await send_mail_with_settings(cfg, addr, payload.subject[:250], payload.body,
                                          html=payload.html, reply_to=payload.reply_to)
            results[addr] = True
        except MailError as exc:
            logger.warning("internal mail send failed", extra={"to": addr, "error": str(exc)})
            results[addr] = False

    await asyncio.gather(*(_one(a) for a in to))
    return {"sent": [a for a in to if results.get(a)], "failed": [a for a in to if not results.get(a)],
            "configured": True}


class PeopleResolveRequest(BaseModel):
    user_ids: list[str] = []
    group_ids: list[str] = []


@router.post("/people/resolve")
async def internal_people_resolve(payload: PeopleResolveRequest, session: AsyncSession = Depends(get_session)):
    """Active users named directly or through a user group, with their mail
    address — who a change request asks, tells or mails. Inactive users drop out."""
    ids = set(payload.user_ids or [])
    if payload.group_ids:
        rows = await session.execute(
            select(ZAUserGroupMember.user_id).where(ZAUserGroupMember.group_id.in_(list(payload.group_ids))))
        ids |= {r[0] for r in rows.all()}
    if not ids:
        return {"users": []}
    rows = await session.execute(select(ZAUser).where(ZAUser.id.in_(list(ids)), ZAUser.is_active.is_(True)))
    return {"users": [{"id": u.id, "username": u.username, "display_name": u.display_name or "",
                       "email": u.email or ""} for u in rows.scalars().all()]}


@router.get("/people/directory")
async def internal_people_directory(session: AsyncSession = Depends(get_session)):
    """Active users and user groups (names only, no mail addresses) for pickers."""
    from ..models import ZAUserGroup

    users = (await session.execute(select(ZAUser).where(ZAUser.is_active.is_(True)))).scalars().all()
    groups = (await session.execute(select(ZAUserGroup))).scalars().all()
    counts: dict[str, int] = {}
    for gid, n in (await session.execute(
            select(ZAUserGroupMember.group_id, func.count()).group_by(ZAUserGroupMember.group_id))).all():
        counts[gid] = n
    return {
        "users": sorted(({"id": u.id, "username": u.username, "display_name": u.display_name or "",
                          "has_email": bool(u.email)} for u in users), key=lambda x: x["username"].lower()),
        "groups": sorted(({"id": g.id, "name": g.name, "members": counts.get(g.id, 0)} for g in groups),
                         key=lambda x: x["name"].lower()),
    }


@router.post("/audit")
async def write_audit(entry: AuditEntry, session: AsyncSession = Depends(get_session)):
    """Allows other services (e.g. inventory-service) to append to the shared audit log."""
    await log_action(
        session,
        user_id=entry.user_id,
        username=entry.username,
        action=entry.action,
        resource_type=entry.resource_type,
        resource_id=entry.resource_id,
        details=entry.details,
        ip_address=entry.ip_address,
        session_id=entry.session_id,
        result=entry.result,
    )
    return {"ok": True}


@router.get("/audit/retention-status")
async def audit_retention_status(days: int | None = Query(default=None), session: AsyncSession = Depends(get_session)):
    """PCI DSS Phase B (10.5.1) — called by automation-service's housekeeping loop
    (audit_log_archive). Reports how many za_audit_logs rows are older than the
    configured retention threshold.

    Deliberately does NOT delete or move rows: this table is a tamper-evident hash
    chain (T9) where every row's entry_hash is derived from its predecessor back to
    GENESIS — removing an old row breaks verify_chain for every row after it, which
    would be a worse regression than the "retention isn't configurable" gap this
    closes. Real hot/cold tiering (copy-not-move to S3/ES, chain intact) is future
    work; this makes the threshold configurable and visible instead of a silent
    hardcoded .env global with no visibility into whether it's actually honored."""
    retention_days = days if days is not None else get_settings().audit_log_retention_days
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    count = (
        await session.execute(select(func.count()).select_from(ZAAuditLog).where(ZAAuditLog.created_at < cutoff))
    ).scalar_one()
    return {"retention_days": retention_days, "rows_past_retention": count}


@router.get("/audit/daily-summary")
async def audit_daily_summary(session: AsyncSession = Depends(get_session)):
    """PCI DSS Phase B — 'built-in daily summary report generator' item. Called by
    automation-service's housekeeping loop (security_digest_report), which turns
    this into a broadcast notification — feeds the "daily log review" requirement
    even for a deployment with no full SIEM."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    result = await session.execute(
        select(ZAAuditLog.action, func.count())
        .where(ZAAuditLog.created_at >= cutoff)
        .group_by(ZAAuditLog.action)
        .order_by(func.count().desc())
    )
    by_action = {action: count for action, count in result.all()}
    return {"since": cutoff.isoformat(), "total": sum(by_action.values()), "by_action": by_action}


@router.post("/authorizations/sweep-expired")
async def sweep_expired_authorizations(session: AsyncSession = Depends(get_session)):
    """PCI DSS Phase B (7.2.4) — called by automation-service's housekeeping loop
    (authorization_ttl_sweep). Flips enabled=False on any authorization past its
    date_expired that's still marked enabled; "enabled" is the sole flag every
    resolver (authz_resolve, authz_host_ids) checks, so this is the entire
    enforcement point — no downstream change needed."""
    now = datetime.now(timezone.utc)
    result = await session.execute(
        select(ZAAuthorization).where(
            ZAAuthorization.enabled.is_(True),
            ZAAuthorization.date_expired.isnot(None),
            ZAAuthorization.date_expired < now,
        )
    )
    rows = result.scalars().all()
    for authz in rows:
        authz.enabled = False
        authz.status = "expired"
    if rows:
        await session.commit()
    for authz in rows:
        await log_action(
            session, user_id=None, username="system", action="authorization.auto_expired",
            resource_type="authorization", resource_id=authz.id,
            details={"name": authz.name, "date_expired": authz.date_expired.isoformat()},
            result="success",
        )
    return {"expired": len(rows)}


@router.get("/authz/host-ids")
async def authz_host_ids(
    user_id: str = Query(...),
    strict: bool = Query(default=False),
    include_view: bool = Query(default=False),
    session: AsyncSession = Depends(get_session),
):
    """strict=True skips the superadmin/admin bypass and always resolves real
    za_authorizations records — used by terminal-service so SSH session creation
    can never rely on role alone. Other callers (api-gateway nav gating,
    recording-service visibility) keep the existing bypass by omitting it.

    include_view=True additionally returns the hosts the caller may only SEE —
    host-tree view membership (za_host_group_viewers), expanded through the tree.
    Opt-in, so a caller that uses this list as an ACCESS gate (terminal-service)
    can never pick view-only hosts up by default; and ignored when strict=True,
    because strict is the login gate by definition. The view-only part is also
    reported on its own (view_host_ids) so nothing has to guess which is which."""
    user_result = await session.execute(select(ZAUser).where(ZAUser.id == user_id))
    user = user_result.scalar_one_or_none()
    if user is None:
        return {"host_ids": [], "host_group_ids": [], "view_host_ids": [], "is_admin": False}

    if not strict and await _user_is_admin(session, user):
        return {"host_ids": [], "host_group_ids": [], "view_host_ids": [], "is_admin": True}

    group_result = await session.execute(select(ZAUserGroupMember.group_id).where(ZAUserGroupMember.user_id == user_id))
    group_ids = {g for (g,) in group_result.all()}

    now = datetime.now(timezone.utc)
    authz_result = await session.execute(select(ZAAuthorization).where(ZAAuthorization.enabled.is_(True)))

    host_ids: set[str] = set()
    host_group_ids: set[str] = set()
    tag_selectors: set[str] = set()
    for authz in authz_result.scalars().all():
        if authz.date_start and authz.date_start > now:
            continue
        if authz.date_expired and authz.date_expired < now:
            continue
        if not _authz_matches_principal(authz, user_id, group_ids):
            continue
        host_ids.update(_authz_hosts(authz))
        host_group_ids.update(_authz_host_groups(authz))
        tag_selectors.update(_authz_tag_selectors(authz))

    # A grant made through a host group has to name real hosts here, because every
    # caller gates on host_ids — terminal-service refuses a session whose host is
    # not in this list, so an unexpanded group grant authorized nothing at all.
    host_ids.update(await _hosts_in_groups(host_group_ids))
    # Same for a grant made through a tag selector: expanded to host ids here, so
    # every consumer of this list (terminal, gateway host filter, posture,
    # recordings) sees tag grants without knowing tags exist.
    for matched in (await _hosts_by_tags(tag_selectors)).values():
        host_ids.update(matched)

    view_host_ids: set[str] = set()
    if include_view and not strict:
        view_groups = await _viewer_host_groups(session, user_id, group_ids)
        view_tags = await _viewer_tag_selectors(session, user_id, group_ids)
        seen = await _hosts_in_groups(view_groups)
        for matched in (await _hosts_by_tags(view_tags)).values():
            seen |= matched
        view_host_ids = seen - host_ids

    return {
        "host_ids": list(host_ids | view_host_ids),
        "host_group_ids": list(host_group_ids),
        "host_tag_selectors": sorted(tag_selectors),
        "view_host_ids": list(view_host_ids),
        "is_admin": False,
    }


async def _viewer_host_groups(session: AsyncSession, user_id: str, group_ids: set[str]) -> set[str]:
    """Host groups the caller is a tree VIEWER of, directly or via a user group.
    Expansion to descendants happens in inventory (host-group-members)."""
    from ..models import ZAHostGroupViewer

    cond = ZAHostGroupViewer.user_id == user_id
    if group_ids:
        cond = cond | ZAHostGroupViewer.user_group_id.in_(sorted(group_ids))
    rows = await session.execute(select(ZAHostGroupViewer.host_group_id).where(cond))
    return {g for (g,) in rows.all() if g}


async def _viewer_tag_selectors(session: AsyncSession, user_id: str, group_ids: set[str]) -> set[str]:
    """Tag selectors the caller is a VIEWER by, directly or via a user group.
    Which hosts match is asked of inventory (host-tag-members)."""
    from ..models import ZAHostGroupViewer

    cond = ZAHostGroupViewer.user_id == user_id
    if group_ids:
        cond = cond | ZAHostGroupViewer.user_group_id.in_(sorted(group_ids))
    rows = await session.execute(select(ZAHostGroupViewer.tag_selector).where(cond))
    return {t for (t,) in rows.all() if t}


# A filter that only restricts must survive an inventory outage; one that only
# widens (an explicit allow) must not. default_deny restricts.
_RESTRICTING_FILTER_ACTIONS = {"deny", "confirm", "default_deny"}


async def _filters_for_host(filters: list, host_id: str) -> list:
    """The filters whose host scope covers this host.

    A filter names a host, a host group, or neither (every host). A host-group
    filter covers the group AND every group nested under it — the same reach as
    an access rule on that group, because both go through inventory's one
    membership endpoint. (Before the host tree this branch ignored host_group_id
    entirely, so a filter scoped to one group was enforced on every host.)

    If inventory cannot be asked, a restricting group filter still applies (an
    outage must not lift a deny) and an allow does not (nor widen access).
    """
    out, members = [], {}
    for f in filters:
        if f.host_id:
            if f.host_id == host_id:
                out.append(f)
            continue
        if not f.host_group_id:
            out.append(f)
            continue
        if f.host_group_id not in members:
            members[f.host_group_id] = await _group_members_or_none({f.host_group_id})
        hosts = members[f.host_group_id]
        if hosts is None:
            if f.action in _RESTRICTING_FILTER_ACTIONS:
                out.append(f)
        elif host_id in hosts:
            out.append(f)
    return out


@router.get("/command-filters")
async def internal_command_filters(
    user_id: str = Query(...),
    host_id: str | None = Query(default=None),
    session: AsyncSession = Depends(get_session),
):
    """Resolve applicable command filters for a user (+ optional host) — consumed by terminal-service.

    Returns {filters: [...], default_deny: bool}.  A filter with action="default_deny" acts as a
    global block-all policy marker for that user/host scope: it sets default_deny=True and is
    excluded from the filters list (it has no pattern to match against).
    """
    group_result = await session.execute(select(ZAUserGroupMember.group_id).where(ZAUserGroupMember.user_id == user_id))
    group_ids = [g for (g,) in group_result.all()]

    # A filter with NO user_id/user_group_id set ("Principal: Any" in the UI) is meant
    # to apply to every caller — but SQL's `=` never matches a NULL column, so without
    # this explicit branch such filters were silently never returned to ANYONE (a false
    # sense of security: shown as "Enabled" in the admin UI, enforced for no one).
    conditions = (
        (ZACommandFilter.user_id == user_id)
        | (ZACommandFilter.user_group_id.in_(group_ids or [""]))
        | (ZACommandFilter.user_id.is_(None) & ZACommandFilter.user_group_id.is_(None))
    )
    result = await session.execute(
        select(ZACommandFilter).where(ZACommandFilter.enabled.is_(True), conditions).order_by(ZACommandFilter.priority.desc())
    )
    filters = result.scalars().all()
    if host_id:
        filters = await _filters_for_host(filters, host_id)

    out = []
    default_deny = False
    for f in filters:
        if f.action == "default_deny":
            default_deny = True
            continue  # policy marker — no pattern to evaluate, just sets the fallback mode
        group_result2 = await session.execute(select(ZACommandGroup).where(ZACommandGroup.id == f.command_group_id))
        group = group_result2.scalar_one_or_none()
        out.append(
            {
                "id": f.id,
                "name": f.name,
                "action": f.action,
                "priority": f.priority,
                "patterns": group.patterns if group else [],
                "match_type": group.match_type if group else "regex",
            }
        )
    return {"filters": out, "default_deny": default_deny}


@router.get("/login-acls/check")
async def login_acls_check(
    user_id: str = Query(...),
    ip: str = Query(default=""),
    now_iso: str = Query(default=""),
    session: AsyncSession = Depends(get_session),
):
    """Evaluate za_login_acls for user_id. Returns {allowed, matched_rule}.
    First matching enabled rule wins (by priority desc); no match → allowed=True."""
    group_result = await session.execute(
        select(ZAUserGroupMember.group_id).where(ZAUserGroupMember.user_id == user_id)
    )
    group_ids = [g for (g,) in group_result.all()]

    # Same NULL-comparison gap as command filters above: a rule with no
    # user_id/user_group_id ("Principal: Any") must still match every caller.
    conditions = (
        (ZALoginAcl.user_id == user_id)
        | (ZALoginAcl.user_group_id.in_(group_ids or [""]))
        | (ZALoginAcl.user_id.is_(None) & ZALoginAcl.user_group_id.is_(None))
    )
    result = await session.execute(
        select(ZALoginAcl)
        .where(ZALoginAcl.enabled.is_(True), conditions)
        .order_by(ZALoginAcl.priority.desc())
    )
    acls = result.scalars().all()

    try:
        now_dt = datetime.fromisoformat(now_iso) if now_iso else datetime.now(timezone.utc)
    except ValueError:
        now_dt = datetime.now(timezone.utc)

    now_time = now_dt.strftime("%H:%M")
    now_dow = now_dt.weekday()  # 0=Monday, 6=Sunday

    for acl in acls:
        if acl.ip_cidr and ip:
            try:
                if ipaddress.ip_address(ip) not in ipaddress.ip_network(acl.ip_cidr, strict=False):
                    continue
            except ValueError:
                continue

        if acl.time_start and acl.time_end:
            if not (acl.time_start <= now_time <= acl.time_end):
                continue

        if acl.days_of_week is not None and len(acl.days_of_week) < 7:
            if now_dow not in acl.days_of_week:
                continue

        return {"allowed": acl.action == "allow", "matched_rule": acl.name}

    return {"allowed": True, "matched_rule": None}


@router.get("/authz/resolve")
async def authz_resolve(
    user_id: str = Query(...),
    host_id: str = Query(...),
    credential_id: str | None = Query(default=None),
    session: AsyncSession = Depends(get_session),
):
    """Resolve the credential and allowed actions for (user_id, host_id).

    With ``credential_id`` it also says until when SSH with that account stays
    granted (``access_until``, see _ssh_access_until) — terminal-service uses it
    to warn an open session and close it when a time-boxed grant runs out.

    The CREDENTIAL comes from the single best-matching row (you connect with one
    credential). The ACTIONS are the UNION across every matching row AT THAT SAME
    best rank — same-rank rows are peers of equal specificity, and which one the
    DB returned first was arbitrary (no ORDER BY), so unioning them cannot change
    a deterministic outcome, only stop one peer grant from silently shadowing
    another's actions (splitting a login's grants over two direct rows used to
    drop whichever the DB didn't happen to return). A MORE-specific rule (lower
    rank) still shadows a broader one entirely, so a narrow direct rule can still
    restrict a user below a group grant — that is deterministic and preserved.
    Used by terminal-service to default credential and gate actions. Nulls if no
    match."""
    group_result = await session.execute(
        select(ZAUserGroupMember.group_id).where(ZAUserGroupMember.user_id == user_id)
    )
    group_ids = {g for (g,) in group_result.all()}

    now = datetime.now(timezone.utc)
    result = await session.execute(select(ZAAuthorization).where(ZAAuthorization.enabled.is_(True)))

    # Rank candidates instead of taking the first direct-host match verbatim: a
    # user is commonly granted SSH via one row (e.g. "ssh action, no specific
    # credential") and a usable credential via a SEPARATE, broader row (e.g. a
    # shared "team -> project hosts" authorization). Query result order across
    # rows is otherwise arbitrary (no ORDER BY), so without ranking, whichever
    # row the DB happens to return first silently shadows a later row that
    # would have actually resolved a credential — surfacing as "authorized,
    # but no credential" even though a valid grant exists. Direct host match
    # always outranks a host-group-only match; within the same specificity, a
    # credential-bearing row always outranks a credential-less one.
    # Which of THIS host's groups are granted, per authorization. `group` used to
    # be bool(_authz_host_groups(authz)) — "this authorization names some group",
    # not "this host is in it" — so a grant on group A matched a host in group B,
    # or in no group at all. host-ids gated it closed in practice, but
    # /ssh/credentials calls resolve directly and would list credentials for a
    # host the caller has no grant on.
    def _covers_by_group(authz: ZAAuthorization) -> bool:
        return host_id in _group_member_hosts.get(_gkey(authz), set())

    # A tag selector is a group-like scope: it names hosts indirectly, through
    # inventory, so a match on one ranks exactly like a group match (2 with a
    # credential, 3 without) and a direct host rule still outranks it.
    def _covers_by_tag(authz: ZAAuthorization) -> bool:
        return any(host_id in _tag_member_hosts.get(sel, ()) for sel in _authz_tag_selectors(authz))

    def _covers_indirectly(authz: ZAAuthorization) -> bool:
        return _covers_by_group(authz) or _covers_by_tag(authz)

    def _gkey(authz: ZAAuthorization) -> str:
        return ",".join(sorted(_authz_host_groups(authz)))

    def _rank(authz: ZAAuthorization) -> int:
        direct = host_id in _authz_hosts(authz)
        group = _covers_indirectly(authz)
        has_cred = bool(authz.credential_id or authz.credential_ids)
        if direct and has_cred:
            return 0
        if direct:
            return 1
        if group and has_cred:
            return 2
        return 3  # group/tag without a credential (only reachable when group is True)

    # Resolve membership once for every distinct group set in play, rather than
    # per authorization row — this sits in the connect path.
    _candidates = list(result.scalars().all())
    _group_member_hosts: dict[str, set[str]] = {}
    for _a in _candidates:
        key = _gkey(_a)
        if key and key not in _group_member_hosts:
            _group_member_hosts[key] = await _hosts_in_groups(_authz_host_groups(_a))
    # Every selector in play, answered for this one host in ONE inventory call.
    _all_selectors: set[str] = set()
    for _a in _candidates:
        _all_selectors |= _authz_tag_selectors(_a)
    _tag_member_hosts = await _hosts_by_tags(_all_selectors, host_id)

    # Collect every rule that covers (user, host) in-window, with its rank. No
    # early break: we need ALL rows at the best rank to union their actions, not
    # just the first one the DB happened to return.
    qualifying: list[tuple[int, ZAAuthorization]] = []
    for authz in _candidates:
        if authz.date_start and authz.date_start > now:
            continue
        if authz.date_expired and authz.date_expired < now:
            continue
        if not _authz_matches_principal(authz, user_id, group_ids):
            continue
        direct = host_id in _authz_hosts(authz)
        group = _covers_indirectly(authz)
        if not direct and not group:
            continue
        qualifying.append((_rank(authz), authz))

    if not qualifying:
        return {"credential_id": None, "credential_ids": [], "actions": [], "access_until": None}

    best_rank = min(rank for rank, _ in qualifying)
    # Credential: the first row at the best rank — same choice the old best-match
    # loop made (it stopped at the first row to reach the minimum rank).
    best = next(a for rank, a in qualifying if rank == best_rank)
    cred_ids = list(best.credential_ids or ([best.credential_id] if best.credential_id else []))
    actions = _union_best_rank_actions([(rank, a.actions or []) for rank, a in qualifying])
    until = _ssh_access_until(qualifying, credential_id) if credential_id else None
    return {"credential_id": cred_ids[0] if cred_ids else None, "credential_ids": cred_ids, "actions": actions,
            "access_until": until.isoformat() if until else None}


def _grants_ssh_with(ranked: list[tuple[int, ZAAuthorization]], credential_id: str) -> bool:
    """The decision session creation makes from resolve's answer: the account is
    one the best row names, and ssh is in the best rank's action union (empty =
    no per-action limit)."""
    if not ranked:
        return False
    best_rank = min(rank for rank, _ in ranked)
    best = next(a for rank, a in ranked if rank == best_rank)
    creds = best.credential_ids or ([best.credential_id] if best.credential_id else [])
    actions = _union_best_rank_actions([(rank, a.actions or []) for rank, a in ranked])
    return credential_id in creds and (not actions or "ssh" in actions)


def _ssh_access_until(qualifying: list[tuple[int, ZAAuthorization]], credential_id: str) -> datetime | None:
    """The first moment SSH with this account would stop being granted, or None.

    Replays resolve's own decision (_grants_ssh_with) at each upcoming rule end,
    over the rules in force now minus those ended by then — so ranking, the
    best row's account and the action union are honoured exactly: a permanent
    rule that is shadowed by a narrower one does not hide the narrower one's
    end. None when the grant outlives every end, or there is no grant now
    (nothing to watch: the terminal reads that as gone). A rule that starts
    later is not counted; the terminal re-asks before acting, so one that has
    started by then still keeps the session open."""
    if not _grants_ssh_with(qualifying, credential_id):
        return None
    for t in sorted({a.date_expired for _, a in qualifying if a.date_expired is not None}):
        left = [(rank, a) for rank, a in qualifying if a.date_expired is None or a.date_expired > t]
        if not _grants_ssh_with(left, credential_id):
            return t
    return None


@router.post("/tokens/verify", response_model=TokenVerifyResponse)
async def verify_token(payload: TokenVerifyRequest, session: AsyncSession = Depends(get_session)):
    if not payload.token.startswith("sr_"):
        return TokenVerifyResponse(valid=False)

    candidates = await session.execute(
        select(ZAApiToken).where(ZAApiToken.token_prefix == payload.token[:9], ZAApiToken.revoked_at.is_(None))
    )
    now = datetime.now(timezone.utc)
    for token in candidates.scalars().all():
        if token.expires_at and token.expires_at < now:
            continue
        if not verify_pat(payload.token, token.token_hash):
            continue

        token.last_used_at = now
        await session.commit()

        user_result = await session.execute(select(ZAUser).where(ZAUser.id == token.user_id))
        user = user_result.scalar_one_or_none()
        if user is None or not user.is_active:
            return TokenVerifyResponse(valid=False)
        # A token is held to its owner's login IP restrictions (their own and their
        # groups'), like a password login (review L-2). With a restriction in force
        # and no address given, the answer is no.
        from ..grouppolicy import ip_login_allowed
        if not await ip_login_allowed(session, user, payload.client_ip or ""):
            logger.warning("api token %s refused: caller address is outside its owner's IP restrictions", token.id)
            return TokenVerifyResponse(valid=False)

        # PAT role = effective primary role (group-aware), not the legacy role_id.
        from ..rbacresolve import effective_roles
        from libs.rbaccore import primary_role
        eff = await effective_roles(session, user.id)
        role_name = primary_role(eff) if eff else "user"

        return TokenVerifyResponse(
            valid=True, user_id=user.id, username=user.username, role=role_name, scopes=token.scopes,
            token_id=token.id, token_name=token.name,
        )

    return TokenVerifyResponse(valid=False)


@router.get("/users/{user_id}/roles")
async def internal_user_roles(user_id: str, session: AsyncSession = Depends(get_session)):
    """The user's CURRENT effective role names (direct ∪ group-granted). The api-gateway
    calls this so role/group changes apply without a re-login. "known" lets the gateway
    tell an empty-but-valid user (=[] → deny) from an unreachable identity-service
    (→ stale-JWT fallback) — the removed-from-group access-drop depends on it."""
    from ..rbacresolve import effective_roles
    user = await session.get(ZAUser, user_id)
    if user is None:
        return {"roles": [], "known": False, "is_active": False}
    # is_active: a deactivated admin's roles still read "admin"; automation-service's
    # admin check must not count them as one (it requires True).
    return {"roles": await effective_roles(session, user_id), "known": True, "is_active": bool(user.is_active)}


@router.get("/settings/integration", dependencies=[Depends(zabbix_settings_caller)])
async def internal_get_integration(session: AsyncSession = Depends(get_session)):
    """Full Zabbix integration settings INCLUDING the api token, for the services that
    call Zabbix (never returned to the browser). Only those may read it, each
    signing with its own key (deps.zabbix_settings_caller)."""
    from ..models import ZASetting

    row = await session.get(ZASetting, "integration")
    v = dict(row.value) if row and isinstance(row.value, dict) else {}
    return {
        "zabbix_console_url": v.get("zabbix_console_url", ""),
        "zabbix_api_url": v.get("zabbix_api_url", ""),
        "zabbix_api_token": v.get("zabbix_api_token", ""),
    }


@router.get("/settings/platform")
async def internal_get_platform(session: AsyncSession = Depends(get_session)):
    """Platform tunables (rate limits, session timeouts, log level) for api-gateway's
    background settings cache — same DB-first/env-fallback resolution the superadmin
    settings endpoint exposes, just without the require_admin gate (service-token only)."""
    from ..models import ZASetting
    from .settings import PLATFORM_KEY, _PLATFORM_DEFAULTS

    row = await session.get(ZASetting, PLATFORM_KEY)
    v = dict(row.value) if row and isinstance(row.value, dict) else {}
    return {**_PLATFORM_DEFAULTS, **v}


@router.get("/settings/zabbix-module")
async def internal_get_zabbix_module(session: AsyncSession = Depends(get_session)):
    """Zabbix-module trust settings (enabled, trusted IPs, elevated rate limit) for
    api-gateway's background settings cache."""
    from ..models import ZASetting
    from .settings import ZABBIX_MODULE_KEY, _ZABBIX_MODULE_DEFAULTS

    row = await session.get(ZASetting, ZABBIX_MODULE_KEY)
    v = dict(row.value) if row and isinstance(row.value, dict) else {}
    return {**_ZABBIX_MODULE_DEFAULTS, **v}


@router.get("/settings/mcp")
async def internal_get_mcp(session: AsyncSession = Depends(get_session)):
    """MCP (AI-agent) settings for api-gateway's short-lived cache — normalised, so
    a missing row returns the defaults (today's behaviour)."""
    from .settings import get_mcp_value

    return await get_mcp_value(session)
