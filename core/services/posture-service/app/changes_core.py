"""Change requests: policy matching, the approval chain, mailed links, mails and the
hash-chained audit trail. HTTP lives in api/changes.py; the timed work (reminders,
consult timeouts, following a linked rollout) in changes_engine.py.

Lifecycle: draft → [review (L3 consulted)] → approval (step 1..n, any one person
of a step decides for it) → scheduled → in_progress → completed | failed.
Side exits: rejected, cancelled. A Standard change skips review and approval; an
Emergency change starts at once and is approved afterwards.

Approve, reject and propose-a-new-time happen only through mailed links: one
link per person, action and revision, stored as a SHA-256, landing on a page that
acts only after a click (mail scanners prefetch links). Any edit after submit
bumps the revision, which voids every link and decision of the old one.
"""

from __future__ import annotations

import hashlib
import html as _html
import json
import logging
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update

from . import apptime, audit, clients
from .models import (
    ChangeDecision,
    ChangeEvent,
    ChangeMail,
    ChangePolicy,
    ChangeRequest,
    ChangeToken,
    ChangeUpdate,
    PatchRollout,
)

logger = logging.getLogger(__name__)

ACTIVITIES = ("reboot", "patching", "policy", "playbook", "manual")
TYPES = ("standard", "normal", "emergency")
LIVE = ("review", "approval", "scheduled", "in_progress")
TERMINAL = ("completed", "failed", "rejected", "cancelled")
ROLES = ("raiser", "owner", "consulted", "approvers", "notify")
CONSULT_STEP = -1

ACTIVITY_NAMES = {"reboot": "Server reboot", "patching": "Patching rollout", "policy": "Server policy",
                  "playbook": "Playbook run", "manual": "Manual work"}
STATUS_NAMES = {"draft": "Draft", "review": "L3 review", "approval": "Waiting for approval",
                "scheduled": "Approved, scheduled", "in_progress": "In progress", "completed": "Completed",
                "failed": "Failed", "rejected": "Rejected", "cancelled": "Cancelled"}

# Who gets each mail unless the policy says otherwise.
DEFAULT_MAIL_EVENTS: dict[str, list[str]] = {
    "submitted": ["raiser", "owner"],
    "approved": ["raiser", "owner", "notify"],
    "rejected": ["raiser", "owner"],
    "proposed": ["raiser", "owner"],
    "objection": ["raiser", "owner"],
    "reminder": ["raiser"],
    "started": ["raiser", "owner", "approvers", "notify"],
    "update": ["raiser", "owner", "approvers", "notify"],
    "completed": ["raiser", "owner", "approvers", "notify"],
    "cancelled": ["raiser", "owner", "approvers", "notify"],
    "postponed": ["raiser", "owner", "approvers", "notify"],
}
MAIL_EVENTS = tuple(DEFAULT_MAIL_EVENTS)


def now() -> datetime:
    return datetime.now(UTC)


def aware(dt: datetime | None) -> datetime | None:
    return dt.replace(tzinfo=UTC) if dt is not None and dt.tzinfo is None else dt


def risk_for(change_type: str, users_notice: str) -> str:
    if change_type == "emergency" or users_notice == "customer":
        return "high"
    return "medium" if users_notice == "internal" else "low"


# ── audit trail ──────────────────────────────────────────────────────────────

def _digest(prev: str, change_id: int, at: datetime, event: str, by: str, detail: str, data: dict) -> str:
    body = json.dumps([prev, change_id, aware(at).isoformat(timespec="microseconds"), event, by, detail, data],
                      sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(body.encode()).hexdigest()


async def add_event(session, cr: ChangeRequest, event: str, *, by: str = "", detail: str = "",
                    data: dict | None = None) -> ChangeEvent:
    """Append to the CR's chain. Callers hold the CR row (one writer per CR)."""
    last = (await session.execute(select(ChangeEvent.hash).where(ChangeEvent.change_id == cr.id)
                                  .order_by(ChangeEvent.id.desc()).limit(1))).scalar_one_or_none() or ""
    at = now()
    data = data or {}
    ev = ChangeEvent(change_id=cr.id, at=at, event=event, by=by[:200], detail=detail[:4000], data=data,
                     prev_hash=last, hash=_digest(last, cr.id, at, event, by[:200], detail[:4000], data))
    session.add(ev)
    await session.flush()
    return ev


def verify_chain(events: list[ChangeEvent]) -> int | None:
    """Index of the first row that does not fit the chain, or None when intact."""
    prev = ""
    for i, ev in enumerate(events):
        if ev.prev_hash != prev or ev.hash != _digest(prev, ev.change_id, ev.at, ev.event, ev.by, ev.detail,
                                                      ev.data or {}):
            return i
        prev = ev.hash
    return None


# ── policy and people ────────────────────────────────────────────────────────

async def match_policy(session, activity: str, host_ids: list[str]) -> ChangePolicy | None:
    rows = (await session.execute(select(ChangePolicy).where(ChangePolicy.enabled.is_(True))
                                  .order_by(ChangePolicy.priority, ChangePolicy.name))).scalars().all()
    hosts = set(host_ids or [])
    for p in rows:
        if p.activity not in ("any", activity):
            continue
        if p.group_ids:
            members = await clients.hosts_in_groups(set(p.group_ids))
            if not hosts or not (hosts & members):
                continue
        return p
    return None


def _who(spec: dict | None) -> tuple[list[str], list[str]]:
    spec = spec or {}
    return list(spec.get("user_ids") or []), list(spec.get("group_ids") or [])


def _person(u: dict) -> dict:
    return {"id": u["id"], "name": u.get("display_name") or u.get("username") or "", "email": u.get("email") or ""}


async def _resolve(spec: dict | None) -> list[dict]:
    uids, gids = _who(spec)
    return [_person(u) for u in await clients.resolve_people(uids, gids)]


async def freeze_people(policy: ChangePolicy | None, cr: ChangeRequest) -> dict:
    """Resolve the policy's roles to people now; later edits to the policy or to a
    group do not change who a submitted CR asks."""
    raiser = await clients.resolve_people([cr.raised_by], [])
    owner = await clients.resolve_people([cr.owner_id], []) if cr.owner_id else []
    people = {"raiser": [_person(u) for u in raiser], "owner": [_person(u) for u in owner],
              "consulted": [], "steps": [], "notify": [], "mail_events": dict(DEFAULT_MAIL_EVENTS)}
    if policy is None:
        return people
    people["consulted"] = await _resolve(policy.consulted)
    people["notify"] = await _resolve(policy.notify)
    for i, step in enumerate(policy.approver_steps or []):
        users = await _resolve(step)
        people["steps"].append({"name": step.get("name") or f"Approver {i + 1}", "users": users})
    if policy.mail_events:
        people["mail_events"].update({k: [r for r in v if r in ROLES] for k, v in policy.mail_events.items()
                                      if k in DEFAULT_MAIL_EVENTS})
    return people


def role_people(cr: ChangeRequest, role: str) -> list[dict]:
    p = cr.people or {}
    if role == "approvers":
        return [u for s in p.get("steps") or [] for u in s.get("users") or []]
    return list(p.get(role) or [])


def is_raiser_side(cr: ChangeRequest, user_id: str) -> bool:
    return user_id in {cr.raised_by, cr.owner_id}


def may_decide(cr: ChangeRequest, step: int, user_id: str) -> bool:
    """A person on that step (or on the consult list), never the raiser or owner."""
    if is_raiser_side(cr, user_id):
        return False
    if step == CONSULT_STEP:
        return any(u["id"] == user_id for u in role_people(cr, "consulted"))
    steps = (cr.people or {}).get("steps") or []
    return 0 <= step < len(steps) and any(u["id"] == user_id for u in steps[step].get("users") or [])


async def check_raiser(session, policy: ChangePolicy | None, user_id: str) -> bool:
    if policy is None:
        return True
    uids, gids = _who(policy.raisers)
    if not uids and not gids:
        return True
    return any(u["id"] == user_id for u in await clients.resolve_people(uids, gids))


# ── mail ─────────────────────────────────────────────────────────────────────

async def app_url() -> str:
    return ((await clients.platform_settings()).get("app_public_url") or "").rstrip("/")


def subject(cr: ChangeRequest) -> str:
    return f"CR #{cr.id} || {' '.join(cr.title.split())}"[:300]


def activity_time(cr: ChangeRequest) -> str:
    return apptime.fmt_range(cr.planned_start, cr.planned_end)


def fields(cr: ChangeRequest) -> list[tuple[str, str]]:
    # No owner named: the raiser owns it.
    owner = cr.owner_name or (role_people(cr, "owner") or [{}])[0].get("name", "") or cr.raised_by_name
    return [
        ("Purpose", cr.purpose),
        ("Downtime", cr.downtime if cr.downtime_required and cr.downtime.strip() else ("Yes" if cr.downtime_required else "NA")),
        ("Risk", f"{cr.risk.capitalize()} · {cr.change_type.capitalize()} change"),
        ("Activity Time", activity_time(cr) or "Not set"),
        ("Plan", cr.plan),
        ("Rollback", cr.rollback),
        ("Owner", owner),
    ]


_E = _html.escape


def render(cr: ChangeRequest, base: str, *, status_line: str, extra_html: str = "", extra_text: str = "",
           links: list[tuple[str, str, str]] | None = None, footer: str = "") -> tuple[str, str]:
    """(text, html). First line: '#<id> <name>' with #<id> linking to the CR."""
    url = f"{base}/#/changes/{cr.id}" if base else ""  # the console uses hash routes
    rows = fields(cr)
    text = [f"#{cr.id} {cr.title}" + (f"  <{url}>" if url else ""), "", status_line, ""]
    for k, v in rows:
        v = (v or "").strip() or "-"
        text.append(f"{k}: " + v.replace("\n", "\n    "))
    if extra_text:
        text += ["", extra_text]
    for label, href, _kind in links or []:
        text += ["", f"{label}: {href}"]
    if footer:
        text += ["", footer]
    head = (f'<a href="{_E(url)}" style="color:#2459C9">#{cr.id}</a>' if url else f"#{cr.id}")
    kv = "".join(
        f'<tr><td style="padding:7px 12px;background:#F8FAFC;color:#536074;font-weight:600;vertical-align:top;'
        f'white-space:nowrap;border-bottom:1px solid #EEF1F5">{_E(k)}</td>'
        f'<td style="padding:7px 12px;border-bottom:1px solid #EEF1F5;white-space:pre-line">{_E((v or "").strip() or "-")}</td></tr>'
        for k, v in rows)
    colors = {"approve": "#1C7A4C", "reject": "#B02F34", "primary": "#2459C9", "plain": "#334155"}
    buttons = "".join(
        f'<a href="{_E(href)}" style="display:inline-block;margin:0 8px 8px 0;padding:10px 18px;border-radius:7px;'
        f'background:{colors.get(kind, "#2459C9")};color:#fff;font-weight:600;text-decoration:none">{_E(label)}</a>'
        for label, href, kind in links or [])
    html = (
        '<div style="font-family:Inter,Segoe UI,Arial,sans-serif;color:#111827;font-size:14px;max-width:680px">'
        f'<p style="font-size:17px;font-weight:700;margin:0 0 10px">{head} {_E(cr.title)}</p>'
        f'<p style="margin:0 0 14px;color:#334155">{_E(status_line)}</p>'
        f'<table style="border-collapse:collapse;border:1px solid #E3E8EF;width:100%;font-size:13.5px">{kv}</table>'
        f'{extra_html}'
        + (f'<p style="margin:18px 0 0">{buttons}</p>' if buttons else "")
        + (f'<p style="margin:16px 0 0;font-size:12px;color:#536074">{_E(footer)}</p>' if footer else "")
        + "</div>")
    return "\n".join(text), html


async def send(session, cr: ChangeRequest, kind: str, *, status_line: str, roles: list[str] | None = None,
               to: list[dict] | None = None, extra_html: str = "", extra_text: str = "",
               links: list[tuple[str, str, str]] | None = None, footer: str = "", base: str | None = None,
               bell: bool = True) -> None:
    """Mail the CR to the people in ``roles`` (default: the policy's list for
    ``kind``) or to ``to``; also ring their bell. Never raises."""
    if to is None:
        roles = roles if roles is not None else ((cr.people or {}).get("mail_events") or DEFAULT_MAIL_EVENTS).get(kind, [])
        seen: dict[str, dict] = {}
        for r in roles:
            for u in role_people(cr, r):
                seen.setdefault(u["id"], u)
        to = list(seen.values())
    if not to:
        return
    base = await app_url() if base is None else base
    text, html = render(cr, base, status_line=status_line, extra_html=extra_html, extra_text=extra_text,
                        links=links, footer=footer)
    emails = [u["email"] for u in to if u.get("email")]
    res = await clients.send_mail(emails, subject(cr), text, html) if emails else {"sent": [], "failed": []}
    no_mail = [u["name"] for u in to if not u.get("email")]
    if not res.get("configured", True):
        detail = ("mail is not set up · " + ", ".join(u["name"] for u in to))[:1500]
    else:
        parts = [", ".join(u["name"] for u in to if u.get("email"))[:1500]]
        if no_mail:
            parts.append(f"no mail address: {', '.join(no_mail)}"[:400])
        detail = " · ".join(p for p in parts if p)
    session.add(ChangeMail(change_id=cr.id, kind=kind, subject=subject(cr), sent=len(res.get("sent") or []),
                           failed=len(res.get("failed") or []), detail=detail))
    if bell:
        for u in to:
            await clients.notify(user_id=u["id"], severity="critical" if kind in ("rejected", "objection") else "info",
                                 title=f"{subject(cr)} · {status_line}"[:300], message=status_line,
                                 source_id=str(cr.id), source_type="change_request")


# ── links ────────────────────────────────────────────────────────────────────

ACTION_LABELS = {"approve": "Approve", "reject": "Reject", "propose": "Propose new time",
                 "no_objection": "No objection", "objection": "Object"}


async def issue_links(session, cr: ChangeRequest, step: int, user: dict, actions: tuple[str, ...], hours: int,
                      base: str) -> list[tuple[str, str, str]]:
    expires = now() + timedelta(hours=max(1, hours))
    out = []
    for action in actions:
        raw = secrets.token_urlsafe(32)
        session.add(ChangeToken(change_id=cr.id, revision=cr.revision, step=step, user_id=user["id"], action=action,
                                token_hash=hashlib.sha256(raw.encode()).hexdigest(), expires_at=expires))
        kind = {"approve": "approve", "no_objection": "approve", "reject": "reject", "objection": "reject"}.get(action, "plain")
        if base:
            out.append((ACTION_LABELS[action], f"{base}/api/v1/changes/email-action?token={raw}", kind))
    return out


async def burn_links(session, cr: ChangeRequest, *, step: int | None = None, user_id: str | None = None) -> None:
    q = update(ChangeToken).where(ChangeToken.change_id == cr.id, ChangeToken.used_at.is_(None))
    if step is not None:
        q = q.where(ChangeToken.step == step)
    if user_id is not None:
        q = q.where(ChangeToken.user_id == user_id)
    await session.execute(q.values(used_at=now()))


def _expiry_hours(policy: ChangePolicy | None) -> int:
    return policy.expiry_hours if policy else 72


async def _policy(session, cr: ChangeRequest) -> ChangePolicy | None:
    return await session.get(ChangePolicy, cr.policy_id) if cr.policy_id else None


LINK_FOOTER = ("Each link works once, only for you, and only for this version of the CR. It opens a page where "
               "you confirm; nothing happens on the click alone. Links expire after {h} h or when the CR changes.")


async def ask_consulted(session, cr: ChangeRequest) -> None:
    policy = await _policy(session, cr)
    hours = policy.consult_hours if policy else 24
    cr.status, cr.current_step, cr.review_until = "review", CONSULT_STEP, now() + timedelta(hours=hours)
    base = await app_url()
    await add_event(session, cr, "review_requested", by="SeyalRun",
                    detail=f"L3 asked: {', '.join(u['name'] for u in role_people(cr, 'consulted'))}")
    for u in role_people(cr, "consulted"):
        if is_raiser_side(cr, u["id"]):
            continue
        links = await issue_links(session, cr, CONSULT_STEP, u, ("no_objection", "objection"), hours, base)
        await send(session, cr, "review", to=[u], links=links, base=base,
                   status_line=f"Review requested: please answer within {hours} h. No answer counts as no objection.",
                   footer=LINK_FOOTER.format(h=hours))


async def ask_step(session, cr: ChangeRequest, step: int) -> None:
    steps = (cr.people or {}).get("steps") or []
    if step >= len(steps):
        await approved(session, cr)
        return
    policy = await _policy(session, cr)
    hours = _expiry_hours(policy)
    name = steps[step].get("name") or f"Approver {step + 1}"
    if cr.status != "in_progress":          # an Emergency change keeps running
        cr.status = "approval"
    cr.current_step = step
    base = await app_url()
    deciders = [u for u in steps[step].get("users") or [] if not is_raiser_side(cr, u["id"])]
    await add_event(session, cr, "approval_requested", by="SeyalRun",
                    detail=f"Step {step + 1} · {name}: {', '.join(u['name'] for u in deciders) or 'nobody'}")
    if not deciders:
        cr.status_reason = f"Step {step + 1} ({name}) has nobody who may approve; fix the CR policy, then resend"
        return
    after = cr.change_type == "emergency"
    for u in deciders:
        actions = ("approve", "reject") if after else ("approve", "reject", "propose")
        links = await issue_links(session, cr, step, u, actions, hours, base)
        await send(session, cr, "approval", to=[u], links=links, base=base,
                   status_line=(f"Emergency change, already running: please approve or reject it afterwards ({name})."
                                if after else f"Your approval is requested ({name}, step {step + 1} of {len(steps)})."),
                   footer=LINK_FOOTER.format(h=hours))


async def approved(session, cr: ChangeRequest) -> None:
    cr.approved_at, cr.status_reason = now(), ""
    if cr.status == "in_progress":       # emergency, approved after the fact
        cr.result = {**(cr.result or {}), "approved_after": True}
        await add_event(session, cr, "approved_after", by="SeyalRun", detail="every approval step agreed")
        await send(session, cr, "approved", status_line="Emergency change approved afterwards by every approver.")
        return
    cr.status = "scheduled"
    await add_event(session, cr, "approved", by="SeyalRun", detail="every approval step agreed; scheduled")
    await send(session, cr, "approved", status_line=f"Approved. Scheduled for {activity_time(cr) or 'the planned time'}.")
    await approve_linked_rollout(session, cr)


async def approve_linked_rollout(session, cr: ChangeRequest) -> None:
    if not cr.linked_rollout_id:
        return
    r = await session.get(PatchRollout, cr.linked_rollout_id)
    if r is None or r.status != "pending_approval":
        return
    # Defence in depth: the approval only covers hosts the CR names.
    uncovered = [h.get("hostname") or h.get("host_id") for h in (r.plan or {}).get("hosts") or []
                 if h.get("host_id") not in set(cr.host_ids or [])]
    if uncovered:
        await add_event(session, cr, "rollout_not_approved", by="SeyalRun",
                        detail=f"patch rollout {r.name} has hosts the CR does not name: {', '.join(map(str, uncovered[:10]))}")
        return
    last = (await session.execute(select(ChangeDecision).where(
        ChangeDecision.change_id == cr.id, ChangeDecision.revision == cr.revision,
        ChangeDecision.decision == "approve").order_by(ChangeDecision.at.desc()).limit(1))).scalar_one_or_none()
    r.status, r.approved_at = "approved", now()
    # The approver stands in for the per-run production approval, unless they are
    # accountable for the rollout (F-2): then the creating admin's rights apply.
    r.approved_by = last.user_id if last and last.user_id not in {r.created_by, *(r.accountable_ids or [])} else None
    r.approved_by_name = f"CR #{cr.id}" + (f" · {last.user_name}" if last else "")
    from .rollout_engine import add_event as rollout_event
    rollout_event(session, r.id, "approved", by=r.approved_by_name, detail=f"approved through change request #{cr.id}")
    await add_event(session, cr, "rollout_approved", by="SeyalRun", detail=f"patch rollout {r.name} approved")


async def submit(session, cr: ChangeRequest, by: str) -> None:
    policy = await _policy(session, cr)
    cr.people = await freeze_people(policy, cr)
    cr.submitted_at, cr.status_reason, cr.approved_at = now(), "", None
    await add_event(session, cr, "submitted", by=by, detail=f"{cr.change_type} change · revision {cr.revision}",
                    data={"revision": cr.revision, "policy": policy.name if policy else None})
    await send(session, cr, "submitted", status_line=f"Raised by {cr.raised_by_name}: {STATUS_NAMES.get('review')}"
               if cr.change_type == "normal" and role_people(cr, "consulted") else f"Raised by {cr.raised_by_name}.")
    if cr.change_type == "standard":
        cr.status, cr.approved_at = "scheduled", now()
        await add_event(session, cr, "approved", by="SeyalRun", detail="Standard change: pre-approved")
        await approve_linked_rollout(session, cr)
        return
    if cr.change_type == "emergency":
        cr.status, cr.started_at = "in_progress", now()
        await add_event(session, cr, "started", by=by, detail="Emergency change: runs now, approved afterwards")
        await send(session, cr, "started", status_line=f"Emergency change started at {apptime.fmt(cr.started_at, '%H:%M')}.")
        await ask_step(session, cr, 0)
        return
    if [u for u in role_people(cr, "consulted") if not is_raiser_side(cr, u["id"])]:
        await ask_consulted(session, cr)
    else:
        await ask_step(session, cr, 0)


async def resubmit(session, cr: ChangeRequest, by: str, why: str) -> None:
    """After an edit or a postpone: a new revision, so every old link is void and
    the whole chain is asked again."""
    await burn_links(session, cr)
    cr.revision += 1
    cr.reminded_at = None
    await add_event(session, cr, "revised", by=by, detail=why, data={"revision": cr.revision})
    await submit(session, cr, by)


async def decide(session, cr: ChangeRequest, tok: ChangeToken, user: dict, *, note: str = "",
                 proposed_start: datetime | None = None, via: str = "mail") -> str:
    """Apply one person's decision. Returns the message for the confirm page."""
    name = user.get("name") or user["id"]
    session.add(ChangeDecision(change_id=cr.id, revision=cr.revision, step=tok.step, user_id=user["id"],
                               user_name=name, decision=tok.action, note=note[:2000],
                               proposed_start=proposed_start, via=via))
    if tok.step == CONSULT_STEP:
        await burn_links(session, cr, step=CONSULT_STEP)
        if tok.action == "objection":
            cr.status, cr.status_reason = "draft", f"L3 objection by {name}: {note}"[:2000]
            await add_event(session, cr, "objection", by=name, detail=note or "objected")
            await send(session, cr, "objection", status_line=f"{name} (L3) objected. Edit the CR and submit it again.",
                       extra_text=f"Note: {note}" if note else "",
                       extra_html=f'<p style="margin:14px 0 0"><b>Note:</b> {_E(note)}</p>' if note else "")
            return "Your objection is recorded. The raiser has been told."
        await add_event(session, cr, "no_objection", by=name, detail=note)
        await ask_step(session, cr, 0)
        return "Thank you. No objection recorded; the CR goes on to approval."
    steps = (cr.people or {}).get("steps") or []
    step_name = steps[tok.step].get("name") if tok.step < len(steps) else f"step {tok.step + 1}"
    if tok.action == "approve":
        await burn_links(session, cr, step=tok.step)
        await add_event(session, cr, "step_approved", by=name, detail=f"{step_name}" + (f": {note}" if note else ""),
                        data={"step": tok.step, "via": via})
        await ask_step(session, cr, tok.step + 1)
        return "Approved. Thank you."
    if tok.action == "reject":
        await burn_links(session, cr)
        if cr.status == "in_progress":       # emergency rejected afterwards: record, keep the facts
            cr.result = {**(cr.result or {}), "rejected_after": True}
            cr.status_reason = f"Rejected afterwards by {name}: {note}"[:2000]
        else:
            cr.status, cr.status_reason, cr.finished_at = "rejected", f"Rejected by {name}: {note}"[:2000], now()
        await add_event(session, cr, "rejected", by=name, detail=f"{step_name}" + (f": {note}" if note else ""),
                        data={"step": tok.step, "via": via})
        await send(session, cr, "rejected", status_line=f"Rejected by {name} ({step_name}).",
                   extra_text=f"Reason: {note}" if note else "",
                   extra_html=f'<p style="margin:14px 0 0"><b>Reason:</b> {_E(note)}</p>' if note else "")
        await _cancel_linked_rollout(session, cr, f"change request #{cr.id} was rejected")
        return "Rejected. The raiser has been told."
    # propose: this person's links are used up; the raiser decides whether to postpone.
    await burn_links(session, cr, step=tok.step, user_id=user["id"])
    when = apptime.fmt(proposed_start) if proposed_start else "another time"
    await add_event(session, cr, "time_proposed", by=name, detail=f"{when}" + (f": {note}" if note else ""),
                    data={"step": tok.step, "proposed_start": proposed_start.isoformat() if proposed_start else None})
    await send(session, cr, "proposed", status_line=f"{name} ({step_name}) proposes a new time: {when}.",
               extra_text=(f"Note: {note}\n" if note else "") + "Postpone the CR to that time to ask for approval again.",
               extra_html=(f'<p style="margin:14px 0 0"><b>Note:</b> {_E(note)}</p>' if note else "")
               + '<p style="margin:8px 0 0">Postpone the CR to that time to ask for approval again.</p>')
    return "Your proposed time is sent to the raiser and owner."


async def _cancel_linked_rollout(session, cr: ChangeRequest, reason: str) -> None:
    if not cr.linked_rollout_id:
        return
    from . import rollout_engine
    async with rollout_engine.lock(cr.linked_rollout_id):
        r = await session.get(PatchRollout, cr.linked_rollout_id)
        if r is not None:
            await session.refresh(r)
        if r is not None and r.status in ("pending_approval", "approved"):
            # The same close as the cancel endpoint: pending hosts end and give up their claim.
            await rollout_engine.close_rollout(session, r, "cancelled", f"SeyalRun: {reason}", commit=False)


async def start(session, cr: ChangeRequest, by: str) -> None:
    cr.status, cr.started_at, cr.status_reason = "in_progress", now(), ""
    await add_event(session, cr, "started", by=by, detail=f"started {apptime.fmt(cr.started_at)}")
    await send(session, cr, "started", status_line=f"Activity started at {apptime.fmt(cr.started_at, '%H:%M')}. "
               "You will get updates and a mail when it completes.")


def _results_html(rows: list[dict]) -> str:
    if not rows:
        return ""
    body = "".join(
        f'<tr><td style="padding:6px 10px;border-bottom:1px solid #EEF1F5;font-family:monospace">{_E(r.get("host", ""))}</td>'
        f'<td style="padding:6px 10px;border-bottom:1px solid #EEF1F5">{_E(r.get("status", ""))}</td>'
        f'<td style="padding:6px 10px;border-bottom:1px solid #EEF1F5">{_E(r.get("detail", ""))}</td></tr>' for r in rows[:200])
    return ('<p style="margin:16px 0 6px;font-weight:600">Result per host</p>'
            '<table style="border-collapse:collapse;border:1px solid #E3E8EF;width:100%;font-size:13px">'
            '<tr style="background:#F8FAFC"><th align="left" style="padding:6px 10px">Host</th>'
            '<th align="left" style="padding:6px 10px">Result</th><th align="left" style="padding:6px 10px">Detail</th></tr>'
            f'{body}</table>')


async def complete(session, cr: ChangeRequest, by: str, outcome: str, note: str = "",
                   rows: list[dict] | None = None) -> None:
    ok = outcome == "success"
    cr.status, cr.finished_at = ("completed" if ok else "failed"), now()
    cr.status_reason = note[:2000]
    cr.result = {**(cr.result or {}), "outcome": outcome, "note": note[:4000], "hosts": rows or []}
    took = ""
    if cr.started_at:
        mins = int((cr.finished_at - aware(cr.started_at)).total_seconds() // 60)
        took = f" in {mins // 60} h {mins % 60} min" if mins >= 60 else f" in {mins} min"
    await add_event(session, cr, "completed" if ok else "failed", by=by, detail=note or outcome,
                    data={"hosts": len(rows or [])})
    span = f"{apptime.fmt(cr.started_at, '%H:%M')} → {apptime.fmt(cr.finished_at, '%H:%M')}" if cr.started_at else ""
    await send(session, cr, "completed",
               status_line=(f"Activity completed: success{took}." if ok else f"Activity completed: FAILED{took}.") + (f" {span}" if span else ""),
               extra_text=(f"Result: {note}\n" if note else "") + "\n".join(
                   f"  {r.get('host')}: {r.get('status')} {r.get('detail', '')}" for r in (rows or [])[:200]),
               extra_html=(f'<p style="margin:14px 0 0"><b>Result:</b> {_E(note)}</p>' if note else "") + _results_html(rows or []))


async def cancel(session, cr: ChangeRequest, by: str, reason: str) -> None:
    await burn_links(session, cr)
    was_live = cr.status in LIVE
    cr.status, cr.status_reason, cr.finished_at = "cancelled", reason[:2000], now()
    await add_event(session, cr, "cancelled", by=by, detail=reason)
    if was_live:
        await send(session, cr, "cancelled", status_line=f"Cancelled by {by}." + (f" {reason}" if reason else ""))
    await _cancel_linked_rollout(session, cr, f"change request #{cr.id} was cancelled")


UPDATE_NAMES = {"ok": "On track", "warn": "Delayed", "bad": "Issue", "info": "Info"}


async def post_update(session, cr: ChangeRequest, by: str, status: str, message: str, roles: list[str]) -> ChangeUpdate:
    roles = [r for r in roles if r in ROLES] or ((cr.people or {}).get("mail_events") or DEFAULT_MAIL_EVENTS).get("update", [])
    seen: dict[str, dict] = {}
    for r in roles:
        for u in role_people(cr, r):
            seen.setdefault(u["id"], u)
    upd = ChangeUpdate(change_id=cr.id, status=status, message=message[:4000], by=by, roles=roles, recipients=len(seen))
    session.add(upd)
    label = UPDATE_NAMES.get(status, "Info")
    await add_event(session, cr, "update_sent", by=by, detail=f'{label}: "{message[:300]}" to {len(seen)} people',
                    data={"status": status, "roles": roles})
    await send(session, cr, "update", to=list(seen.values()), status_line=f"Activity update · {label}",
               extra_text=f"{label} — {by}, {apptime.fmt(now(), '%H:%M')}:\n{message}",
               extra_html=('<div style="margin:16px 0 0;padding:12px 14px;border-left:4px solid '
                           + {"ok": "#1C7A4C", "warn": "#D18A00", "bad": "#C0353A"}.get(status, "#2459C9")
                           + f';background:#F8FAFC"><b>{_E(label)}</b> · {_E(by)}, {_E(apptime.fmt(now(), "%H:%M"))}'
                           f'<p style="margin:6px 0 0;white-space:pre-line">{_E(message)}</p></div>'))
    return upd


async def audit_row(caller_id: str | None, caller_name: str, action: str, cr_id: int, details: dict | None = None) -> None:
    await audit.log_action(user_id=caller_id, username=caller_name, action=action, resource_type="change_request",
                           resource_id=str(cr_id), details=details or {}, result="success")
