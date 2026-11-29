"""Change requests over HTTP (gateway segment ``changes``).

Read: anyone the gateway lets through; a caller who does not see every host sees
only the CRs they are on. Raise: a writer the policy names as raiser. Edit,
postpone, cancel, start, complete, updates: the raiser, the owner or an admin.
Policies: admins. Approve / reject / propose: only the mailed links handled by
``email-action`` below — there is deliberately no in-app approve endpoint.
"""

from __future__ import annotations

import csv
import hashlib
import html as _html
import io
import re
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import apptime, clients
from .. import changes_core as core
from ..database import get_session
from ..deps import Caller, get_caller, require_admin, require_service_token
from ..models import (
    ChangeDecision,
    ChangeEvent,
    ChangeMail,
    ChangePolicy,
    ChangeRequest,
    ChangeToken,
    ChangeUpdate,
    PatchRollout,
    PatchWindow,
)

router = APIRouter(prefix="/changes", tags=["changes"])
public = APIRouter(prefix="/changes", tags=["changes"], dependencies=[Depends(require_service_token)])

_E = _html.escape


def _bad(msg: str, code: int = 400) -> HTTPException:
    return HTTPException(status_code=code, detail=msg)


def _iso(dt: datetime | None) -> str | None:
    return core.aware(dt).isoformat() if dt else None


# ── schemas ──────────────────────────────────────────────────────────────────

class PeopleSpec(BaseModel):
    user_ids: list[str] = Field(default_factory=list, max_length=500)
    group_ids: list[str] = Field(default_factory=list, max_length=100)


class StepSpec(PeopleSpec):
    name: str = Field(default="", max_length=80)


class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    activity: str = "any"
    group_ids: list[str] = Field(default_factory=list, max_length=200)
    required: bool = True
    allowed_types: list[str] = Field(default_factory=lambda: list(core.TYPES))
    notice_hours: int = Field(default=24, ge=0, le=24 * 60)
    expiry_hours: int = Field(default=72, ge=1, le=24 * 30)
    consult_hours: int = Field(default=24, ge=1, le=24 * 14)
    raisers: PeopleSpec = Field(default_factory=PeopleSpec)
    owners: PeopleSpec = Field(default_factory=PeopleSpec)
    consulted: PeopleSpec = Field(default_factory=PeopleSpec)
    approver_steps: list[StepSpec] = Field(default_factory=list, max_length=6)
    notify: PeopleSpec = Field(default_factory=PeopleSpec)
    mail_events: dict[str, list[str]] = Field(default_factory=dict)
    priority: int = Field(default=100, ge=0, le=10000)
    enabled: bool = True

    @field_validator("activity")
    @classmethod
    def _act(cls, v: str) -> str:
        if v not in (*core.ACTIVITIES, "any"):
            raise ValueError(f"activity must be one of {', '.join((*core.ACTIVITIES, 'any'))}")
        return v

    @field_validator("allowed_types")
    @classmethod
    def _types(cls, v: list[str]) -> list[str]:
        v = [t for t in dict.fromkeys(v) if t in core.TYPES]
        if not v:
            raise ValueError("allow at least one change type")
        return v

    @field_validator("mail_events")
    @classmethod
    def _events(cls, v: dict) -> dict:
        return {k: [r for r in dict.fromkeys(rs) if r in core.ROLES] for k, rs in v.items() if k in core.MAIL_EVENTS}


class ChangeIn(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    activity: str = "manual"
    change_type: str = "normal"
    owner_id: str | None = Field(default=None, max_length=36)
    purpose: str = Field(default="", max_length=8000)
    services: str = Field(default="", max_length=2000)
    users_notice: str = "internal"
    downtime_required: bool = False
    downtime: str = Field(default="", max_length=2000)
    plan: str = Field(default="", max_length=20000)
    pre_check: str = Field(default="", max_length=8000)
    post_check: str = Field(default="", max_length=8000)
    health_check: str = Field(default="", max_length=8000)
    rollback: str = Field(default="", max_length=8000)
    window_id: str | None = Field(default=None, max_length=36)
    planned_start: datetime | None = None
    planned_end: datetime | None = None
    host_ids: list[str] = Field(default_factory=list, max_length=5000)
    group_ids: list[str] = Field(default_factory=list, max_length=200)
    submit: bool = False

    @field_validator("activity")
    @classmethod
    def _act(cls, v: str) -> str:
        if v not in core.ACTIVITIES:
            raise ValueError(f"activity must be one of {', '.join(core.ACTIVITIES)}")
        return v

    @field_validator("change_type")
    @classmethod
    def _type(cls, v: str) -> str:
        if v not in core.TYPES:
            raise ValueError("change_type must be standard, normal or emergency")
        return v

    @field_validator("users_notice")
    @classmethod
    def _notice(cls, v: str) -> str:
        if v not in ("none", "internal", "customer"):
            raise ValueError("users_notice must be none, internal or customer")
        return v


class PostponeIn(BaseModel):
    planned_start: datetime
    planned_end: datetime | None = None
    note: str = Field(default="", max_length=2000)


class CompleteIn(BaseModel):
    outcome: str
    note: str = Field(default="", max_length=4000)

    @field_validator("outcome")
    @classmethod
    def _o(cls, v: str) -> str:
        if v not in ("success", "failed"):
            raise ValueError("outcome must be success or failed")
        return v


class ReasonIn(BaseModel):
    reason: str = Field(default="", max_length=2000)


class UpdateIn(BaseModel):
    status: str = "info"
    message: str = Field(min_length=1, max_length=4000)
    roles: list[str] = Field(default_factory=list)

    @field_validator("status")
    @classmethod
    def _s(cls, v: str) -> str:
        if v not in core.UPDATE_NAMES:
            raise ValueError("status must be ok, warn, bad or info")
        return v


# ── output ───────────────────────────────────────────────────────────────────

def _policy_out(p: ChangePolicy) -> dict:
    return {"id": p.id, "name": p.name, "activity": p.activity, "group_ids": p.group_ids or [], "required": p.required,
            "allowed_types": p.allowed_types or list(core.TYPES), "notice_hours": p.notice_hours,
            "expiry_hours": p.expiry_hours, "consult_hours": p.consult_hours, "raisers": p.raisers or {},
            "owners": p.owners or {}, "consulted": p.consulted or {}, "approver_steps": p.approver_steps or [],
            "notify": p.notify or {}, "mail_events": {**core.DEFAULT_MAIL_EVENTS, **(p.mail_events or {})},
            "priority": p.priority, "enabled": p.enabled, "updated_at": _iso(p.updated_at)}


def _public_people(people: dict) -> dict:
    """Names only: mail addresses stay server side."""
    def strip(us):
        return [{"id": u.get("id"), "name": u.get("name")} for u in us or []]
    return {"raiser": strip(people.get("raiser")), "owner": strip(people.get("owner")),
            "consulted": strip(people.get("consulted")), "notify": strip(people.get("notify")),
            "steps": [{"name": s.get("name"), "users": strip(s.get("users"))} for s in people.get("steps") or []],
            "mail_events": people.get("mail_events") or core.DEFAULT_MAIL_EVENTS}


def _cr_out(cr: ChangeRequest, caller: Caller | None = None) -> dict:
    steps = (cr.people or {}).get("steps") or []
    out = {
        "id": cr.id, "number": f"CR-{cr.id}", "title": cr.title, "activity": cr.activity,
        "activity_name": core.ACTIVITY_NAMES.get(cr.activity, cr.activity), "change_type": cr.change_type,
        "status": cr.status, "status_name": core.STATUS_NAMES.get(cr.status, cr.status), "status_reason": cr.status_reason,
        "risk": cr.risk, "users_notice": cr.users_notice, "purpose": cr.purpose, "services": cr.services,
        "downtime_required": cr.downtime_required, "downtime": cr.downtime, "plan": cr.plan,
        "pre_check": cr.pre_check, "post_check": cr.post_check, "health_check": cr.health_check,
        "rollback": cr.rollback, "window_id": cr.window_id, "planned_start": _iso(cr.planned_start),
        "planned_end": _iso(cr.planned_end), "host_ids": cr.host_ids or [], "group_ids": cr.group_ids or [],
        "policy_id": cr.policy_id, "owner_id": cr.owner_id, "owner_name": cr.owner_name, "raised_by": cr.raised_by,
        "raised_by_name": cr.raised_by_name, "people": _public_people(cr.people or {}),
        "current_step": cr.current_step, "steps_total": len(steps), "revision": cr.revision,
        "linked_rollout_id": cr.linked_rollout_id, "result": cr.result or {},
        "submitted_at": _iso(cr.submitted_at), "approved_at": _iso(cr.approved_at), "started_at": _iso(cr.started_at),
        "finished_at": _iso(cr.finished_at), "created_at": _iso(cr.created_at), "updated_at": _iso(cr.updated_at),
        "mail_subject": core.subject(cr), "mail_fields": [{"label": k, "value": v} for k, v in core.fields(cr)],
    }
    if caller is not None:
        mine = _may_manage(cr, caller)
        out["can"] = {
            "edit": mine and cr.status in ("draft", "review", "approval", "scheduled"),
            "submit": mine and cr.status == "draft",
            "postpone": mine and cr.status in ("review", "approval", "scheduled"),
            "cancel": mine and cr.status in ("draft", *core.LIVE) and not (cr.status == "in_progress" and cr.linked_rollout_id),
            "start": mine and cr.status == "scheduled" and not cr.linked_rollout_id,
            "complete": mine and cr.status == "in_progress" and not cr.linked_rollout_id,
            "update": mine and cr.status in ("scheduled", "in_progress"),
            "resend": mine and cr.status in ("review", "approval"),
        }
    return out


def _may_manage(cr: ChangeRequest, caller: Caller) -> bool:
    return caller.is_admin or core.is_raiser_side(cr, caller.user_id)


def _on_cr(cr: ChangeRequest, user_id: str) -> bool:
    if core.is_raiser_side(cr, user_id):
        return True
    return any(u["id"] == user_id for r in ("consulted", "approvers", "notify") for u in core.role_people(cr, r))


async def _load(session, cid: int, caller: Caller, *, lock: bool = False) -> ChangeRequest:
    cr = await session.get(ChangeRequest, cid, with_for_update=lock) if lock else await session.get(ChangeRequest, cid)
    if cr is None or not (caller.sees_all_hosts or _on_cr(cr, caller.user_id)):
        raise _bad("change request not found", 404)
    return cr


def _require_manage(cr: ChangeRequest, caller: Caller) -> None:
    if not _may_manage(cr, caller):
        raise _bad("only the raiser, the owner or an admin can do this", 403)


# ── people and policies ──────────────────────────────────────────────────────

@router.get("/people")
async def people(caller: Caller = Depends(get_caller)):
    if not caller.sees_all_hosts:
        raise _bad("not allowed", 403)
    try:
        return await clients.people_directory()
    except clients.UpstreamError as exc:
        raise _bad(exc.detail, 502) from exc


@router.get("/policies")
async def list_policies(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(select(ChangePolicy).order_by(ChangePolicy.priority, ChangePolicy.name))).scalars().all()
    return {"policies": [_policy_out(p) for p in rows], "activities": core.ACTIVITY_NAMES,
            "mail_events": list(core.MAIL_EVENTS), "roles": list(core.ROLES),
            "default_mail_events": core.DEFAULT_MAIL_EVENTS}


def _policy_fields(p: ChangePolicy, body: PolicyIn) -> None:
    p.name, p.activity, p.group_ids, p.required = body.name.strip(), body.activity, body.group_ids, body.required
    p.allowed_types, p.notice_hours, p.expiry_hours = body.allowed_types, body.notice_hours, body.expiry_hours
    p.consult_hours, p.priority, p.enabled = body.consult_hours, body.priority, body.enabled
    p.raisers, p.owners = body.raisers.model_dump(), body.owners.model_dump()
    p.consulted, p.notify = body.consulted.model_dump(), body.notify.model_dump()
    p.approver_steps = [s.model_dump() for s in body.approver_steps]
    p.mail_events = body.mail_events


@router.post("/policies", status_code=201)
async def create_policy(body: PolicyIn, caller: Caller = Depends(require_admin),
                        session: AsyncSession = Depends(get_session)):
    if (await session.execute(select(ChangePolicy.id).where(ChangePolicy.name == body.name.strip()))).first():
        raise _bad("a CR policy with this name exists", 409)
    p = ChangePolicy()
    _policy_fields(p, body)
    session.add(p)
    await session.commit()
    return _policy_out(p)


@router.put("/policies/{policy_id}")
async def update_policy(policy_id: str, body: PolicyIn, caller: Caller = Depends(require_admin),
                        session: AsyncSession = Depends(get_session)):
    p = await session.get(ChangePolicy, policy_id)
    if p is None:
        raise _bad("CR policy not found", 404)
    clash = (await session.execute(select(ChangePolicy.id).where(ChangePolicy.name == body.name.strip(),
                                                                 ChangePolicy.id != policy_id))).first()
    if clash:
        raise _bad("a CR policy with this name exists", 409)
    _policy_fields(p, body)
    await session.commit()
    return _policy_out(p)


@router.delete("/policies/{policy_id}", status_code=204)
async def delete_policy(policy_id: str, caller: Caller = Depends(require_admin),
                        session: AsyncSession = Depends(get_session)):
    p = await session.get(ChangePolicy, policy_id)
    if p is None:
        raise _bad("CR policy not found", 404)
    await session.delete(p)
    await session.commit()
    return Response(status_code=204)


@router.get("/policies/match")
async def match(activity: str, host_ids: str = "", caller: Caller = Depends(get_caller),
                session: AsyncSession = Depends(get_session)):
    """The policy a new CR would use, and its people by name, for the raise form."""
    if activity not in core.ACTIVITIES:
        raise _bad("unknown activity")
    hosts = [h for h in host_ids.split(",") if h][:5000]
    p = await core.match_policy(session, activity, hosts)
    if p is None:
        return {"policy": None, "people": None}
    tmp = ChangeRequest(raised_by=caller.user_id, raised_by_name=caller.username, title="", owner_id=None)
    tmp.id = 0
    return {"policy": _policy_out(p), "people": _public_people(await core.freeze_people(p, tmp)),
            "may_raise": await core.check_raiser(session, p, caller.user_id)}


# ── list and summary ─────────────────────────────────────────────────────────

def _needs_me(cr: ChangeRequest, user_id: str) -> bool:
    if cr.status == "review":
        return core.may_decide(cr, core.CONSULT_STEP, user_id)
    if cr.status == "approval" or (cr.status == "in_progress" and cr.change_type == "emergency" and not cr.approved_at):
        return core.may_decide(cr, cr.current_step, user_id)
    return False


@router.get("")
async def list_changes(status: str = "", scope: str = "all", q: str = "", limit: int = Query(200, le=1000),
                       caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    stmt = select(ChangeRequest).order_by(ChangeRequest.id.desc()).limit(2000)
    if status:
        stmt = stmt.where(ChangeRequest.status.in_([s for s in status.split(",") if s]))
    rows = (await session.execute(stmt)).scalars().all()
    if not caller.sees_all_hosts:
        rows = [r for r in rows if _on_cr(r, caller.user_id)]
    if scope == "mine":
        rows = [r for r in rows if core.is_raiser_side(r, caller.user_id)]
    elif scope == "needs_me":
        rows = [r for r in rows if _needs_me(r, caller.user_id)]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in r.title.lower() or ql in f"cr-{r.id}" or ql == str(r.id)]
    return {"changes": [{**_cr_out(r), "needs_me": _needs_me(r, caller.user_id)} for r in rows[:limit]]}


@router.get("/summary")
async def summary(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(select(ChangeRequest).where(
        ChangeRequest.status.in_([*core.LIVE, "failed"])))).scalars().all()
    if not caller.sees_all_hosts:
        rows = [r for r in rows if _on_cr(r, caller.user_id)]
    at = core.now()
    week = at + timedelta(days=7)
    month_ago = at - timedelta(days=30)
    scheduled = sorted((r for r in rows if r.status == "scheduled"), key=lambda r: core.aware(r.planned_start) or week)
    nxt = next((r for r in scheduled if r.planned_start and core.aware(r.planned_start) >= at), None)
    return {
        "needs_me": sum(1 for r in rows if _needs_me(r, caller.user_id)),
        "review": sum(1 for r in rows if r.status == "review"),
        "approval": sum(1 for r in rows if r.status == "approval"),
        "scheduled_week": sum(1 for r in scheduled if r.planned_start and core.aware(r.planned_start) <= week),
        "next_start": _iso(nxt.planned_start) if nxt else None,
        "in_progress": sum(1 for r in rows if r.status == "in_progress"),
        "failed_30d": sum(1 for r in rows if r.status == "failed" and r.finished_at and core.aware(r.finished_at) >= month_ago),
        "timezone": apptime.zone_name(),
    }


# ── create and edit ──────────────────────────────────────────────────────────

async def _apply(session, cr: ChangeRequest, body: ChangeIn, caller: Caller) -> ChangePolicy | None:
    if body.planned_start and body.planned_end and body.planned_end <= body.planned_start:
        raise _bad("the planned end must be after the planned start")
    if body.host_ids and not caller.sees_all_hosts:
        visible = await clients.visible_host_ids(caller)
        if visible is not None and not set(body.host_ids) <= visible:
            raise _bad("you can only raise a change for hosts you can see", 403)
    if body.window_id and await session.get(PatchWindow, body.window_id) is None:
        raise _bad("maintenance window not found", 404)
    policy = await core.match_policy(session, body.activity, body.host_ids)
    if policy is not None:
        if body.change_type not in (policy.allowed_types or core.TYPES):
            raise _bad(f"policy {policy.name} does not allow {body.change_type} changes")
        if not await core.check_raiser(session, policy, caller.user_id):
            raise _bad(f"policy {policy.name} does not let you raise this change", 403)
    owner_name = cr.owner_name
    if body.owner_id and body.owner_id != cr.owner_id:
        found = await clients.resolve_people([body.owner_id], [])
        if not found:
            raise _bad("owner not found or not active", 404)
        owner_name = found[0].get("display_name") or found[0].get("username") or ""
    for k in ("title", "activity", "change_type", "purpose", "services", "users_notice", "downtime_required",
              "downtime", "plan", "pre_check", "post_check", "health_check", "rollback", "window_id",
              "planned_start", "planned_end", "host_ids", "group_ids", "owner_id"):
        setattr(cr, k, getattr(body, k))
    if not body.downtime_required:
        cr.downtime = ""
    cr.title = " ".join(body.title.split())
    cr.owner_name = owner_name if body.owner_id else ""
    cr.risk = core.risk_for(body.change_type, body.users_notice)
    cr.policy_id = policy.id if policy else None
    return policy


def _check_submittable(cr: ChangeRequest, policy: ChangePolicy | None) -> None:
    missing = [n for n, v in (("purpose", cr.purpose), ("plan", cr.plan), ("rollback", cr.rollback)) if not v.strip()]
    if cr.change_type != "emergency" and (not cr.planned_start or not cr.planned_end):
        missing.append("planned start and end")
    if missing:
        raise _bad("fill in before submitting: " + ", ".join(missing))
    if cr.change_type == "normal" and policy and policy.notice_hours and cr.planned_start:
        if core.aware(cr.planned_start) < core.now() + timedelta(hours=policy.notice_hours):
            raise _bad(f"policy {policy.name} needs {policy.notice_hours} h notice for a Normal change; "
                       "pick a later start or raise an Emergency change")


@router.post("", status_code=201)
async def create_change(body: ChangeIn, caller: Caller = Depends(get_caller),
                        session: AsyncSession = Depends(get_session)):
    if not caller.sees_all_hosts:
        raise _bad("only operators can raise a change request", 403)
    cr = ChangeRequest(raised_by=caller.user_id, raised_by_name=caller.username, title=body.title, status="draft")
    policy = await _apply(session, cr, body, caller)
    if body.submit:
        _check_submittable(cr, policy)
    session.add(cr)
    await session.flush()
    await core.add_event(session, cr, "created", by=caller.username, detail=cr.title)
    if body.submit:
        await core.submit(session, cr, caller.username)
    await session.commit()
    await core.audit_row(caller.user_id, caller.username, "changes.create", cr.id, {"submit": body.submit})
    return _cr_out(cr, caller)


@router.put("/{cid}")
async def edit_change(cid: int, body: ChangeIn, caller: Caller = Depends(get_caller),
                      session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller, lock=True)
    _require_manage(cr, caller)
    if cr.status not in ("draft", "review", "approval", "scheduled"):
        raise _bad(f"a change that is {core.STATUS_NAMES.get(cr.status, cr.status).lower()} cannot be edited", 409)
    was_live = cr.status in core.LIVE
    if cr.linked_rollout_id and (body.activity != cr.activity or body.change_type != cr.change_type
                                 or set(body.host_ids) != set(cr.host_ids or [])):
        r = await session.get(PatchRollout, cr.linked_rollout_id)
        if r is not None and r.status not in ("completed", "cancelled", "rejected"):
            raise _bad(f"this CR belongs to patch rollout {r.name}: its activity, type and hosts cannot change "
                       "while the rollout is open", 409)
    policy = await _apply(session, cr, body, caller)
    if was_live:
        _check_submittable(cr, policy)
        await core.resubmit(session, cr, caller.username, "edited after submit: every approval is asked again")
    else:
        await core.add_event(session, cr, "edited", by=caller.username)
        if body.submit:
            _check_submittable(cr, policy)
            await core.submit(session, cr, caller.username)
    await session.commit()
    await core.audit_row(caller.user_id, caller.username, "changes.edit", cr.id, {"revision": cr.revision})
    return _cr_out(cr, caller)


@router.post("/{cid}/submit")
async def submit_change(cid: int, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller, lock=True)
    _require_manage(cr, caller)
    if cr.status != "draft":
        raise _bad("only a draft can be submitted", 409)
    policy = await session.get(ChangePolicy, cr.policy_id) if cr.policy_id else None
    _check_submittable(cr, policy)
    if cr.submitted_at:                     # sent back by an L3 objection: a new revision
        await core.resubmit(session, cr, caller.username, "submitted again after an objection")
    else:
        await core.submit(session, cr, caller.username)
    await session.commit()
    await core.audit_row(caller.user_id, caller.username, "changes.submit", cr.id)
    return _cr_out(cr, caller)


@router.post("/{cid}/postpone")
async def postpone(cid: int, body: PostponeIn, caller: Caller = Depends(get_caller),
                   session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller, lock=True)
    _require_manage(cr, caller)
    if cr.status not in ("review", "approval", "scheduled"):
        raise _bad("only a change that has not started can be postponed", 409)
    old_start = cr.planned_start
    length = (core.aware(cr.planned_end) - core.aware(cr.planned_start)) if cr.planned_start and cr.planned_end else None
    end = body.planned_end or (body.planned_start + length if length else None)
    if end and end <= body.planned_start:
        raise _bad("the planned end must be after the planned start")
    cr.planned_start, cr.planned_end = body.planned_start, end
    why = f"postponed from {apptime.fmt(old_start)} to {apptime.fmt(body.planned_start)}" + (f": {body.note}" if body.note else "")
    await core.send(session, cr, "postponed", status_line=f"Postponed by {caller.username} to {core.activity_time(cr)}.",
                    extra_text=f"Note: {body.note}" if body.note else "",
                    extra_html=f'<p style="margin:14px 0 0"><b>Note:</b> {_E(body.note)}</p>' if body.note else "")
    if cr.change_type == "standard":
        await core.add_event(session, cr, "postponed", by=caller.username, detail=why)
        cr.reminded_at = None
    else:
        await core.resubmit(session, cr, caller.username, why + "; approvers are asked again")
    await session.commit()
    await core.audit_row(caller.user_id, caller.username, "changes.postpone", cr.id, {"to": body.planned_start.isoformat()})
    return _cr_out(cr, caller)


@router.post("/{cid}/resend")
async def resend(cid: int, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    """New links for the current step (old ones expired, or someone's mail was lost)."""
    cr = await _load(session, cid, caller, lock=True)
    _require_manage(cr, caller)
    if cr.status not in ("review", "approval"):
        raise _bad("nothing is waiting for a decision", 409)
    step = cr.current_step
    await core.burn_links(session, cr, step=step)
    await core.add_event(session, cr, "links_resent", by=caller.username, detail=f"step {step + 1}" if step >= 0 else "L3 review")
    if step == core.CONSULT_STEP:
        await core.ask_consulted(session, cr)
    else:
        await core.ask_step(session, cr, step)
    await session.commit()
    return _cr_out(cr, caller)


@router.post("/{cid}/start")
async def start_change(cid: int, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller, lock=True)
    _require_manage(cr, caller)
    if cr.status != "scheduled":
        raise _bad("only an approved, scheduled change can start", 409)
    if cr.linked_rollout_id:
        raise _bad("this change follows its patch rollout and starts with it", 409)
    await core.start(session, cr, caller.username)
    await session.commit()
    await core.audit_row(caller.user_id, caller.username, "changes.start", cr.id)
    return _cr_out(cr, caller)


@router.post("/{cid}/complete")
async def complete_change(cid: int, body: CompleteIn, caller: Caller = Depends(get_caller),
                          session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller, lock=True)
    _require_manage(cr, caller)
    if cr.status != "in_progress":
        raise _bad("only a change in progress can be completed", 409)
    if cr.linked_rollout_id:
        raise _bad("this change completes when its patch rollout does", 409)
    await core.complete(session, cr, caller.username, body.outcome, body.note)
    await session.commit()
    await core.audit_row(caller.user_id, caller.username, "changes.complete", cr.id, {"outcome": body.outcome})
    return _cr_out(cr, caller)


@router.post("/{cid}/cancel")
async def cancel_change(cid: int, body: ReasonIn, caller: Caller = Depends(get_caller),
                        session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller, lock=True)
    _require_manage(cr, caller)
    if cr.status not in ("draft", *core.LIVE):
        raise _bad("this change is already closed", 409)
    if cr.status == "in_progress" and cr.linked_rollout_id:
        raise _bad("cancel the running patch rollout instead; the change follows it", 409)
    await core.cancel(session, cr, caller.username, body.reason)
    await session.commit()
    await core.audit_row(caller.user_id, caller.username, "changes.cancel", cr.id)
    return _cr_out(cr, caller)


@router.post("/{cid}/updates", status_code=201)
async def send_update(cid: int, body: UpdateIn, caller: Caller = Depends(get_caller),
                      session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller, lock=True)
    _require_manage(cr, caller)
    if cr.status not in ("scheduled", "in_progress"):
        raise _bad("updates are for a change that is scheduled or running", 409)
    upd = await core.post_update(session, cr, caller.username, body.status, body.message.strip(), body.roles)
    await session.commit()
    return {"id": upd.id, "recipients": upd.recipients}


# ── detail ───────────────────────────────────────────────────────────────────

@router.get("/{cid}")
async def get_change(cid: int, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller)
    events = (await session.execute(select(ChangeEvent).where(ChangeEvent.change_id == cid)
                                    .order_by(ChangeEvent.id))).scalars().all()
    broken = core.verify_chain(events)
    decisions = (await session.execute(select(ChangeDecision).where(ChangeDecision.change_id == cid)
                                       .order_by(ChangeDecision.at))).scalars().all()
    updates = (await session.execute(select(ChangeUpdate).where(ChangeUpdate.change_id == cid)
                                     .order_by(ChangeUpdate.at.desc()))).scalars().all()
    mails = (await session.execute(select(ChangeMail).where(ChangeMail.change_id == cid)
                                   .order_by(ChangeMail.id))).scalars().all()
    pending = (await session.execute(select(ChangeToken.user_id, ChangeToken.step, func.min(ChangeToken.expires_at))
                                     .where(ChangeToken.change_id == cid, ChangeToken.used_at.is_(None),
                                            ChangeToken.revision == cr.revision)
                                     .group_by(ChangeToken.user_id, ChangeToken.step))).all()
    rollout = await session.get(PatchRollout, cr.linked_rollout_id) if cr.linked_rollout_id else None
    window = await session.get(PatchWindow, cr.window_id) if cr.window_id else None
    return {
        **_cr_out(cr, caller),
        "window": {"id": window.id, "name": window.name} if window else None,
        "events": [{"id": e.id, "at": _iso(e.at), "event": e.event, "by": e.by, "detail": e.detail,
                    "hash": e.hash[:12]} for e in events],
        "chain": {"ok": broken is None, "entries": len(events), "broken_at": broken},
        "decisions": [{"step": d.step, "user_name": d.user_name, "decision": d.decision, "note": d.note,
                       "proposed_start": _iso(d.proposed_start), "via": d.via, "at": _iso(d.at), "revision": d.revision}
                      for d in decisions],
        "updates": [{"id": u.id, "status": u.status, "status_name": core.UPDATE_NAMES.get(u.status, u.status),
                     "message": u.message, "by": u.by, "roles": u.roles, "recipients": u.recipients, "at": _iso(u.at)}
                    for u in updates],
        "mails": [{"kind": m.kind, "subject": m.subject, "sent": m.sent, "failed": m.failed, "detail": m.detail,
                   "at": _iso(m.at)} for m in mails],
        "waiting_on": [{"user_id": u, "step": s, "expires_at": _iso(x)} for u, s, x in pending],
        "rollout": {"id": rollout.id, "name": rollout.name, "status": rollout.status} if rollout else None,
    }


_FORMULA = re.compile(r"^\s*[=+\-@]|^[\t\r]")


def _cell(v: str | None) -> str:
    """A spreadsheet runs a cell starting with = + - @ (also after leading
    whitespace, tab or CR) as a formula: prefix those with an apostrophe."""
    v = v or ""
    return "'" + v if _FORMULA.match(v) else v


@router.get("/{cid}/audit.csv")
async def audit_csv(cid: int, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    cr = await _load(session, cid, caller)
    events = (await session.execute(select(ChangeEvent).where(ChangeEvent.change_id == cid)
                                    .order_by(ChangeEvent.id))).scalars().all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["cr", "time_utc", f"time_{apptime.abbr().lower()}", "event", "by", "detail", "prev_hash", "hash"])
    for e in events:
        w.writerow([f"CR-{cr.id}", _iso(e.at), apptime.fmt(e.at, "%Y-%m-%d %H:%M:%S"),
                    _cell(e.event), _cell(e.by), _cell(e.detail), e.prev_hash, e.hash])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="CR-{cr.id}-audit.csv"'})


# ── mailed links (public: the token is the credential) ───────────────────────

_PAGE_CSS = ("body{font-family:Inter,Segoe UI,system-ui,sans-serif;max-width:640px;margin:56px auto;padding:0 24px;"
             "color:#111827;background:#F3F5F8}main{background:#fff;border:1px solid #DDE3EB;border-radius:12px;padding:26px}"
             "h1{font-size:21px;margin:0 0 6px}p{color:#334155;line-height:1.55}table{border-collapse:collapse;width:100%;"
             "font-size:14px;margin:16px 0}td{padding:7px 10px;border-bottom:1px solid #EEF1F5;vertical-align:top;"
             "white-space:pre-line}td:first-child{color:#536074;font-weight:600;width:130px;background:#F8FAFC}"
             "label{display:block;font-weight:600;font-size:14px;margin:14px 0 6px}textarea,input{width:100%;"
             "box-sizing:border-box;border:1px solid #C5CFDC;border-radius:7px;padding:9px 11px;font:14px inherit}"
             "textarea{min-height:90px}button{margin-top:18px;min-height:42px;padding:0 22px;border:0;border-radius:7px;"
             "font:600 15px inherit;color:#fff;cursor:pointer}.muted{color:#536074;font-size:13px}")


def _page(title: str, message: str, body: str = "") -> HTMLResponse:
    return HTMLResponse(
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'>"
        f"<meta name='robots' content='noindex'><title>{_E(title)}</title><style>{_PAGE_CSS}</style></head>"
        f"<body><main><h1>{_E(title)}</h1><p>{_E(message)}</p>{body}</main></body></html>",
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"})


async def _validate(session, token: str, *, lock: bool = False
                    ) -> tuple[ChangeToken | None, ChangeRequest | None, dict | None, HTMLResponse | None]:
    tok = (await session.execute(select(ChangeToken).where(
        ChangeToken.token_hash == hashlib.sha256(token.encode()).hexdigest()))).scalar_one_or_none()
    if tok is None:
        return None, None, None, _page("Link not found", "This link is not valid.")
    cr = await session.get(ChangeRequest, tok.change_id, with_for_update=lock)
    if cr is None:
        return None, None, None, _page("Not found", "This change request no longer exists.")
    if tok.used_at is not None:
        return None, None, None, _page("Link already used",
                                       f"CR #{cr.id} has moved on: it is now {core.STATUS_NAMES.get(cr.status, cr.status).lower()}. "
                                       "Nothing was changed.")
    if core.aware(tok.expires_at) < core.now():
        return None, None, None, _page("Link expired", f"Ask the raiser of CR #{cr.id} to send the approval mail again.")
    if tok.revision != cr.revision:
        return None, None, None, _page("The CR has changed", f"CR #{cr.id} was edited after this mail. Use the newer mail.")
    expected = ("review",) if tok.step == core.CONSULT_STEP else ("approval", "in_progress")
    if cr.status not in expected or (tok.step != core.CONSULT_STEP and cr.current_step != tok.step):
        return None, None, None, _page("Nothing to decide",
                                       f"CR #{cr.id} is {core.STATUS_NAMES.get(cr.status, cr.status).lower()}. Nothing was changed.")
    if not core.may_decide(cr, tok.step, tok.user_id):
        return None, None, None, _page("Not allowed", "You are no longer an approver for this change request.")
    found = await clients.resolve_people([tok.user_id], [])
    if not found:
        return None, None, None, _page("Not allowed", "Your account is not active.")
    u = found[0]
    return tok, cr, {"id": u["id"], "name": u.get("display_name") or u.get("username") or ""}, None


_VERBS = {"approve": ("Approve", "#1C7A4C"), "reject": ("Reject", "#B02F34"), "propose": ("Propose this time", "#2459C9"),
          "no_objection": ("No objection", "#1C7A4C"), "objection": ("Object", "#B02F34")}


@public.get("/email-action", response_class=HTMLResponse)
async def email_action(token: str, session: AsyncSession = Depends(get_session)):
    """Shows the CR and a form. Does nothing by itself: mail scanners open every
    link in a message, so only the POST from the button acts."""
    tok, cr, user, err = await _validate(session, token)
    if err is not None:
        return err
    verb, color = _VERBS[tok.action]
    rows = "".join(f"<tr><td>{_E(k)}</td><td>{_E((v or '').strip() or '-')}</td></tr>" for k, v in core.fields(cr))
    extra = ""
    if tok.action == "propose":
        d = apptime.local(core.aware(cr.planned_start) + timedelta(days=7)) if cr.planned_start else None
        extra = (f"<label for='start'>New start ({_E(apptime.abbr())})</label>"
                 f"<input id='start' name='start' type='datetime-local' required value='{d:%Y-%m-%dT%H:%M}'>" if d else
                 f"<label for='start'>New start ({_E(apptime.abbr())})</label><input id='start' name='start' type='datetime-local' required>")
    need_note = tok.action in ("reject", "objection")
    extra += (f"<label for='note'>{'Reason' if need_note else 'Note (optional)'}</label>"
              f"<textarea id='note' name='note' maxlength='2000'{' required' if need_note else ''}></textarea>")
    form = (f"<form method='post' action='email-action?token={_E(token, quote=True)}'>{extra}"
            f"<button type='submit' style='background:{color}'>{_E(verb)}</button></form>"
            f"<p class='muted'>Signed in as {_E(user['name'])} through this link. It works once.</p>")
    title = f"CR #{cr.id} || {cr.title}"
    return _page(title, f"{verb}: {core.STATUS_NAMES.get(cr.status, cr.status)}. Check the details, then confirm.",
                 f"<table>{rows}</table>{form}")


@public.post("/email-action", response_class=HTMLResponse)
async def email_action_confirm(token: str, request: Request, session: AsyncSession = Depends(get_session)):
    tok, cr, user, err = await _validate(session, token, lock=True)
    if err is not None:
        await session.rollback()
        return err
    form = await request.form()
    note = str(form.get("note") or "").strip()[:2000]
    proposed = None
    if tok.action in ("reject", "objection") and not note:
        await session.rollback()
        return _page("Reason needed", "Go back and give a reason.")
    if tok.action == "propose":
        try:
            proposed = datetime.fromisoformat(str(form.get("start") or "")).replace(tzinfo=apptime.zone())
        except ValueError:
            await session.rollback()
            return _page("Time needed", "Go back and pick the new start time.")
        if proposed <= core.now():
            await session.rollback()
            return _page("Time in the past", "Go back and pick a time in the future.")
    tok.used_at = core.now()
    message = await core.decide(session, cr, tok, user, note=note, proposed_start=proposed)
    await session.commit()
    await core.audit_row(user["id"], user["name"], f"changes.{tok.action}", cr.id, {"via": "mail", "step": tok.step})
    return _page(f"CR #{cr.id}: done", message)
