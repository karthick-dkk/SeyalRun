"""Internal endpoints — called by zabbix-integration-service, inventory-service and
posture-service via service token."""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from libs.adminapproval import waiver
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app._approval import (
    PRODUCTION,
    TEMPLATE,
    WAIVER_PARAM,
    deciders,
    people_waiver,
    users_are_admins,
    without_internal,
)
from app._attribution import ACCOUNTABLE_PARAM, accountable_ids
from app._run_authz import RunRefused, authorize_people, chain_legs, step_templates, trigger_people
from app._concurrency import LIVE_STATUSES
from app._params import (
    ParamNotAllowedError,
    caller_reserved_vars,
    filter_caller_params,
    reserved_refusal,
    template_code_params,
)
from app import audit
from app._host_ops import (
    APPROVED_BY_PARAM,
    BENCHMARK_ACTION,
    HOOK_TEMPLATE_PARAM,
    HOST_OP_PARAM,
    NO_RERUN_ACTIONS,
    OP_TOKEN_PARAM,
    READ_ONLY_OPS,
    HostOpError,
    argv_for,
    check_token,
)
from app._posture import (
    POSTURE_ACTION,
    earlier_approver,
    ensure_host_op_template,
    ensure_posture_template,
    host_op_runs,
    mutating_host_ops,
    tunable_params,
)
from app._production_gate import any_production_hosts
from app.database import get_session
from app.deps import internal_caller, require_service_token
from app.models import ZAJobRun, ZAJobTemplate
from app.runner import LIVE_RUNS

router = APIRouter(dependencies=[Depends(require_service_token)])

# Who may call which endpoint, proven by the caller's own Ed25519 key
# (deps.internal_caller). The HS256 token above is held by every service, and
# these endpoints start jobs that run with stored credentials.
_INV, _ZBX, _POS, _IDN = "inventory-service", "zabbix-integration-service", "posture-service", "identity-service"
_RUN_STARTERS = [Depends(internal_caller(_INV, _ZBX))]      # rotation, Zabbix triggers and webhooks
_RUN_READERS = [Depends(internal_caller(_POS, _ZBX))]
_NOTIFIERS = [Depends(internal_caller(_IDN, _INV, _POS))]
_POSTURE = [Depends(internal_caller(_POS))]


class InternalRunCreate(BaseModel):
    job_template_id: str
    triggered_by: str
    params: dict = {}
    target_host_ids: list[str] = []
    # People who configured the trigger (e.g. a Zabbix binding's author/editor):
    # they may not approve the run it produces (F-2). Service-asserted only.
    accountable_user_ids: list[str] = []


@router.post("/internal/job-runs", status_code=status.HTTP_202_ACCEPTED, dependencies=_RUN_STARTERS)
async def create_run_internal(
    payload: InternalRunCreate,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    tmpl = await session.get(ZAJobTemplate, payload.job_template_id)
    if tmpl is None:
        raise HTTPException(status_code=404, detail="job template not found")
    # Disabling a template stops it for every trigger, not only for the Run button.
    if not tmpl.enabled:
        raise HTTPException(status_code=400, detail="template is disabled")
    if tmpl.action_type in NO_RERUN_ACTIONS:
        raise HTTPException(status_code=400, detail="this template is run by Posture → Patching only")

    run_id = str(uuid.uuid4())
    target_host_ids = payload.target_host_ids or list(tmpl.target_host_ids or [])
    # Webhook payloads are attacker-influenceable; allowlist caller params and take
    # script_content/playbook_path from the template ONLY (closes the injection path).
    try:
        caller_params = filter_caller_params(tmpl, payload.params)
    except ParamNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    params = {**without_internal(tmpl.default_params), **caller_params, **template_code_params(tmpl)}
    # No superadmin stands behind a trigger's payload: it sets no ansible_* variable.
    chosen = caller_reserved_vars(params, tmpl.default_params)
    if chosen:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reserved_refusal(chosen))
    # The run reaches hosts with the template's credential on somebody's word
    # (_run_authz): the person triggered_by names (a manual trigger, a rotation an admin
    # asked for) must hold a grant on every host and credential it uses, exactly as if
    # they had pressed Run; a machine trigger (Zabbix event, webhook) is held to the
    # people on record for its binding. Asked before a run row exists. A machine trigger
    # with nobody on record is let through: only a superadmin creates or edits a trigger
    # binding (zabbix-integration-service), the rotation sweep ("system:") runs the
    # rotation policy an admin set on the credential's own hosts, and this endpoint
    # accepts only those two services' signed calls.
    answerable = trigger_people(payload.triggered_by, payload.accountable_user_ids)
    if answerable:
        legs = chain_legs(await step_templates(session, tmpl.chain_steps)) if tmpl.action_type == "chain" else []
        try:
            await authorize_people(answerable, target_host_ids, "default", None, None,
                                   pinned_credential_id=tmpl.credential_id, params=params, legs=legs,
                                   action_type=tmpl.action_type)
        except RunRefused as exc:
            raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    params[ACCOUNTABLE_PARAM] = accountable_ids(*payload.accountable_user_ids)
    # The hosts the gate below is decided on are the hosts the run is for: recorded with
    # the run, so an approval starts it on exactly these (approve_run never falls back to
    # the template's own list, which may differ from what the caller asked for).
    params["_target_host_ids"] = target_host_ids
    params["_credential_id"] = tmpl.credential_id
    params["_run_id"] = run_id

    # PCI DSS Phase D — production is gated regardless of trigger mechanism; a
    # Zabbix-triggered run targeting a production host is not exempt just
    # because a human didn't click "Run". See app/_production_gate.py.
    production = await any_production_hosts(target_host_ids)
    # The template's own requires_approval holds for a trigger exactly as it does for
    # a person pressing Run: a webhook is not a way around it.
    force_approval = bool(tmpl.requires_approval or production)
    # A trigger admins configured (and, for a manual
    # trigger, an admin fired) needs no second admin. Anyone else's still does.
    waived = await people_waiver(deciders(payload.triggered_by, payload.accountable_user_ids),
                                 [*([TEMPLATE] if tmpl.requires_approval else []),
                                  *([PRODUCTION] if production else [])])
    if waived:
        params[WAIVER_PARAM] = waived
        force_approval = False
    run = ZAJobRun(
        id=run_id,
        job_template_id=payload.job_template_id,
        triggered_by=payload.triggered_by,
        status="pending_approval" if force_approval else "pending",
        params=params,
        output_lines=[],
    )
    session.add(run)
    await session.commit()

    if force_approval:
        return {"run_id": run_id, "status": "pending_approval"}

    executors = getattr(request.app.state, "executors", {})
    executor = executors.get(tmpl.action_type)
    if executor:
        from libs.pluginbase import RunRequest
        from app import runner as _runner

        req = RunRequest(
            action_type=tmpl.action_type,
            target_host_ids=target_host_ids,
            credential_id=tmpl.credential_id,
            params=params,
            triggered_by=payload.triggered_by,
        )
        asyncio.create_task(_runner.execute(run_id, executor, req))

    return {"run_id": run_id}


class InternalNotificationCreate(BaseModel):
    user_id: str | None = None
    severity: Literal["info", "medium", "critical"] = "info"
    title: str = Field(max_length=300)
    message: str = Field(default="", max_length=2000)
    source_type: str = Field(default="external", max_length=30)
    source_id: str | None = Field(default=None, max_length=36)


@router.post("/internal/notifications", status_code=status.HTTP_201_CREATED, dependencies=_NOTIFIERS)
async def create_notification_internal(payload: InternalNotificationCreate):
    """PCI DSS Phase B: lets other services raise a real in-app + emailed alert
    without touching mail credentials or notification plumbing themselves — e.g.
    inventory-service's rotation-due sweep, identity-service's security-event
    alerts (privileged role grants, audit-chain write failures, login spikes).

    Unlike its sibling internal endpoints, this one's content (title/message)
    renders directly in the caller's notification UI — validated to the same
    field shapes ZANotification's model enforces (Literal severity, bounded
    lengths) rather than accepting arbitrary strings, even though the caller
    is already a trusted service-token holder."""
    from app.runner import create_notification

    notif = await create_notification(
        user_id=payload.user_id, severity=payload.severity, title=payload.title,
        message=payload.message, source_type=payload.source_type, source_id=payload.source_id,
    )
    return {"id": notif.id}


class PostureFactsRunCreate(BaseModel):
    host_ids: list[str] = Field(min_length=1, max_length=1000)
    # The person who asked posture-service for the collection — the run is
    # attributed to them (job.start/job.finish audit rows) and, on a production
    # host, they may not approve it themselves (F-2).
    requested_by: str = Field(min_length=1, max_length=36)
    approval: "HostOpApproval | None" = None


class HostOpApproval(BaseModel):
    """A rollout a second person approved, as posture-service recorded it. Accepted
    in place of the per-run production gate, so 300 hosts need one approval and not
    300 — but only for an approver who is not accountable for the change (F-2)."""

    reference: str = Field(min_length=1, max_length=80)
    approved_by: str = Field(min_length=1, max_length=36)
    accountable_user_ids: list[str] = Field(default_factory=list, max_length=200)


PostureFactsRunCreate.model_rebuild()


async def _production_gated(host_id: str, requested_by: str, approval: HostOpApproval | None,
                            *, action: str, run_id: str, skipped: list[str] | None = None) -> bool:
    """True when this run must wait for a per-run approval.

    ``skipped`` is a list only when the requester is an admin (see _admin_waivable): a production host then needs no approval, and
    the reason is appended so the caller can record what was skipped. A rollout
    approval, when there is one, is still checked and recorded as before."""
    if not await any_production_hosts([host_id]):
        return False
    if approval is None and skipped is not None:
        skipped.append(PRODUCTION)
        return False
    if approval is None:
        return True
    if approval.approved_by in {requested_by, *approval.accountable_user_ids}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="the approver is accountable for this change and cannot approve it")
    try:
        await audit.log_action(
            user_id=approval.approved_by, action="job.approve", resource_type="job_run", resource_id=run_id,
            details={"via": "patch_rollout", "reference": approval.reference, "requested_by": requested_by,
                     "host_id": host_id, "action_type": action},
            result="success", critical=True)
    except audit.AuditWriteError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="approval could not be recorded in the audit log; the run was not started") from exc
    return False


async def _admin_waivable(requested_by: str) -> bool:
    """posture-service asks only for admins (its writes are admin-only), but the
    switch is applied to what identity-service says about the person now."""
    return await users_are_admins([requested_by])


def _waive(params: dict, skipped: list[str] | None) -> None:
    if skipped:
        params[WAIVER_PARAM] = waiver(skipped)


@router.post("/internal/posture/facts-runs", status_code=status.HTTP_202_ACCEPTED, dependencies=_POSTURE)
async def create_posture_facts_runs(
    payload: PostureFactsRunCreate,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    """One read-only facts run per host for posture-service.

    The caller names hosts, never a script: the posture_facts executor runs a
    file fixed in this image. A host that already has a live facts run gets that
    run back instead of a second one (a double-clicked "collect all" must not
    queue duplicate SSH sessions). Production hosts go through the approval gate
    exactly like any other job — read-only is not an exemption from PCI change
    control, and widening it here would be a silent one."""
    executor = getattr(request.app.state, "executors", {}).get(POSTURE_ACTION)
    if executor is None:
        raise HTTPException(status_code=503, detail="posture_facts executor is not loaded")
    tmpl = await ensure_posture_template(session)
    waivable = await _admin_waivable(payload.requested_by)

    live: dict[str, ZAJobRun] = {}
    res = await session.execute(
        select(ZAJobRun).where(ZAJobRun.job_template_id == tmpl.id, ZAJobRun.status.in_(LIVE_STATUSES))
    )
    for run in res.scalars().all():
        for hid in (run.params or {}).get("_target_host_ids") or []:
            if run.status == "pending_approval":
                if payload.approval is not None and hid in payload.host_ids:
                    _supersede(run, f"superseded by {payload.approval.reference}")
                    continue
                if waivable and hid in payload.host_ids:
                    # Read-only and no longer waiting for anyone: collect afresh.
                    _supersede(run, "superseded: approval not required (requested by an admin)")
                    continue
            elif run.id not in LIVE_RUNS:
                continue        # its task is gone; reusing it would wait for nothing
            live[hid] = run

    from libs.pluginbase import RunRequest
    from app import runner as _runner

    triggered_by = f"user:{payload.requested_by}"
    out, dispatch = [], []
    for host_id in dict.fromkeys(payload.host_ids):  # de-dupe, keep order
        if host_id in live:
            out.append({"host_id": host_id, "run_id": live[host_id].id, "status": live[host_id].status,
                        "reused": True})
            continue
        run_id = str(uuid.uuid4())
        params = {
            **tunable_params(tmpl),
            "_target_host_ids": [host_id],
            "_credential_id": None,
            "_host_credentials": {},
            "_max_parallel": 1,
            "_run_id": run_id,
            ACCOUNTABLE_PARAM: accountable_ids(payload.requested_by),
        }
        skipped: list[str] | None = [] if waivable else None
        gated = await _production_gated(host_id, payload.requested_by, payload.approval,
                                        action=POSTURE_ACTION, run_id=run_id, skipped=skipped)
        _waive(params, skipped)
        session.add(ZAJobRun(
            id=run_id, job_template_id=tmpl.id, triggered_by=triggered_by,
            status="pending_approval" if gated else "pending", params=params, output_lines=[],
        ))
        out.append({"host_id": host_id, "run_id": run_id,
                    "status": "pending_approval" if gated else "pending", "reused": False})
        if not gated:
            dispatch.append((run_id, RunRequest(
                action_type=POSTURE_ACTION, target_host_ids=[host_id], credential_id=None,
                params=params, triggered_by=triggered_by,
            )))
    await session.commit()

    for run_id, req in dispatch:
        LIVE_RUNS.add(run_id)
        asyncio.create_task(_runner.execute(
            run_id, executor, req, timeout_seconds=tmpl.timeout_seconds, template_name=tmpl.name,
        ))
    return {"runs": out}


@router.get("/internal/job-runs/{run_id}", dependencies=_RUN_READERS)
async def get_run_internal(run_id: str, session: AsyncSession = Depends(get_session)):
    run = await session.get(ZAJobRun, run_id)
    if run is None:
        raise HTTPException(status_code=404)
    return {
        "id": run.id, "status": run.status, "exit_code": run.exit_code,
        "triggered_by": run.triggered_by,
        "output_lines": run.output_lines or [],
        "live": run.id in LIVE_RUNS,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "ended_at": run.ended_at.isoformat() if run.ended_at else None,
    }


class HostOpRunCreate(BaseModel):
    action: Literal["package_ops", "host_reboot", "server_policy", "benchmark_scan"]
    op: str = Field(min_length=1, max_length=20)
    args: dict = Field(default_factory=dict)
    host_id: str = Field(min_length=1, max_length=36)
    # Names the operation ON THE HOST: the same token re-attaches, never repeats.
    token: str = Field(min_length=8, max_length=80)
    requested_by: str = Field(min_length=1, max_length=36)
    approval: HostOpApproval | None = None
    # Editors of the mirrors this operation installs from: they may not approve it (F-2).
    accountable_user_ids: list[str] = Field(default_factory=list, max_length=200)


def _supersede(run: ZAJobRun, why: str) -> None:
    run.status, run.ended_at = "cancelled", datetime.now(timezone.utc)
    run.output_lines = [*(run.output_lines or []), f"[cancelled] {why}"]


@router.post("/internal/posture/host-runs", status_code=status.HTTP_202_ACCEPTED, dependencies=_POSTURE)
async def create_host_op_run(payload: HostOpRunCreate, request: Request, session: AsyncSession = Depends(get_session)):
    """One validated package or reboot operation on one host for posture-service."""
    executor = getattr(request.app.state, "executors", {}).get(payload.action)
    if executor is None:
        raise HTTPException(status_code=503, detail=f"{payload.action} executor is not loaded")
    try:
        check_token(payload.token)
        argv_for(payload.action, payload.op, payload.args)
    except (HostOpError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    tmpl = await ensure_host_op_template(session, payload.action)
    if not tmpl.enabled:
        raise HTTPException(status_code=409, detail=f"template {tmpl.name!r} is disabled")

    for run in await host_op_runs(session, payload.host_id):
        op = ((run.params or {}).get(HOST_OP_PARAM) or {}).get("op")
        if (run.params or {}).get(OP_TOKEN_PARAM) == payload.token:
            if run.id in LIVE_RUNS or run.status == "pending_approval":
                return {"run_id": run.id, "status": run.status, "reused": True}
            # Left behind by a restart: the new run re-attaches to it on the host.
            _supersede(run, "interrupted; continued in a new run")
        elif (payload.approval is not None and run.status == "pending_approval"
              and payload.op not in READ_ONLY_OPS and op not in READ_ONLY_OPS):
            # An unapproved request must not block, or later run inside, an approved rollout.
            _supersede(run, f"superseded by {payload.approval.reference}; request it again afterwards")
    if payload.op not in READ_ONLY_OPS and await mutating_host_ops(session, payload.host_id, token=payload.token):
        await session.commit()
        raise HTTPException(status_code=409, detail="another package, reboot or policy operation is active on this host")

    run_id = str(uuid.uuid4())
    accountable = accountable_ids(payload.requested_by, *payload.accountable_user_ids,
                                  *(payload.approval.accountable_user_ids if payload.approval else []))
    host_op = {"op": payload.op, "args": payload.args}
    approver = await earlier_approver(session, tmpl.id, payload.host_id, payload.token, host_op)
    # Decided here, not by posture-service, so it covers every action this endpoint runs.
    skipped: list[str] | None = [] if approver is None and await _admin_waivable(payload.requested_by) else None
    gated = approver is None and await _production_gated(
        payload.host_id, payload.requested_by, payload.approval, action=f"{payload.action}:{payload.op}", run_id=run_id,
        skipped=skipped)
    params = {
        **tunable_params(tmpl), "_target_host_ids": [payload.host_id], "_credential_id": None,
        "_host_credentials": {}, "_run_id": run_id, OP_TOKEN_PARAM: payload.token,
        HOST_OP_PARAM: host_op, ACCOUNTABLE_PARAM: accountable,
    }
    if approver:
        params[APPROVED_BY_PARAM] = approver
    _waive(params, skipped)
    triggered_by = f"user:{payload.requested_by}"
    session.add(ZAJobRun(id=run_id, job_template_id=tmpl.id, triggered_by=triggered_by,
                         status="pending_approval" if gated else "pending", params=params, output_lines=[]))
    await session.commit()
    if gated:
        return {"run_id": run_id, "status": "pending_approval", "reused": False}

    from libs.pluginbase import RunRequest

    req = RunRequest(action_type=payload.action, target_host_ids=[payload.host_id], credential_id=None,
                     params=params, triggered_by=triggered_by)
    _dispatch_host_op(run_id, executor, req, tmpl)
    return {"run_id": run_id, "status": "pending", "reused": False}


@router.post("/internal/posture/host-runs/{run_id}/collected", dependencies=_POSTURE)
async def host_op_run_collected(run_id: str, session: AsyncSession = Depends(get_session)):
    """posture-service has stored the result of a benchmark scan: the copy in the job output (about 2 MB) goes,
    the lines that say what ran stay."""
    run = await session.get(ZAJobRun, run_id)
    tmpl = await session.get(ZAJobTemplate, run.job_template_id) if run is not None else None
    if tmpl is None or tmpl.action_type != BENCHMARK_ACTION:
        raise HTTPException(status_code=404, detail="no such benchmark scan run")
    if run.status in LIVE_STATUSES:
        raise HTTPException(status_code=409, detail="the run has not finished")
    lines = run.output_lines or []
    first = next((i for i, x in enumerate(lines) if "SEYALRUN-SCAN-BEGIN" in str(x)), None)
    if first is not None:
        run.output_lines = [*lines[:first], "[result stored in Compliance]"]
        await session.commit()
    return {"removed": first is not None}


def _dispatch_host_op(run_id: str, executor, req, tmpl: ZAJobTemplate, timeout_seconds: int | None = None) -> None:
    """``timeout_seconds`` can only tighten the template's limit."""
    from app import runner as _runner

    limit = tmpl.timeout_seconds
    if timeout_seconds:
        limit = min(limit, timeout_seconds) if limit else timeout_seconds
    LIVE_RUNS.add(run_id)       # before the first poll can see it
    task = asyncio.create_task(_runner.execute(run_id, executor, req, timeout_seconds=limit,
                                               template_name=tmpl.name))
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)


_TASKS: set[asyncio.Task] = set()     # asyncio keeps only weak references to tasks


class HookRunCreate(BaseModel):
    job_template_id: str = Field(min_length=1, max_length=36)
    # The template as it was when the rollout was approved. A hook edited since then
    # is not the hook that was approved.
    expect_updated_at: str = Field(min_length=1, max_length=40)
    host_id: str = Field(min_length=1, max_length=36)
    requested_by: str = Field(min_length=1, max_length=36)
    # None only for a rollout that needed no approval; a production host is then gated per run.
    approval: HostOpApproval | None = None
    accountable_user_ids: list[str] = Field(default_factory=list, max_length=200)
    # A health-check playbook's context (an Ansible playbook reads them as extra vars).
    # Only these names: anything else could override what the template runs.
    extra_vars: dict | None = None
    # Tightens the template's own time limit, never extends it.
    timeout_minutes: int | None = Field(default=None, ge=1, le=120)


_HOOK_ACTIONS = frozenset({"bash_script", "ansible_playbook"})
HOOK_EXTRA_VARS = frozenset({"seyalrun_phase", "seyalrun_rollout_id", "seyalrun_changes"})
MAX_EXTRA_VARS_BYTES = 256 * 1024


# Ansible templates extra vars: a "{{ ... }}" in one would run on the controller. Every
# value is a fixed word, an id, or a package name/arch/version from a strict alphabet.
_XV_ID = re.compile(r"[A-Za-z0-9-]{1,36}\Z")
_XV_NAME = re.compile(r"[A-Za-z0-9._+-]{1,200}\Z")
_XV_ARCH = re.compile(r"[A-Za-z0-9_]{0,20}\Z")
_XV_VER = re.compile(r"[A-Za-z0-9._+:~^-]{1,200}\Z")


def _plain_change(c) -> bool:
    if not isinstance(c, dict) or set(c) != {"name", "arch", "old", "new"}:
        return False
    if not (isinstance(c["name"], str) and _XV_NAME.match(c["name"]) and isinstance(c["arch"], str) and _XV_ARCH.match(c["arch"])):
        return False
    return all(v is None or (isinstance(v, str) and _XV_VER.match(v)) for v in (c["old"], c["new"]))


def hook_extra_vars(raw: dict | None) -> dict:
    """The validated extra vars of a hook run: known names, plain JSON, bounded size."""
    if not raw:
        return {}
    unknown = set(raw) - HOOK_EXTRA_VARS
    if unknown:
        raise HTTPException(status_code=400, detail="unknown extra var(s): " + ", ".join(sorted(str(k)[:40] for k in unknown)[:5]))
    phase = raw.get("seyalrun_phase")
    if phase is not None and phase not in ("pre", "post"):
        raise HTTPException(status_code=400, detail="seyalrun_phase must be pre or post")
    rid = raw.get("seyalrun_rollout_id")
    if rid is not None and not (isinstance(rid, str) and _XV_ID.match(rid)):
        raise HTTPException(status_code=400, detail="seyalrun_rollout_id is invalid")
    changes = raw.get("seyalrun_changes")
    if changes is not None and not (isinstance(changes, list) and all(_plain_change(c) for c in changes)):
        raise HTTPException(status_code=400, detail="seyalrun_changes must be a list of {name, arch, old, new} "
                                                    "with plain package names and versions")
    if len(json.dumps(raw, default=str)) > MAX_EXTRA_VARS_BYTES:
        raise HTTPException(status_code=400, detail="extra vars are too large")
    return dict(raw)


@router.get("/internal/posture/hook-templates/{template_id}", dependencies=_POSTURE)
async def get_hook_template(template_id: str, session: AsyncSession = Depends(get_session)):
    tmpl = await session.get(ZAJobTemplate, template_id)
    if tmpl is None or tmpl.action_type not in _HOOK_ACTIONS:
        raise HTTPException(status_code=404, detail="no such bash or ansible template")
    return {"id": tmpl.id, "name": tmpl.name, "action_type": tmpl.action_type, "enabled": tmpl.enabled,
            "requires_approval": tmpl.requires_approval, "editor_ids": accountable_ids(tmpl.created_by, *(tmpl.editor_ids or [])),
            "updated_at": tmpl.updated_at.isoformat() if tmpl.updated_at else ""}


@router.post("/internal/posture/hook-runs", status_code=status.HTTP_202_ACCEPTED, dependencies=_POSTURE)
async def create_hook_run(payload: HookRunCreate, request: Request, session: AsyncSession = Depends(get_session)):
    """A rollout's drain/undrain hook: an existing template, on one host, as approved."""
    tmpl = await session.get(ZAJobTemplate, payload.job_template_id)
    if tmpl is None or tmpl.action_type not in _HOOK_ACTIONS:
        raise HTTPException(status_code=404, detail="no such bash or ansible template")
    if not tmpl.enabled:
        raise HTTPException(status_code=409, detail=f"hook template {tmpl.name!r} is disabled")
    if (tmpl.updated_at.isoformat() if tmpl.updated_at else "") != payload.expect_updated_at:
        raise HTTPException(status_code=409, detail=f"hook template {tmpl.name!r} changed after the rollout was approved")
    executor = getattr(request.app.state, "executors", {}).get(tmpl.action_type)
    if executor is None:
        raise HTTPException(status_code=503, detail=f"{tmpl.action_type} executor is not loaded")
    extra = hook_extra_vars(payload.extra_vars)
    run_id = str(uuid.uuid4())
    skipped: list[str] | None = [] if await _admin_waivable(payload.requested_by) else None
    gated = await _production_gated(payload.host_id, payload.requested_by, payload.approval,
                                    action=f"hook:{tmpl.action_type}", run_id=run_id, skipped=skipped)
    if tmpl.requires_approval and payload.approval is None:
        # posture-service plans such a hook only for an admin; if identity-service
        # no longer says the requester is an admin, the hook waits.
        if skipped is None:
            gated = True
        else:
            skipped.append(TEMPLATE)
    params = {**without_internal(tmpl.default_params), **extra, **template_code_params(tmpl), "run_local": False,
              "_target_host_ids": [payload.host_id], "_credential_id": tmpl.credential_id, "_host_credentials": {},
              "_max_parallel": 1, "_run_id": run_id, HOOK_TEMPLATE_PARAM: payload.expect_updated_at,
              ACCOUNTABLE_PARAM: accountable_ids(
                  payload.requested_by, *payload.accountable_user_ids, tmpl.created_by, *(tmpl.editor_ids or []),
                  *(payload.approval.accountable_user_ids if payload.approval else []))}
    _waive(params, skipped)
    triggered_by = f"user:{payload.requested_by}"
    session.add(ZAJobRun(id=run_id, job_template_id=tmpl.id, triggered_by=triggered_by,
                         status="pending_approval" if gated else "pending", params=params, output_lines=[]))
    await session.commit()
    if not gated:
        from libs.pluginbase import RunRequest

        limit = payload.timeout_minutes * 60 if payload.timeout_minutes else None
        _dispatch_host_op(run_id, executor, RunRequest(
            action_type=tmpl.action_type, target_host_ids=[payload.host_id], credential_id=tmpl.credential_id,
            params=params, triggered_by=triggered_by), tmpl, timeout_seconds=limit)
    return {"run_id": run_id, "status": "pending_approval" if gated else "pending"}
