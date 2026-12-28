from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import audit
from app._approval import PRODUCTION, TEMPLATE, WAIVER_PARAM, caller_waiver
from app._run_authz import RunRefused, authorize_run, chain_legs, run_targets, step_templates, visible_runs
from app._attribution import ACCOUNTABLE_PARAM, accountable_ids, actor_user_id, is_requester
from app._host_ops import APPROVED_BY_PARAM, HOOK_TEMPLATE_PARAM, NO_RERUN_ACTIONS
from app._posture import HOST_OP_TEMPLATES, mutating_host_ops
from app._production_gate import any_production_hosts
from app._template_version import TEMPLATE_VERSION_PARAM, template_version
from app._params import caller_reserved_vars, reserved_refusal, template_code_params
from app.database import get_session, SessionLocal
from app.deps import require_service_token, require_user, get_user_id, get_user_name, get_user_role, get_user_real_role
from app.models import ZAJobRun, ZAJobTemplate
from app.config import get_settings
from app.runner import get_redis

_TERMINAL = {"success", "failed", "error", "cancelled", "rejected"}


def _can_approve(role: str, approver_role: str | None) -> bool:
    """'admin' (the default) means admin-or-above; 'superadmin' means superadmin only —
    the same two-tier admin/superadmin hierarchy every other admin-gated endpoint in
    this codebase already assumes (see housekeeping.py's _require_admin)."""
    required = approver_role or "admin"
    if required == "superadmin":
        return role == "superadmin"
    return role in ("admin", "superadmin")

router = APIRouter(dependencies=[Depends(require_service_token)])


@router.get("/job-runs", dependencies=[Depends(require_user)])
async def list_runs(
    job_template_id: str | None = None,
    status: str | None = None,
    parent_run_id: str | None = None,
    user_id: str = Depends(get_user_id),
    real_role: str = Depends(get_user_real_role),
    session: AsyncSession = Depends(get_session),
):
    q = select(ZAJobRun)
    if job_template_id:
        q = q.where(ZAJobRun.job_template_id == job_template_id)
    if status:
        q = q.where(ZAJobRun.status == status)
    if parent_run_id:
        q = q.where(ZAJobRun.parent_run_id == parent_run_id)
    q = q.order_by(ZAJobRun.started_at.desc()).limit(200)
    result = await session.execute(q)
    runs = result.scalars().all()
    # Batch-fetch the templates so each run can report its name / action / credential
    # without an N+1 query.
    tmpl_ids = {r.job_template_id for r in runs if r.job_template_id}
    tmpls: dict[str, ZAJobTemplate] = {}
    if tmpl_ids:
        tr = await session.execute(select(ZAJobTemplate).where(ZAJobTemplate.id.in_(tmpl_ids)))
        tmpls = {t.id: t for t in tr.scalars().all()}
    # A run record carries its output: a non-admin (real role) gets the runs they
    # started and those on hosts they hold a grant for, nothing else (_run_authz, M-2).
    seen = await _visible(real_role, user_id, [(r, tmpls.get(r.job_template_id)) for r in runs])
    return [_out(r, tmpls.get(r.job_template_id)) for r, ok in zip(runs, seen) if ok]


async def _visible(real_role: str | None, user_id: str, runs: list) -> list[bool]:
    """visible_runs for (run, its template or None) pairs; 503 when it cannot be checked."""
    try:
        return await visible_runs(real_role, user_id, [
            (r.triggered_by, run_targets(r.params, list(t.target_host_ids or []) if t else [])) for r, t in runs])
    except RunRefused as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc


@router.get("/job-runs/{run_id}", dependencies=[Depends(require_user)])
async def get_run(run_id: str, user_id: str = Depends(get_user_id), real_role: str = Depends(get_user_real_role),
                  session: AsyncSession = Depends(get_session)):
    run = await session.get(ZAJobRun, run_id)
    if run is None:
        raise HTTPException(status_code=404)
    tmpl = await session.get(ZAJobTemplate, run.job_template_id) if run.job_template_id else None
    # Somebody else's run on hosts the caller holds no grant for does not exist for them.
    if not (await _visible(real_role, user_id, [(run, tmpl)]))[0]:
        raise HTTPException(status_code=404)
    return _out(run, tmpl)


_FINISHED = ("success", "failed", "error", "timeout", "cancelled")
NO_TARGETS_DETAIL = "this run has no recorded target hosts; reject it and request it again"


@router.delete("/job-runs/{run_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_user)])
async def cancel_run(
    run_id: str,
    role: str = Depends(get_user_role),
    session: AsyncSession = Depends(get_session),
):
    run = await session.get(ZAJobRun, run_id)
    if run is None:
        raise HTTPException(status_code=404)
    if run.status in (*_FINISHED, "rejected"):      # a rejection stays on record as one
        raise HTTPException(status_code=400, detail="run already finished")
    run.status = "cancelled"
    run.ended_at = datetime.now(timezone.utc)
    await session.commit()
    redis = get_redis()
    await redis.publish(f"job:{run_id}:log", json.dumps({"type": "done", "status": "cancelled", "exit_code": None}))


@router.post("/job-runs/{run_id}/rerun", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(require_user)])
async def rerun(
    run_id: str,
    request: Request,
    user_id: str = Depends(get_user_id),
    session: AsyncSession = Depends(get_session),
):
    """Re-dispatch a finished run with the same template, params and targets."""
    orig = await session.get(ZAJobRun, run_id)
    if orig is None:
        raise HTTPException(status_code=404)
    tmpl = await session.get(ZAJobTemplate, orig.job_template_id)
    if tmpl is None:
        raise HTTPException(status_code=400, detail="job template no longer exists")
    if not tmpl.enabled:
        raise HTTPException(status_code=400, detail="template is disabled")
    if tmpl.action_type in NO_RERUN_ACTIONS:
        raise HTTPException(status_code=400, detail="patch and reboot runs cannot be re-run; start them from Patching")

    params = dict(orig.params or {})
    if params.get(HOOK_TEMPLATE_PARAM):
        raise HTTPException(status_code=400, detail="drain and undrain hooks belong to a rollout; use Retry or Release there")
    if orig.status not in _FINISHED:
        raise HTTPException(status_code=400, detail=f"a run that is {orig.status.replace('_', ' ')} cannot be re-run")
    params.pop(APPROVED_BY_PARAM, None)
    params.pop(WAIVER_PARAM, None)      # decided again below, for this run and this person
    # Whoever chose the replayed parameters may not approve them by having somebody else press Re-run.
    params[ACCOUNTABLE_PARAM] = accountable_ids(
        *(params.get(ACCOUNTABLE_PARAM) or []), actor_user_id(orig.triggered_by), user_id)
    if tmpl.action_type == "chain":     # like the script: from the template, not replayed
        params["_chain_steps"] = tmpl.chain_steps
    targets = params.get("_target_host_ids") or list(tmpl.target_host_ids or [])
    # Recorded with the new run (a run from before targets were recorded has none): what
    # is gated below is what an approval will start.
    params["_target_host_ids"] = targets
    real_role = (getattr(request, "headers", None) or {}).get("X-User-Real-Role")
    # Replayed ansible_* values that are not the template's own were somebody's choice for
    # the original run: replaying them is a superadmin's to do, as setting them is.
    chosen = caller_reserved_vars(params, tmpl.default_params)
    if chosen and real_role != "superadmin":
        raise HTTPException(status_code=400, detail=reserved_refusal(chosen))
    # A re-run replays targets and credentials somebody else may have chosen: the person
    # pressing Re-run needs their own grant on each (_run_authz), as for a first run. The
    # credential is the one the new run will use: the recorded one, else the template's.
    legs = chain_legs(await step_templates(session, tmpl.chain_steps)) if tmpl.action_type == "chain" else []
    try:
        await authorize_run(real_role, user_id, targets,
                            params.get("_credential_mode"), params.get("_credential_id"),
                            params.get("_host_credentials"),
                            pinned_credential_id=params.get("_credential_id", tmpl.credential_id),
                            params=params, legs=legs, action_type=tmpl.action_type)
    except RunRefused as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    # A re-run is a new run: an approval covered the run it was given for, and a run can
    # have ended (cancelled) without ever being approved.
    production = await any_production_hosts(targets)
    gated = tmpl.requires_approval or production
    # An admin re-running needs no second admin.
    waived = caller_waiver(request, [*([TEMPLATE] if tmpl.requires_approval else []),
                                     *([PRODUCTION] if production else [])])
    if waived:
        params[WAIVER_PARAM] = waived
        gated = False

    new_id = str(uuid.uuid4())
    # _run_id must point at THIS new run, not the original — it's how a chain
    # template's ChainExecutor links each step's child run back to its parent
    # (see chain.py). Everything else in params (chain_steps, credential
    # selection, etc.) replays unchanged.
    if params.get("_run_id"):
        params["_run_id"] = new_id
    new_run = ZAJobRun(
        id=new_id, job_template_id=tmpl.id, triggered_by=f"user:{user_id}",
        status="pending_approval" if gated else "pending", params=params, output_lines=[],
    )
    session.add(new_run)
    await session.commit()
    if gated:
        return {"run_id": new_id, "status": "pending_approval"}

    executors = getattr(request.app.state, "executors", {})
    executor = executors.get(tmpl.action_type)
    if executor is None:
        raise HTTPException(status_code=400, detail=f"no executor for action_type={tmpl.action_type}")

    from libs.pluginbase import RunRequest
    from app import runner as _runner

    req = RunRequest(
        action_type=tmpl.action_type,
        target_host_ids=targets,
        # Replay the original run's effective credential selection (_credential_id +
        # _host_credentials already live in params); fall back to the template credential.
        credential_id=params.get("_credential_id", tmpl.credential_id),
        # script_content/playbook_path come from the template only, never replayed
        # from stored params (defense-in-depth for the T11 injection path).
        params={**params, **template_code_params(tmpl)},
        triggered_by=f"user:{user_id}",
    )
    asyncio.create_task(_runner.execute(
        new_id, executor, req, timeout_seconds=tmpl.timeout_seconds, template_name=tmpl.name,
        retry_count=tmpl.retry_count, retry_delay_seconds=tmpl.retry_delay_seconds,
    ))
    return {"run_id": new_id, "status": "pending"}


@router.post("/job-runs/{run_id}/approve", status_code=status.HTTP_202_ACCEPTED)
async def approve_run(
    run_id: str,
    request: Request,
    role: str = Depends(get_user_real_role),
    user_id: str = Depends(get_user_id),
    username: str = Depends(get_user_name),
    session: AsyncSession = Depends(get_session),
):
    run = await session.get(ZAJobRun, run_id)
    if run is None:
        raise HTTPException(status_code=404)
    if run.status != "pending_approval":
        raise HTTPException(status_code=400, detail="run is not pending approval")
    tmpl = await session.get(ZAJobTemplate, run.job_template_id)
    if tmpl is None:
        raise HTTPException(status_code=400, detail="job template no longer exists")
    if not _can_approve(role, tmpl.approver_role):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient role to approve this run")
    # Separation of duties (F-2): the approval gate exists so a second person signs
    # off on a change, so the requester approving their own run defeats it. Mirrors
    # the grant-approval block in identity-service/app/api/authorizations.py.
    accountable = list((run.params or {}).get(ACCOUNTABLE_PARAM) or [])
    if is_requester(run.triggered_by, user_id, accountable):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="the requester, or whoever configured the schedule/trigger that started it, cannot approve this run")

    # The script is read from the template now. A hook edited while it waited is not the
    # one that was planned, and its new editor is not on the run's list of barred people.
    planned = (run.params or {}).get(HOOK_TEMPLATE_PARAM)
    if planned and planned != (tmpl.updated_at.isoformat() if tmpl.updated_at else ""):
        raise HTTPException(status_code=409, detail="the hook template changed after this run was requested; reject it")

    requested = (run.params or {}).get(TEMPLATE_VERSION_PARAM)
    if requested is None:       # waiting since before versions were recorded
        raise HTTPException(status_code=409, detail="this run was requested before an upgrade; reject it and request it again")
    if requested != await session.run_sync(lambda s: template_version(s.connection(), tmpl.id)):
        raise HTTPException(status_code=409, detail="the template changed after this run was requested; reject it and request it again")

    # The approval gate was decided on the hosts recorded with the run. One without a
    # record cannot be started on the template's current hosts instead: they need not be
    # the ones that were gated.
    if not isinstance((run.params or {}).get("_target_host_ids"), list):
        raise HTTPException(status_code=409, detail=NO_TARGETS_DETAIL)

    if tmpl.action_type in HOST_OP_TEMPLATES:
        # It was free when the run was requested; a rollout may be working on it now.
        hosts = (run.params or {}).get("_target_host_ids") or []
        if hosts and await mutating_host_ops(session, hosts[0], exclude=run_id):
            raise HTTPException(status_code=409, detail="another package or reboot operation is active on this host")

    # Recorded before anything is dispatched, and fail-closed: an approval that
    # cannot be attributed is exactly the untraced change this gate prevents.
    try:
        await audit.log_action(
            user_id=user_id, username=username, action="job.approve",
            resource_type="job_run", resource_id=run_id,
            details={"template": tmpl.name, "template_id": tmpl.id,
                     "requested_by": actor_user_id(run.triggered_by), "accountable_user_ids": accountable,
                     "triggered_by": run.triggered_by, "approver_role": tmpl.approver_role or "admin"},
            result="success", critical=True,
        )
    except audit.AuditWriteError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="approval could not be recorded in the audit log; the run was not started")

    # Approved by a person, so never also "not required"; whatever claims so is dropped.
    approved_params = {**{k: v for k, v in (run.params or {}).items() if k != WAIVER_PARAM}, APPROVED_BY_PARAM: user_id}
    triggered_by = run.triggered_by
    # One statement decides it: of two approvals (or an approval and a rejection)
    # arriving together, only the one that still finds the run waiting goes on.
    done = await session.execute(
        update(ZAJobRun).where(ZAJobRun.id == run_id, ZAJobRun.status == "pending_approval")
        .values(status="pending", params=approved_params).execution_options(synchronize_session=False))
    await session.commit()
    if done.rowcount == 0:
        raise HTTPException(status_code=400, detail="run is not pending approval")

    executors = getattr(request.app.state, "executors", {})
    executor = executors.get(tmpl.action_type)
    if executor is None:
        raise HTTPException(status_code=400, detail=f"no executor for action_type={tmpl.action_type}")

    from libs.pluginbase import RunRequest
    from app import runner as _runner

    params = dict(approved_params)
    target_host_ids = list(params["_target_host_ids"])      # the gated hosts, never the template's
    req = RunRequest(
        action_type=tmpl.action_type,
        target_host_ids=target_host_ids,
        credential_id=params.get("_credential_id", tmpl.credential_id),
        params={**params, **template_code_params(tmpl)},
        triggered_by=triggered_by,
    )
    _runner.LIVE_RUNS.add(run_id)       # before the first poll can see it
    asyncio.create_task(_runner.execute(
        run_id, executor, req, timeout_seconds=tmpl.timeout_seconds, template_name=tmpl.name,
        retry_count=tmpl.retry_count, retry_delay_seconds=tmpl.retry_delay_seconds,
    ))
    return {"run_id": run_id, "status": "pending"}


class RejectPayload(BaseModel):
    reason: str = ""


@router.post("/job-runs/{run_id}/reject")
async def reject_run(
    run_id: str,
    payload: RejectPayload,
    role: str = Depends(get_user_real_role),
    user_id: str = Depends(get_user_id),
    username: str = Depends(get_user_name),
    session: AsyncSession = Depends(get_session),
):
    run = await session.get(ZAJobRun, run_id)
    if run is None:
        raise HTTPException(status_code=404)
    if run.status != "pending_approval":
        raise HTTPException(status_code=400, detail="run is not pending approval")
    tmpl = await session.get(ZAJobTemplate, run.job_template_id)
    # The requester may always withdraw their own run, whatever their role: it starts
    # nothing. Anyone else needs the role that could have approved it. Only a positive
    # match counts (a missing caller id or a machine trigger is not "own").
    own = bool(user_id) and actor_user_id(run.triggered_by) == user_id
    if not own and not _can_approve(role, tmpl.approver_role if tmpl else None):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient role to reject this run")

    params = dict(run.params or {})
    if payload.reason:
        params["_rejection_reason"] = payload.reason
    template_id, triggered_by = run.job_template_id, run.triggered_by
    # Same single statement as approve: a run approved meanwhile is not flipped to rejected.
    done = await session.execute(
        update(ZAJobRun).where(ZAJobRun.id == run_id, ZAJobRun.status == "pending_approval")
        .values(status="rejected", ended_at=datetime.now(timezone.utc), params=params)
        .execution_options(synchronize_session=False))
    await session.commit()
    if done.rowcount == 0:
        raise HTTPException(status_code=400, detail="run is not pending approval")
    # Rejecting needs no second person (it starts nothing; a requester may withdraw
    # their own run), but it is still a decision on a gated change, so it is recorded.
    await audit.log_action(
        user_id=user_id, username=username, action="job.reject",
        resource_type="job_run", resource_id=run_id,
        details={"template": tmpl.name if tmpl else None, "template_id": template_id,
                 "requested_by": actor_user_id(triggered_by),
                 "triggered_by": triggered_by, "reason": payload.reason},
        result="success",
    )
    return {"run_id": run_id, "status": "rejected"}


# NOTE: registered at app-level in main.py (NOT via this /api/v1-prefixed router) so the
# path is /ws/jobs/{run_id}/log — matching the gateway WS proxy. A prefixed path makes
# Starlette reject the unmatched WebSocket handshake with HTTP 403.
async def ws_job_log(websocket: WebSocket, run_id: str):
    """Replays the buffered output first (so fast/already-finished jobs still show their
    log), then tails new lines from Redis with a keepalive ping for quiet long jobs."""
    await websocket.accept()

    # 1. Replay everything captured so far.
    async with SessionLocal() as session:
        run = await session.get(ZAJobRun, run_id)
        tmpl = await session.get(ZAJobTemplate, run.job_template_id) if run is not None and run.job_template_id else None
    # The log is the run's output: the same people as GET /job-runs/{id} (M-2). On a
    # WebSocket the gateway forwards the caller's real role as X-User-Role. A run the
    # caller may not see, or whose visibility cannot be checked, ends like an unknown one.
    if run is not None:
        try:
            seen = await visible_runs(websocket.headers.get("x-user-real-role") or websocket.headers.get("x-user-role"),
                                      websocket.headers.get("x-user-id", ""),
                                      [(run.triggered_by, run_targets(run.params, list(tmpl.target_host_ids or []) if tmpl else []))])
        except RunRefused:
            seen = [False]
        if not seen[0]:
            run = None
    if run is None:
        await websocket.send_text(json.dumps({"type": "done", "status": "error", "exit_code": None}))
        await websocket.close()
        return
    sent = 0
    for line in (run.output_lines or []):
        await websocket.send_text(json.dumps({"type": "line", "line": line}))
        sent += 1
    if run.status in _TERMINAL:
        await websocket.send_text(json.dumps({"type": "done", "status": run.status, "exit_code": run.exit_code}))
        await websocket.close()
        return

    # 2. Tail live output from Redis.
    async with aioredis.from_url(get_settings().redis_url, decode_responses=True) as sub_client:
        async with sub_client.pubsub() as pubsub:
            await pubsub.subscribe(f"job:{run_id}:log")
            # The run may have finished during replay — re-check and flush the delta.
            async with SessionLocal() as session:
                run = await session.get(ZAJobRun, run_id)
            if run and run.status in _TERMINAL:
                for line in (run.output_lines or [])[sent:]:
                    await websocket.send_text(json.dumps({"type": "line", "line": line}))
                await websocket.send_text(json.dumps({"type": "done", "status": run.status, "exit_code": run.exit_code}))
                await pubsub.unsubscribe(f"job:{run_id}:log")
                await websocket.close()
                return
            try:
                while True:
                    msg = await asyncio.wait_for(pubsub.get_message(ignore_subscribe_messages=True), timeout=15)
                    if msg and msg["type"] == "message":
                        await websocket.send_text(msg["data"])
                        if json.loads(msg["data"]).get("type") == "done":
                            break
                    else:
                        # keepalive — don't close on quiet periods
                        await websocket.send_text(json.dumps({"type": "ping"}))
            except (asyncio.TimeoutError, WebSocketDisconnect):
                pass
            except Exception:
                pass
            finally:
                await pubsub.unsubscribe(f"job:{run_id}:log")


def _out(r: ZAJobRun, tmpl: ZAJobTemplate | None = None) -> dict:
    params = r.params or {}
    # Target hosts: prefer what the run actually targeted (stored at dispatch), then the
    # template's configured hosts as a fallback for older runs.
    target_host_ids = params.get("_target_host_ids") or (list(tmpl.target_host_ids or []) if tmpl else [])
    # Per-host credential overrides (host_id → credential_id) when the run used them.
    host_credentials = params.get("_host_credentials") or {}
    # Triggering principal: "user:<id>" | "schedule:<id>" | "zabbix_event:<id>" | "manual_trigger:...".
    tb = r.triggered_by or ""
    trig_kind = tb.partition(":")[0] if ":" in tb else ""
    return {
        "id": r.id, "job_template_id": r.job_template_id,
        "job_template_name": tmpl.name if tmpl else None,
        "action_type": tmpl.action_type if tmpl else params.get("action_type"),
        "triggered_by": r.triggered_by,
        "triggered_by_kind": trig_kind or None,
        "triggered_by_user_id": actor_user_id(tb),
        "status": r.status,
        "params": params, "output_lines": r.output_lines,
        "exit_code": r.exit_code,
        "target_host_ids": target_host_ids,
        "credential_id": params.get("_credential_id") or (tmpl.credential_id if tmpl else None),
        "subject_credential_id": params.get("subject_credential_id") or (tmpl.subject_credential_id if tmpl else None),
        "host_credentials": host_credentials,
        "approver_role": tmpl.approver_role if tmpl else None,
        "parent_run_id": r.parent_run_id,
        "host_results": getattr(r, "host_results", None) or {},
        "diff_summary": getattr(r, "diff_summary", None) or {},
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "ended_at": r.ended_at.isoformat() if r.ended_at else None,
    }
