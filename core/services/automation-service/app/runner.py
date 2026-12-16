"""Job run lifecycle: create DB record, dispatch executor, stream output to Redis."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Callable

import httpx
import redis.asyncio as aioredis

from libs.servicetoken import mint

from . import audit
from . import integration_state
from .config import get_settings
from . import _masking
from ._approval import WAIVER_PARAM
from . import _controller
from . import _params
from ._attribution import actor_user_id
from ._attribution import ACCOUNTABLE_PARAM, accountable_ids
from .database import SessionLocal
from .models import ZAJobRun, ZANotification

logger = logging.getLogger(__name__)

_redis: aioredis.Redis | None = None

_SEVERITY_BY_STATUS = {"success": "info", "failed": "critical", "error": "critical"}


def _actor_id(triggered_by: str | None) -> str | None:
    """The user id to attribute an audit row to, or None for machine triggers.
    See _attribution.actor_user_id for the marker formats."""
    return actor_user_id(triggered_by)


def get_redis() -> aioredis.Redis:
    global _redis
    if _redis is None:
        settings = get_settings()
        _redis = aioredis.from_url(settings.redis_url, decode_responses=True)
    return _redis


async def create_notification(
    *, user_id: str | None, severity: str, title: str, source_type: str,
    source_id: str | None = None, message: str = "",
) -> ZANotification:
    """The one place a ZANotification gets created — in-app row + redis pub/sub
    fan-out + best-effort per-group email dispatch (see _dispatch_group_alert).
    Used both in-process (job-run completion below) and via POST /internal/
    notifications for other services (PCI DSS Phase B: inventory-service's
    rotation-due sweep, identity-service's security-event alerts)."""
    notif = ZANotification(
        user_id=user_id, severity=severity, title=title, message=message,
        source_type=source_type, source_id=source_id,
    )
    async with SessionLocal() as session:
        session.add(notif)
        await session.commit()
        await session.refresh(notif)
    channel = f"notifications:{user_id}" if user_id else "notifications:broadcast"
    payload = json.dumps({
        "id": notif.id, "severity": severity, "title": notif.title, "message": notif.message,
        "source_type": source_type, "source_id": source_id,
        "created_at": notif.created_at.isoformat() if notif.created_at else None,
    })
    # Live fan-out only: the row above is the notification. A Redis outage used to
    # raise here, after the row was saved, so the stalled-run sweep never recorded
    # that it had alerted and saved a fresh copy every minute until Redis returned.
    try:
        await get_redis().publish(channel, payload)
    except Exception as exc:  # noqa: BLE001 - redis-py raises several unrelated types
        logger.warning("notification fan-out failed (saved, not pushed live)",
                       extra={"notification": notif.id, "error": type(exc).__name__})

    # Per-group email alerting (v1.2) — broadcast notifications (no specific
    # user_id) have no single user's groups to resolve against, so they're out
    # of scope here; best-effort, must never affect the in-app notification
    # path above, which has already succeeded independently of this.
    if user_id:
        await _dispatch_group_alert(user_id, severity, notif.title)
    return notif


async def _notify_completion(run_id: str, template_name: str, triggered_by: str | None, final_status: str) -> None:
    # Only "user:<id>"-triggered runs target a specific inbox; anything else
    # (schedule/zabbix/chain-step, or no notify-worthy status) broadcasts to everyone.
    user_id = None
    if triggered_by and triggered_by.startswith("user:"):
        user_id = triggered_by[len("user:"):]
    severity = _SEVERITY_BY_STATUS.get(final_status)
    if severity is None:
        return
    await create_notification(
        user_id=user_id, severity=severity, title=f"{template_name or 'Job'}: {final_status}",
        source_type="job_run", source_id=run_id,
    )


async def _dispatch_group_alert(user_id: str, severity: str, title: str) -> None:
    settings = get_settings()
    try:
        token = mint("automation-service", "identity-service", settings.service_jwt_secret)
        async with httpx.AsyncClient(base_url=settings.identity_service_url, timeout=10) as client:
            await client.post(
                "/api/v1/internal/notifications/dispatch-alert",
                headers={"X-Service-Token": token},
                json={"user_id": user_id, "severity": severity, "subject": f"SeyalRun: {title}", "body": title},
            )
    except Exception:  # noqa: BLE001
        logger.exception("group alert dispatch failed (non-fatal, in-app notification already succeeded)")


# Runs with a task behind them in THIS process, whatever path dispatched them.
LIVE_RUNS: set[str] = set()


async def execute(run_id: str, executor, request, settings=None, **kw) -> None:
    LIVE_RUNS.add(run_id)
    try:
        await _execute(run_id, executor, request, settings, **kw)
    finally:
        LIVE_RUNS.discard(run_id)


async def _warn_controller_run(run_id: str, request, template_name: str) -> None:
    """A template that runs on the SeyalRun server itself (run_local, a local Ansible
    play) may be saved by a superadmin only (_controller.py). One saved before that rule
    still runs, so nothing breaks on upgrade, but each run says so in the log when the
    people who wrote or edited it are not all superadmins. Never stops or fails a run."""
    try:
        params = getattr(request, "params", None) or {}
        if not _controller.runs_on_controller(request.action_type, params, params.get("script_content")):
            return
        from ._approval import fetch_roles
        from .models import ZAJobTemplate

        async with SessionLocal() as session:
            run = await session.get(ZAJobRun, run_id)
            tmpl = await session.get(ZAJobTemplate, run.job_template_id) if run is not None else None
        ids = _controller.authors(getattr(tmpl, "created_by", None), getattr(tmpl, "editor_ids", None))
        try:
            roles = await fetch_roles(ids)
        except (httpx.HTTPError, ValueError):
            roles = {}
        if _controller.not_all_superadmin(ids, roles):
            logger.warning(
                "job run %s: template %r runs on the SeyalRun server (run_local or a local Ansible play) and was "
                "written or edited by someone who is not a superadmin (%s); have a superadmin review and re-save it",
                run_id, template_name, ", ".join(ids) or "nobody on record")
    except Exception:  # noqa: BLE001 - a warning must never cost a run
        logger.exception("controller-run check failed for job run %s", run_id)


RESERVED_UNCHECKED = "the roles behind this run's Ansible connection variables could not be checked"


def reserved_vars_decision(params: dict, template_defaults: object, template_authors: list[str],
                           run_people: list[str], roles: dict) -> str | None:
    """Why a run carrying ansible_* variables may not start, or None. A value that is
    the template's own default was chosen by the template's authors and editors; any
    other was chosen by whoever started the run (and whoever configured its schedule or
    trigger). Whoever chose one must be on record and a superadmin, every one of them."""
    names = _params.reserved_vars(params)
    chosen = _params.caller_reserved_vars(params, template_defaults)
    own = [k for k in names if k not in chosen]
    if own and _controller.not_all_superadmin(template_authors, roles):
        return _params.reserved_refusal(own)
    if chosen and _controller.not_all_superadmin(run_people, roles):
        return _params.reserved_refusal(chosen)
    return None


async def _reserved_vars_refusal(run_id: str, request) -> str | None:
    """The launch check for Ansible's connection variables (_params.py): every path that
    starts a run comes through here, whatever checked the values when they were saved or
    sent. Stamps the request with what passed, which is all the executor will accept."""
    params = request.params if isinstance(getattr(request, "params", None), dict) else {}
    params.pop(_params.RESERVED_OK_PARAM, None)     # never trusted from stored or replayed params
    names = _params.reserved_vars(params)
    # Only ansible-playbook hands params to Ansible as variables.
    if not names or getattr(request, "action_type", None) != "ansible_playbook":
        return None
    from ._approval import fetch_roles
    from .models import ZAJobTemplate

    async with SessionLocal() as session:
        run = await session.get(ZAJobRun, run_id)
        tmpl = await session.get(ZAJobTemplate, run.job_template_id) if run is not None else None
    authors = _controller.authors(getattr(tmpl, "created_by", None), getattr(tmpl, "editor_ids", None))
    people = accountable_ids(actor_user_id(request.triggered_by), *(params.get(ACCOUNTABLE_PARAM) or []))
    try:
        roles = await fetch_roles(accountable_ids(*authors, *people))
    except (httpx.HTTPError, ValueError):
        return RESERVED_UNCHECKED
    refused = reserved_vars_decision(params, getattr(tmpl, "default_params", None), authors, people, roles)
    if refused is None:
        params[_params.RESERVED_OK_PARAM] = names
    return refused


async def _refuse(run_id: str, request, executor_name: str, template_name: str, reason: str, code: str) -> None:
    """A run that may not start: kept as a failed run that says why, and audited."""
    async with SessionLocal() as session:
        run = await session.get(ZAJobRun, run_id)
        if run is not None:
            run.status = "failed"
            run.ended_at = datetime.now(timezone.utc)
            run.output_lines = list(run.output_lines or []) + [f"[refused] {reason}"]
            await session.commit()
    await audit.log_action(
        user_id=_actor_id(getattr(request, "triggered_by", None)),
        action="job.refused", resource_type="job_run", resource_id=run_id,
        details={"executor": executor_name, "template": template_name, "reason": code},
        result="failure",
    )
    logger.warning("refused job run %s: %s", run_id, reason)


def start_details(request, executor, template_name: str) -> dict:
    """The job.start audit row's details."""
    details = {
        "action_type": request.action_type,
        "executor": getattr(executor, "name", ""),
        "template": template_name,
        "target_host_ids": list(request.target_host_ids or []),
        "credential_id": request.credential_id,
        "triggered_by": request.triggered_by,
    }
    # Admins alone decided this run, so it skipped an approval: say so, and which.
    waived = (getattr(request, "params", None) or {}).get(WAIVER_PARAM)
    if isinstance(waived, dict):
        details["approval"] = waived.get("approval")
        details["approval_skipped"] = waived.get("skipped")
    return details


async def _execute(
    run_id: str, executor, request, settings=None, timeout_seconds: int | None = None,
    template_name: str = "", retry_count: int = 0, retry_delay_seconds: int = 30,
) -> None:
    """Run a job: update DB status, stream output lines to Redis, finalize.

    timeout_seconds is the template's own (optional) override — it can only tighten
    the effective timeout, never exceed settings.job_exec_timeout_seconds, so a
    misconfigured template can't evade the platform-wide ceiling.

    retry_count re-attempts a failed/error/timed-out run up to retry_count additional
    times (0 = today's exact behavior, one attempt). A user Cancel is never retried —
    cancel_run() sets status directly and this function doesn't see it, so no special
    case is needed here; a genuine task cancellation (asyncio.CancelledError, distinct
    from our own asyncio.TimeoutError) propagates straight out of the loop below rather
    than being caught by the generic `except Exception`, since CancelledError has
    inherited from BaseException (not Exception) since Python 3.8.
    """
    if settings is None:
        settings = get_settings()

    # Disabled-executor gate. Enforced HERE rather than at each caller because
    # every dispatch path — ad-hoc run, schedule tick, re-run, approval release,
    # Zabbix trigger — funnels through this function, and a check added to five
    # call sites is a check a sixth call site will one day forget. Refused as a
    # failed run rather than a silent no-op, so an admin who turned an executor
    # off still sees that something tried to use it.
    executor_name = getattr(executor, "name", "") or ""
    if executor_name and await integration_state.executor_disabled(executor_name):
        reason = f"executor '{executor_name}' is disabled in Settings → Integration"
        async with SessionLocal() as session:
            run = await session.get(ZAJobRun, run_id)
            if run is not None:
                run.status = "failed"
                run.finished_at = datetime.now(timezone.utc)
                run.output_lines = list(run.output_lines or []) + [f"[refused] {reason}"]
                await session.commit()
        await audit.log_action(
            user_id=_actor_id(getattr(request, "triggered_by", None)),
            action="job.refused", resource_type="job_run", resource_id=run_id,
            details={"executor": executor_name, "template": template_name, "reason": "executor_disabled"},
            result="failure",
        )
        logger.warning("refused job run %s: %s", run_id, reason)
        return

    refused = await _reserved_vars_refusal(run_id, request)
    if refused:
        await _refuse(run_id, request, executor_name, template_name, refused, "reserved_ansible_variables")
        return

    await _warn_controller_run(run_id, request, template_name)

    effective_timeout = settings.job_exec_timeout_seconds
    if timeout_seconds:
        effective_timeout = min(timeout_seconds, settings.job_exec_timeout_seconds)

    redis = get_redis()
    channel = f"job:{run_id}:log"
    max_lines = settings.max_output_lines

    async def publish_line(line: str) -> None:
        # Masked once, here, because this is the only path by which a line reaches
        # either destination. Masking at the publish and forgetting the persist
        # (or vice versa) would leave the secret in the other one, and the stored
        # copy is the one that is retained and re-read later.
        line = _masking.mask(line)
        msg = json.dumps({"type": "line", "line": line})
        await redis.publish(channel, msg)
        async with SessionLocal() as session:
            run = await session.get(ZAJobRun, run_id)
            if run is not None:
                lines = list(run.output_lines or [])
                lines.append(line)
                run.output_lines = lines[-max_lines:]
                await session.commit()

    async with SessionLocal() as session:
        run = await session.get(ZAJobRun, run_id)
        if run is None:
            return
        run.status = "running"
        await session.commit()

    # Audited before the executor touches anything, so an job that hangs or takes
    # the process down still leaves a record that it started (R-3).
    await audit.log_action(
        user_id=_actor_id(request.triggered_by),
        action="job.start",
        resource_type="job_run",
        resource_id=run_id,
        details=start_details(request, executor, template_name),
        result="started",
    )

    # One secret scope per run. Created before the first attempt so a secret
    # registered during attempt 1 is still masked in attempt 2's output.
    _masking.new_scope()

    total_attempts = max(1, retry_count + 1)
    exit_code = None
    final_status = "error"
    diff_summary: dict | None = None
    for attempt in range(1, total_attempts + 1):
        if attempt > 1:
            await publish_line(f"=== attempt {attempt}/{total_attempts} ===")
        exit_code = None
        final_status = "error"
        try:
            result = await asyncio.wait_for(
                executor.execute(request, publish_line),
                timeout=effective_timeout,
            )
            exit_code = result.exit_code if result.exit_code is not None else (0 if result.ok else 1)
            final_status = "success" if result.ok else "failed"
            if result.output:
                await publish_line(result.output)
            if result.details.get("diff_summary"):
                diff_summary = result.details["diff_summary"]
        except asyncio.TimeoutError:
            final_status = "error"
            await publish_line(f"[error] job timed out after {effective_timeout}s")
        except Exception as exc:
            final_status = "error"
            await publish_line(f"[error] {exc}")
            logger.exception("job run %s failed (attempt %s/%s)", run_id, attempt, total_attempts)

        if final_status == "success" or attempt == total_attempts:
            break
        await publish_line(
            f"[retry] attempt {attempt}/{total_attempts} failed ({final_status}), "
            f"retrying in {retry_delay_seconds}s..."
        )
        await asyncio.sleep(retry_delay_seconds)

    async with SessionLocal() as session:
        run = await session.get(ZAJobRun, run_id)
        if run is not None:
            run.status = final_status
            run.exit_code = exit_code
            run.ended_at = datetime.now(timezone.utc)
            if diff_summary:
                run.diff_summary = diff_summary
            await session.commit()

    await audit.log_action(
        user_id=_actor_id(request.triggered_by),
        action="job.finish",
        resource_type="job_run",
        resource_id=run_id,
        details={
            "action_type": request.action_type,
            "executor": getattr(executor, "name", ""),
            "template": template_name,
            "target_host_ids": list(request.target_host_ids or []),
            "exit_code": exit_code,
            "attempts": total_attempts,
            "triggered_by": request.triggered_by,
        },
        result=final_status,
    )

    done_msg = json.dumps({"type": "done", "status": final_status, "exit_code": exit_code})
    await redis.publish(channel, done_msg)

    # An executor may opt out of success notifications (posture_facts runs one job
    # per host, so a fleet collection would otherwise post one per host). Failures
    # always notify.
    if final_status == "success" and getattr(executor, "notify_on_success", True) is False:
        return
    # Rollout steps: posture-service raises one notification for the rollout, and
    # "host unreachable while rebooting" is not news.
    if final_status != "success" and getattr(executor, "notify_on_failure", True) is False:
        return
    await _notify_completion(run_id, template_name, request.triggered_by, final_status)
