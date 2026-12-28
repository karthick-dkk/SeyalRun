from __future__ import annotations

from datetime import datetime, timezone

from croniter import croniter
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_session
from app._attribution import with_editor
from app._params import reserved_refusal, reserved_vars
from app._run_authz import RunRefused, authorize_run, chain_legs, step_templates
from app.deps import require_service_token, require_user, get_user_id, get_user_role
from app.models import ZAJobTemplate, ZASchedule

router = APIRouter(dependencies=[Depends(require_service_token)])


def _check_override(params_override: dict | None) -> None:
    """"_" params are set by this service (approval markers, accountability, targets):
    a schedule may not store one, exactly as a template may not (job_templates.py)."""
    bad = sorted(k for k in (params_override or {}) if str(k).startswith("_"))
    if bad:
        raise HTTPException(status_code=400, detail="reserved parameter name(s): " + ", ".join(bad)[:200])


async def _authorize_author(request: Request, session: AsyncSession, user_id: str,
                            job_template_id: str, params_override: dict | None) -> None:
    """A schedule runs its template on the template's hosts with the template's
    credential, at a time nobody is signed in. Whoever creates or changes it is held to
    what they could run themselves right now (_run_authz, real role), and only a
    superadmin stores an ansible_* override (_params.py). The scheduler asks again, for
    everyone on record, each time the schedule fires."""
    real_role = request.headers.get("X-User-Real-Role")
    names = reserved_vars(params_override)
    if names and real_role != "superadmin":
        raise HTTPException(status_code=403, detail=reserved_refusal(names))
    tmpl = await session.get(ZAJobTemplate, job_template_id)
    if tmpl is None:
        return
    legs = chain_legs(await step_templates(session, tmpl.chain_steps)) if tmpl.action_type == "chain" else []
    try:
        await authorize_run(real_role, user_id, list(tmpl.target_host_ids or []), "default", None, None,
                            pinned_credential_id=tmpl.credential_id,
                            params={**(tmpl.default_params or {}), **(params_override or {})}, legs=legs,
                            action_type=tmpl.action_type)
    except RunRefused as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc


class ScheduleCreate(BaseModel):
    job_template_id: str
    name: str
    cron_expression: str
    # IANA zone the cron is evaluated in. UTC is what every existing schedule
    # already effectively used, so the default changes nobody's firing time.
    timezone: str = "UTC"
    params_override: dict = {}
    enabled: bool = True


class ScheduleUpdate(BaseModel):
    name: str | None = None
    cron_expression: str | None = None
    timezone: str | None = None
    params_override: dict | None = None
    enabled: bool | None = None


@router.get("/schedules", dependencies=[Depends(require_user)])
async def list_schedules(session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(ZASchedule).order_by(ZASchedule.created_at.desc()))
    return [_out(s) for s in result.scalars().all()]


@router.post("/schedules", status_code=status.HTTP_201_CREATED)
async def create_schedule(
    payload: ScheduleCreate,
    request: Request,
    role: str = Depends(get_user_role),
    user_id: str = Depends(get_user_id),
    session: AsyncSession = Depends(get_session),
):
    if role not in ("superadmin", "admin", "automation"):
        raise HTTPException(status_code=403, detail="automation write access required")
    if not croniter.is_valid(payload.cron_expression):
        raise HTTPException(status_code=400, detail="invalid cron_expression")
    _check_override(payload.params_override)
    await _authorize_author(request, session, user_id, payload.job_template_id, payload.params_override)
    now = datetime.now(timezone.utc)
    ci = croniter(payload.cron_expression, now)
    sched = ZASchedule(**payload.model_dump(), next_run_at=ci.get_next(datetime),
                       created_by=user_id, editor_ids=[user_id])
    session.add(sched)
    await session.commit()
    await session.refresh(sched)
    return _out(sched)


@router.get("/schedules/{schedule_id}", dependencies=[Depends(require_user)])
async def get_schedule(schedule_id: str, session: AsyncSession = Depends(get_session)):
    s = await session.get(ZASchedule, schedule_id)
    if s is None:
        raise HTTPException(status_code=404)
    return _out(s)


@router.put("/schedules/{schedule_id}")
async def update_schedule(
    schedule_id: str,
    payload: ScheduleUpdate,
    request: Request,
    role: str = Depends(get_user_role),
    user_id: str = Depends(get_user_id),
    session: AsyncSession = Depends(get_session),
):
    if role not in ("superadmin", "admin", "automation"):
        raise HTTPException(status_code=403, detail="automation write access required")
    s = await session.get(ZASchedule, schedule_id)
    if s is None:
        raise HTTPException(status_code=404)
    if payload.cron_expression and not croniter.is_valid(payload.cron_expression):
        raise HTTPException(status_code=400, detail="invalid cron_expression")
    _check_override(payload.params_override)
    # Judged on the schedule as it would be saved; whoever edits it answers for it from now on.
    await _authorize_author(request, session, user_id, s.job_template_id,
                            payload.params_override if payload.params_override is not None else s.params_override)
    for k, v in payload.model_dump(exclude_none=True).items():
        setattr(s, k, v)
    s.editor_ids = with_editor(s.editor_ids, user_id)
    if payload.cron_expression:
        ci = croniter(payload.cron_expression, datetime.now(timezone.utc))
        s.next_run_at = ci.get_next(datetime)
    await session.commit()
    await session.refresh(s)
    return _out(s)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(
    schedule_id: str,
    role: str = Depends(get_user_role),
    session: AsyncSession = Depends(get_session),
):
    if role not in ("superadmin", "admin", "automation"):
        raise HTTPException(status_code=403, detail="automation write access required")
    s = await session.get(ZASchedule, schedule_id)
    if s is None:
        raise HTTPException(status_code=404)
    await session.delete(s)
    await session.commit()


def _out(s: ZASchedule) -> dict:
    return {
        "id": s.id, "job_template_id": s.job_template_id, "name": s.name,
        "cron_expression": s.cron_expression, "params_override": s.params_override,
        "enabled": s.enabled,
        "next_run_at": s.next_run_at.isoformat() if s.next_run_at else None,
        "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "created_by": s.created_by, "editor_ids": list(s.editor_ids or []),
    }
