"""Who may start, stop and decide runs, and what a broadcast notification allows."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys

import pytest

from automation_test_util import APP, CORE

RUNS = (APP / "api/job_runs.py").read_text()
INTERNAL = (APP / "api/internal.py").read_text()
NOTIF = (APP / "api/notifications.py").read_text()


def _func(src: str, name: str) -> str:
    for n in ast.parse(src).body:
        if isinstance(n, (ast.AsyncFunctionDef, ast.FunctionDef)) and n.name == name:
            return ast.get_source_segment(src, n)
    raise AssertionError(f"{name} not found")


_PROBE = r'''
import importlib, json, os, sys
root = sys.argv[1]
for k, v in {"DB_ENGINE": "postgres", "DB_PASSWORD": "x", "SERVICE_JWT_SECRET": "s"*64, "LOG_PATH": os.devnull,
             "REDIS_URL": "redis://x:6379/0"}.items():
    os.environ.setdefault(k, v)
sys.path.insert(0, root); sys.path.insert(0, f"{root}/services/automation-service")
from fastapi.routing import iter_route_contexts
app = importlib.import_module("app.main").app
def calls(d, acc):
    for x in d.dependencies:
        acc.append(getattr(x.call, "__name__", "")); calls(x, acc)
    return acc
print(json.dumps([[r.path, sorted(r.methods), calls(r.dependant, [])] 
                  for r in iter_route_contexts(app.routes) if getattr(r, "dependant", None) is not None and r.methods]))
'''


def _routes():
    for m in ("fastapi", "sqlalchemy", "pydantic_settings", "redis", "httpx", "cryptography"):
        pytest.importorskip(m)
    p = subprocess.run([sys.executable, "-c", _PROBE, str(CORE)], capture_output=True, text=True, timeout=120,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    if p.returncode != 0:
        pytest.skip(f"automation-service app does not import here: {p.stderr.strip().splitlines()[-1:]}")
    return {(path, m): deps for path, methods, deps in json.loads(p.stdout.strip().splitlines()[-1]) for m in methods}


@pytest.mark.parametrize("method,path", [
    ("DELETE", "/api/v1/job-runs/{run_id}"),
    ("POST", "/api/v1/job-runs/{run_id}/rerun"),
    ("POST", "/api/v1/job-templates/{template_id}/run"),
])
def test_cancel_rerun_and_run_need_a_signed_in_user(method, path):
    deps = _routes()[(path, method)]
    assert "require_user" in deps, f"{method} {path} is reachable with the shared service token alone"
    # The route's own dependency: it is resolved before the handler's parameters.
    assert deps.index("require_service_token") < deps.index("require_user")


def test_require_user_refuses_an_empty_identity():
    for m in ("fastapi", "pydantic_settings"):
        pytest.importorskip(m)
    code = ("import os, sys; os.environ.update(DB_PASSWORD='x', SERVICE_JWT_SECRET='s'*64)\n"
            f"sys.path[:0] = [{str(CORE)!r}, {str(CORE / 'services/automation-service')!r}]\n"
            "from fastapi import HTTPException\nfrom app.deps import require_user\n"
            "assert require_user('u1') == 'u1'\n"
            "try:\n    require_user('')\nexcept HTTPException as e:\n    print(e.status_code)\n")
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert p.stdout.strip() == "401", p.stderr[-400:]


@pytest.mark.parametrize("fn,new_status", [("approve_run", "pending"), ("reject_run", "rejected")])
def test_decisions_are_one_conditional_update(fn, new_status):
    body = _func(RUNS, fn)
    i_update = body.index('update(ZAJobRun).where(ZAJobRun.id == run_id, ZAJobRun.status == "pending_approval")')
    assert f'.values(status="{new_status}"' in body[i_update:]
    i_lost = body.index("done.rowcount == 0")
    assert i_update < i_lost and 'detail="run is not pending approval"' in body[i_lost:i_lost + 120]
    assert "run.status =" not in body, "the row is not written from a stale read"
    if fn == "approve_run":
        assert i_lost < body.index("_runner.execute("), "the loser of the race dispatches nothing"
        assert body.index('action="job.approve"') < i_update, "audited (fail-closed) before the state change"
    else:
        assert i_lost < body.index('action="job.reject"')


def test_a_trigger_cannot_run_a_disabled_template_or_skip_its_approval():
    body = _func(INTERNAL, "create_run_internal")
    i_disabled = body.index("if not tmpl.enabled:")
    assert 'status_code=400, detail="template is disabled"' in body[i_disabled:i_disabled + 120]
    assert i_disabled < body.index("ZAJobRun("), "refused before a run row exists"
    assert "force_approval = bool(tmpl.requires_approval or production)" in body
    i_waiver = body.index("people_waiver(")
    waiver = body[i_waiver:body.index("if waived:")]
    # Both reasons are recorded in the waiver (and so in the job.start audit row).
    assert "[TEMPLATE] if tmpl.requires_approval else []" in waiver and "[PRODUCTION] if production else []" in waiver
    assert waiver.index("TEMPLATE") < waiver.index("PRODUCTION")


def test_broadcasts_are_per_user_and_only_an_admin_deletes_one():
    dismiss = _func(NOTIF, "dismiss")
    assert "Depends(get_user_real_role)" in dismiss, "the gateway vouches X-User-Role up for writes"
    i_admin = dismiss.index('elif role in ("admin", "superadmin"):')
    assert dismiss.index("if n.user_id is not None:") < i_admin
    assert "DELETE FROM za_notifications WHERE id = :id OR (source_id = :id" in dismiss[i_admin:]
    assert "_mark(session, DISMISSED_MARK" in dismiss[dismiss.index("else:"):]
    read = _func(NOTIF, "mark_read")
    assert "_mark(session, READ_MARK" in read
    assert read.index("if n.user_id is None:") < read.index("UPDATE za_notifications SET read_at")
    read_all = _func(NOTIF, "mark_all_read")
    assert "WHERE user_id = :u AND read_at IS NULL" in read_all, "only the caller's own rows are updated"
    assert "user_id IS NULL" not in read_all.split("UPDATE", 1)[1].split('"', 1)[0]
    # Marker rows are never listed, counted or returned.
    assert "n.source_type NOT IN ('{READ_MARK}', '{DISMISSED_MARK}')" in NOTIF
    for fn in ("list_notifications", "_own_notification"):
        assert "{_MINE}" in _func(NOTIF, fn)


# ───────────── an approval starts the hosts that were gated, never the template's ─────────────

SCHED = (APP / "scheduler.py").read_text()


def test_every_gated_run_records_its_targets_before_it_is_saved():
    """Each path that can leave a run in pending_approval writes the hosts its production
    gate was decided on into the run, before the row is created."""
    for src, fn, gate in ((INTERNAL, "create_run_internal", "any_production_hosts(target_host_ids)"),
                          (RUNS, "rerun", "any_production_hosts(targets)"),
                          (SCHED, "_tick", "any_production_hosts(target_host_ids)")):
        body = _func(src, fn)
        record = body.index('params["_target_host_ids"] = ')
        assert record < body.index(gate) < body.index("ZAJobRun("), fn
    for src, fn in ((INTERNAL, "create_run_internal"), (SCHED, "_tick")):
        body = _func(src, fn)
        assert 'params["_target_host_ids"] = target_host_ids' in body
        assert 'params["_credential_id"] = tmpl.credential_id' in body and 'params["_run_id"] = run_id' in body
    tmpl_run = _func((APP / "api/job_templates.py").read_text(), "run_template")
    assert '"_target_host_ids": target_host_ids' in tmpl_run
    # every other pending_approval insert in internal.py builds its params with the host in them
    assert INTERNAL.count('"_target_host_ids": [') == INTERNAL.count('status="pending_approval" if gated else "pending"')


def test_approval_never_falls_back_to_the_template_targets():
    body = _func(RUNS, "approve_run")
    assert "tmpl.target_host_ids" not in body
    refuse = body.index('if not isinstance((run.params or {}).get("_target_host_ids"), list):')
    assert "status_code=409, detail=NO_TARGETS_DETAIL" in body[refuse:refuse + 200]
    # refused before the approval is audited or the run leaves pending_approval
    assert refuse < body.index("audit.log_action") < body.index("update(ZAJobRun)")
    assert 'target_host_ids = list(params["_target_host_ids"])' in body
    assert "no recorded target hosts" in RUNS
