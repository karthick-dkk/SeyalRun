"""posture-service: host facts + offline vulnerability-feed snapshots (SeyalRun 3.0 M1).

Reached only through api-gateway (segment ``posture``). It never opens SSH:
facts come from a fixed, read-only automation-service job, and feeds come from
signed bundles an admin uploads — there are no outbound internet calls.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from libs.pluginbase import describe_plugins
from libs.obsmetrics import ServiceMetrics
from libs.securelog import configure_logging
from libs.servicetoken import ServiceTokenError, verify
from sqlalchemy import text

from . import audit, changes_engine, clients, collector, feeds, policy_engine, rollout_engine, scan_engine, scanning
from .api.changes import public as changes_public_router
from .api.changes import router as changes_router
from .api.compliance import router as compliance_router
from .api.feeds import router as feeds_router
from .api.findings import router as findings_router
from .api.hosts import router as hosts_router
from .api.patching import router as patching_router
from .api.policies import router as policies_router
from .api.proxies import router as proxies_router
from .config import get_settings
from .database import engine
from .deps import require_service_token

settings = get_settings()
configure_logging("posture-service", settings.log_level, settings.log_path)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    data = Path(settings.posture_data_dir)
    try:
        (data / "uploads").mkdir(parents=True, exist_ok=True)
        # Multipart uploads spool to tempfile.gettempdir(); keep them on the data
        # volume rather than the RAM-backed /tmp.
        os.environ.setdefault("TMPDIR", str(data / "uploads"))
        tempfile.tempdir = None  # re-read TMPDIR on next use
    except OSError:
        logger.warning("posture data dir %s is not writable; feed import will fail", data)
    try:
        feeds.trusted_keys()
    except Exception as exc:
        logger.error("POSTURE_FEED_TRUSTED_KEYS is invalid: %s", exc)
    try:
        await feeds.fail_interrupted_imports()
    except Exception:
        logger.exception("could not reconcile interrupted feed imports")
    scanning.registry()  # discover scanner plugins at startup, not on first request
    tasks = [asyncio.create_task(collector.poll_loop()), asyncio.create_task(rollout_engine.loop()),
             asyncio.create_task(policy_engine.loop()), asyncio.create_task(changes_engine.loop()),
             asyncio.create_task(scan_engine.loop())]
    yield
    for task in tasks:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    await clients.close()
    await engine.dispose()


app = FastAPI(title="posture-service", version="3.0.0", lifespan=lifespan)
_metrics = ServiceMetrics()
app.middleware("http")(_metrics.middleware)


# ── audit: one row per API call, reads included ──────────────────────────────
# (method, path, action, resource_type). The resource id is the path's capture.
_AUDIT_ROUTES: list[tuple[str, re.Pattern, str, str]] = [
    ("GET", re.compile(r"^/api/v1/posture/hosts/?$"), "posture.hosts.list", "host"),
    ("GET", re.compile(r"^/api/v1/posture/hosts/([^/]+)/?$"), "posture.host.view", "host"),
    ("POST", re.compile(r"^/api/v1/posture/hosts/([^/]+)/collect/?$"), "posture.host.collect", "host"),
    ("POST", re.compile(r"^/api/v1/posture/collect/?$"), "posture.collect_all", "host"),
    ("GET", re.compile(r"^/api/v1/posture/feeds/?$"), "posture.feeds.list", "feed_snapshot"),
    ("POST", re.compile(r"^/api/v1/posture/feeds/import/?$"), "posture.feed.import", "feed_snapshot"),
    ("POST", re.compile(r"^/api/v1/posture/feeds/([^/]+)/activate/?$"), "posture.feed.activate", "feed_snapshot"),
    ("GET", re.compile(r"^/api/v1/posture/summary/?$"), "posture.summary.view", ""),
    # M2 findings. summary before {id}: the first match wins.
    ("GET", re.compile(r"^/api/v1/posture/findings/?$"), "posture.findings.list", "finding"),
    ("GET", re.compile(r"^/api/v1/posture/findings/summary/?$"), "posture.findings.summary", ""),
    ("GET", re.compile(r"^/api/v1/posture/findings/([^/]+)/?$"), "posture.finding.view", "finding"),
    ("POST", re.compile(r"^/api/v1/posture/findings/([^/]+)/status/?$"), "posture.finding.status", "finding"),
    ("GET", re.compile(r"^/api/v1/posture/unmatched/?$"), "posture.unmatched.list", "unmatched"),
    ("POST", re.compile(r"^/api/v1/posture/unmatched/([^/]+)/assign/?$"), "posture.unmatched.assign", "unmatched"),
    ("GET", re.compile(r"^/api/v1/posture/scanners/?$"), "posture.scanners.list", "scanner"),
    ("POST", re.compile(r"^/api/v1/posture/scanners/native/run/?$"), "posture.native.run", "scanner"),
    ("POST", re.compile(r"^/api/v1/posture/scans/import/?$"), "posture.scan.import", "scan"),
    # M3/M4 patching.
    ("POST", re.compile(r"^/api/v1/posture/hosts/([^/]+)/packages/?$"), "posture.package.op", "host"),
    ("POST", re.compile(r"^/api/v1/posture/hosts/([^/]+)/reboot/?$"), "posture.host.reboot", "host"),
    ("GET", re.compile(r"^/api/v1/posture/package-ops/?$"), "posture.package_ops.list", "package_op"),
    ("GET", re.compile(r"^/api/v1/posture/patch-repos/?$"), "posture.patch_repo.list", "patch_repo"),
    ("POST", re.compile(r"^/api/v1/posture/patch-repos/?$"), "posture.patch_repo.create", "patch_repo"),
    ("PUT", re.compile(r"^/api/v1/posture/patch-repos/([^/]+)/?$"), "posture.patch_repo.update", "patch_repo"),
    ("DELETE", re.compile(r"^/api/v1/posture/patch-repos/([^/]+)/?$"), "posture.patch_repo.delete", "patch_repo"),
    ("GET", re.compile(r"^/api/v1/posture/patch-proxies/?$"), "posture.patch_proxy.list", "patch_proxy"),
    ("POST", re.compile(r"^/api/v1/posture/patch-proxies/?$"), "posture.patch_proxy.create", "patch_proxy"),
    ("PUT", re.compile(r"^/api/v1/posture/patch-proxies/([^/]+)/?$"), "posture.patch_proxy.update", "patch_proxy"),
    ("DELETE", re.compile(r"^/api/v1/posture/patch-proxies/([^/]+)/?$"), "posture.patch_proxy.delete", "patch_proxy"),
    ("GET", re.compile(r"^/api/v1/posture/patch-windows/?$"), "posture.patch_window.list", "patch_window"),
    ("POST", re.compile(r"^/api/v1/posture/patch-windows/?$"), "posture.patch_window.create", "patch_window"),
    ("PUT", re.compile(r"^/api/v1/posture/patch-windows/([^/]+)/?$"), "posture.patch_window.update", "patch_window"),
    ("DELETE", re.compile(r"^/api/v1/posture/patch-windows/([^/]+)/?$"), "posture.patch_window.delete", "patch_window"),
    ("GET", re.compile(r"^/api/v1/posture/patch-baselines/?$"), "posture.patch_baseline.list", "patch_baseline"),
    ("POST", re.compile(r"^/api/v1/posture/patch-baselines/?$"), "posture.patch_baseline.create", "patch_baseline"),
    ("PUT", re.compile(r"^/api/v1/posture/patch-baselines/([^/]+)/?$"), "posture.patch_baseline.update", "patch_baseline"),
    ("DELETE", re.compile(r"^/api/v1/posture/patch-baselines/([^/]+)/?$"), "posture.patch_baseline.delete", "patch_baseline"),
    ("GET", re.compile(r"^/api/v1/posture/patch-windows/([^/]+)/hosts/?$"), "posture.patch_window.hosts", "patch_window"),
    ("GET", re.compile(r"^/api/v1/posture/hosts/([^/]+)/patch-history/?$"), "posture.host.patch_history", "host"),
    ("GET", re.compile(r"^/api/v1/posture/patches/?$"), "posture.patch.list", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/?$"), "posture.patch.create", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/preview/?$"), "posture.patch.preview", "patch_rollout"),
    ("GET", re.compile(r"^/api/v1/posture/patches/([^/]+)/?$"), "posture.patch.view", "patch_rollout"),
    ("GET", re.compile(r"^/api/v1/posture/patches/([^/]+)/evidence/?$"), "posture.patch.evidence", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/approve/?$"), "posture.patch.approve", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/reject/?$"), "posture.patch.reject", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/pause/?$"), "posture.patch.pause", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/resume/?$"), "posture.patch.resume", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/cancel/?$"), "posture.patch.cancel", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/hosts/[^/]+/retry/?$"), "posture.patch.host_retry", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/hosts/[^/]+/skip/?$"), "posture.patch.host_skip", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/hosts/[^/]+/rollback/?$"), "posture.patch.host_rollback", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/hosts/[^/]+/release/?$"), "posture.patch.host_release", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/hosts/[^/]+/force_release/?$"), "posture.patch.host_force_release", "patch_rollout"),
    ("POST", re.compile(r"^/api/v1/posture/patches/([^/]+)/hosts/[^/]+/[^/]+/?$"), "posture.patch.host_action", "patch_rollout"),
    # M5 server policy. Fixed paths (schema, validate) before {id}: the first match wins.
    ("GET", re.compile(r"^/api/v1/posture/policies/schema/?$"), "posture.policy.schema", "server_policy"),
    ("POST", re.compile(r"^/api/v1/posture/policies/validate/?$"), "posture.policy.validate", "server_policy"),
    ("GET", re.compile(r"^/api/v1/posture/policies/?$"), "posture.policy.list", "server_policy"),
    ("POST", re.compile(r"^/api/v1/posture/policies/?$"), "posture.policy.create", "server_policy"),
    ("GET", re.compile(r"^/api/v1/posture/policies/([^/]+)/?$"), "posture.policy.view", "server_policy"),
    ("PUT", re.compile(r"^/api/v1/posture/policies/([^/]+)/?$"), "posture.policy.update", "server_policy"),
    ("DELETE", re.compile(r"^/api/v1/posture/policies/([^/]+)/?$"), "posture.policy.delete", "server_policy"),
    ("GET", re.compile(r"^/api/v1/posture/policies/([^/]+)/versions/[^/]+/?$"), "posture.policy.version", "server_policy"),
    ("POST", re.compile(r"^/api/v1/posture/policies/([^/]+)/assignments/?$"), "posture.policy.assign", "server_policy"),
    ("DELETE", re.compile(r"^/api/v1/posture/policies/([^/]+)/assignments/[^/]+/?$"), "posture.policy.unassign", "server_policy"),
    ("GET", re.compile(r"^/api/v1/posture/policies/([^/]+)/hosts/?$"), "posture.policy.hosts", "server_policy"),
    ("GET", re.compile(r"^/api/v1/posture/policies/([^/]+)/hosts/[^/]+/?$"), "posture.policy.host", "server_policy"),
    ("POST", re.compile(r"^/api/v1/posture/policies/([^/]+)/check/?$"), "posture.policy.check", "server_policy"),
    ("POST", re.compile(r"^/api/v1/posture/policies/([^/]+)/hosts/[^/]+/check/?$"), "posture.policy.check", "server_policy"),
    ("POST", re.compile(r"^/api/v1/posture/policies/([^/]+)/apply/?$"), "posture.policy.apply", "server_policy"),
    ("POST", re.compile(r"^/api/v1/posture/policies/([^/]+)/hosts/[^/]+/fix/?$"), "posture.policy.fix", "server_policy"),
    ("GET", re.compile(r"^/api/v1/posture/hosts/([^/]+)/policies/?$"), "posture.host.policies", "host"),
    ("GET", re.compile(r"^/api/v1/posture/policy-requests/?$"), "posture.policy_request.list", "policy_request"),
    ("POST", re.compile(r"^/api/v1/posture/policy-requests/([^/]+)/approve/?$"), "posture.policy.approve", "policy_request"),
    ("POST", re.compile(r"^/api/v1/posture/policy-requests/([^/]+)/reject/?$"), "posture.policy.reject", "policy_request"),
    ("POST", re.compile(r"^/api/v1/posture/policy-requests/([^/]+)/cancel/?$"), "posture.policy.cancel", "policy_request"),
    # 4.3 compliance. The resource id is the framework key or nothing.
    ("GET", re.compile(r"^/api/v1/posture/compliance/frameworks/?$"), "posture.compliance.list", "compliance"),
    ("GET", re.compile(r"^/api/v1/posture/compliance/frameworks/([^/]+)/?$"), "posture.compliance.view", "compliance"),
    ("GET", re.compile(r"^/api/v1/posture/compliance/frameworks/([^/]+)/controls/[^/]+/?$"), "posture.compliance.control", "compliance"),
    ("PUT", re.compile(r"^/api/v1/posture/compliance/frameworks/([^/]+)/scope/?$"), "posture.compliance.scope", "compliance"),
    ("GET", re.compile(r"^/api/v1/posture/compliance/benchmarks/?$"), "posture.compliance.benchmarks", "compliance"),
    ("POST", re.compile(r"^/api/v1/posture/compliance/benchmarks/import/?$"), "posture.compliance.import", "compliance"),
    ("DELETE", re.compile(r"^/api/v1/posture/compliance/benchmarks/([^/]+)/?$"), "posture.compliance.delete_scan", "compliance"),
    ("POST", re.compile(r"^/api/v1/posture/compliance/frameworks/([^/]+)/controls/[^/]+/records/?$"), "posture.compliance.record", "compliance"),
    ("GET", re.compile(r"^/api/v1/posture/compliance/records/?$"), "posture.compliance.records", "compliance"),
    ("POST", re.compile(r"^/api/v1/posture/compliance/records/([^/]+)/decision/?$"), "posture.compliance.decide", "compliance"),
    ("DELETE", re.compile(r"^/api/v1/posture/compliance/records/([^/]+)/?$"), "posture.compliance.end_record", "compliance"),
    ("GET", re.compile(r"^/api/v1/posture/compliance/frameworks/([^/]+)/snapshots/?$"), "posture.compliance.snapshots", "compliance"),
    ("POST", re.compile(r"^/api/v1/posture/compliance/frameworks/([^/]+)/snapshots/?$"), "posture.compliance.snapshot", "compliance"),
    ("GET", re.compile(r"^/api/v1/posture/compliance/snapshots/([^/]+)/?$"), "posture.compliance.view_snapshot", "compliance"),
    ("GET", re.compile(r"^/api/v1/posture/compliance/scans/?$"), "posture.compliance.scans", "compliance"),
    ("POST", re.compile(r"^/api/v1/posture/compliance/scans/?$"), "posture.compliance.scan", "compliance"),
    ("DELETE", re.compile(r"^/api/v1/posture/compliance/scans/([^/]+)/?$"), "posture.compliance.cancel_scan", "compliance"),
    ("GET", re.compile(r"^/api/v1/posture/compliance/schedule/?$"), "posture.compliance.view_schedule", "compliance"),
    ("PUT", re.compile(r"^/api/v1/posture/compliance/schedule/?$"), "posture.compliance.schedule", "compliance"),
    # 3.0 change requests. Fixed paths before {id}: the first match wins.
    ("GET", re.compile(r"^/api/v1/changes/email-action/?$"), "changes.link.view", "change_request"),
    ("POST", re.compile(r"^/api/v1/changes/email-action/?$"), "changes.link.use", "change_request"),
    ("GET", re.compile(r"^/api/v1/changes/summary/?$"), "changes.summary", "change_request"),
    ("GET", re.compile(r"^/api/v1/changes/people/?$"), "changes.people", "change_request"),
    ("GET", re.compile(r"^/api/v1/changes/policies(?:/match)?/?$"), "changes.policy.list", "change_policy"),
    ("POST", re.compile(r"^/api/v1/changes/policies/?$"), "changes.policy.create", "change_policy"),
    ("PUT", re.compile(r"^/api/v1/changes/policies/([^/]+)/?$"), "changes.policy.update", "change_policy"),
    ("DELETE", re.compile(r"^/api/v1/changes/policies/([^/]+)/?$"), "changes.policy.delete", "change_policy"),
    ("GET", re.compile(r"^/api/v1/changes/?$"), "changes.list", "change_request"),
    ("POST", re.compile(r"^/api/v1/changes/?$"), "changes.create", "change_request"),
    ("GET", re.compile(r"^/api/v1/changes/([^/]+)(?:/audit\.csv)?/?$"), "changes.view", "change_request"),
    ("PUT", re.compile(r"^/api/v1/changes/([^/]+)/?$"), "changes.edit", "change_request"),
    ("POST", re.compile(r"^/api/v1/changes/([^/]+)/([a-z]+)/?$"), "changes.action", "change_request"),
]


def audit_action(method: str, path: str) -> tuple[str, str, str]:
    for m, rx, action, rtype in _AUDIT_ROUTES:
        if m == method:
            hit = rx.match(path)
            if hit:
                return action, rtype, (hit.group(1) if hit.groups() else "")[:36]
    return f"posture.api.{method.lower()}", "", ""


@app.middleware("http")
async def audit_every_call(request: Request, call_next):
    path = request.url.path
    if not path.startswith("/api/v1/") or path.startswith("/api/v1/internal"):
        return await call_next(request)
    request.state.audit = {}
    request.state.audited = False
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        if not (request.state.audited and status_code < 400):
            # Identity headers are only trusted behind a valid service token —
            # otherwise anyone on the network could write rows in a user's name.
            user_id = username = None
            try:
                verify(request.headers.get("x-service-token", ""), "posture-service", settings.service_jwt_secret)
                user_id = request.headers.get("x-user-id") or None
                username = request.headers.get("x-user-name") or ""
            except ServiceTokenError:
                pass
            action, rtype, rid = audit_action(request.method, path)
            details = dict(request.state.audit.get("details") or {})
            details.update({"method": request.method, "path": path[:200], "status": status_code})
            if user_id is None:
                details["unauthenticated"] = True
            await audit.log_action(
                user_id=user_id, username=username or "", action=action, resource_type=rtype,
                resource_id=rid, details=details,
                ip_address=(request.headers.get("x-real-ip") or (request.client.host if request.client else ""))[:64],
                result="success" if status_code < 400 else ("denied" if status_code in (401, 403) else "failure"),
            )


app.include_router(hosts_router, prefix="/api/v1")
app.include_router(feeds_router, prefix="/api/v1")
app.include_router(findings_router, prefix="/api/v1")
app.include_router(patching_router, prefix="/api/v1")
app.include_router(policies_router, prefix="/api/v1")
app.include_router(proxies_router, prefix="/api/v1")
app.include_router(compliance_router, prefix="/api/v1")
# The public mailed-link routes first: /changes/email-action must not reach /changes/{id}.
app.include_router(changes_public_router, prefix="/api/v1")
app.include_router(changes_router, prefix="/api/v1")


@app.get("/api/v1/internal/plugins", dependencies=[Depends(require_service_token)])
async def internal_plugins():
    """Scanner plugins for api-gateway's Integration page aggregation."""
    return {"plugins": describe_plugins("scanners", scanning.registry(), "posture-service")}


@app.get("/health")
async def health():
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "db": db_ok}


@app.get("/metrics")
async def metrics():
    return _metrics.snapshot()


# X-User-* headers are trusted only when api-gateway signed them
# (libs/servicetoken/gateway.py). Added last, so it is the outermost middleware
# and every other one sees the rebuilt headers.
from libs.servicetoken.gateway import GatewayIdentity  # noqa: E402

app.add_middleware(GatewayIdentity, service="posture-service", public_key=lambda: get_settings().gateway_signing_pub)
