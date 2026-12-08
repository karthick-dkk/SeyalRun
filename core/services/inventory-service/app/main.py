from __future__ import annotations

from fastapi import Depends, FastAPI
from sqlalchemy import text

from libs.obsmetrics import ServiceMetrics
from libs.securelog import configure_logging
from libs.pluginbase import describe_plugins, discover_plugins, CredentialKind

from fastapi.responses import JSONResponse

from libs.vaultkeys import KeyServiceUnavailable, VaultSealed

from .api import credentials, hosts, log_backend, rotation, vault_admin, zones
from .config import get_settings
from .deps import require_service_token
from .database import engine

settings = get_settings()
configure_logging(settings.service_name, settings.log_level, settings.log_path)

# Fail closed on the key provider before serving anything. A KMS_PROVIDER that is
# mistyped or names a provider that did not load used to fall back to the .env
# key without a word; now the service does not start, and says why.
from .vault import _key_provider  # noqa: E402

_key_provider()

from contextlib import asynccontextmanager  # noqa: E402


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    await _startup()
    yield


app = FastAPI(title="SeyalRun Inventory Service", version="2.0.0", lifespan=_lifespan)


@app.exception_handler(VaultSealed)
async def _vault_sealed(_request, _exc: VaultSealed):
    # A state, not a fault: every secret is intact, the key is just not in memory.
    return JSONResponse(
        status_code=503,
        content={"detail": "Vault is sealed. Ask an admin to unseal it.", "code": "vault_sealed"},
        headers={"X-Vault-State": "sealed"},
    )


@app.exception_handler(KeyServiceUnavailable)
async def _key_service_down(_request, _exc: KeyServiceUnavailable):
    return JSONResponse(
        status_code=503,
        content={"detail": "Key service is unreachable. Try again shortly.", "code": "vault_unavailable"},
        headers={"X-Vault-State": "unavailable"},
    )


app.include_router(hosts.router, prefix="/api/v1")
app.include_router(credentials.router, prefix="/api/v1")
app.include_router(rotation.router, prefix="/api/v1")
app.include_router(log_backend.router, prefix="/api/v1")
app.include_router(zones.router, prefix="/api/v1")
app.include_router(vault_admin.service_router, prefix="/api/v1")
# Loopback only, and deliberately outside /api/v1: nothing routes to it.
app.include_router(vault_admin.local_router)

_metrics = ServiceMetrics()
app.middleware("http")(_metrics.middleware)


async def _startup() -> None:
    import asyncio

    from .log_shipper import run_shipper

    # Auto-discover credential kind plugins (password, ssh_key, vault_path).
    app.state.credential_kinds = discover_plugins("app.plugins.credentials", CredentialKind)
    # Log shipper: tails the shared seyalrun_logs volume and ships to the configured
    # backend (ES/S3). No-op while backend == local.
    app.state.log_shipper_task = asyncio.create_task(run_shipper())
    # Sealed vault: learn which key it is waiting for. The table is absent until
    # migration 016 has run; the vault endpoints load it again on demand.
    try:
        from .database import SessionLocal

        async with SessionLocal() as session:
            await vault_admin.load_vault_meta(session)
    except Exception:  # noqa: BLE001
        import logging

        logging.getLogger(__name__).warning("vault state not loaded at start-up; will retry on demand")
    if settings.kms_provider == "sealed" and vault_admin.vault_status()["state"] != "unsealed":
        import logging

        logging.getLogger(__name__).warning(
            "VAULT IS %s: stored secrets cannot be read until `seyalrunctl unseal` is run on this server",
            vault_admin.vault_status()["state"].upper(),
        )


async def _vault_state() -> str:
    # The Transit probe is a blocking call to Vault (cached for a few seconds);
    # keep it off the event loop so a slow Vault cannot stall the health check.
    import asyncio

    return (await asyncio.to_thread(vault_admin.vault_status))["state"]


@app.get("/health")
async def health():
    db_ok = True
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    # A sealed vault still answers 200: the service is healthy and must stay up so
    # that it can be unsealed. `vault` says whether stored secrets can be read.
    return {
        "status": "ok" if db_ok else "degraded",
        "service": settings.service_name,
        "db": db_ok,
        "vault": await _vault_state(),
    }


@app.get("/metrics")
async def metrics():
    return _metrics.snapshot()


# ── Integration page: what plugins did this service actually load? ───────────
# Reports the live discovery registry rather than a hand-kept list, so a plugin
# that failed to import cannot show up here as present. api-gateway fans this
# out across services for GET /api/v1/integrations/plugins.
@app.get("/api/v1/internal/plugins", dependencies=[Depends(require_service_token)])
async def internal_plugins():
    out = []
    out += describe_plugins("credentials", getattr(app.state, "credential_kinds", {}) or {}, "inventory-service")
    from .vault import _key_providers
    out += describe_plugins("kms", _key_providers(), "inventory-service")

    return {"service": "inventory-service", "plugins": out}


# X-User-* headers are trusted only when api-gateway signed them
# (libs/servicetoken/gateway.py). Added last, so it is the outermost middleware
# and every other one sees the rebuilt headers.
from libs.servicetoken.gateway import GatewayIdentity  # noqa: E402

app.add_middleware(GatewayIdentity, service="inventory-service", public_key=lambda: get_settings().gateway_signing_pub)
