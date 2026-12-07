"""Which service may hold which secret (4.1).

Every container used to receive the whole `.env`, so one compromised service
held every other service's keys. Plain settings still come from `.env`, but
each secret below reaches only the services listed for it: the compose files
blank it (`KEY: ""`) in every other service, and the bare-metal units unset it.

This map is the single source of truth. `tests/test_secret_scope.py` fails when
- a secret in `.env.example` is missing here,
- a service's Settings reads a secret it is not listed for (it would be blanked),
- a compose file or the systemd unit generator disagrees with this map.
"""

from __future__ import annotations

SERVICES = (
    "identity-service",
    "inventory-service",
    "terminal-service",
    "recording-service",
    "api-gateway",
    "automation-service",
    "zabbix-integration-service",
    "metrics-service",
    "posture-service",
    # Forwards each agent's PAT to the gateway and holds no secret of its own.
    # (Compose gives it no .env at all; the bare-metal unit unsets every secret.)
    "mcp-server",
)

_ALL = frozenset(SERVICES) - {"mcp-server"}

HOLDERS: dict[str, frozenset[str]] = {
    "DB_PASSWORD": _ALL - {"api-gateway"},
    # Carries the Redis password; REDIS_PASSWORD itself is only for the redis container.
    "REDIS_URL": frozenset({"api-gateway", "automation-service", "identity-service", "terminal-service",
                            "zabbix-integration-service"}),
    "REDIS_PASSWORD": frozenset(),
    "JWT_SECRET": frozenset({"identity-service", "inventory-service"}),
    "SERVICE_JWT_SECRET": _ALL,
    "API_TOKEN_PEPPER": frozenset({"identity-service"}),
    "ZA_VAULT_PASSWORD": frozenset({"identity-service", "inventory-service"}),
    "ZA_VAULT_SALT": frozenset({"identity-service", "inventory-service"}),
    # Signs identity-service's calls to the vault field API (seal/open MFA seeds and
    # mail credentials). SERVICE_JWT_SECRET cannot: every service holds it.
    "VAULT_FIELD_SECRET": frozenset({"identity-service", "inventory-service"}),
    # Per-service Ed25519 keys (libs/servicetoken/signed.py) for inventory's credential
    # secret route and automation-service's /internal endpoints
    # (libs/servicetoken/signed.py): each private key stays with its own service, or
    # the signature would again prove nothing about who is calling. The *_SIGNING_PUB
    # halves are public and need no scope.
    "AUTOMATION_SIGNING_KEY": frozenset({"automation-service"}),
    "TERMINAL_SIGNING_KEY": frozenset({"terminal-service"}),
    "IDENTITY_SIGNING_KEY": frozenset({"identity-service"}),
    "INVENTORY_SIGNING_KEY": frozenset({"inventory-service"}),
    "ZABBIX_SIGNING_KEY": frozenset({"zabbix-integration-service"}),
    "POSTURE_SIGNING_KEY": frozenset({"posture-service"}),
    # Signs the user identity api-gateway forwards (libs/servicetoken/gateway.py):
    # with it, any service could claim to be any user.
    "GATEWAY_SIGNING_KEY": frozenset({"api-gateway"}),
    "ZABBIX_API_TOKEN": frozenset({"identity-service", "inventory-service", "zabbix-integration-service"}),
    "ZABBIX_WEBHOOK_HMAC_SECRET": frozenset({"zabbix-integration-service"}),
    "ZABBIX_MODULE_SECRET": frozenset({"identity-service"}),
    # Vault Transit login (KMS_PROVIDER=vault_transit).
    "VAULT_TOKEN": frozenset({"inventory-service"}),
    "VAULT_SECRET_ID": frozenset({"inventory-service"}),
    "S3_ACCESS_KEY_ID": frozenset({"recording-service"}),
    "S3_SECRET_ACCESS_KEY": frozenset({"recording-service"}),
}


def withheld_from(service: str) -> list[str]:
    """Secrets this service must not receive, sorted."""
    return sorted(k for k, holders in HOLDERS.items() if service not in holders)
