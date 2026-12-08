from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

from libs.secrets import require_secrets


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "inventory-service"
    host: str = "0.0.0.0"
    port: int = 8102
    log_level: str = "INFO"
    log_path: str = "/var/log/seyalrun/inventory-service.jsonl"

    db_engine: str = "postgres"  # postgres|mysql
    db_host: str = "127.0.0.1"
    db_port: str = "5432"
    db_user: str = "seyalrun"
    db_password: str = ""
    db_sslmode: str = "require"
    inventory_db_name: str = "seyalrun_inventory"

    service_jwt_secret: str = ""
    # Public half of api-gateway's key: X-User-* headers are trusted only when
    # signed with it (libs/servicetoken/gateway.py). Empty = user requests refused.
    gateway_signing_pub: str = ""
    # Ed25519 key that signs this service's calls to automation-service's /internal
    # endpoints (libs/servicetoken/signed.py). Only inventory-service holds it.
    inventory_signing_key: str = ""
    # Signs identity-service's calls to inventory's vault field API. Only these two
    # services hold it (core/libs/secrets/scope.py); empty = the field API refuses.
    vault_field_secret: str = ""
    # Public halves of the per-service Ed25519 keys that sign calls to the
    # credential secret route (libs/servicetoken/signed.py). Not secret; empty =
    # that service is refused.
    automation_signing_pub: str = ""
    terminal_signing_pub: str = ""
    posture_signing_pub: str = ""
    zabbix_signing_pub: str = ""
    identity_signing_pub: str = ""

    za_vault_password: str = ""
    za_vault_salt: str = ""

    # PCI DSS Phase C — which KeyProvider plugin wraps each credential's per-row
    # DEK (see app/vault.py::encrypt_envelope, app/plugins/kms/). "env" is the
    # only built-in provider today; a future HSM/cloud-KMS plugin registers
    # under its own name and this just needs to point at it.
    kms_provider: str = "env"

    # KMS_PROVIDER=vault_transit — HashiCorp Vault's Transit engine holds the
    # master key (libs/vaultkeys/transit.py). Authenticate with a token, or with
    # AppRole so that an expired token is replaced without a restart.
    vault_addr: str = ""
    vault_token: str = ""
    vault_role_id: str = ""
    vault_secret_id: str = ""
    vault_transit_mount: str = "transit"
    vault_transit_key: str = "seyalrun"
    vault_namespace: str = ""
    vault_cacert: str = ""
    vault_transit_cache_seconds: float = 60.0

    # Reveal token (Feature 6) — signed by identity-service with the shared JWT secret.
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"

    # Password strength (Feature 9) — zxcvbn score below this is "weak".
    weak_credential_threshold: int = 2
    # Rotation (Feature 10)
    rotation_default_days: int = 90

    identity_service_url: str = "http://identity-service:8101"
    automation_service_url: str = "http://automation-service:8105"

    zabbix_api_url: str = ""
    zabbix_api_token: str = ""


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    require_secrets(
        settings,
        "db_password",
        "service_jwt_secret",
        "jwt_secret",
        "za_vault_password",
        "za_vault_salt",
    )
    return settings
