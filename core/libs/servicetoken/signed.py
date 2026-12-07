"""Per-service Ed25519 caller tokens for inventory's credential secret route.

Every service holds SERVICE_JWT_SECRET, so an HS256 service token only proves
"some SeyalRun service". `/internal/credentials/{id}/secret` hands out host
logins, and with HS256 alone any compromised service (metrics, posture, ...)
could mint `iss=automation-service` and read every credential.

The services that really fetch credentials (CREDENTIAL_SIGNERS) each hold their
own Ed25519 private key; inventory-service holds only the public halves. The
signature therefore proves WHICH service called, and the route checks that
issuer against an allowlist per method.

Keys are single-line values (base64 of DER: PKCS#8 for the private key,
SubjectPublicKeyInfo for the public one), so they survive compose env_file and
systemd EnvironmentFile. ops/ensure-signing-keys.sh generates them and always
derives the public half from the private one.

Not imported by libs.servicetoken's __init__: api-gateway has no
`cryptography`, and it never signs or verifies these.
"""

from __future__ import annotations

import base64
import time

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .token import ServiceTokenError

CREDENTIAL_AUDIENCE = "inventory-service/credential-secret"
HEADER = "X-Caller-Token"
DEFAULT_TTL_SECONDS = 60

# Service name -> env prefix of its key pair (<PREFIX>_SIGNING_KEY / <PREFIX>_SIGNING_PUB).
CREDENTIAL_SIGNERS = {
    "automation-service": "AUTOMATION",
    "terminal-service": "TERMINAL",
}


def _private(value: str) -> Ed25519PrivateKey:
    key = serialization.load_der_private_key(base64.b64decode(value), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ServiceTokenError("signing key is not Ed25519")
    return key


def _public(value: str) -> Ed25519PublicKey:
    key = serialization.load_der_public_key(base64.b64decode(value))
    if not isinstance(key, Ed25519PublicKey):
        raise ServiceTokenError("verify key is not Ed25519")
    return key


def mint_signed(issuer: str, audience: str, private_key: str, subject: str | None = None,
                ttl_seconds: int = DEFAULT_TTL_SECONDS) -> str:
    if not private_key:
        raise ServiceTokenError(f"{issuer} has no signing key")
    now = int(time.time())
    payload = {"iss": issuer, "aud": audience, "iat": now, "exp": now + ttl_seconds}
    if subject:
        payload["sub"] = subject
    return jwt.encode(payload, _private(private_key), algorithm="EdDSA")


def verify_signed(token: str, audience: str, public_keys: dict[str, str], allowed: set[str]) -> dict:
    """Claims of a token signed by one of `allowed` with ITS OWN key.

    The claimed issuer only selects which public key to try; the signature must
    then verify under that key, so claiming another service's name gets nothing.
    """
    try:
        claimed = jwt.decode(token, options={"verify_signature": False}).get("iss")
    except jwt.PyJWTError as exc:
        raise ServiceTokenError(f"malformed caller token: {exc}") from exc
    if claimed not in allowed:
        raise ServiceTokenError(f"{claimed!r} may not call this route")
    pub = public_keys.get(claimed)
    if not pub:
        raise ServiceTokenError(f"no verify key for {claimed}")
    try:
        return jwt.decode(token, _public(pub), algorithms=["EdDSA"], audience=audience, issuer=claimed,
                          options={"require": ["exp", "iat", "iss", "aud"]})
    except (jwt.PyJWTError, ValueError) as exc:
        raise ServiceTokenError(str(exc)) from exc
