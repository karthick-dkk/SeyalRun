"""For the opt-in DB tests: send X-User-* the way api-gateway does, signed.

Services drop identity headers without a gateway signature (libs/servicetoken/gateway.py).
Import this only after the POSTURE_TEST_DB_HOST check: it sets GATEWAY_SIGNING_PUB."""

from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

import httpx
import jwt
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from libs.servicetoken.gateway import gateway_identity_header  # noqa: E402
from libs.servicetoken.signed import AUTOMATION_INTERNAL_AUDIENCE, HEADER, SIGNERS, mint_signed  # noqa: E402


def _pair():
    k = Ed25519PrivateKey.generate()
    return (base64.b64encode(k.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())).decode(),
            base64.b64encode(k.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).decode())


# One key pair per signing service, as ops/ensure-signing-keys.sh makes them.
KEYS = {svc: _pair() for svc in SIGNERS}
for _svc, _prefix in SIGNERS.items():
    os.environ[f"{_prefix}_SIGNING_KEY"], os.environ[f"{_prefix}_SIGNING_PUB"] = KEYS[_svc]
PRIV, PUB = KEYS["api-gateway"]


def automation_caller(issuer: str) -> dict[str, str]:
    """X-Caller-Token for automation-service's /internal routes."""
    return {HEADER: mint_signed(issuer, AUTOMATION_INTERNAL_AUDIENCE, KEYS[issuer][0])}


class SignedTransport(httpx.ASGITransport):
    """Signs for the service the X-Service-Token is addressed to."""

    async def handle_async_request(self, request):
        h = request.headers
        if h.get("x-user-id") and h.get("x-service-token") and "x-gateway-identity" not in h:
            aud = jwt.decode(h["x-service-token"], options={"verify_signature": False, "verify_aud": False})["aud"]
            h.update(gateway_identity_header(aud, dict(h), PRIV, request.method, request.url.path))
        return await super().handle_async_request(request)
