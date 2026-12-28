"""Reads that need a user, or a named service proving itself.

Public list/read routes need a gateway-signed user (libs/servicetoken/gateway.py).
A few are also read by other services with no user in the call (posture lists
hosts for a scan, the Zabbix webhook resolves a host by name, ...). Those
services sign with their OWN Ed25519 key (libs/servicetoken/signed.py), audience
`<callee>/read`, and the route names exactly which services may do so.
"""

from __future__ import annotations

from fastapi import Header, HTTPException, status

from .signed import HEADER, caller_header, public_keys, verify_signed
from .token import ServiceTokenError


def read_audience(service: str) -> str:
    return f"{service}/read"


def read_header(issuer: str, callee: str, private_key: str, subject: str | None = None) -> dict[str, str]:
    """{X-Caller-Token: ...} for a read of `callee`'s routes; {} without a key."""
    return caller_header(issuer, read_audience(callee), private_key, subject)


def user_or_caller(service: str, allowed: set[str], get_settings, extra_audiences: tuple[str, ...] = ()):
    """Dependency: X-User-Id (gateway-signed), else an X-Caller-Token from one of
    `allowed`. 401 with neither, 403 for a token that does not verify, 503 when
    no caller verify key is configured. Returns the user id or 'service:<name>'."""
    audiences = [read_audience(service), *extra_audiences]

    async def dep(x_user_id: str | None = Header(default=None),
                  x_caller_token: str | None = Header(default=None, alias=HEADER)) -> str:
        if x_user_id:
            return x_user_id
        if not x_caller_token:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="a signed-in user is required")
        keys = public_keys(get_settings(), allowed)
        if not keys:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="caller keys are not configured")
        try:
            claims = verify_signed(x_caller_token, audiences, keys, allowed)
        except ServiceTokenError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"caller not accepted: {exc}") from exc
        return f"service:{claims['iss']}"

    return dep
