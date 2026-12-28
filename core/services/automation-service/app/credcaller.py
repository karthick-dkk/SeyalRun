"""X-Caller-Token for inventory's credential secret route.

inventory-service accepts a credential fetch only with a token signed by this
service's own Ed25519 key (libs/servicetoken/signed.py), on top of the shared
HS256 service token. Minted fresh per request, like the service token.
"""

from __future__ import annotations

from libs.servicetoken.signed import CREDENTIAL_AUDIENCE, HEADER, mint_signed

from app.config import get_settings


def caller_headers(subject: str | None = None) -> dict[str, str]:
    """No key configured -> no header: inventory then refuses with 403, which the
    call sites already report as a failed credential lookup."""
    key = get_settings().automation_signing_key
    if not key:
        return {}
    return {HEADER: mint_signed("automation-service", CREDENTIAL_AUDIENCE, key, subject=subject)}
