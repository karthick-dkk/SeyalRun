"""Ask identity-service which modules are off, with a short cache.

For services that have work nobody calls (a webhook receiver, a background
shipper) and therefore cannot rely on the gateway refusing the request. The
third-party imports are inside the functions so that importing libs.modules
itself stays free of them.
"""

from __future__ import annotations

import logging
import time

logger = logging.getLogger(__name__)


class ModuleState:
    """``await state.enabled("zabbix")``.

    Cached for ``ttl`` seconds. A failed lookup keeps the last answer; if there
    has never been one, every module counts as on (identity-service is then
    unreachable, and a fresh install has nothing switched off).
    """

    def __init__(self, service: str, identity_url, secret, *, ttl: float = 20.0, clock=time.monotonic) -> None:
        self._service, self._url, self._secret = service, identity_url, secret  # url/secret: callables
        self._ttl, self._clock = ttl, clock
        self._disabled: frozenset[str] | None = None
        self._at = 0.0

    async def _fetch(self) -> frozenset[str] | None:
        import httpx

        from libs.servicetoken import mint

        try:
            token = mint(self._service, "identity-service", self._secret())
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.get(f"{self._url()}/api/v1/internal/modules", headers={"X-Service-Token": token})
            if r.status_code != 200:
                return None
            return frozenset((r.json() or {}).get("disabled") or [])
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("module state fetch failed: %s", type(exc).__name__)
            return None

    async def enabled(self, key: str) -> bool:
        now = self._clock()
        if self._disabled is None or now - self._at >= self._ttl:
            fetched = await self._fetch()
            if fetched is not None:
                self._disabled = fetched
            self._at = now
        return key not in (self._disabled or frozenset())
