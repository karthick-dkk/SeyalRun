"""Vault Transit key provider: the real client against a fake Vault.

The fake implements the Transit encrypt/decrypt and AppRole login endpoints with
real AES-GCM, so a wrapped DEK really does need "Vault" to open.
"""

from __future__ import annotations

import base64
import json
import os

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from libs.vaultkeys import KeyServiceDenied, KeyServiceUnavailable, provider_of
from libs.vaultkeys.transit import PROVIDER, TransitClient, TransitConfig


class FakeVault:
    def __init__(self):
        self.key = AESGCM(os.urandom(32))
        self.tokens = {"root-token"}
        self.calls: list[tuple[str, str]] = []  # (path, token)
        self.fail_next: list[object] = []  # status codes or exceptions to serve first
        self.logins = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        token = request.headers.get("X-Vault-Token", "")
        self.calls.append((path, token))
        if self.fail_next:
            f = self.fail_next.pop(0)
            if isinstance(f, Exception):
                raise f
            return httpx.Response(f, json={"errors": ["injected"]})
        body = json.loads(request.content or b"{}")
        if path == "/v1/auth/approle/login":
            if (body.get("role_id"), body.get("secret_id")) != ("role", "secret"):
                return httpx.Response(400, json={"errors": ["invalid role or secret ID"]})
            self.logins += 1
            tok = f"approle-{self.logins}"
            self.tokens.add(tok)
            return httpx.Response(200, json={"auth": {"client_token": tok}})
        if token not in self.tokens:
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if path == "/v1/transit/encrypt/seyalrun":
            nonce = os.urandom(12)
            ct = nonce + self.key.encrypt(nonce, base64.b64decode(body["plaintext"]), None)
            return httpx.Response(200, json={"data": {"ciphertext": "vault:v1:" + base64.b64encode(ct).decode()}})
        if path == "/v1/transit/decrypt/seyalrun":
            try:
                raw = base64.b64decode(body["ciphertext"].removeprefix("vault:v1:"))
                pt = self.key.decrypt(raw[:12], raw[12:], None)
            except Exception:  # noqa: BLE001
                return httpx.Response(400, json={"errors": ["cipher: message authentication failed"]})
            return httpx.Response(200, json={"data": {"plaintext": base64.b64encode(pt).decode()}})
        return httpx.Response(404, json={"errors": ["no handler for route"]})


def _client(vault, **cfg):
    now = [1000.0]
    waits: list[float] = []
    conf = TransitConfig(addr="https://vault.example.test:8200", **{"token": "root-token", **cfg})
    c = TransitClient(conf, transport=httpx.MockTransport(vault.handler), sleep=waits.append, clock=lambda: now[0])
    return c, now, waits


def test_wrap_and_unwrap_go_through_vault_and_the_dek_is_not_in_the_wrapped_text():
    vault = FakeVault()
    c, _, _ = _client(vault, cache_seconds=0)
    dek = os.urandom(32)
    wrapped = c.wrap(dek)
    assert wrapped.startswith("kp1:vault_transit:vault:v1:") and provider_of(wrapped) == PROVIDER
    assert base64.b64encode(dek).decode() not in wrapped
    assert c.unwrap(wrapped) == dek
    assert [p for p, _ in vault.calls] == ["/v1/transit/encrypt/seyalrun", "/v1/transit/decrypt/seyalrun"]
    assert c.wrap(dek) != wrapped
    c.probe()


def test_a_wrapped_key_from_another_vault_or_a_tampered_one_is_a_value_error_not_an_outage():
    a, b = FakeVault(), FakeVault()
    ca, _, _ = _client(a, cache_seconds=0)
    cb, _, _ = _client(b, cache_seconds=0)
    wrapped = ca.wrap(os.urandom(32))
    with pytest.raises(ValueError):
        cb.unwrap(wrapped)
    with pytest.raises(ValueError):
        ca.unwrap("kp1:sealed:AAAA")  # another provider's row


def test_timeouts_and_5xx_are_retried_twice_then_reported_as_unavailable():
    vault = FakeVault()
    c, _, waits = _client(vault, cache_seconds=0)
    vault.fail_next = [503, httpx.ConnectTimeout("slow")]
    dek = os.urandom(32)
    wrapped = c.wrap(dek)  # third attempt succeeds
    assert waits == [0.2, 0.6] and c.unwrap(wrapped) == dek
    vault.fail_next = [503, 500, httpx.ConnectError("down")]
    waits.clear()
    with pytest.raises(KeyServiceUnavailable) as ei:
        c.unwrap(wrapped)
    assert not isinstance(ei.value, KeyServiceDenied) and waits == [0.2, 0.6]
    return c, vault, wrapped, dek, waits


def test_after_an_outage_calls_fail_at_once_for_a_few_seconds_then_recover():
    """These calls run inside request handlers. Without failing fast, every
    request during a Vault outage would wait out three timeouts of its own."""
    c, vault, wrapped, dek, waits = test_timeouts_and_5xx_are_retried_twice_then_reported_as_unavailable()
    now = c._clock.__closure__[0].cell_contents
    n = len(vault.calls)
    waits.clear()
    for _ in range(50):
        with pytest.raises(KeyServiceUnavailable):
            c.unwrap(wrapped)
    assert len(vault.calls) == n and waits == []  # Vault was not called, nothing slept
    now[0] += 5.1
    assert c.unwrap(wrapped) == dek  # and it recovers by itself when Vault does
    # A refusal or a bad ciphertext is an answer, not an outage: no fail-fast after it.
    with pytest.raises(ValueError):
        c.unwrap("kp1:vault_transit:vault:v1:AAAA")
    assert c.unwrap(wrapped) == dek


def test_a_static_token_that_is_refused_is_reported_as_denied_without_retrying():
    vault = FakeVault()
    c, _, waits = _client(vault, token="revoked", cache_seconds=0)
    with pytest.raises(KeyServiceDenied):
        c.wrap(os.urandom(32))
    assert len(vault.calls) == 1 and waits == []


def test_approle_logs_in_and_replaces_an_expired_token_once():
    vault = FakeVault()
    c, _, _ = _client(vault, token="", role_id="role", secret_id="secret", cache_seconds=0)
    dek = os.urandom(32)
    wrapped = c.wrap(dek)
    assert vault.logins == 1
    vault.tokens.discard("approle-1")  # the token expires
    assert c.unwrap(wrapped) == dek
    assert vault.logins == 2
    # Access really removed: one fresh login, still refused, reported as denied.
    vault.tokens.clear()
    real = vault.handler

    def no_new_tokens(request):
        resp = real(request)
        vault.tokens.clear()
        return resp
    c._http = httpx.Client(base_url="https://vault.example.test:8200", transport=httpx.MockTransport(no_new_tokens))
    with pytest.raises(KeyServiceDenied):
        c.unwrap(wrapped)
    assert vault.logins == 3
    bad, _, _ = _client(vault, token="", role_id="role", secret_id="wrong")
    with pytest.raises(KeyServiceDenied):
        bad.wrap(dek)


def test_unwrapped_keys_are_reused_for_the_cache_time_only_and_never_when_it_is_off():
    vault = FakeVault()
    c, now, _ = _client(vault, cache_seconds=60)
    wrapped = c.wrap(os.urandom(32))
    dek = c.unwrap(wrapped)
    n = len(vault.calls)
    assert c.unwrap(wrapped) == dek and len(vault.calls) == n  # served from memory
    now[0] += 61
    assert c.unwrap(wrapped) == dek and len(vault.calls) == n + 1
    vault.tokens.clear()  # access revoked in Vault
    assert c.unwrap(wrapped) == dek  # still inside the cache time: the stated cost
    now[0] += 61
    with pytest.raises(KeyServiceDenied):
        c.unwrap(wrapped)
    vault2 = FakeVault()
    off, _, _ = _client(vault2, cache_seconds=0)
    w = off.wrap(os.urandom(32))
    off.unwrap(w), off.unwrap(w)
    assert len(vault2.calls) == 3


def test_missing_settings_are_named():
    assert TransitConfig(addr="https://v:8200", token="t").problems() == []
    assert TransitConfig(addr="https://v:8200", role_id="r", secret_id="s").problems() == []
    p = TransitConfig(addr="").problems()
    assert any("VAULT_ADDR" in x for x in p) and any("VAULT_TOKEN" in x for x in p)
    assert TransitConfig(addr="vault:8200", token="t").problems()
    assert TransitConfig(addr="https://v:8200", role_id="r").problems()  # AppRole needs both halves


def test_namespace_header_and_token_never_in_the_url():
    vault = FakeVault()
    seen = []
    real = vault.handler

    def spy(request):
        seen.append(request)
        return real(request)
    c = TransitClient(TransitConfig(addr="https://v:8200/", token="root-token", namespace="team-a"),
                      transport=httpx.MockTransport(spy))
    c.wrap(os.urandom(32))
    assert seen[0].headers["X-Vault-Namespace"] == "team-a"
    assert "root-token" not in str(seen[0].url) and str(seen[0].url).startswith("https://v:8200/v1/transit/")
