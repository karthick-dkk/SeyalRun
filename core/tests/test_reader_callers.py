"""Reads by other services must be signed with the caller's own key (libs/servicetoken/reader.py)."""

from __future__ import annotations

import asyncio
import base64
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fastapi")

from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from libs.servicetoken.reader import read_header, user_or_caller  # noqa: E402
from libs.servicetoken.signed import CREDENTIAL_AUDIENCE, HEADER, mint_signed  # noqa: E402

CORE = Path(__file__).resolve().parents[1]


def _pair():
    k = Ed25519PrivateKey.generate()
    return (base64.b64encode(k.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())).decode(),
            base64.b64encode(k.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).decode())


POSTURE, METRICS_FAKE = _pair(), _pair()
SETTINGS = SimpleNamespace(posture_signing_pub=POSTURE[1], automation_signing_pub="")
dep = user_or_caller("inventory-service", {"posture-service"}, lambda: SETTINGS, (CREDENTIAL_AUDIENCE,))


def _call(user=None, token=None):
    try:
        return asyncio.run(dep(x_user_id=user, x_caller_token=token))
    except HTTPException as exc:
        return exc.status_code


def test_user_passes():
    assert _call(user="u-1") == "u-1"


def test_allowed_service_with_own_key_passes():
    tok = read_header("posture-service", "inventory-service", POSTURE[0])[HEADER]
    assert _call(token=tok) == "service:posture-service"


def test_extra_audience_is_accepted():
    assert _call(token=mint_signed("posture-service", CREDENTIAL_AUDIENCE, POSTURE[0])) == "service:posture-service"


@pytest.mark.parametrize("case", ["none", "other_key", "other_callee", "not_allowed"])
def test_refusals(case):
    if case == "none":
        assert _call() == 401
        return
    if case == "other_key":
        tok = read_header("posture-service", "inventory-service", METRICS_FAKE[0])[HEADER]
    elif case == "other_callee":
        tok = read_header("posture-service", "automation-service", POSTURE[0])[HEADER]
    else:
        tok = read_header("metrics-service", "inventory-service", METRICS_FAKE[0])[HEADER]
    assert _call(token=tok) == 403


def test_no_verify_key_fails_closed():
    d = user_or_caller("inventory-service", {"posture-service"}, lambda: SimpleNamespace(posture_signing_pub=""))
    tok = read_header("posture-service", "inventory-service", POSTURE[0])[HEADER]
    try:
        asyncio.run(d(x_user_id=None, x_caller_token=tok))
    except HTTPException as exc:
        assert exc.status_code == 503


# Callers that read another service's user routes with no user in the call.
SIGNED_READS = {
    "posture-service/app/clients.py": "read_header(",
    "terminal-service/app/api/sessions.py": "read_header(",
    "terminal-service/app/ws/terminal.py": "read_header(",
    "zabbix-integration-service/app/api/webhook.py": "read_header(",
    "identity-service/app/api/auth.py": "read_header(",
    "identity-service/app/api/host_tree.py": "read_header(",
    "inventory-service/app/api/rotation.py": "read_header(",
}


def test_service_reads_are_signed():
    for f, needle in SIGNED_READS.items():
        assert needle in (CORE / "services" / f).read_text(), f


def test_automation_credential_lists_are_signed():
    for f in ("_host_session.py", "api/test_connection.py", "plugins/executors/ansible_playbook.py",
              "plugins/executors/salt_ssh.py", "plugins/executors/bash_script.py", "_account_ops.py"):
        src = (CORE / "services/automation-service/app" / f).read_text()
        for call in re.findall(r'get\(f?"/api/v1/credentials",[^)]*\)', src, re.S):
            assert "caller_headers(" in call, f"{f}: {call}"


def test_deeply_nested_token_is_refused_not_crashed():
    import json as _json
    deep = "[" * 20000 + "]" * 20000
    hdr = base64.urlsafe_b64encode(_json.dumps({"alg": "EdDSA", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(('{"iss":"posture-service","x":' + deep + "}").encode()).rstrip(b"=").decode()
    assert _call(token=f"{hdr}.{body}.sig") in (401, 403)
