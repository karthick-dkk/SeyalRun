"""Each secret reaches only the services that read it (core/libs/secrets/scope.py).

Fails when a new secret in .env.example is not classified, when a service's
Settings reads a secret it would be denied, or when a compose file or the
bare-metal unit generator drifts from the map.
"""

from __future__ import annotations

import ast
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from libs.secrets.scope import HOLDERS, SERVICES, withheld_from

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "core"
SECRET_NAME = re.compile(r"SECRET|PASSWORD|TOKEN|PEPPER|SALT|ACCESS_KEY|SIGNING_KEY$")
NOT_SECRET = {"POSTURE_FEED_TRUSTED_KEYS"}  # public keys


def _env_example_keys() -> set[str]:
    keys = set()
    for line in (ROOT / ".env.example").read_text().splitlines():
        m = re.match(r"^#?\s*([A-Z][A-Z0-9_]+)=", line)
        if m:
            keys.add(m.group(1))
    return keys


def _settings_fields(service: str) -> set[str]:
    path = CORE / "services" / service / "app" / "config.py"
    if not path.exists():
        return set()
    tree = ast.parse(path.read_text())
    out = set()
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Settings"):
        for st in cls.body:
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                out.add(st.target.id.upper())
    return out


def test_every_secret_in_env_example_is_classified():
    secrets = {k for k in _env_example_keys() if SECRET_NAME.search(k) and k not in NOT_SECRET}
    missing = sorted(secrets - set(HOLDERS))
    assert not missing, f"add these to core/libs/secrets/scope.py HOLDERS: {missing}"
    assert "REDIS_URL" in HOLDERS  # carries the Redis password


@pytest.mark.parametrize("service", SERVICES)
def test_no_service_is_denied_a_secret_its_settings_read(service):
    fields = _settings_fields(service)
    if service != "mcp-server":
        assert fields, f"no Settings fields found for {service}"
    denied = sorted(set(withheld_from(service)) & fields)
    assert not denied, f"{service} reads {denied} but scope.py withholds them; add it to HOLDERS"


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_compose_blanks_exactly_the_withheld_secrets(compose):
    services = yaml.safe_load((ROOT / compose).read_text())["services"]
    for name in SERVICES:
        svc = services.get(name)
        if svc is None:
            continue
        env = svc.get("environment") or {}
        if not svc.get("env_file"):
            # No .env at all: nothing to withhold, but it must not get secrets another way.
            assert not set(env) & set(HOLDERS), (compose, name, sorted(set(env) & set(HOLDERS)))
            continue
        assert isinstance(env, dict), f"{compose} {name}: environment must be a map"
        blanked = {k for k, v in env.items() if k in HOLDERS and v in ("", None)}
        assert blanked == set(withheld_from(name)), (compose, name, sorted(blanked ^ set(withheld_from(name))))
        for k in HOLDERS:
            if name in HOLDERS[k]:
                assert k not in env or env[k] not in ("", None), (compose, name, k)


def test_systemd_units_unset_the_withheld_secrets(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "packaging/gen-units.py"), str(ROOT / "packaging/services.txt"),
                    str(tmp_path)], check=True)
    for name in SERVICES:
        unit = (tmp_path / f"seyalrun-{name}.service").read_text()
        m = re.search(r"^UnsetEnvironment=(.*)$", unit, re.M)
        unset = set(m.group(1).split()) if m else set()
        assert unset == set(withheld_from(name)), (name, sorted(unset ^ set(withheld_from(name))))


def test_vault_field_secret_is_generated_on_install_and_upgrade():
    install = (ROOT / "install.sh").read_text()
    assert "VAULT_FIELD_SECRET=$(openssl rand -hex 32)" in install
    # Generated for a reused .env too: the block sits outside the fresh-install branch.
    fresh = install.index('cp .env.example .env')
    fresh_end = install.index("\nfi\n", install.index('ok ".env generated'))
    assert not (fresh < install.index("VAULT_FIELD_SECRET=$(openssl") < fresh_end)
    ctl = (ROOT / "packaging/seyalrunctl").read_text()
    assert '"VAULT_FIELD_SECRET": lambda: secrets.token_hex(32)' in ctl


def test_ensure_script_adds_the_secret_once(tmp_path):
    env = tmp_path / ".env"
    env.write_text("FOO=1\nVAULT_FIELD_SECRET=\n")
    script = ROOT / "ops/ensure-vault-field-secret.sh"
    subprocess.run(["bash", str(script), str(env)], check=True, capture_output=True)
    first = re.search(r"^VAULT_FIELD_SECRET=([0-9a-f]{64})$", env.read_text(), re.M)
    assert first, env.read_text()
    subprocess.run(["bash", str(script), str(env)], check=True, capture_output=True)
    assert env.read_text().count("VAULT_FIELD_SECRET=") == 1
    assert first.group(1) in env.read_text()  # never replaced
