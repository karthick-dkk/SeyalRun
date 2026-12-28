"""Nothing operational runs an interpreter or a shell inside a service container.

The default service images are Rust on distroless: no Python, no `sh`. 4.2.0-alpha.1
still seeded the administrator with `python -m app.seed`, and the generated
`seyalrunctl`, ops/reset-admin-password.sh, ops/rebaseline-identity-db.sh,
ops/seed-demo.sh, ops/rotate-vault-key.sh and one check of ops/verify-staging.sh
did the same kind of thing, so a fresh install stopped at the seed and the console
tools failed afterwards. Every such tool is now a subcommand of the service's own
binary; these checks keep the scripts and the binaries pointing at each other.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUST = ROOT / "rust/crates"
SCRIPTS = ["install.sh", "README.md", *sorted(str(p.relative_to(ROOT)) for p in (ROOT / "ops").glob("*.sh"))]
# images with no interpreter and no shell (rust/crates/<svc>/Dockerfile: distroless)
DISTROLESS = ["identity-service", "inventory-service", "terminal-service", "recording-service", "posture-service",
              "zabbix-integration-service", "metrics-service", "mcp-server", "api-gateway"]
# script -> (service, subcommand) it must use
TOOLS = {
    "install.sh": [("identity-service", "--seed"), ("inventory-service", "vaultctl"), ("inventory-service", "vault-rewrap"),
                   ("identity-service", "modulesctl")],
    "ops/_staging-bootstrap.sh": [("identity-service", "--seed")],
    "ops/rebaseline-identity-db.sh": [("identity-service", "--seed"), ("identity-service", "audit-verify")],
    "ops/reset-admin-password.sh": [("identity-service", "--seed"), ("identity-service", "hash-password")],
    "ops/seed-demo.sh": [("inventory-service", "seed-demo")],
    "ops/rotate-vault-key.sh": [("inventory-service", "rotate-vault-key")],
}


def _commands(path: str) -> list[str]:
    """The script's compose exec/run commands: comments dropped, continuation lines joined."""
    text = (ROOT / path).read_text().replace("\\\n", " ")
    lines = [l for l in text.splitlines() if not l.lstrip().startswith("#")]
    return [l for l in lines if re.search(r"\b(exec|run)\b", l) and re.search(r"compose|COMPOSE|\bdc\b", l)]


def test_distroless_list_matches_the_dockerfiles():
    found = sorted(d.parent.name for d in RUST.glob("*/Dockerfile") if "distroless" in d.read_text())
    # recording-service is built from rust/Dockerfile
    assert "distroless" in (ROOT / "rust/Dockerfile").read_text()
    assert sorted(set(found) | {"recording-service"}) == sorted(DISTROLESS)


@pytest.mark.parametrize("path", SCRIPTS)
def test_no_interpreter_or_shell_inside_a_distroless_container(path):
    for cmd in _commands(path):
        for svc in DISTROLESS:
            m = re.search(rf"(?<![\w/-]){re.escape(svc)}\s+(\S+)", cmd)
            if not m or "migrate" in cmd.split(svc)[0].split()[-3:]:
                continue
            first = m.group(1).strip("\"'")
            assert first not in ("python", "python3", "sh", "bash", "wget", "curl", "cat", "grep"), f"{path}: {cmd.strip()}"
            if re.search(r"\bexec\b", cmd.split(svc)[0]):
                # exec does not go through the image's ENTRYPOINT: the binary is named
                assert first == f"/{svc}", f"{path}: {cmd.strip()}"


@pytest.mark.parametrize("path,service,sub", [(p, s, c) for p, v in TOOLS.items() for s, c in v])
def test_script_calls_the_binary_subcommand_and_the_binary_has_it(path, service, sub):
    cmds = _commands(path)
    by_exec = [c for c in cmds if re.search(rf"exec\b.*\b{service} /{service} {re.escape(sub)}(\s|$|\")", c)]
    by_run = [c for c in cmds if re.search(rf"run\b.*--entrypoint /{service}\s+{service} {re.escape(sub)}(\s|$|\")", c)]
    assert by_exec or by_run, f"{path} does not run `{service} {sub}`: {cmds}"
    # `run` must replace the entrypoint: with the image's own ENTRYPOINT a leading
    # binary path would be taken as the first argument and the service would start
    for c in cmds:
        if re.search(rf"\brun\b.*\s{service}\s", c) and "migrate" not in c:
            assert f"--entrypoint /{service}" in c, f"{path}: {c.strip()}"
    main = (RUST / service / "src/main.rs").read_text()
    assert f'Some("{sub}")' in main, f"{service} has no `{sub}` subcommand"
    dockerfile = (RUST / service / "Dockerfile").read_text()
    assert f'ENTRYPOINT ["/{service}"]' in dockerfile


def test_staging_capability_check_reads_the_hosts_proc():
    """`exec <svc> sh -c 'grep ... /proc/1/status'` needs a shell the image does not have."""
    src = (ROOT / "ops/verify-staging.sh").read_text()
    assert "sh -c" not in "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
    assert "{{.State.Pid}}" in src and "/proc/\\$pid/status" in src
