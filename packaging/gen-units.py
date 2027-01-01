#!/usr/bin/env python3
"""Write one systemd unit per service, plus seyalrun.target, from services.txt.

    gen-units.py packaging/services.txt <output dir>

Generated rather than hand-kept: ten near-identical unit files drift, and the
hardening below has to be the same for every service.
"""

from __future__ import annotations

import sys
from pathlib import Path

# The secret scope map lives with the services (core/libs/secrets/scope.py). It is
# loaded by path: this script runs at package build time, before any install.
_SCOPE = Path(__file__).resolve().parent.parent / "core/libs/secrets/scope.py"
if not _SCOPE.exists():  # inside the package build container
    _SCOPE = Path("/opt/seyalrun/libs/secrets/scope.py")
_ns: dict = {}
exec(compile(_SCOPE.read_text(), str(_SCOPE), "exec"), _ns)
withheld_from = _ns["withheld_from"]
SCOPED = set(_ns["SERVICES"])

# Options that differ per service. Everything else is common.
EXTRA = {
    # Holds the unsealed vault master key. Its own user (other services cannot
    # read its memory or its control token), and a private runtime directory for
    # the token that authorises `seyalrunctl unseal`.
    "inventory-service": [
        "RuntimeDirectory=seyalrun-vault",
        "RuntimeDirectoryMode=0700",
        "Environment=VAULT_LOCAL_TOKEN_FILE=/run/seyalrun-vault/local.token",
    ],
    "posture-service": [
        "Environment=TMPDIR=/var/lib/seyalrun/posture/uploads",
        "ExecStartPre=/bin/mkdir -p /var/lib/seyalrun/posture/uploads",
    ],
    "mcp-server": ["Environment=GATEWAY_URL=http://127.0.0.1:8000"],
}
# Started after, and so stopped before: a stopping terminal-service sends the recordings of
# its live sessions, which needs recording-service still up (and, on an upgrade, still the old one).
AFTER = {"terminal-service": ["recording-service"]}
UVICORN_EXTRA = {"posture-service": " --workers 1"}

UNIT = """\
[Unit]
Description=SeyalRun {name}
Documentation=https://github.com/karthick-dkk/SeyalRun
After=network-online.target{after}
Wants=network-online.target
PartOf=seyalrun.target
ConditionPathExists=/etc/seyalrun/seyalrun.env

[Service]
# Type=simple, not exec: RHEL 8 ships systemd 239, which does not know Type=exec.
Type=simple
User={user}
Group=seyalrun
EnvironmentFile=/etc/seyalrun/seyalrun.env
{unset}# The settings file holds every service's secrets: systemd reads it, the service may not.
InaccessiblePaths=-/etc/seyalrun/seyalrun.env
{extra}ExecStart=/opt/seyalrun/bin/seyalrun-run {name} -m uvicorn app.main:app --host 127.0.0.1 --port {port}{uvicorn_extra}
Restart=on-failure
RestartSec=3
# Log files are shared between the two service users through the group.
UMask=0007

# Same posture as the containers: no new privileges, no capabilities, and a
# read-only system apart from the service's own log and data directories.
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictNamespaces=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
ReadWritePaths={rw}

[Install]
WantedBy=seyalrun.target
"""

TARGET = """\
[Unit]
Description=SeyalRun (all services)
Documentation=https://github.com/karthick-dkk/SeyalRun
Wants={wants}
After=network-online.target

[Install]
WantedBy=multi-user.target
"""


def services(path: str) -> list[tuple[str, int, str]]:
    out = []
    for line in Path(path).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, port, user = line.split()
            out.append((name, int(port), user))
    return out


def unit_name(service: str) -> str:
    return f"seyalrun-{service}.service"


def render(name: str, port: int, user: str) -> str:
    extra = "".join(f"{line}\n" for line in EXTRA.get(name, []))
    # The vault account gets the log directory and nothing else to write to.
    rw = "/var/log/seyalrun" if user != "seyalrun" else "/var/log/seyalrun /var/lib/seyalrun"
    withheld = withheld_from(name) if name in SCOPED else []
    # Secrets this service may not hold (core/libs/secrets/scope.py). Services
    # that share the `seyalrun` user can still read each other's /proc/*/environ,
    # so between those this is not a boundary; the settings file itself is root-only.
    unset = f"UnsetEnvironment={' '.join(withheld)}\n" if withheld else ""
    return UNIT.format(name=name, port=port, user=user, extra=extra, rw=rw, unset=unset,
                       uvicorn_extra=UVICORN_EXTRA.get(name, ""),
                       after="".join(f" {unit_name(n)}" for n in AFTER.get(name, [])))


def main(argv: list[str]) -> int:
    svcs = services(argv[1])
    out = Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    for name, port, user in svcs:
        (out / unit_name(name)).write_text(render(name, port, user))
    (out / "seyalrun.target").write_text(TARGET.format(wants=" ".join(unit_name(n) for n, _, _ in svcs)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
