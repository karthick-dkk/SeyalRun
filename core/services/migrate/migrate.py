#!/usr/local/bin/python
"""seyalrun-migrate <service> [alembic arguments]

Runs one service's Alembic migrations the way that service's own Python image
did: from the service's directory (so alembic.ini, migrations/env.py and
app.config resolve as before) and with the service's environment, i.e. the
secrets core/libs/secrets/scope.py withholds from that service are blanked, as
compose blanks them for the service container.

    seyalrun-migrate identity-service            # alembic upgrade head
    seyalrun-migrate identity-service current    # alembic current
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path("/migrate")


def services() -> list[str]:
    return sorted(p.parent.name for p in ROOT.glob("*-service/alembic.ini"))


def usage(message: str = "") -> None:
    if message:
        print(f"seyalrun-migrate: {message}", file=sys.stderr)
    print("usage: seyalrun-migrate <service> [alembic arguments, default: upgrade head]", file=sys.stderr)
    print("services: " + " ".join(services()), file=sys.stderr)
    sys.exit(2)


def main(argv: list[str]) -> None:
    if not argv or argv[0] in ("-h", "--help", "help"):
        usage()
    svc = argv[0] if argv[0].endswith("-service") else argv[0] + "-service"
    if svc not in services():
        usage(f"unknown service '{argv[0]}'")
    args = argv[1:] or ["upgrade", "head"]

    sys.path.insert(0, str(ROOT))
    from libs.secrets.scope import withheld_from

    for key in withheld_from(svc):
        os.environ[key] = ""
    os.chdir(ROOT / svc)
    os.execv(sys.executable, [sys.executable, "-m", "alembic", *args])


if __name__ == "__main__":
    main(sys.argv[1:])
