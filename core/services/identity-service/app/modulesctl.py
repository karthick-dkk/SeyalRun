"""Host-console control of the module switches.

Run inside identity-service (seyalrunctl does this for you):

    python -m app.modulesctl list
    python -m app.modulesctl off <module> --reason "why"
    python -m app.modulesctl on  <module> --reason "why"

The same state and the same audit entries as Admin > Modules. Being able to run
a command on the server is the authority here, so there is no password prompt;
the audit entry names `host-console` as the actor.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone

from libs import modules

USAGE = "usage: python -m app.modulesctl list | on <module> --reason TEXT | off <module> --reason TEXT"


def parse(argv: list[str]) -> tuple[str, str, str]:
    """(command, module key, reason). Raises ValueError with what is wrong."""
    if not argv or argv[0] == "list":
        return "list", "", ""
    cmd = argv[0]
    if cmd not in ("on", "off"):
        raise ValueError(USAGE)
    if len(argv) < 2:
        raise ValueError(f"which module? one of: {', '.join(m.key for m in modules.MODULES)}")
    key = argv[1]
    if key not in modules.BY_KEY:
        raise ValueError(f"unknown module {key!r}; one of: {', '.join(m.key for m in modules.MODULES)}")
    reason = ""
    rest = argv[2:]
    for i, a in enumerate(rest):
        if a.startswith("--reason="):
            reason = a.split("=", 1)[1]
        elif a == "--reason" and i + 1 < len(rest):
            reason = rest[i + 1]
    if len(reason.strip()) < 3:
        raise ValueError('a reason is required: --reason "why"')
    return cmd, key, reason.strip()


def table(state: dict) -> str:
    rows = modules.describe(state)
    width = max(len(r["key"]) for r in rows)
    lines = []
    for r in rows:
        who = f"  ({'on' if r['enabled'] else 'off'} since {r['changed_at']} by {r['changed_by']})" if r["changed_at"] else ""
        lines.append(f"  {r['key']:<{width}}  {'on ' if r['enabled'] else 'OFF'}  {r['label']}{who}")
    return "\n".join(lines)


async def run(argv: list[str]) -> int:
    from .api.modules import load_state, save_state
    from .audit import log_action
    from .database import SessionLocal, engine

    try:
        cmd, key, reason = parse(argv)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        async with SessionLocal() as session:
            state = await load_state(session)
            if cmd == "list":
                print(table(state))
                return 0
            enabled = cmd == "on"
            was = modules.is_enabled(state, key)
            at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            new_state = modules.set_enabled(state, key, enabled, by="host-console", at=at, reason=reason)
            await save_state(session, new_state)
            await log_action(session, user_id=None, username="host-console",
                             action="module.enable" if enabled else "module.disable", resource_type="module",
                             resource_id=key, details={"reason": reason, "was_enabled": was,
                                                       "label": modules.BY_KEY[key].label},
                             ip_address="127.0.0.1", result="success")
            print(f"{modules.BY_KEY[key].label}: {'on' if enabled else 'off'}. Takes effect within about 30 seconds.")
            return 0
    finally:
        await engine.dispose()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run(sys.argv[1:])))
