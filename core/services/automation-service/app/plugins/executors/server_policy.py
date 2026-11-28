"""Executor: check a host against its server policy, or apply it (3.0 M5).

posture-service sends the policy as data ({"content", "label"}); it never supplies
code. The policy is validated again here (libs/serverpolicy) and rendered into the
spec the fixed worker (server_policy.sh) reads. Only this process knows which
account and auth method SeyalRun logs in with, so the lock-out rail starts here:
an apply that would cut off that login is refused before anything connects, and
the worker checks the rest on the host (sshd -T for that account, its groups).

policy_check is read-only and runs in the SSH session. policy_apply runs DETACHED
under its op token (host_op_launcher.sh), like a package operation: a dropped
connection never leaves half a change, and the same token never applies twice.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

from libs import serverpolicy
from libs.pluginbase import ActionExecutor, RunRequest, RunResult

from app._host_ops import POLICY_ACTION, HostOpError, argv_for
from app._host_session import LOST_ERRORS, HostSession, HostSessionError
from app.plugins.executors.package_ops import host_op_of, run_detached

POLICY_WORKER = (Path(__file__).parent / "server_policy.sh").read_text()


def login_of(session: HostSession) -> tuple[str, str]:
    """(account, auth method) SeyalRun uses for this host."""
    if not serverpolicy.NAME.match(session.username) and session.username != "root":
        raise HostOpError(f"cannot check a policy against the login account {session.username[:40]!r}: "
                          "only plain local account names are supported")
    return session.username, "publickey" if session._secret_type == "ssh_key" else "password"


class ServerPolicyExecutor(ActionExecutor):
    name = POLICY_ACTION
    # Nightly checks are one run per host and policy; posture-service reports drift itself.
    notify_on_success = False
    notify_on_failure = False

    def validate(self, params: dict) -> None:
        return None

    async def execute(self, request: RunRequest, publish_line: Callable) -> RunResult:
        try:
            op, args, token, host_id = host_op_of(request)
            _, spec = argv_for(POLICY_ACTION, op, args)
            session = await HostSession.resolve(host_id, request)
            login, auth = login_of(session)
            if op == "policy_apply":
                problems = serverpolicy.lockout_problems(serverpolicy.normalize(args["content"]), login, auth)
                if problems:
                    raise HostOpError("the policy would lock SeyalRun out of this host: " + "; ".join(problems))
            argv = [op, login, auth, spec]
            if op == "policy_check":
                async def line(text: str) -> None:
                    await publish_line(f"[host:{host_id}] {text}")
                rc = await session.run(POLICY_WORKER, ["--direct", *argv], line, root=True)
                return RunResult(ok=rc == 0, output="", exit_code=255 if rc is None else rc)
            rc, _ = await run_detached(session, POLICY_WORKER, token, argv, host_id, publish_line)
        except (HostOpError, HostSessionError) as exc:
            return RunResult(ok=False, output=f"[refused] {exc}", exit_code=1)
        except LOST_ERRORS as exc:
            return RunResult(ok=False, output=f"[host:{host_id}] connection failed: {type(exc).__name__}: {exc}",
                             exit_code=255)
        return RunResult(ok=rc == 0, output="", exit_code=rc)

    async def run(self, request: RunRequest) -> RunResult:
        return await self.execute(request, lambda _: asyncio.sleep(0))
