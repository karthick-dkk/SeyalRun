"""Executor: a CIS benchmark scan of one host with the host's own OpenSCAP (4.3).

posture-service names the level, 1 or 2, and nothing else: the script is fixed
(benchmark_scan.sh) and the scan content is what the host has installed. It runs
DETACHED under its op token (host_op_launcher.sh), because a scan can take longer than
an SSH connection lasts: a dropped one re-attaches, and never scans twice.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

from libs.pluginbase import ActionExecutor, RunRequest, RunResult

from app._host_ops import BENCHMARK_ACTION, HostOpError, argv_for
from app._host_session import LOST_ERRORS, HostSession, HostSessionError
from app.plugins.executors.package_ops import host_op_of, run_detached

BENCHMARK_WORKER = (Path(__file__).parent / "benchmark_scan.sh").read_text()


class BenchmarkScanExecutor(ActionExecutor):
    name = BENCHMARK_ACTION
    # One run per host: the Frameworks page shows which scans failed.
    notify_on_success = False
    notify_on_failure = False

    def validate(self, params: dict) -> None:
        return None

    async def execute(self, request: RunRequest, publish_line: Callable) -> RunResult:
        host_id = ""
        try:
            op, args, token, host_id = host_op_of(request)
            argv = argv_for(BENCHMARK_ACTION, op, args)
            session = await HostSession.resolve(host_id, request)
            rc, _ = await run_detached(session, BENCHMARK_WORKER, token, argv, host_id, publish_line)
        except (HostOpError, HostSessionError) as exc:
            return RunResult(ok=False, output=f"[refused] {exc}", exit_code=1)
        except LOST_ERRORS as exc:
            return RunResult(ok=False, output=f"[host:{host_id}] connection failed: {type(exc).__name__}: {exc}", exit_code=255)
        return RunResult(ok=rc == 0, output="", exit_code=rc)

    async def run(self, request: RunRequest) -> RunResult:
        return await self.execute(request, lambda _: asyncio.sleep(0))
