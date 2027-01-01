"""Executor: a CIS benchmark scan of one host with the host's own OpenSCAP (4.3).

posture-service names the level, 1 or 2, and nothing else: the script is fixed
(benchmark_scan.sh) and the scan content is what the host has installed. For the
distributions that do not package a CIS profile, SeyalRun ships the content
(app/content/ssg, pinned by its manifest) and sends it along in the script. It runs
DETACHED under its op token (host_op_launcher.sh), because a scan can take longer than
an SSH connection lasts: a dropped one re-attaches, and never scans twice.
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Callable
from pathlib import Path

from libs.pluginbase import ActionExecutor, RunRequest, RunResult

from app._host_ops import BENCHMARK_ACTION, HostOpError, argv_for
from app._host_session import LOST_ERRORS, HostSession, HostSessionError
from app.plugins.executors.package_ops import MAX_RECONNECTS, RECONNECT_DELAY, host_op_of, run_detached

BENCHMARK_WORKER = (Path(__file__).parent / "benchmark_scan.sh").read_text()
CONTENT = Path(__file__).parents[2] / "content" / "ssg"
MANIFEST = json.loads((CONTENT / "manifest.json").read_text())
SHIPPED = {f["os"]: name for name, f in MANIFEST["files"].items()}
# Runs without root. Its answer only picks one of our own files; the worker looks again for itself.
PROBE = 'ID=; VERSION_ID=; [ -r /etc/os-release ] && . /etc/os-release; printf "SEYALRUN-OS %s %s\\n" "$ID" "$VERSION_ID"\n'


def worker_for(os_name: str) -> str:
    """The script, with the content for that distribution when SeyalRun ships one."""
    name = SHIPPED.get(os_name)
    if name is None:
        return BENCHMARK_WORKER.replace("@@SHIPPED@@", "").replace("@@CONTENT@@", "")
    blob = base64.b64encode((CONTENT / f"{name}.xml.gz").read_bytes()).decode()
    return (BENCHMARK_WORKER.replace("@@SHIPPED@@", f"{name} {MANIFEST['files'][name]['sha256']} {MANIFEST['version']}")
            .replace("@@CONTENT@@", blob))


async def os_of(session: HostSession, label: str, publish: Callable) -> str:
    """"ubuntu 24.04", or "" when the host does not say."""
    found: list[str] = []

    async def on_line(line: str) -> None:
        if line.startswith("SEYALRUN-OS "):
            found.append(line[12:].strip())

    for attempt in range(MAX_RECONNECTS + 1):
        try:
            if await session.run(PROBE, [], on_line, root=False) is not None:
                return found[-1] if found else ""
        except LOST_ERRORS as exc:
            if not isinstance(exc, (ConnectionError, TimeoutError)):
                raise HostSessionError(f"cannot connect: {type(exc).__name__}: {exc}") from exc
        if attempt < MAX_RECONNECTS:
            await publish(f"[host:{label}] no connection, trying again ({attempt + 1}/{MAX_RECONNECTS})")
            await asyncio.sleep(RECONNECT_DELAY)
    raise HostSessionError("could not connect")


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
            worker = await asyncio.to_thread(worker_for, await os_of(session, host_id, publish_line))
            rc, _ = await run_detached(session, worker, token, argv, host_id, publish_line)
        except (HostOpError, HostSessionError) as exc:
            return RunResult(ok=False, output=f"[refused] {exc}", exit_code=1)
        except LOST_ERRORS as exc:
            return RunResult(ok=False, output=f"[host:{host_id}] connection failed: {type(exc).__name__}: {exc}", exit_code=255)
        return RunResult(ok=rc == 0, output="", exit_code=rc)

    async def run(self, request: RunRequest) -> RunResult:
        return await self.execute(request, lambda _: asyncio.sleep(0))
