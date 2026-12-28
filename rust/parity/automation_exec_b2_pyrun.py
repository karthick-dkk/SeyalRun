"""Run the b2 scenarios through the REAL Python executors (ansible_playbook, salt_ssh_*,
run_ansible_playbook) against the stub inventory + stub binaries, recording published lines
(masked like runner.publish_line), the result or exception, inventory requests, every stub
invocation, and (for cancellation scenarios) which processes / tempdirs outlived the run.

  python automation_exec_b2_pyrun.py scenarios.json out.jsonl
Env: INVENTORY_SERVICE_URL, SERVICE_JWT_SECRET, DB_PASSWORD, AUTOMATION_SIGNING_KEY,
     B2_STUB_DIR, B2_STUB_LOG, B2_INV (stub server base URL).
"""

import asyncio
import json
import os
import sys
import time
import urllib.request

from libs.pluginbase import RunRequest

from app import _masking
from app.config import get_settings
from app.plugins.executors.ansible_playbook import AnsiblePlaybookExecutor, run_ansible_playbook
from app.plugins.executors.salt_ssh import SaltSshCommandExecutor, SaltSshStateExecutor

EXECUTORS = {"ansible_playbook": AnsiblePlaybookExecutor(), "salt_ssh_command": SaltSshCommandExecutor(),
             "salt_ssh_state": SaltSshStateExecutor()}
INV = os.environ["B2_INV"]
LOG = os.environ["B2_STUB_LOG"]
BASE_PATH = os.environ["PATH"]


def http(method, path, body=None):
    req = urllib.request.Request(INV + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


def stub_records():
    try:
        with open(LOG) as f:
            return [json.loads(x) for x in f if x.strip()]
    except FileNotFoundError:
        return []


def alive(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def tmpdirs(recs):
    out = set()
    for r in recs:
        if r.get("stub") in ("ansible-playbook", "salt-ssh") and r.get("cwd"):
            out.add(r["cwd"])
        if r.get("stub") == "ansible-vault" and (r.get("env") or {}).get("HOME"):
            out.add(r["env"]["HOME"])
        if r.get("stub") == "ssh-agent" and r.get("argv"):
            out.add(os.path.dirname(r["argv"][-1]))
    return sorted(out)


async def wait_running(timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if any(r.get("event") == "running" for r in stub_records()):
            return True
        await asyncio.sleep(0.05)
    return False


async def run_one(sc):
    with open(os.path.join(os.environ["B2_STUB_DIR"], "current.json"), "w") as f:
        json.dump(sc, f)
    http("POST", "/__scenario", sc.get("inventory", {}))
    open(LOG, "w").close()
    os.environ["PATH"] = sc.get("path", BASE_PATH)
    # The scenario's own setting, read once into the cached settings and kept out of the children's environment.
    os.environ["SSH_KNOWN_HOSTS_PATH"] = sc.get("known_hosts", "")
    get_settings.cache_clear()
    get_settings()
    del os.environ["SSH_KNOWN_HOSTS_PATH"]
    lines = []
    direct = sc["executor"] == "run_ansible_playbook"
    if direct:
        _masking._scope.set(None)

        async def publish_line(line):
            lines.append(line)
        d = sc["direct"]
        coro = run_ansible_playbook([tuple(h) for h in d["hosts"]], d["playbook"], publish_line)
    else:
        _masking.new_scope()

        async def publish_line(line):
            lines.append(_masking.mask(line))
        r = sc["request"]
        req = RunRequest(action_type=sc["executor"], target_host_ids=r.get("target_host_ids", []),
                         credential_id=r.get("credential_id"), params=r.get("params", {}),
                         triggered_by=r.get("triggered_by"))
        coro = EXECUTORS[sc["executor"]].execute(req, publish_line)
    rec = {"name": sc["name"]}
    if sc.get("cancel"):
        task = asyncio.ensure_future(coro)
        rec["saw_running"] = await wait_running()
        task.cancel()
        try:
            await task
            rec["result"] = "not cancelled"
        except asyncio.CancelledError:
            rec["result"] = "cancelled"
        except Exception as e:  # noqa: BLE001
            rec["error"] = str(e)
        await asyncio.sleep(7)
    else:
        try:
            res = await coro
            rec["result"] = {"ok": res.ok, "output": _masking.mask(res.output) if not direct else res.output,
                             "exit_code": res.exit_code, "details": res.details}
        except Exception as e:  # noqa: BLE001
            rec["error"] = "[error] " + (_masking.mask(str(e)) if not direct else str(e))
        await asyncio.sleep(0.5)
    recs = stub_records()
    rec["lines"] = lines
    rec["http"] = http("GET", "/__log")
    rec["stubs"] = recs
    pids = {}
    for s in recs:
        if "pid" in s and "event" not in s:
            pids.setdefault(s["stub"], s["pid"])
        if s.get("grandchild"):
            pids["grandchild"] = s["grandchild"]
    rec["alive"] = {k: alive(v) for k, v in sorted(pids.items())}
    rec["tmp_exists"] = [os.path.exists(t) for t in tmpdirs(recs)]
    os.environ["PATH"] = BASE_PATH
    return rec


async def main():
    scenarios = json.load(open(sys.argv[1]))
    only = os.environ.get("B2_ONLY")
    with open(sys.argv[2], "w") as out:
        for sc in scenarios:
            if only and sc["name"] != only:
                continue
            rec = await run_one(sc)
            out.write(json.dumps(rec) + "\n")
            out.flush()
            print("py", sc["name"], file=sys.stderr)


if __name__ == "__main__":
    asyncio.run(main())
