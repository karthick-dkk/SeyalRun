"""Python half of the b1 executor diff: runs automation_exec_b1_scenarios.json through the
real executors (masking scope as the runner sets it) against the stub inventory and the
throwaway sshd, and prints one JSON line per scenario:
  {"name", "lines", "result": {ok, output, exit_code, details} | "exc": [type, str], "inv": [...]}
Env: INVENTORY_SERVICE_URL, B1_SCENARIOS, B1_SSHD, B1_PASS, B1_KEYFILE, B1_ONLY.
"""
import asyncio, importlib, json, os, secrets, sys, urllib.request

sys.path[:0] = ["/svc", "/"]
from libs.pluginbase import RunRequest  # noqa: E402
from app import _masking  # noqa: E402

CLASSES = {
    "bash_script": ("bash_script", "BashScriptExecutor"),
    "disable_account": ("disable_account", "DisableAccountExecutor"),
    "remove_account": ("remove_account", "RemoveAccountExecutor"),
    "account_push": ("account_push", "AccountPushExecutor"),
    "rotate_secret": ("rotate_secret", "RotateSecretExecutor"),
    "package_ops": ("package_ops", "PackageOpsExecutor"),
    "host_reboot": ("host_reboot", "HostRebootExecutor"),
    "server_policy": ("server_policy", "ServerPolicyExecutor"),
    "posture_facts": ("posture_facts", "PostureFactsExecutor"),
}
INV = os.environ["INVENTORY_SERVICE_URL"]


def http(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    rq = urllib.request.Request(INV + path, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(rq, timeout=10) as r:
        return json.loads(r.read())


def subst(text, token):
    key = open(os.environ["B1_KEYFILE"]).read()
    return (text.replace("@SSHD@", os.environ["B1_SSHD"]).replace("@PASS@", os.environ["B1_PASS"])
            .replace("@KEY@", json.dumps(key)[1:-1]).replace("@TOKEN@", token))


async def main():
    raw = open(os.environ["B1_SCENARIOS"]).read()
    only = os.environ.get("B1_ONLY", "")
    for sc in json.loads(raw)["scenarios"]:
        if only and sc["name"] != only:
            continue
        token = "b1py-" + secrets.token_hex(6)
        doc = json.loads(subst(raw, token))
        sc = next(x for x in doc["scenarios"] if x["name"] == sc["name"])
        http("POST", "/__scenario", doc["inventory"])
        mod, cls = CLASSES[sc["executor"]]
        ex = getattr(importlib.import_module(f"app.plugins.executors.{mod}"), cls)()
        r = sc["request"]
        req = RunRequest(action_type=sc["executor"], target_host_ids=r["target_host_ids"],
                         credential_id=r.get("credential_id"), params=r.get("params", {}),
                         triggered_by=r.get("triggered_by"))
        lines = []

        async def publish(line):
            lines.append(_masking.mask(line))

        async def run():
            _masking.new_scope()
            try:
                res = await ex.execute(req, publish)
                return {"result": {"ok": res.ok, "output": _masking.mask(res.output), "exit_code": res.exit_code,
                                   "details": res.details}}
            except Exception as exc:  # noqa: BLE001
                return {"exc": [type(exc).__name__, _masking.mask(str(exc))]}

        out = await asyncio.create_task(run())
        await asyncio.sleep(0.2)
        print(json.dumps({"name": sc["name"], "token": token, "lines": lines, **out,
                          "inv": http("GET", "/__log")}), flush=True)


asyncio.run(main())
