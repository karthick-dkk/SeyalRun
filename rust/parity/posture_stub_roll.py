# Stub extension for the rollout-engine phase (posture_phase_roll.py), exec'd by posture_stub.py.
# automation-service host runs / hook runs / job runs / notifications, the facts runs of the
# h-roll* test hosts, and zabbix-integration-service problems + maintenance. Run ids are derived
# from what the service sent (the token, or host + template + count), so both sides see the same.
import base64 as _b64
import hashlib as _hl

R_RUNS = {}      # run_id -> answer
R_COUNT = {}


def _rid(prefix, text):
    return prefix + _hl.md5(text.encode()).hexdigest()[:20]


def _payload(kind, recs, host):
    raw = ("\n".join(recs) + "\nZ\tend\n").encode()
    enc = _b64.b64encode(raw).decode()
    return [f"[host:{host}] SEYALRUN-{kind}-BEGIN v1", *[f"[host:{host}] {enc[i:i + 76]}" for i in range(0, len(enc), 76)],
            f"[host:{host}] SEYALRUN-{kind}-END"]


def _facts(host):
    text = ("H\t" + host + "\nM\tdpkg\nK\t5.15.0-91\nR\tID=ubuntu\nR\tVERSION_ID=\"22.04\"\n"
            "I\topenssl\t3.0.3\tamd64\tinstall ok installed\nI\tbash\t5.1\tamd64\tinstall ok installed\nB\t0\t\nZ\tend\n")
    enc = _b64.b64encode(text.encode()).decode()
    return [f"[host:{host}] SEYALRUN-FACTS-BEGIN v1 raw", f"[host:{host}] {enc}", f"[host:{host}] SEYALRUN-FACTS-END"]


def _snap(host, key):
    free_root = "1000" if host == "h-rolld" else "5000000"
    boot = "boot-2" if key.startswith("postcheck") and host == "h-rollb" else "boot-1"
    return _payload("SNAP", ["B\t" + boot, "K\t5.15.0-91", "I\tsystemd", "Y\trunning", "S\tssh.service", "S\tcron.service",
                             "L\t0.0.0.0:22", "D\t/", "D\t/boot", "A\t/\t" + free_root, "A\t/boot\t500000", "A\t/var\t5000000",
                             "U\t0"], host)


def _answer(op, host, key):
    ok = {"status": "success", "exit_code": 0, "live": False}
    if op == "upgrade":
        return {**ok, "output_lines": ["[host:%s] Reading package lists..." % host,
                                       *_payload("PKG", ["M\tapt", "-\topenssl\tamd64\t3.0.2", "+\topenssl\tamd64\t3.0.3"], host)]}
    if op == "snapshot":
        return {**ok, "output_lines": _snap(host, key)}
    if op == "plan":
        return {**ok, "output_lines": _payload("PKG", ["M\tapt", "P\topenssl 3.0.3 jammy-security"], host)}
    if op == "remove":
        return {"status": "failed", "exit_code": 100, "live": False,
                "output_lines": [f"[host:{host}] E: Unable to locate package nothing-here", f"[host:{host}] SEYALRUN-RC 100"]}
    return {**ok, "output_lines": [f"[host:{host}] ok: all good here"]}


# package operations seeded by the phase with a job run already set
R_RUNS["rr-op-p1"] = _answer("upgrade", "h-rollp1", "")
R_RUNS["rr-op-p3"] = {"status": "error", "exit_code": None, "live": False, "output_lines": []}
R_RUNS["rr-op-p4"] = {"status": "running", "live": False}
R_RUNS["rr-op-p5"] = _answer("remove", "h-rollp5", "")
R_RUNS["rr-op-p6"] = {"status": "pending_approval", "live": True}


def default_roll(method, path, q, body):
    body = body if isinstance(body, dict) else {}
    if method == "POST" and path == "/api/v1/internal/posture/host-runs":
        tok, host, op = str(body.get("token")), str(body.get("host_id")), str(body.get("op"))
        rid = _rid("rr-", tok)
        key = tok.rsplit("-", 1)[-1]
        R_RUNS[rid] = _answer(op, host, key)
        return 200, {"run_id": rid, "status": "pending"}
    if method == "POST" and path == "/api/v1/internal/posture/hook-runs":
        host, tid = str(body.get("host_id")), str(body.get("job_template_id"))
        n = R_COUNT[(host, tid)] = R_COUNT.get((host, tid), 0) + 1
        rid = _rid("rh-", f"{host}|{tid}|{n}")
        R_RUNS[rid] = {"status": "success", "exit_code": 0, "live": False,
                       "output_lines": [f"[host:{host}] TASK [check] ok: service healthy", f"[host:{host}] PLAY RECAP ok=1"]}
        return 200, {"run_id": rid, "status": "pending"}
    if method == "POST" and path == "/api/v1/internal/posture/facts-runs":
        ids = body.get("host_ids") or []
        if ids and all(str(h).startswith("h-roll") for h in ids):
            runs = []
            for h in ids:
                n = R_COUNT[("facts", h)] = R_COUNT.get(("facts", h), 0) + 1
                rid = f"rf-{h}-{n}"
                R_RUNS[rid] = {"status": "success", "exit_code": 0, "live": False, "output_lines": _facts(h)}
                runs.append({"host_id": h, "run_id": rid, "status": "pending", "reused": False})
            return 200, {"runs": runs}
        return None
    if method == "GET" and path.startswith("/api/v1/internal/job-runs/"):
        rid = path.rsplit("/", 1)[1]
        if rid in R_RUNS:
            return 200, {"id": rid, **R_RUNS[rid]}
        return None
    if method == "POST" and path == "/api/v1/internal/notifications":
        return 200, {"ok": True}
    if path.startswith("/api/v1/internal/zabbix/"):
        sub = path[len("/api/v1/internal/zabbix"):]
        if method == "GET" and sub == "/problems":
            return 200, {"problems": []}
        if method == "POST" and sub == "/maintenance":
            return 200, {"maintenance_id": 77}
        if method == "DELETE" and sub.startswith("/maintenance/"):
            return 200, {}
    return None
