# Stub extension for the server-policy phase (posture_phase_pol.py), exec'd by posture_stub.py.
# automation-service host runs (policy_check / policy_apply only) and their job runs, with a
# SEYALRUN-POLICY report per op and host. The run id is the token minus "pol-" (the run's uuid),
# so both sides answer the same. Hosts: h-0001 drifts (multi-line file, to exercise the diff),
# h-0002 is compliant; an apply changes two things and leaves a backup.
import base64 as _pb64
import gzip as _pgz

P_RUNS = {}


def _pe(s):
    return _pb64.b64encode(s.encode()).decode()


def _pol_report(op, host):
    recs = ["V\t1", "O\t" + op]
    if op == "apply":
        recs += ["C\t2", "X\tsshd\tPermitRootLogin\t" + _pe("set to no"), "X\tfiles\t/etc/motd\t" + _pe("mode 0644"),
                 "B\t/var/lib/seyalrun/policy-backup/" + host + ".tgz"]
    else:
        recs.append("C\t0")
    if op == "check" and host == "h-0001":
        recs += ["I\tsshd\tPermitRootLogin\tdrift\t" + _pe("no") + "\t" + _pe("yes") + "\t" + _pe(""),
                 "I\tfiles\t/etc/motd\tdrift\t" + _pe("line one\nline two\nline three\n") + "\t"
                 + _pe("line one\nline 2\nline three\nextra\n") + "\t" + _pe("content differs"),
                 "I\tpassword\tlogin.defs: PASS_MAX_DAYS\twarn\t" + _pe("90") + "\t" + _pe("") + "\t" + _pe("not set"),
                 "N\tbob\t1001", "N\tcarol\tx"]
    else:
        recs += ["I\tsshd\tPermitRootLogin\tok\t" + _pe("no") + "\t" + _pe("no") + "\t" + _pe(""),
                 "I\tfiles\t/etc/motd\tok\t" + _pe("mode 0644") + "\t" + _pe("mode 0644") + "\t" + _pe("")]
    recs.append("Z\tend")
    enc = _pb64.b64encode(_pgz.compress(("\n".join(recs) + "\n").encode(), mtime=0)).decode()
    return [f"[host:{host}] SEYALRUN-POLICY-BEGIN v1", *[f"[host:{host}] {enc[i:i + 76]}" for i in range(0, len(enc), 76)],
            f"[host:{host}] SEYALRUN-POLICY-END"]


def default_pol(method, path, q, body):
    body = body if isinstance(body, dict) else {}
    if method == "POST" and path == "/api/v1/internal/posture/host-runs" and str(body.get("op", "")).startswith("policy_"):
        tok, host = str(body.get("token")), str(body.get("host_id"))
        rid = tok[4:] if tok.startswith("pol-") else tok
        op = "apply" if body.get("op") == "policy_apply" else "check"
        if host == "h-0002" and op == "apply":
            P_RUNS[rid] = {"status": "failed", "exit_code": 2, "live": False,
                           "output_lines": [f"[host:{host}] E: could not write /etc/motd", f"[host:{host}] SEYALRUN-RC 2"]}
        else:
            P_RUNS[rid] = {"status": "success", "exit_code": 0, "live": False, "output_lines": _pol_report(op, host)}
        return 200, {"run_id": rid, "status": "queued"}
    if method == "GET" and path.startswith("/api/v1/internal/job-runs/"):
        rid = path.rsplit("/", 1)[1]
        if rid in P_RUNS:
            return 200, {"id": rid, **P_RUNS[rid]}
        return None
    if method == "POST" and path == "/api/v1/internal/notifications":
        return 200, {"ok": True}
    return None
