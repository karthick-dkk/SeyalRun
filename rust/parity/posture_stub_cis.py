# Stub extension for the scans of the compliance phase (posture_phase_compliance.py), exec'd by posture_stub.py:
# automation-service's host runs of the op cis_scan. What a host "answers" depends on the host, the level and how often
# it was asked, so both sides see the same. The results are the real fixtures, dated yesterday noon.
import base64 as _cb
import datetime as _cdt
import gzip as _cgz
import hashlib as _ch

CIS_TURN, CIS_RUNS = {}, {}
CIS_PLAN = {("h-0001", 2): ["ok", "again", "damaged", "empty", "not_xml", "ok"], ("h-0002", 2): ["reason", "gone", "rejected", "tail", "twice", "timeout"],
            ("h-0001", 1): ["level 2", "ok", "ok"], ("h-0002", 1): ["nothing applies", "cancelled", "ok"]}


def _cis_file(level, tag=""):
    x = open(f"/fixtures/ubuntu2404-cis-l{level}.xml", encoding="utf-8").read()
    when = (_cdt.datetime.now(_cdt.timezone.utc) - _cdt.timedelta(days=1)).replace(hour=12, minute=len(tag), second=0, microsecond=0)   # two scans of one moment have no order
    i = x.index('end-time="') + 10
    return x[:i] + when.isoformat() + x[x.index('"', i):] + f"<!-- {tag} -->"


def _cis_out(host, text, sha=None):
    raw = text.encode()
    enc = _cb.b64encode(_cgz.compress(raw, mtime=0)).decode()
    lines = ["scanner: OpenSCAP command line tool (oscap) 1.3.9", f"SEYALRUN-SCAN-BEGIN v1 gz {sha or _ch.sha256(raw).hexdigest()} {len(raw)}",
             *[enc[i:i + 60000] for i in range(0, len(enc), 60000)], "SEYALRUN-SCAN-END"]
    return [f"[host:{host}] {x}" for x in lines]


def _cis_job(host, level, what):
    ok = {"status": "success", "exit_code": 0}
    say = lambda *x: [f"[host:{host}] {y}" for y in x]      # noqa: E731
    if what in ("ok", "timeout"):
        return {**ok, "output_lines": _cis_out(host, _cis_file(level, host))}
    if what == "twice":
        return {**ok, "output_lines": _cis_out(host, "<cut/>")[:-1] + _cis_out(host, _cis_file(level, "twice"))}
    if what == "level 2":
        return {**ok, "output_lines": _cis_out(host, _cis_file(2))}
    if what == "nothing applies":
        x = _cis_file(level)
        for r in ("pass", "fail"):
            x = x.replace(f"<result>{r}</result>", "<result>notapplicable</result>")
        return {**ok, "output_lines": _cis_out(host, x)}
    if what == "damaged":
        return {**ok, "output_lines": _cis_out(host, "<a/>", sha="0" * 64)}
    if what == "not_xml":
        return {**ok, "output_lines": _cis_out(host, "hello")}
    if what == "empty":
        return {**ok, "output_lines": None}
    if what == "reason":
        return {"status": "failed", "exit_code": 69, "output_lines": say("SEYALRUN-LOG", "SEYALRUN-SCAN-ERROR no_scanner oscap is not installed: install é", "SEYALRUN-RC 69")}
    if what == "tail":
        return {"status": "failed", "exit_code": 255, "output_lines": say("line one of it", "connection failed: OSError: x")}
    return {"status": what, "exit_code": None, "output_lines": []}


def default_cis(method, path, q, body):
    body = body if isinstance(body, dict) else {}
    if method == "POST" and path == "/api/v1/internal/posture/host-runs" and body.get("op") == "cis_scan":
        key, rid = (str(body.get("host_id")), (body.get("args") or {}).get("level")), str(body.get("token"))[5:]
        if rid in CIS_RUNS:                                 # started again with the same token: the host has the result by now
            CIS_RUNS[rid] = _cis_job(*key, "ok")
        else:
            n = CIS_TURN[key] = CIS_TURN.get(key, 0) + 1
            plan = CIS_PLAN[key]
            what = plan[min(n, len(plan)) - 1]
            CIS_RUNS[rid] = {"again": {"status": "error", "output_lines": []}, "gone": None}.get(what, 0)
            if CIS_RUNS[rid] == 0:
                CIS_RUNS[rid] = _cis_job(*key, what)
        return 200, {"run_id": rid, "status": "queued"}
    if path.startswith("/api/v1/internal/posture/host-runs/") and path.endswith("/collected"):
        return 200, {"removed": True}
    if method == "GET" and path.startswith("/api/v1/internal/job-runs/"):
        rid = path.rsplit("/", 1)[1]
        if rid in CIS_RUNS:
            r = CIS_RUNS[rid]
            return (200, {"id": rid, "live": False, **r}) if r else (404, {"detail": "Not Found"})
    return None
