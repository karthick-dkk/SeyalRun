"""Python vs Rust mcp-server, same requests to both against one api-gateway stand-in
(rust/parity/mcp_mock_gateway.py). Compared byte for byte: status, headers, body AND what each
service sent to the gateway (target incl. query, Authorization, X-MCP-Tool, Content-Type, body).
Executed inside a Python container by rust/parity/run_mcp_parity.sh:
  PY_URL / RS_URL   pair with MCP_PUBLIC_ORIGIN pinned (PINNED)     PYU_URL / RSU_URL  unpinned pair
  PYD_URL / RSD_URL pair whose GATEWAY_URL points nowhere            GW  the mock gateway
"""
import json, os, sys, time
import httpx

PY, RS = os.environ["PY_URL"], os.environ["RS_URL"]
PYU, RSU = os.environ["PYU_URL"], os.environ["RSU_URL"]
PYD, RSD = os.environ["PYD_URL"], os.environ["RSD_URL"]
GW = os.environ["GW"]
fails = total = 0
PAT = "sr_paritytoken"
A = {"Authorization": f"Bearer {PAT}"}


def check(name, ok, extra=""):
    global fails, total
    total += 1
    fails += not ok
    print(("PASS " if ok else "FAIL ") + name, ("" if ok else extra)[:1800])


def ctl(**kw):
    httpx.post(GW + "/__ctl", json=kw).raise_for_status()


def gwlog():
    return [e for e in httpx.get(GW + "/__log").json() if not e["target"].startswith("/api/v1/mcp/policy")]


def policy_log():
    return [e for e in httpx.get(GW + "/__log").json() if e["target"].startswith("/api/v1/mcp/policy")]


def snap(base, method, path, headers=None, content=None):
    try:
        r = httpx.request(method, base + path, headers=headers, content=content, follow_redirects=False, timeout=60)
    except httpx.HTTPError as e:  # a crash or reset is a result to compare, not a harness error
        return -1, {}, type(e).__name__.encode()
    host = base.split("//")[1]
    hd = {k.lower(): v.replace(host, "HOST") for k, v in r.headers.items() if k.lower() not in ("date", "server")}
    return r.status_code, hd, r.content.replace(host.encode(), b"HOST")


def both(name, method, path, headers=None, content=None, expect=None, pair=((PY, RS))):
    gwlog()  # clear
    a = snap(pair[0], method, path, headers, content)
    la = gwlog()
    b = snap(pair[1], method, path, headers, content)
    lb = gwlog()
    ok = a == b and la == lb and (expect is None or a[0] == expect)
    extra = ""
    if a != b:
        extra = f"\n py={a!r}\n rs={b!r}"
    elif la != lb:
        extra = f"\n gateway saw py={la}\n gateway saw rs={lb}"
    elif not ok:
        extra = f"unexpected status {a[0]} (wanted {expect}) {a[2][:200]!r}"
    check(name, ok, extra)
    return a, la


def rawsnap(base, req: bytes):
    """One request written byte for byte on a socket (for header values httpx refuses to send)."""
    import socket
    host, port = base.split("//")[1].split(":")
    c = socket.create_connection((host, int(port)), timeout=30)
    c.sendall(req)
    buf = b""
    while True:
        d = c.recv(65536)
        if not d:
            break
        buf += d
    c.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    hd = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(b":")
        if k.strip().lower() not in (b"date", b"server"):
            hd[k.strip().lower().decode()] = v.strip().decode("latin-1").replace(base.split("//")[1], "HOST")
    return status, hd, body.replace(base.split("//")[1].encode(), b"HOST")


def both_raw(name, header_lines, body=b"", expect=None, status_only=False):
    host_of = lambda b: b.split("//")[1]
    out = []
    for b in (PY, RS):
        req = (b"POST /mcp HTTP/1.1\r\nHost: " + host_of(b).encode() + b"\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n" + b"".join(h + b"\r\n" for h in header_lines) + b"\r\n" + body)
        gwlog()
        r = rawsnap(b, req)
        out.append((r, gwlog()))
    if status_only:  # the HTTP servers' own 400 pages differ; the request must be refused by both
        ok = out[0][0][0] == out[1][0][0] and out[0][1] == out[1][1] == []
    else:
        ok = out[0] == out[1] and (expect is None or out[0][0][0] == expect)
    check(name, ok, f"\n py={out[0]!r}\n rs={out[1]!r}")


def unq(t):
    from urllib.parse import unquote
    return unquote(t)


def both_equiv(name, tool, args):
    """The gateway is sent an equivalent request: same after percent-decoding (the Rust side normalises
    a couple of raw characters url-crate style, e.g. ^ -> %5E, backslash -> %5C)."""
    body = json.dumps(rpc("tools/call", {"name": tool, "arguments": args})).encode()
    h = {"Content-Type": "application/json", **A}
    gwlog(); a = snap(PY, "POST", "/mcp", h, body); la = gwlog()
    b = snap(RS, "POST", "/mcp", h, body); lb = gwlog()
    norm = lambda l: [{**e, "target": unq(e["target"])} for e in l]
    check(name, a[0] == b[0] == 200 and norm(la) == norm(lb) and len(la) == 1, f"{la} {lb} {a} {b}")


def differs_path(name, tool, args, rs_target):
    """A deliberate hardening: the Rust side keeps a percent-encoded dot segment literal."""
    body = json.dumps(rpc("tools/call", {"name": tool, "arguments": args})).encode()
    h = {"Content-Type": "application/json", **A}
    gwlog(); snap(PY, "POST", "/mcp", h, body); la = gwlog()
    snap(RS, "POST", "/mcp", h, body); lb = gwlog()
    check(f"documented difference: {name}", len(la) == len(lb) == 1 and lb[0]["target"] == rs_target and la[0]["target"] != rs_target, f"{la} {lb}")


def rpc(method=None, params=None, id=1, **kw):
    m = {"jsonrpc": "2.0"}
    if id is not ...:
        m["id"] = id
    if method is not None:
        m["method"] = method
    if params is not None:
        m["params"] = params
    m.update(kw)
    return m


def post(name, body, headers=A, expect=None, raw=None, pair=((PY, RS))):
    content = raw if raw is not None else json.dumps(body).encode()
    h = {"Content-Type": "application/json", **(headers or {})}
    return both(name, "POST", "/mcp", h, content, expect, pair)


def call(name, tool, args=..., expect=200, **kw):
    params = {"name": tool}
    if args is not ...:
        params["arguments"] = args
    return post(name, rpc("tools/call", params), expect=expect, **kw)


DEFAULT_ROUTES = {
    "/api/v1/audit/logs": [403, '{"detail":"token scope does not permit audit:read"}'],
    "/api/v1/zones": [500, "z" * 450 + "éend"],
    "/api/v1/job-templates": [200, "plain text é", "text/plain"],
    "/api/v1/hosts": [200, '{"items":[1.50,1E2,12345678901234567890,"é"],"f":-0.0}'],
    "/api/v1/auth/session": [200, '{"user":"u","scopes":["a","b"]}'],
    "/api/v1/posture/summary": [200, '{"hosts_total":4,"ratio":0.5,"big":1E2,"s":"é\U0001F600","n":null,"nested":{"a":[1,2.0]}}'],
    "/api/v1/posture/findings/summary": [200, '{"open_total":9,"x":-0.0,"y":1e22,"z":"\\u2028\\u007f"}'],
    "/api/v1/notifications": [200, "", "application/json"],
    "/api/v1/job-runs": [200, "\xff\xfe bytes \xc3", "application/json", "bytes"],
    "/api/v1/metrics/dashboard": [200, '{"degraded":[]}'],
    "/api/v1/recordings": [307, "moved", "text/plain"],
}
ctl(policy=[200, json.dumps({"enabled": True, "allow_write_tools": True, "calls_per_minute": 60})], routes=DEFAULT_ROUTES)
time.sleep(0.2)

# ---------------------------------------------------------------- protocol
def protocol():
    ids = [1, "a", None, 1.0, 1e2, 12345678901234567890123, "é\U0001F600", {"a": 1, "b": [1.50]}, [1, 2], True, 0, -5, 1.5e-7, 1e22]
    for i in ids:
        post(f"initialize id={i!r}", rpc("initialize", {}, id=i), expect=200)
    post("initialize without id", rpc("initialize", id=...), expect=200)
    post("raw id 1.50 / 1E2 / -0", None, raw=b'{"id":1.50,"method":"ping"}', expect=200)
    post("raw id 1E2", None, raw=b'{"id":1E2,"method":"ping"}', expect=200)
    post("raw id -0", None, raw=b'{"id":-0,"method":"ping"}', expect=200)
    post("raw id -0.0", None, raw=b'{"id":-0.0,"method":"ping"}', expect=200)
    post("raw id 1e999 (inf) -> 500", None, raw=b'{"id":1e999,"method":"ping"}', expect=500)
    post("raw dup keys", None, raw=b'{"id":1,"id":2,"method":"ping","method":"tools/list"}', expect=200)
    post("raw unicode escapes", None, raw=b'{"id":"\\u00e9\\ud83d\\ude00\\u2028","method":"ping"}', expect=200)
    post("raw whitespace around", None, raw=b' \n\t{"id":1,"method":"ping"}\r\n ', expect=200)
    post("ping", rpc("ping"), expect=200)
    post("tools/list", rpc("tools/list"), expect=200)
    post("resources/list", rpc("resources/list"), expect=200)
    post("resources/list with params junk", rpc("resources/list", {"x": 1}), expect=200)
    post("unknown method", rpc("bogus/method"), expect=200)
    post("method missing", rpc(None), expect=200)
    for m in (123, None, ["a", 1, None, {"k": [True]}], {"a": 1, "b": 'q"\'x'}, True, False, 1.5, 1e22, "it's", 'quo"te', "é\n\t\\", " nbsp", "\U0001F600", ""):
        post(f"method non-string/odd {m!r}", {"jsonrpc": "2.0", "id": 5, "method": m}, expect=200)
    for m in ("notifications/initialized", "notifications/cancelled"):
        post(m, rpc(m, id=...), expect=202)
        post(m + " with id", rpc(m), expect=202)
    post("notification other (has response)", rpc("notifications/other"), expect=200)
    post("jsonrpc version ignored", {"jsonrpc": "1.0", "id": 1, "method": "ping"}, expect=200)
    post("no jsonrpc key", {"id": 1, "method": "ping"}, expect=200)


def resources():
    for uri in ("seyalrun://inventory/hosts", "seyalrun://inventory/zones", "seyalrun://automation/templates",
                "seyalrun://audit/recent", "seyalrun://metrics/dashboard"):
        post(f"resources/read {uri}", rpc("resources/read", {"uri": uri}), expect=200)
    post("resources/read unknown", rpc("resources/read", {"uri": "seyalrun://nope"}), expect=200)
    for u in (None, 5, 1.5, True, "", "x'y", "é"):
        post(f"resources/read uri={u!r}", rpc("resources/read", {"uri": u}), expect=200)
    post("resources/read uri missing", rpc("resources/read", {}), expect=200)
    post("resources/read params missing", rpc("resources/read"), expect=200)
    post("resources/read params null", {"id": 1, "method": "resources/read", "params": None}, expect=200)
    post("resources/read params [] (falsy)", {"id": 1, "method": "resources/read", "params": []}, expect=200)
    post("resources/read params 0", {"id": 1, "method": "resources/read", "params": 0}, expect=200)
    post("resources/read params list -> 500", {"id": 1, "method": "resources/read", "params": [1]}, expect=500)
    post("resources/read params str -> 500", {"id": 1, "method": "resources/read", "params": "x"}, expect=500)
    post("resources/read params true -> 500", {"id": 1, "method": "resources/read", "params": True}, expect=500)
    post("resources/read uri list -> 500", rpc("resources/read", {"uri": ["a"]}), expect=500)
    post("resources/read uri dict -> 500", rpc("resources/read", {"uri": {"a": 1}}), expect=500)


TOOL_CASES = [
    ("whoami", {}), ("list_hosts", {}), ("get_host", {"host_id": "h1"}), ("list_zones", {}),
    ("create_host", {"name": "n", "ip": "10.0.0.1", "port": 2222, "group_ids": ["g1"], "zone_id": "z"}),
    ("list_automation_templates", {}), ("list_job_runs", {}),
    ("run_automation", {"template_id": "T1", "host_ids": ["h1", "h2"], "extra_vars": {"svc": "nginx", "n": 1.50}}),
    ("run_automation", {"template_id": "T1"}),
    ("run_automation", {"template_id": "T1", "unknown": [1, None, True], "host_ids": None}),
    ("query_audit", {"limit": 10}), ("query_audit", {}), ("query_audit", {"limit": None}),
    ("query_audit", {"limit": "7", "other": 1}), ("get_metrics", {}), ("list_sessions", {}),
    ("list_notifications", {"limit": 5}), ("ack_notification", {"notification_id": "n1"}),
    ("get_posture_summary", {}), ("list_patch_rollouts", {}), ("list_patch_rollouts", {"status": "running", "limit": 7}),
    ("get_patch_rollout", {"rollout_id": "r1"}),
]


def tools():
    for tool, args in TOOL_CASES:
        call(f"tools/call {tool} {json.dumps(args)[:60]}", tool, args)
    # arguments shapes
    for tool in ("list_hosts", "run_automation"):
        for label, a in (("missing", ...), ("null", None), ("empty list", []), ("empty dict", {}), ("0", 0), ("false", False), ("empty str", "")):
            call(f"{tool} arguments {label}", tool, a)
        for label, a in (("str", "abc"), ("list", [1]), ("true", True), ("number", 5), ("nested list", [[]])):
            call(f"{tool} arguments {label} -> 500", tool, a, expect=500)
    # unknown / odd tool names
    call("unknown tool", "does_not_exist", {})
    for n in (None, 5, 1.5, True, "", "LIST_HOSTS", " list_hosts", "list_hosts "):
        post(f"tool name {n!r}", rpc("tools/call", {"name": n, "arguments": {}}), expect=200)
    post("tool name missing", rpc("tools/call", {"arguments": {}}), expect=200)
    post("tool name list -> 500", rpc("tools/call", {"name": ["a"]}), expect=500)
    post("tool name dict -> 500", rpc("tools/call", {"name": {"a": 1}}), expect=500)
    post("tools/call params missing", rpc("tools/call"), expect=200)
    post("tools/call params null", {"id": 1, "method": "tools/call", "params": None}, expect=200)
    post("tools/call params list -> 500", {"id": 1, "method": "tools/call", "params": [1]}, expect=500)
    post("tools/call params str -> 500", {"id": 1, "method": "tools/call", "params": "x"}, expect=500)
    # clamp / query mapping
    for v in (500, 0, -3, 1, 100, 101, 7.9, -0.5, "12", " 12 ", "1_0", "+5", "-5", "1__0", "_1", "1_", "abc", "", "  ", "0x10", "1e2", "٣", True, False, [1], {"a": 1}, 1e30, -1e30, 12345678901234567890123, "99999999999999999999999", None):
        call(f"list_findings limit={v!r}", "list_findings", {"limit": v})
        call(f"list_patch_rollouts limit={v!r}", "list_patch_rollouts", {"limit": v})
    post("list_findings limit=1e999 -> 500", None, raw=b'{"id":1,"method":"tools/call","params":{"name":"list_findings","arguments":{"limit":1e999}}}', expect=500)
    call("list_findings all args", "list_findings", {"host": "h-1", "severity": "critical", "kev": True, "status": "open", "limit": 5})
    call("list_findings kev false", "list_findings", {"kev": False, "severity": None})
    call("list_findings kev string/number", "list_findings", {"kev": "yes", "status": 5, "host": 1.5})
    call("list_findings list value", "list_findings", {"host": ["a", "b c", None, True, 1.5, [1]], "severity": {"k": "v", "n": [1]}})
    call("list_findings special chars", "list_findings", {"host": "a b&c=d+e~*'()!;/?#%é\U0001F600", "status": " "})
    call("list_findings order limit first", "list_findings", {"limit": 3, "host": "h"})
    call("list_findings unknown arg goes to body (GET: ignored)", "list_findings", {"nope": 1})
    call("query_audit limit list", "query_audit", {"limit": [1, 2]})
    call("query_audit limit float", "query_audit", {"limit": 1.5})
    call("query_audit limit big", "query_audit", {"limit": 12345678901234567890123})
    call("query_audit limit bool", "query_audit", {"limit": True})
    call("query_audit limit dict", "query_audit", {"limit": {"a": 1}})
    call("query_audit limit str", "query_audit", {"limit": "a b"})
    # path placeholder substitution (httpx URL rules)
    for v in ("h1", "a b", "a/b", "../x", "../../mcp/policy", "a?b=c", "a#f", "é", "a%2fb", "x/./y", "a;b",
              "\n", "a\tb", "{x}", "\U0001F600", "?", "#", "a?b#c", "..", ".", "a/..", "a/../../../..", "./", "%", "a%zz", "/x", "//x", "x//y",
              "\x7f", "\x00", "\x1f", "a|c[d]e", 'a"b<c>d`e', "a'b", "~", "a@b:c", "a=b&c", "a,b", "a+b", "a*b", "a$b!", "a(b)",
              None, 5, 1.0, 1e22, True, False, [1, "a"], {"k": "v"}, "", "x" * 3000):
        call(f"get_host host_id={v!r}"[:90], "get_host", {"host_id": v}, expect=None)
    both_equiv("get_host caret and backslash: equivalent after decoding", "get_host", {"host_id": "a^b\\c"})
    differs_path("percent-encoded dot segments stay literal (%2e%2e)", "get_host", {"host_id": "%2e%2e"}, "/api/v1/hosts/%252e%252e")
    differs_path("percent-encoded dot segments stay literal (%2E%2e/x)", "get_host", {"host_id": "%2E%2e/x"}, "/api/v1/hosts/%252E%252e/x")
    call("get_host host_id missing (placeholder stays)", "get_host", {}, expect=None)
    call("get_host other arg only", "get_host", {"x": 1}, expect=None)
    call("run_automation template_id with slash", "run_automation", {"template_id": "a/b/../c", "host_ids": [1]}, expect=None)
    call("ack_notification id unicode", "ack_notification", {"notification_id": "é \U0001F600"}, expect=None)
    call("get_patch_rollout weird", "get_patch_rollout", {"rollout_id": "../../auth/session"}, expect=None)
    # body JSON rendering (httpx: compact, ensure_ascii False, python float repr)
    post("run_automation body float/unicode", None, raw=('{"id":1,"method":"tools/call","params":{"name":"run_automation","arguments":'
         '{"template_id":"T","host_ids":["é\U0001F600 "],"extra_vars":{"a":1.50,"b":1E2,"c":-0.0,"d":12345678901234567890123,"e":1e22,"f":"\\u007f\\u0001","g":[],"h":{}}}}}').encode(), expect=200)
    post("create_host body", None, raw=b'{"id":1,"method":"tools/call","params":{"name":"create_host","arguments":{"name":"n","ip":"1","group_ids":[],"zone_id":null,"port":22.0}}}', expect=200)
    # tool call with a body containing a NaN-ish extremely large exponent: Python float inf -> dumps error -> 500
    post("run_automation body inf -> 500", None, raw=b'{"id":1,"method":"tools/call","params":{"name":"run_automation","arguments":{"template_id":"T","extra_vars":{"a":1e999}}}}', expect=500)


def composite():
    base = dict(DEFAULT_ROUTES)
    variants = {
        "both ok": {},
        "second 403": {"/api/v1/posture/findings/summary": [403, '{"detail":"forbidden"}']},
        "second 500 long text": {"/api/v1/posture/findings/summary": [500, "x" * 400 + "é"]},
        "second non-json 200": {"/api/v1/posture/findings/summary": [200, "not json é", "text/plain"]},
        "second empty 200": {"/api/v1/posture/findings/summary": [200, ""]},
        "first 403 stops": {"/api/v1/posture/summary": [403, '{"detail":"scope"}']},
        "first non-json": {"/api/v1/posture/summary": [200, "plain", "text/plain"]},
        "first 404": {"/api/v1/posture/summary": [404, '{"detail":"nf"}']},
        "first redirect": {"/api/v1/posture/summary": [307, "moved", "text/plain"]},
        "numbers": {"/api/v1/posture/summary": [200, '[1.0,1E2,-0.0,1e22,1e-7,12345678901234567890123,0.1,100000000000000000000.0]']},
        "unicode escapes": {"/api/v1/posture/summary": [200, '{"k\\u00e9":"\\ud83d\\ude00 \\u0000 \\u001f \\u007f \\u2028 \\"q\\" \\\\"}']},
        "huge exponent": {"/api/v1/posture/summary": [200, '{"a":1e999,"b":-1e999}']},
    }
    for name, over in variants.items():
        ctl(routes={**base, **over})
        call(f"get_posture_summary {name}", "get_posture_summary", {})
    ctl(routes=base)


def gateway_nan():
    """A gateway answer with NaN/Infinity literals: Python's json parses them and re-emits NaN/Infinity;
    serde_json does not, so the Rust side keeps that one part as text (documented difference)."""
    ctl(routes={**DEFAULT_ROUTES, "/api/v1/posture/summary": [200, '{"a":NaN,"b":Infinity}']})
    outs = []
    for u in (PY, RS):
        st, h, b = snap(u, "POST", "/mcp", {"Content-Type": "application/json", **A}, json.dumps(rpc("tools/call", {"name": "get_posture_summary", "arguments": {}})).encode())
        outs.append((st, json.loads(b)["result"]["content"][0]["text"]))
    check("documented difference: NaN/Infinity literal in a composite part", outs[0][0] == outs[1][0] == 200 and outs[0][1].startswith('{"summary": {"a": NaN') and outs[1][1].startswith('{"summary": "{'), str(outs))
    ctl(routes=DEFAULT_ROUTES)


def gateway_variants():
    base = dict(DEFAULT_ROUTES)
    for st in (200, 201, 204, 301, 302, 399, 400, 401, 403, 404, 409, 422, 429, 500, 502, 503):
        ctl(routes={**base, "/api/v1/hosts": [st, f'{{"status":{st}}}']})
        call(f"list_hosts gateway {st}", "list_hosts", {})
        post(f"read hosts resource gateway {st}", rpc("resources/read", {"uri": "seyalrun://inventory/hosts"}), expect=200)
    ctl(routes={**base, "/api/v1/hosts": [200, "é" * 300, "application/json; charset=latin-1"]})
    call("charset header ignored/handled", "list_hosts", {})
    ctl(routes={**base, "/api/v1/hosts": [400, ("é\U0001F600x" * 120)]})
    call("400 long unicode", "list_hosts", {})
    post("resource 400 long unicode", rpc("resources/read", {"uri": "seyalrun://inventory/hosts"}))
    ctl(routes=base)


def http_level():
    body = json.dumps(rpc("ping")).encode()
    for label, h in (("none", {}), ("basic", {"Authorization": "Basic abc"}), ("lowercase bearer", {"Authorization": "bearer sr_x"}),
                     ("bearer only", {"Authorization": "Bearer"}),
                     ("inner space", {"Authorization": "Bearer sr x y"}), ("double Bearer", {"Authorization": "Bearer Bearer sr_x"}),
                     ("token scheme", {"Authorization": "Token sr_x"}), ("long", {"Authorization": "Bearer " + "s" * 5000}),
                     ("unicode via latin1", {"Authorization": "Bearer s\xe9r".encode("latin-1")})):
        both(f"auth variant {label}", "POST", "/mcp", {"Content-Type": "application/json", **h}, body)
    for label, line in (("empty bearer (trailing space)", b"Authorization: Bearer "), ("spaces bearer", b"Authorization: Bearer    "),
                        ("tab padded", b"Authorization: Bearer \tsr_x\t"), ("two Authorization headers", b"Authorization: Bearer sr_a\r\nAuthorization: Bearer sr_b"),
                        ("latin-1 byte in pat", b"Authorization: Bearer s\xe9r"), ("ctl char in pat", b"Authorization: Bearer s\x01r"),
                        ("obs-fold-ish", b"Authorization: Bearer sr_x\x0b")):
        both_raw(f"raw auth {label}", [line], body, status_only=label in ("ctl char in pat", "obs-fold-ish"))
    both("401 body is not read (invalid json)", "POST", "/mcp", {}, b"{{{", expect=401)
    for label, c in (("empty", b""), ("garbage", b"not json"), ("truncated", b'{"id":1,'), ("number", b"1"), ("string", b'"x"'),
                     ("null", b"null"), ("true", b"true"), ("list of numbers -> 500", b"[1]"), ("list of lists", b"[[]]"),
                     ("nested list element str", b'[{"id":1,"method":"ping"},"x"]'), ("NaN literal as id", b'{"id":NaN,"method":"ping"}'), ("trailing garbage", b'{"id":1,"method":"ping"} x'),
                     ("bom", b'\xef\xbb\xbf{"id":1,"method":"ping"}'), ("invalid utf8", b'{"id":"\xff","method":"ping"}'), ("single quotes", b"{'id':1}"), ("lone surrogate", b'{"id":"\\ud800","method":"ping"}'),
                     ("deep nesting", b"[" * 2000 + b"]" * 2000), ("deep nesting obj", b'{"id":' + b"[" * 200 + b"]" * 200 + b',"method":"ping"}')):
        both(f"body {label}", "POST", "/mcp", {"Content-Type": "application/json", **A}, c)
    for label, c in (("Infinity literal", b'{"id":1,"method":"ping","params":{"a":Infinity}}'), ("UTF-16 body", '{"id":1,"method":"ping"}'.encode("utf-16"))):
        a, b = snap(PY, "POST", "/mcp", {"Content-Type": "application/json", **A}, c), snap(RS, "POST", "/mcp", {"Content-Type": "application/json", **A}, c)
        check(f"documented difference: {label} (py {a[0]}, rs {b[0]})", (a[0], b[0]) == (200, 500), f"{a} {b}")
    # nesting: Python parses to about a thousand levels, the Rust service to 900 (and never overflows its stack)
    def nested(n, inner=b"1"): return b"[" * n + inner + b"]" * n
    for n in (850, 895):
        h = {"Content-Type": "application/json", **A}
        both(f"depth {n} bare list (a message that is a list -> 500)", "POST", "/mcp", h, nested(n))
        both(f"depth {n} as id", "POST", "/mcp", h, b'{"id":' + nested(n) + b',"method":"ping"}')
        both(f"depth {n} as tool arguments", "POST", "/mcp", h, b'{"id":1,"method":"tools/call","params":{"name":"run_automation","arguments":{"template_id":"T","extra_vars":' + nested(n) + b'}}}')
        both(f"depth {n} in a batch", "POST", "/mcp", h, b"[" + b'{"id":' + nested(n) + b',"method":"ping"}' + b"]")
    st = snap(RS, "GET", "/health")[0]
    check("service still alive after the deep bodies", st == 200, str(st))
    for n in (50000, 5000000):
        a, b = snap(PY, "POST", "/mcp", {"Content-Type": "application/json", **A}, nested(n)), snap(RS, "POST", "/mcp", {"Content-Type": "application/json", **A}, nested(n))
        want = (500, 500) if n < 1_000_000 else (500, 413)  # a 5 MB body trips the 2 MB body limit first
        check(f"depth {n}: both refuse (py {a[0]}, rs {b[0]})", (a[0], b[0]) == want, f"{a[0]} {b[0]}")
    check("service still alive after the 5M-deep body", snap(RS, "GET", "/health")[0] == 200)
    big = json.dumps(rpc("ping", {"pad": "x" * 3_000_000})).encode()
    a, b = snap(PY, "POST", "/mcp", {"Content-Type": "application/json", **A}, big), snap(RS, "POST", "/mcp", {"Content-Type": "application/json", **A}, big)
    check(f"documented difference: 3 MB body (py {a[0]}, rs {b[0]}): Rust refuses over 2 MB", (a[0], b[0]) == (200, 413), f"{a[0]} {b[0]}")
    both("content-type text/plain still parsed", "POST", "/mcp", {"Content-Type": "text/plain", **A}, body, expect=200)
    both("no content-type", "POST", "/mcp", A, body, expect=200)
    both("form content-type", "POST", "/mcp", {"Content-Type": "application/x-www-form-urlencoded", **A}, body, expect=200)
    both("big body 1.5MB ok", "POST", "/mcp", {"Content-Type": "application/json", **A}, json.dumps(rpc("ping", {"pad": "x" * 1_500_000})).encode(), expect=200)
    for m in ("GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        both(f"{m} /mcp", m, "/mcp", A)
    both("POST /mcp/ slash", "POST", "/mcp/", {**A, "Content-Type": "application/json"}, body)
    both("POST /mcp/?x=1", "POST", "/mcp/?x=1", {**A, "Content-Type": "application/json"}, body)
    both("POST /mcp?x=1 query ignored", "POST", "/mcp?x=1", {**A, "Content-Type": "application/json"}, body, expect=200)
    both("POST //mcp", "POST", "//mcp", {**A, "Content-Type": "application/json"}, body)
    both("POST /MCP case", "POST", "/MCP", {**A, "Content-Type": "application/json"}, body)
    both("/health", "GET", "/health", expect=200)
    both("/health slash", "GET", "/health/", expect=307)
    both("/health post", "POST", "/health", expect=405)
    both("/health head", "HEAD", "/health")
    both("/health query", "GET", "/health?x=1", expect=200)
    both("/metrics not served", "GET", "/metrics", expect=404)
    both("/ root", "GET", "/", expect=404)
    both("/api/v1/hosts not served here", "GET", "/api/v1/hosts", expect=404)
    for hs in ({}, {"X-Forwarded-Proto": "https"}, {"X-Forwarded-Host": "mcp.example.com"}, {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "mcp.example.com:8443"},
               {"X-Forwarded-Host": "evil.example\"x"}, {"X-Forwarded-Host": ""}, {"X-Forwarded-Proto": ""}, {"Host": "other.example:99"},
               {"X-Forwarded-Host": "a.example", "Host": "b.example"}, {"X-Forwarded-Proto": "javascript"}):
        for (p, r, tag) in ((PY, RS, "pinned"), (PYU, RSU, "unpinned")):
            both(f"well-known {tag} {hs}", "GET", "/.well-known/oauth-protected-resource", hs, pair=(p, r))
            both(f"401 pointer {tag} {hs}", "POST", "/mcp", {"Content-Type": "application/json", **hs}, body, pair=(p, r), expect=401)
    both("well-known post", "POST", "/.well-known/oauth-protected-resource", expect=405)
    both("well-known slash", "GET", "/.well-known/oauth-protected-resource/", expect=307)
    both("well-known needs no auth", "GET", "/.well-known/oauth-protected-resource", expect=200)
    for p in ("/docs", "/redoc", "/openapi.json"):
        a, b = snap(PY, "GET", p), snap(RS, "GET", p)
        check(f"documented difference: {p} not served (py {a[0]}, rs {b[0]})", (a[0], b[0]) == (200, 404), f"{a[0]} {b[0]}")


def batches():
    post("batch mixed", [rpc("ping", id=1), rpc("notifications/initialized", id=...), rpc("nope", id=2), rpc("tools/list", id=3)], expect=200)
    post("batch empty", [], expect=200)
    post("batch only notifications", [rpc("notifications/initialized", id=...), rpc("notifications/cancelled", id=...)], expect=200)
    post("batch with tool calls", [rpc("tools/call", {"name": "list_hosts", "arguments": {}}, id=1), rpc("resources/read", {"uri": "seyalrun://inventory/zones"}, id=2)], expect=200)
    post("batch with a non-object -> 500", [rpc("ping"), "x"], expect=500)
    post("batch with null -> 500", [rpc("ping"), None], expect=500)
    post("batch nested list -> 500", [[rpc("ping")]], expect=500)
    post("batch with write after policy", [rpc("tools/call", {"name": "create_host", "arguments": {"name": "n", "ip": "1", "group_ids": []}}, id=7)], expect=200)
    post("batch with bad tool params -> 500", [rpc("ping"), {"id": 2, "method": "tools/call", "params": [1]}], expect=500)
    post("batch id 1e999 -> 500", None, raw=b'[{"id":1e999,"method":"ping"}]', expect=500)


def phase(name, policy):
    ctl(policy=policy, routes=DEFAULT_ROUTES)
    time.sleep(5.4)  # past the 5 s policy cache of both services
    print(f"--- policy phase: {name}", file=sys.stderr)
    post(f"[{name}] initialize", rpc("initialize", {}))
    post(f"[{name}] tools/list", rpc("tools/list"))
    post(f"[{name}] resources/list", rpc("resources/list"))
    post(f"[{name}] ping", rpc("ping"))
    post(f"[{name}] unknown method", rpc("bogus"))
    post(f"[{name}] notification", rpc("notifications/initialized", id=...))
    for tool, args in (("create_host", {"name": "n", "ip": "1", "group_ids": ["g"]}), ("run_automation", {"template_id": "T"}),
                       ("ack_notification", {"notification_id": "n"}), ("list_hosts", {}), ("whoami", {}), ("nope", {})):
        call(f"[{name}] tools/call {tool}", tool, args)
    post(f"[{name}] resources/read", rpc("resources/read", {"uri": "seyalrun://inventory/hosts"}))
    post(f"[{name}] batch", [rpc("tools/list", id=1), rpc("tools/call", {"name": "create_host", "arguments": {}}, id=2)])


def policy_requests():
    """Both services read the policy with the caller's own PAT (and nothing else)."""
    ctl(policy=[200, json.dumps({"enabled": True, "allow_write_tools": True, "calls_per_minute": 60})])
    time.sleep(5.4)
    httpx.get(GW + "/__log")
    snap(PY, "POST", "/mcp", {**A, "Content-Type": "application/json"}, json.dumps(rpc("ping")).encode())
    la = policy_log()
    time.sleep(5.4)
    snap(RS, "POST", "/mcp", {**A, "Content-Type": "application/json"}, json.dumps(rpc("ping")).encode())
    lb = policy_log()
    check("policy read: same request from both (target, PAT, no tool tag)", la == lb and len(la) == 1 and la[0]["authorization"] == f"Bearer {PAT}" and la[0]["x-mcp-tool"] is None, f"{la} {lb}")
    # inside the 5 s window the cached value is used: no second read
    for u in (PY, RS):  # both fresh now
        snap(u, "POST", "/mcp", {**A, "Content-Type": "application/json"}, json.dumps(rpc("ping")).encode())
    httpx.get(GW + "/__log")
    for u in (PY, RS):
        snap(u, "POST", "/mcp", {**A, "Content-Type": "application/json"}, json.dumps(rpc("ping")).encode())
    check("policy cached inside the window (no new reads)", len(policy_log()) == 0)


def unreachable():
    for label, (p, r) in (("down gateway", (PYD, RSD)),):
        for name, body in (("list_hosts", rpc("tools/call", {"name": "list_hosts", "arguments": {}})),
                           ("posture", rpc("tools/call", {"name": "get_posture_summary", "arguments": {}})),
                           ("resource", rpc("resources/read", {"uri": "seyalrun://inventory/hosts"}))):
            outs = []
            for u in (p, r):
                st, h, b = snap(u, "POST", "/mcp", {**A, "Content-Type": "application/json"}, json.dumps(body).encode())
                outs.append((st, json.loads(b)))
            def shape(j):
                if "error" in j:
                    return (j["error"]["code"], j["error"]["message"].split(":")[0])
                return (j["result"]["isError"], j["result"]["content"][0]["text"].split(":")[0])
            ok = outs[0][0] == outs[1][0] == 200 and shape(outs[0][1]) == shape(outs[1][1]) and "gateway unreachable" in json.dumps(outs[0][1])
            check(f"{label} {name}: same shape ('gateway unreachable: ...'; the OS error text differs)", ok, str(outs)[:600])
        # defaults apply when the policy cannot be read
        a, b = snap(p, "POST", "/mcp", {**A, "Content-Type": "application/json"}, json.dumps(rpc("tools/list")).encode()), snap(r, "POST", "/mcp", {**A, "Content-Type": "application/json"}, json.dumps(rpc("tools/list")).encode())
        check("down gateway: tools/list falls back to the defaults, identical", a == b and len(json.loads(a[2])["result"]["tools"]) == 17, str((a[0], b[0])))


def pat_edge_cases():
    # non-ASCII PAT: no gateway call can carry it; Python raises (500) on a tool call, answers initialize
    h = {"Authorization": "Bearer s\xe9r".encode("latin-1"), "Content-Type": "application/json"}
    for name, body in (("initialize", rpc("initialize", {})), ("tools/list", rpc("tools/list")), ("tool call", rpc("tools/call", {"name": "list_hosts", "arguments": {}})),
                       ("resource read", rpc("resources/read", {"uri": "seyalrun://inventory/hosts"}))):
        both(f"non-ASCII PAT {name}", "POST", "/mcp", h, json.dumps(body).encode())


# ------------------------------------------------------------------ run
protocol(); resources(); tools(); composite(); gateway_nan(); gateway_variants(); http_level(); batches(); pat_edge_cases()
policy_requests()
unreachable()
phase("default", [200, json.dumps({"enabled": True, "allow_write_tools": True, "calls_per_minute": 60})])
phase("read-only", [200, json.dumps({"enabled": True, "allow_write_tools": False, "calls_per_minute": 30})])
phase("broken keeps last (read-only)", [500, "boom"])
phase("garbage keeps last (read-only)", [200, "not json"])
phase("disabled", [200, json.dumps({"enabled": False})])
phase("policy is a list -> defaults", [200, "[1]"])
phase("policy with disabled_modules ignored", [200, json.dumps({"enabled": True, "allow_write_tools": True, "disabled_modules": ["posture", "patching"]})])
phase("policy wrong types -> defaults", [200, json.dumps({"enabled": "no", "allow_write_tools": 0})])
phase("policy 404 keeps last (defaults)", [404, "{}"])
print(f"CHECKS: {total} FAILS: {fails}")
sys.exit(1 if fails else 0)
