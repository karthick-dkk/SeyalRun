# Phase "compliance" (4.3): benchmark imports, framework status, scope. exec'd by posture_diff.py with a copy of
# its globals. The scan is a real one, cut down (core/tests/fixtures/compliance); other cases are edits of it.
import datetime as _dt
import os as _osc


def _scan(level=2, hours=1.0, all_pass=False, tag="", sub=()):
    here = next(d for d in ("/fixtures", "/repo/core/tests/fixtures/compliance") if _osc.path.isdir(d))
    x = open(f"{here}/ubuntu2404-cis-l{level}.xml", encoding="utf-8").read()
    when = (_NOW - _dt.timedelta(hours=hours)).isoformat(timespec="seconds")
    i = x.index('end-time="') + 10
    x = x[:i] + when + x[x.index('"', i):]
    if all_pass:
        x = x.replace("<result>fail</result>", "<result>pass</result>")
    for a, b in sub:
        assert a in x, a
        x = x.replace(a, b)
    return (x + f"<!-- {tag} -->").encode()


_NOW = _dt.datetime.now(_dt.timezone.utc)
_C = P + "/compliance"
_L2, _L1 = "cis:UBUNTU_24-04:cis_level2_server", "cis:UBUNTU_24-04:cis_level1_server"


def _imp(name, host, data, headers=None, **kw):
    return case(f"benchmark import: {name}", "POST", _C + "/benchmarks/import", headers=headers or ADMIN,
                files={"file": ("results.xml", data)}, data={"host_id": host} if host is not None else {}, **kw)


def _look(tag):
    for nm, h in (("admin", ADMIN), ("limited", LIMITED)):
        case(f"{tag}: frameworks as {nm}", "GET", _C + "/frameworks", headers=h)
        case(f"{tag}: runs as {nm}", "GET", _C + "/benchmarks", headers=h)
        for k in (_L1, _L2, "pci_dss", "iso27001", "soc2"):
            case(f"{tag}: {k} as {nm}", "GET", f"{_C}/frameworks/{k}", headers=h)
        for k, cid in (("pci_dss", "2.2"), ("pci_dss", "8.3"), ("iso27001", "8.15"), ("soc2", "CC6.1"),
                       (_L2, "xccdf_org.ssgproject.content_rule_use_pam_wheel_group_for_su")):
            case(f"{tag}: {k} {cid} as {nm}", "GET", f"{_C}/frameworks/{k}/controls/{cid}", headers=h)


def _db(tag):
    compare_db(tag, [("posture_benchmark_runs", "evaluated_at, host_id, sha256"), ("posture_benchmark_contents", "sha256"),
                     ("posture_compliance_scopes", "framework, group_id")])


def phase_compliance():
    for path, m in ((_C + "/frameworks", "GET"), (_C + "/frameworks/soc2", "GET"), (_C + "/frameworks/soc2/controls/CC6.1", "GET"),
                    (_C + "/benchmarks", "GET"), (_C + "/benchmarks/x", "DELETE")):
        auth_cases(path, m) if m != "GET" else auth_cases(path)
    auth_cases(_C + "/frameworks/soc2/scope", "PUT", json_body={"group_ids": []})
    _look("empty")
    for nm, h in (("support", SUPPORT), ("limited", LIMITED), ("vouched", VOUCHED), ("kiosk", KIOSK)):
        _imp(f"as {nm}", "h-0001", _scan(), headers=h)
    _imp("no token", "h-0001", _scan(), headers={"X-Nothing": "1"})
    good = _scan(hours=30)
    _imp("no host_id", None, good)
    for nm, host in (("empty host_id", ""), ("long host_id", "h" * 37), ("unknown host", "nope"), ("path in host_id", "../hosts/h-0001")):
        _imp(nm, host, good)
    case("benchmark import: no file", "POST", _C + "/benchmarks/import", headers=ADMIN, data={"host_id": "h-0001"})
    case("benchmark import: nothing", "POST", _C + "/benchmarks/import", headers=ADMIN)
    _imp("empty file", "h-0001", b"")
    x = good.decode()
    one = x[x.index("<TestResult"):x.index("</TestResult>") + 13]
    for nm, data in {
        "not xml": b"hello", "other xml": b"<a/>", "cut off": good[:-900], "doctype": x.replace("<Benchmark", "<!DOCTYPE x><Benchmark", 1).encode(),
        "two scans": x.replace(one, one + one).encode(), "future": _scan(hours=-72), "no result": x.replace(one, "").encode(),
        "no rules": ("<Benchmark xmlns='http://checklists.nist.gov/xccdf/1.2'>" + one + "</Benchmark>").encode(),
    }.items():
        _imp(nm, "h-0001", data, expect=400)
    import re as _re
    _imp("bad end time", "h-0001", _re.sub(r'(start|end)-time="[^"]*"', r'\1-time="soon"', x).encode(), expect=400)
    _imp("audit down is 503", "h-0001", good, ctl={"audit_fail": True}, expect=503)
    _imp("inventory down", "h-0001", good, ctl={"routes": {"GET /api/v1/internal/hosts/*": {"status": 500, "body": {}}}})
    _db("after refusals")
    _imp("level 2", "h-0001", good, expect=201)
    _imp("the same file again", "h-0001", good, expect=201)
    _imp("the same file, another host", "h-0002", good, expect=201)
    _db("two hosts")
    _look("level 2 on two hosts")
    _imp("clean and newer", "h-0001", _scan(hours=20, all_pass=True), expect=201)
    _imp("older, uploaded late", "h-0001", _scan(hours=25, tag="late"), expect=201)
    _look("newer wins")
    _imp("level 1, newest", "h-0001", _scan(1, hours=2), expect=201)
    _look("two profiles")
    _imp("stale", "h-0002", _scan(1, hours=24 * 120), expect=201)
    fixed = _scan(hours=1, sub=(("<result>fail</result>", "<result>fixed</result>"), ("<result>notapplicable</result>", "<result>notchecked</result>")))
    _imp("fixed and not checked", "h-0002", fixed, expect=201)
    _imp("a profile that is not CIS", "h-0002", _scan(hours=3, sub=(("CIS Ubuntu Linux 24.04 LTS Benchmark for Level 2 - Server", "PCI-DSS v4.0.1 é Baseline"),
                                                                     ("content_profile_cis_level2_server", "content_profile_pci-dss"))), expect=201)
    _imp("odd result, severity and names", "h-0001", _scan(hours=4, sub=(("<result>pass</result>", "<result>Strange</result>"), ('severity="medium"', 'severity="HIGH"'),
                                                                     ("content_benchmark_UBUNTU_24-04", "content_benchmark_A B/ü"))), expect=201)
    _db("many scans")
    _look("mixed")
    scope = _C + "/frameworks/{}/scope"
    for nm, key, body in (("unknown framework", "nope", {"group_ids": []}), ("empty id", "soc2", {"group_ids": [""]}), ("long id", "soc2", {"group_ids": ["g" * 37]}),
                          ("no body", "soc2", None), ("missing", "soc2", {}), ("not a list", "soc2", {"group_ids": "g"}), ("not text", "soc2", {"group_ids": [1]}),
                          ("too many", "soc2", {"group_ids": [str(i) for i in range(501)]}), ("odd cis key", "cis:a:b c", {"group_ids": []})):
        case(f"scope: {nm}", "PUT", scope.format(key), headers=ADMIN, json_body=body)
    case("scope: invalid json", "PUT", scope.format("soc2"), headers={**ADMIN, "content-type": "application/json"}, content=b'{"x": ')
    case("scope: support is 403", "PUT", scope.format("soc2"), headers=SUPPORT, json_body={"group_ids": []})
    case("scope: audit down is 503", "PUT", scope.format("soc2"), headers=ADMIN, json_body={"group_ids": ["g-web"]}, ctl={"audit_fail": True})
    for k in ("soc2", "pci_dss", _L2):
        case(f"scope: {k}", "PUT", scope.format(k), headers=ADMIN, json_body={"group_ids": ["g-web", "g-web", "a"]}, expect=200)
    case("scope: changed", "PUT", scope.format("soc2"), headers=ADMIN, json_body={"group_ids": ["g-none"]}, expect=200)
    _db("scoped")
    _look("scoped")
    case("scope: cleared", "PUT", scope.format("soc2"), headers=ADMIN, json_body={"group_ids": []}, expect=200)
    for i in range(6):
        _imp(f"kept five, {i}", "h-0002", _scan(hours=0.9 - i / 10, tag=str(i)), expect=201)
    _imp("older than the five kept", "h-0002", _scan(hours=500, tag="old"), expect=409)
    _db("five kept")
    for q in ({"host_id": "h-0001"}, {"host_id": ""}, {"host_id": "x" * 37}, {"host_id": "h-0002"}):
        case(f"runs {q}", "GET", _C + "/benchmarks", headers=ADMIN, params=q)
    for k in ("nope", "cis:a:b"):
        case(f"framework {k} is 404", "GET", f"{_C}/frameworks/{k}", headers=ADMIN, expect=404)
    case("control nope is 404", "GET", f"{_C}/frameworks/soc2/controls/nope", headers=ADMIN, expect=404)
    case("rule nope is 404", "GET", f"{_C}/frameworks/{_L2}/controls/nope", headers=ADMIN, expect=404)
    case("frameworks: inventory down", "GET", _C + "/frameworks", headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts": {"status": 500, "body": {}}}})
    case("delete unknown scan", "DELETE", _C + "/benchmarks/nope", headers=ADMIN, expect=404)

    async def ids():
        out = {}
        for k, s in S.items():
            conn = await s.db()
            try:
                out[k] = [r["id"] for r in await conn.fetch("SELECT id FROM posture_benchmark_runs ORDER BY evaluated_at DESC, host_id, sha256 LIMIT 3")]
            finally:
                await conn.close()
        return out
    runs = asyncio.run(ids())
    for nm, n, hd, ctl in (("as support", 0, SUPPORT, None), ("audit down", 0, ADMIN, {"audit_fail": True}), ("newest", 0, ADMIN, None), ("next", 1, ADMIN, None)):
        got = {}
        for k, s in S.items():
            s.reset()
            if ctl:
                s.ctl(**ctl)
            r, body = s.send("DELETE", f"{_C}/benchmarks/{runs[k][n]}", hd)
            got[k] = (r.status_code, s.norm(body), s.norm(noise(s.log())))
        report(ordered(got["py"]) == ordered(got["rs"]), f"delete scan {nm}", f"py={ordered(got['py'])[:900]}\n rs={ordered(got['rs'])[:900]}")
    COVERED.add(("DELETE", _C + "/benchmarks/{run_id}"))
    _db("deleted")
    _look("deleted")


phase("compliance", phase_compliance)
