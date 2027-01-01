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
                     ("posture_compliance_scopes", "framework, group_id"),
                     ("posture_compliance_records", "created_at, id"), ("posture_compliance_snapshots", "created_at, id")])


def _newest(table, n=0):
    """side -> the id of its n-th newest row (ids are random, so they differ per side)."""
    async def q():
        out = {}
        for k, s in S.items():
            conn = await s.db()
            try:
                rows = await conn.fetch(f"SELECT id FROM {table} ORDER BY created_at DESC, id DESC LIMIT {n + 1}")
                out[k] = rows[n]["id"] if len(rows) > n else "none"
            finally:
                await conn.close()
        return out
    return asyncio.run(q())


def _each(name, method, path, ids, hd, json_body=None, ctl=None, expect=None):
    """case() for a path that holds an id of the side's own."""
    got = {}
    for k, s in S.items():
        s.reset()
        if ctl:
            s.ctl(**ctl)
        r, body = s.send(method, path.replace("{id}", ids[k]), hd, json_body=json_body)
        got[k] = (r.status_code, s.norm(body), s.norm(noise(s.log())))
    ok = ordered(got["py"]) == ordered(got["rs"]) and (expect is None or got["py"][0] == expect)
    report(ok, name, f"py={ordered(got['py'])[:1500]}\n rs={ordered(got['rs'])[:1500]}")


ADMIN2 = A("admin", "u-admin2")
_RULE = "xccdf_org.ssgproject.content_rule_use_pam_wheel_group_for_su"


def _management():
    day = (_NOW + _dt.timedelta(days=30)).date().isoformat()
    today, last, late = (((_NOW + _dt.timedelta(days=n)).date().isoformat()) for n in (0, 366, 368))
    url = _C + "/frameworks/{}/controls/{}/records"
    full = {"kind": "attestation", "text": " We checked it é ", "evidence": "wiki/12", "valid_until": day}

    def add(nm, fw, cid, body, hd=ADMIN, **kw):
        case(f"record: {nm}", "POST", url.format(fw, cid), headers=hd, json_body=body, **kw)
    auth_cases(url.format("soc2", "CC6.1"), "POST", json_body=full)
    auth_cases(_C + "/records")
    auth_cases(_C + "/records/x/decision", "POST", json_body={"approve": True})
    auth_cases(_C + "/records/x", "DELETE")
    auth_cases(_C + "/frameworks/soc2/snapshots")
    auth_cases(_C + "/frameworks/soc2/snapshots", "POST", json_body={})
    auth_cases(_C + "/snapshots/x")
    for nm, h in (("support", SUPPORT), ("limited", LIMITED), ("vouched", VOUCHED), ("kiosk", KIOSK)):
        add(f"as {nm}", "soc2", "CC6.1", full, hd=h)
        case(f"records as {nm}", "GET", _C + "/records", headers=h)
        case(f"snapshots as {nm}", "GET", _C + "/frameworks/soc2/snapshots", headers=h)
        case(f"take a snapshot as {nm}", "POST", _C + "/frameworks/soc2/snapshots", headers=h, json_body={})
    for nm, ch in {"no kind": {"kind": None}, "odd kind": {"kind": "x"}, "kind with newline": {"kind": "owner\n"}, "empty text": {"text": ""}, "blank text": {"text": " \t"}, "long text": {"text": "x" * 2001},
                   "text not text": {"text": 5}, "blank evidence": {"evidence": " "}, "long evidence": {"evidence": "x" * 2001}, "null evidence": {"evidence": None},
                   "no date": {"valid_until": None}, "date not text": {"valid_until": 5}, "past": {"valid_until": "2020-01-01"}, "too far": {"valid_until": late}, "no such day": {"valid_until": "2027-02-30"},
                   "odd date": {"valid_until": "2027-2-3"}, "week date": {"valid_until": "2027-W05"}, "date with newline": {"valid_until": day + "\n"}, "year 0": {"valid_until": "0000-01-01"},
                   "long owner": {"kind": "owner", "text": "é" * 201}}.items():
        add(f"refused: {nm}", "soc2", "CC6.1", {**full, **ch})
    for nm, body in (("no body", None), ("empty", {}), ("a list", [1])):
        add(f"refused: {nm}", "soc2", "CC6.1", body)
    case("record: invalid json", "POST", url.format("soc2", "CC6.1"), headers={**ADMIN, "content-type": "application/json"}, content=b'{"x": ')
    add("unknown framework", "nope", "CC6.1", full, expect=404)
    add("unknown control", "soc2", "nope", full, expect=404)
    add("unknown rule", _L2, "nope", {**full, "kind": "owner"}, expect=404)
    for k in ("attestation", "not_applicable"):
        add(f"{k} on a CIS rule", _L2, _RULE, {**full, "kind": k}, expect=400)
    add("audit down is 503", "soc2", "CC6.1", full, ctl={"audit_fail": True}, expect=503)
    _db("no record yet")
    add("owner", "pci_dss", "2.2", {"kind": "owner", "text": "é" * 200}, expect=201)
    add("owner replaced", "pci_dss", "2.2", {"kind": "owner", "text": "Platform", "evidence": "x", "valid_until": "ignored"}, expect=201)
    for fw, cid in (("pci_dss", "2.2"), ("pci_dss", "12.1"), ("soc2", "CC1.1"), ("iso27001", "8.15")):
        add(f"attest {fw} {cid}", fw, cid, full, expect=201)
    add("attest until today", "soc2", "CC1.2", {**full, "valid_until": today}, expect=201)
    add("attest until the last day", "soc2", "CC1.3", {**full, "valid_until": last}, expect=201)
    _look("attested")
    for nm, g in (("no host left", ["g-none"]), ("back", ["g-web", "g-db"])):
        case(f"scope: {nm}", "PUT", _C + "/frameworks/pci_dss/scope", headers=ADMIN, json_body={"group_ids": g}, expect=200)
        _look(f"attested, {nm}")
    add("exception", _L2, _RULE, {**full, "kind": "exception", "evidence": ""}, expect=201)
    for q in ({}, {"state": "pending"}, {"state": "active"}, {"state": "nope"}, {"state": ""}):
        case(f"records {q}", "GET", _C + "/records", headers=ADMIN, params=q)
    _look("exception asked for")
    path, t = _C + "/records/{id}/decision", "posture_compliance_records"
    for nm, hd, body, kw in (("own", ADMIN, {"approve": True}, {"expect": 403}), ("support", SUPPORT, {"approve": True}, {"expect": 403}), ("no approve", ADMIN2, {"note": "x"}, {"expect": 422}),
                             ("odd approve", ADMIN2, {"approve": "maybe"}, {"expect": 422}), ("null approve", ADMIN2, {"approve": None}, {"expect": 422}), ("long note", ADMIN2, {"approve": True, "note": "x" * 1001}, {"expect": 422}),
                             ("audit down", ADMIN2, {"approve": True}, {"ctl": {"audit_fail": True}, "expect": 503}), ("approved", ADMIN2, {"approve": "yes", "note": "ok é"}, {"expect": 200}),
                             ("again", ADMIN2, {"approve": False}, {"expect": 409})):
        _each(f"decide: {nm}", "POST", path, _newest(t), hd, json_body=body, **kw)
    _look("exception approved")
    add("asked again", _L2, _RULE, {**full, "kind": "exception"}, expect=201)
    add("asked again, replaces the pending one", _L2, _RULE, {**full, "kind": "exception", "text": "v3"}, expect=201)
    _each("decide: v3 approved", "POST", path, _newest(t), ADMIN2, json_body={"approve": True}, expect=200)
    for fw, cid in (("pci_dss", "2.2"), ("soc2", "CC6.1")):
        add(f"not applicable {fw}", fw, cid, {**full, "kind": "not_applicable"}, expect=201)
    _each("decide: rejected", "POST", path, _newest(t), ADMIN2, json_body={"approve": False, "note": "it does"}, expect=200)
    _each("decide: not applicable approved", "POST", path, _newest(t, 1), ADMIN2, json_body={"approve": True}, expect=200)
    _db("records")
    _look("recorded")
    for k in ("pci_dss", _L2, "iso27001"):
        case(f"snapshot {k}", "POST", f"{_C}/frameworks/{k}/snapshots", headers=ADMIN, json_body={"note": " Q1 é "}, expect=201)
    for nm, key, kw in (("unknown framework", "nope", {"json_body": {}, "expect": 404}), ("long note", "soc2", {"json_body": {"note": "x" * 1001}}), ("no body", "soc2", {}),
                        ("audit down", "soc2", {"json_body": {}, "ctl": {"audit_fail": True}, "expect": 503})):
        case(f"snapshot: {nm}", "POST", f"{_C}/frameworks/{key}/snapshots", headers=ADMIN, **kw)
    _each("end a record: support", "DELETE", _C + "/records/{id}", _newest(t, 1), SUPPORT, expect=403)
    _each("end a record: audit down", "DELETE", _C + "/records/{id}", _newest(t, 1), ADMIN, ctl={"audit_fail": True}, expect=503)
    _each("end a record", "DELETE", _C + "/records/{id}", _newest(t, 1), ADMIN, expect=204)
    _each("end it again", "DELETE", _C + "/records/{id}", _newest(t, 1), ADMIN, expect=409)
    _each("end a rejected one", "DELETE", _C + "/records/{id}", _newest(t), ADMIN, expect=409)
    case("end an unknown one", "DELETE", _C + "/records/nope", headers=ADMIN, expect=404)
    case("decide an unknown one", "POST", _C + "/records/nope/decision", headers=ADMIN, json_body={"approve": True}, expect=404)
    # past its last day: counts for nothing, and cannot be approved any more
    add("pending, then late", "soc2", "CC6.1", {**full, "kind": "not_applicable"}, expect=201)

    async def age():
        for s in S.values():
            conn = await s.db()
            try:
                await conn.execute("UPDATE posture_compliance_records SET valid_until='2020-01-01' WHERE state='pending' OR control_id IN ('CC1.1', '12.1')")
            finally:
                await conn.close()
    asyncio.run(age())
    _each("decide: too late", "POST", path, _newest(t), ADMIN2, json_body={"approve": True}, expect=409)
    case("records, some expired", "GET", _C + "/records", headers=ADMIN)
    _look("some expired")
    for k in ("pci_dss", _L2, "nope"):
        case(f"snapshots of {k}", "GET", f"{_C}/frameworks/{k}/snapshots", headers=ADMIN)
    for n in range(3):
        _each(f"read snapshot {n}", "GET", _C + "/snapshots/{id}", _newest("posture_compliance_snapshots", n), ADMIN, expect=200)
    _each("read a snapshot as support", "GET", _C + "/snapshots/{id}", _newest("posture_compliance_snapshots"), SUPPORT, expect=403)
    case("read an unknown snapshot", "GET", _C + "/snapshots/nope", headers=ADMIN, expect=404)
    COVERED.update({("POST", _C + "/records/{record_id}/decision"), ("DELETE", _C + "/records/{record_id}"), ("GET", _C + "/snapshots/{snapshot_id}")})
    _db("managed")


_TS = "posture_compliance_scans"


def _sql(q):
    async def go():
        out = {}
        for k, s in S.items():
            conn = await s.db()
            try:
                out[k] = [dict(r) for r in await conn.fetch(q)]
            finally:
                await conn.close()
        return out
    return asyncio.run(go())


def _scans_settle(where="status IN ('scheduled','queued','running','awaiting_approval')", timeout=60):
    import time
    end = time.monotonic() + timeout
    while any(_sql(f"SELECT id FROM {_TS} WHERE {where}").values()):
        if time.monotonic() > end:
            report(False, "scans: the engine settles", str(_sql(f"SELECT host_id, level, status, error FROM {_TS}")))
            return
        time.sleep(0.5)
    time.sleep(1.5)         # the audit row and the clean-up call come after the status


def _engine_calls(name):
    """What the engine sent, in no particular order: it works on its own clock."""
    got = {}
    for k, s in S.items():
        keep = [e for e in s.log() if "/internal/posture/host-runs" in e["path"] or e["path"].endswith("/internal/audit")]
        got[k] = sorted(UUID.sub("<id>", ordered(strip_vol(e))) for e in keep)
    report(got["py"] == got["rs"], f"scans: {name}: what was sent", "\n ".join(f"{k}={str(v)[:2500]}" for k, v in got.items()))


def _start(name, body, headers=None, ctl=None, expect=201, settle=True):
    """Starts scans on both sides, lets them end, and compares the answer, the calls and the rows."""
    got = {}
    for k, s in S.items():
        s.reset()
        if ctl:
            s.ctl(**ctl)
        r, b = s.send("POST", _C + "/scans", headers or A("admin", "u-admin"), json_body=body)
        got[k] = (r.status_code, s.norm(b))
    report(ordered(got["py"]) == ordered(got["rs"]) and got["py"][0] == expect, f"scans: {name}", f"py={ordered(got['py'])[:1500]}\n rs={ordered(got['rs'])[:1500]}")
    if settle:
        _scans_settle()
        _engine_calls(name)
        _scan_rows(name)


def _scan_rows(name):
    compare_db(f"scans {name}", [(_TS, "created_at, host_id"), ("posture_benchmark_runs", "evaluated_at, host_id, sha256")])


def _own_scans():
    """Scans that SeyalRun runs itself. What the hosts answer is in posture_stub_cis.py, per host, level and turn."""
    both = ["h-0002", "h-0001"]
    now_admin = lambda: A("admin", "u-admin")      # noqa: E731 - the shared headers are minted once and expire
    auth_cases(_C + "/scans")
    auth_cases(_C + "/scans", "POST", json_body={"host_ids": ["h-0001"], "level": 2})
    auth_cases(_C + "/scans/x", "DELETE")
    auth_cases(_C + "/schedule")
    plan = {"enabled": False, "level": 2, "group_ids": ["g-web"], "every_days": 7, "hour": 3}
    auth_cases(_C + "/schedule", "PUT", json_body=plan)
    for nm, h in (("support", lambda: A("support", "u-support", real="support")), ("limited", lambda: A("user", "u-limited", real="user")), ("kiosk", lambda: A("admin", "u-kiosk", kiosk="h-0001"))):
        case(f"scans as {nm}", "GET", _C + "/scans", headers=h())
        case(f"start scans as {nm}", "POST", _C + "/scans", headers=h(), json_body={"host_ids": ["h-0001"], "level": 2})
        case(f"schedule as {nm}", "GET", _C + "/schedule", headers=h())
        case(f"save the schedule as {nm}", "PUT", _C + "/schedule", headers=h(), json_body=plan)
    for nm, body in {"no body": None, "empty": {}, "a list": [1], "no level": {"host_ids": both}, "level 0": {"host_ids": both, "level": 0}, "level 3": {"host_ids": both, "level": 3},
                     "level text": {"host_ids": both, "level": "x"}, "no target": {"level": 2}, "host_ids not a list": {"host_ids": "h", "level": 2}, "host id not text": {"host_ids": [1], "level": 2},
                     "empty host id": {"host_ids": [""], "level": 2}, "long host id": {"host_ids": ["h" * 37], "level": 2}, "long group id": {"group_ids": ["h" * 37], "level": 2},
                     "too many hosts": {"host_ids": [str(i) for i in range(1001)], "level": 2}, "too many groups": {"group_ids": [str(i) for i in range(501)], "level": 2},
                     "windows, off and unknown": {"host_ids": ["h-0003", "h-0004", "nope"], "level": 2}, "empty group": {"group_ids": ["g-none"], "level": 2}}.items():
        case(f"start scans: {nm}", "POST", _C + "/scans", headers=now_admin(), json_body=body)
    case("start scans: invalid json", "POST", _C + "/scans", headers={**now_admin(), "content-type": "application/json"}, content=b'{"x": ')
    case("start scans: audit down", "POST", _C + "/scans", headers=now_admin(), json_body={"host_ids": both, "level": 2}, ctl={"audit_fail": True}, expect=503)
    case("start scans: inventory down", "POST", _C + "/scans", headers=now_admin(), json_body={"host_ids": both, "level": 2}, ctl={"routes": {"GET /api/v1/hosts": {"status": 500, "body": {}}}})
    compare_db("no scan yet", [(_TS, "created_at")])
    _start("two hosts and two that cannot be scanned", {"host_ids": [*both, "h-0003", "nope", "h-0001"], "level": 2})
    for i in range(2, 7):
        _start(f"level 2, turn {i}", {"host_ids": both, "level": "2" if i == 3 else 2})
    for i in range(1, 4):
        _start(f"level 1, turn {i}", {"host_ids": both, "group_ids": ["g-web", "g-none"], "level": 1})
    _start("automation refuses", {"host_ids": both, "level": 2}, ctl={"routes": {"POST /api/v1/internal/posture/host-runs": {"status": 403, "body": {"detail": "no é"}}}})
    _start("automation is down", {"host_ids": ["h-0001"], "level": 2}, ctl={"routes": {"POST /api/v1/internal/posture/host-runs": {"status": 503, "body": {"detail": "busy"}}}}, settle=False)
    _scans_settle("status='scheduled' AND tries=0")
    _scan_rows("waits after a 503")
    _start("one waits already", {"host_ids": both, "level": 2}, settle=False)
    _scans_settle("host_id='h-0002' AND status IN ('scheduled','queued','running')")
    path = _C + "/scans/{id}"
    first = {k: v[0]["id"] for k, v in _sql(f"SELECT id FROM {_TS} WHERE status='scheduled' ORDER BY created_at").items()}
    _each("cancel: support", "DELETE", path, first, A("support", "u-support", real="support"), expect=403)
    _each("cancel: audit down", "DELETE", path, first, now_admin(), ctl={"audit_fail": True}, expect=503)
    wait = lambda a, b: _sql(f"UPDATE {_TS} SET status='{b}' WHERE status='{a}' RETURNING id")      # noqa: E731
    wait("scheduled", "awaiting_approval")
    _each("cancel: waits for approval", "DELETE", path, first, now_admin(), expect=409)
    wait("awaiting_approval", "scheduled")
    _each("cancel", "DELETE", path, first, now_admin(), expect=204)
    _each("cancel again", "DELETE", path, first, now_admin(), expect=409)
    case("cancel an unknown one", "DELETE", _C + "/scans/nope", headers=now_admin(), expect=404)
    COVERED.add(("DELETE", _C + "/scans/{scan_id}"))
    _scan_rows("cancelled")
    for q in ({}, {"host_id": "h-0001"}, {"host_id": ""}, {"host_id": "x" * 37}, {"host_id": "h-0009"}):
        case(f"scans {q}", "GET", _C + "/scans", headers=now_admin(), params=q)
    case("scans as limited", "GET", _C + "/scans", headers=A("user", "u-limited", real="user"))

    case("schedule: never saved", "GET", _C + "/schedule", headers=now_admin(), expect=200)
    for nm, ch in {"no enabled": {"enabled": None}, "odd enabled": {"enabled": "maybe"}, "level 3": {"level": 3}, "no groups": {"group_ids": None}, "empty group": {"group_ids": [""]}, "0 days": {"every_days": 0},
                   "91 days": {"every_days": 91}, "hour 24": {"hour": 24}, "hour -1": {"hour": -1}, "half an hour": {"hour": 2.5}}.items():
        case(f"schedule: {nm}", "PUT", _C + "/schedule", headers=now_admin(), json_body={**plan, **ch})
    for nm, body in (("no body", None), ("empty", {}), ("a list", [1])):
        case(f"schedule: {nm}", "PUT", _C + "/schedule", headers=now_admin(), json_body=body)
    case("schedule: audit down", "PUT", _C + "/schedule", headers=now_admin(), json_body=plan, ctl={"audit_fail": True}, expect=503)
    case("schedule: saved, off", "PUT", _C + "/schedule", headers=now_admin(), json_body={**plan, "group_ids": ["g-web", "a", "g-web"]}, expect=200)
    case("schedule: on", "PUT", _C + "/schedule", headers=A("admin", "u-admin2"), json_body={**plan, "enabled": "yes", "group_ids": [], "level": 2}, expect=200)
    case("schedule: read", "GET", _C + "/schedule", headers=now_admin(), expect=200)
    at = _sql("SELECT next_run_at FROM posture_compliance_schedule")
    report(at["py"] == at["rs"], "schedule: the same next run", str(at))
    for s in S.values():
        s.reset()
    _sql("UPDATE posture_compliance_schedule SET next_run_at = date_trunc('hour', now()) - interval '9 days' RETURNING id")
    _scans_settle("false OR NOT EXISTS (SELECT 1 FROM posture_compliance_scans WHERE trigger='schedule')")
    _scans_settle()
    _engine_calls("scheduled")
    _scan_rows("scheduled")
    at = _sql("SELECT next_run_at FROM posture_compliance_schedule")
    report(at["py"] == at["rs"], "schedule: the same run after it", str(at))
    compare_db("schedule", [("posture_compliance_schedule", "id")])
    _look("own scans")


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
    _imp("nothing applies", "h-0001", _scan(sub=(("<result>pass<", "<result>notapplicable<"), ("<result>fail<", "<result>notapplicable<"))), expect=400)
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
        case(f"scope: {k}", "PUT", scope.format(k), headers=ADMIN, json_body={"group_ids": ["g-web", "g-web", "g-db"]}, expect=200)
    case("scope: unknown group is 400", "PUT", scope.format("soc2"), headers=ADMIN, json_body={"group_ids": ["g-web", "g-gone"]}, expect=400)
    case("scope: inventory down", "PUT", scope.format("soc2"), headers=ADMIN, json_body={"group_ids": ["g-none"]}, ctl={"routes": {"GET /api/v1/host-groups": {"status": 500, "body": {}}}})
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
    _management()
    _own_scans()


phase("compliance", phase_compliance)
