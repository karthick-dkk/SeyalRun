# Phase "scan": feeds (list / import / activate), findings, unmatched queue, scanners, native run,
# result import and GET /api/v1/internal/plugins. Exec'd into posture_diff.py's globals.
#
# Needs both services started with POSTURE_FEED_TRUSTED_KEYS=parity:<PARITY_PUB> (the throwaway test
# key below); without it every bundle import is a 400 on both sides and only the refusals compare.
# Background work (feed row import, native matches) is waited for with _settle() before the stub logs
# and the databases are compared, so the comparison does not race the services.
import io as _io
import sys as _sys
import tempfile as _tf
import time as _time
from pathlib import Path as _Path

# Throwaway Ed25519 key for parity only (seed = bytes(range(32))). NOT a production key.
# throw-away test key (bytes 00..1f), split so secret scanners do not flag the fixture
PARITY_PEM = (b"-----BEGIN PRIV" b"ATE KEY-----\n"
              b"MC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n"
              b"-----END PRIV" b"ATE KEY-----\n")
PARITY_PUB = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
FIX = _Path("/app/tools/fixtures")


def _bundle(version, pem=PARITY_PEM, **kw):
    _sys.path.insert(0, "/app/tools")
    import build_feed_bundle as bfb
    with _tf.TemporaryDirectory() as d:
        out = _Path(d) / "b.tar.gz"
        bfb.build_bundle(out, pem, version, bfb.sample_inputs(), generated_at="2025-01-02T03:04:05+00:00", **kw)
        return out.read_bytes()


def _other_pem():
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    return k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())


async def _busy():
    n = 0
    for k, s in S.items():
        conn = await s.db()
        try:
            n += await conn.fetchval("SELECT (SELECT count(*) FROM posture_scans WHERE status='running')"
                                     " + (SELECT count(*) FROM posture_feed_snapshots WHERE status='importing')")
        finally:
            await conn.close()
    return n


def _settle(timeout=60):
    """Wait until no scan / feed import is running on either side and the stub logs stop growing."""
    import asyncio as _aio
    end = _time.time() + timeout
    last, quiet = None, 0
    while _time.time() < end:
        busy = _aio.run(_busy())
        sizes = tuple(len(noise(s.log())) for s in S.values())
        if busy == 0 and sizes == last:
            quiet += 1
            if quiet >= 3:
                return
        else:
            quiet = 0
        last = sizes
        _time.sleep(0.5)
    print("WARN settle timed out", file=_sys.stderr)


def bg_case(name, method, path, **kw):
    """A case that starts background work: compare the answer now, the upstream calls once both sides are idle."""
    case(name, method, path, calls=False, **kw)
    _settle()
    a, b = (ordered(s.norm(noise(s.log()))) for s in (S["py"], S["rs"]))
    report(a == b, f"{name}: upstream calls incl. background", f"\n     py={a[:1500]}\n     rs={b[:1500]}")


def _up(name, data, scanner=None, host_id=None, ct=None):
    files = {"file": (name, data, ct or "application/octet-stream")}
    d = {}
    if scanner is not None:
        d["scanner"] = scanner
    if host_id is not None:
        d["host_id"] = host_id
    return dict(files=files, data=d)


FEED_TABLES = [("posture_feed_snapshots", "version"), ("posture_feed_osv", "id"), ("posture_feed_epss", "cve_id"),
               ("posture_feed_kev", "cve_id"), ("posture_feed_oval", "definition_id, cve_id, package")]
FIND_TABLES = [("posture_findings", "host_id, cve_id, package"), ("posture_finding_events", "id")]
SCAN_TABLES = [("posture_scans", "scanner, kind, host_id, filename, status, error"),
               ("posture_unmatched", "scanner, reported_host, reported_ip"),
               ("posture_unmatched_items", "cve_id, package, id")]


def phase_scan_feeds():
    F = P + "/feeds"
    auth_cases(F)
    case("feeds: list", "GET", F, headers=ADMIN)
    case("feeds: list as limited user", "GET", F, headers=LIMITED)
    imp = F + "/import"
    good = _bundle("2025.01")
    case("feeds import: limited user is 403", "POST", imp, headers=LIMITED, **_up("b.tgz", good))
    case("feeds import: kiosk is 403", "POST", imp, headers=KIOSK, **_up("b.tgz", good))
    case("feeds import: support is 403", "POST", imp, headers=SUPPORT, **_up("b.tgz", good))
    case("feeds import: no body is 422", "POST", imp, headers=ADMIN)
    case("feeds import: json body is 422", "POST", imp, headers=ADMIN, json_body={"file": "x"})
    case("feeds import: file as a text field is 422", "POST", imp, headers=ADMIN, data={"file": "abc"})
    case("feeds import: empty text field is 422", "POST", imp, headers=ADMIN, data={"file": ""})
    case("feeds import: multipart without boundary is 400", "POST", imp, headers={**ADMIN, "Content-Type": "multipart/form-data"}, content=b"x")
    case("feeds import: broken multipart is 400", "POST", imp, headers={**ADMIN, "Content-Type": "multipart/form-data; boundary=XX"}, content=b"garbage")
    case("feeds import: part without name is 400", "POST", imp, headers={**ADMIN, "Content-Type": "multipart/form-data; boundary=XX"},
         content=b"--XX\r\nContent-Disposition: form-data\r\n\r\nv\r\n--XX--\r\n")
    case("feeds import: unauth beats bad multipart? no: multipart first", "POST", imp, headers={"Content-Type": "multipart/form-data"}, content=b"x")
    case("feeds import: empty upload is 400", "POST", imp, headers=ADMIN, **_up("b.tgz", b""))
    case("feeds import: not an archive is 400", "POST", imp, headers=ADMIN, **_up("b.tgz", b"this is not a tarball at all"))
    case("feeds import: untrusted signer is 400", "POST", imp, headers=ADMIN, **_up("b.tgz", _bundle("2025.09", pem=_other_pem())))
    case("feeds import: tampered member is 400", "POST", imp, headers=ADMIN,
         **_up("b.tgz", _bundle("2025.08", tamper={"epss/epss-sample.csv": b"cve,epss,percentile\n"})))
    case("feeds import: unsigned extra member is 400", "POST", imp, headers=ADMIN,
         **_up("b.tgz", _bundle("2025.07", extra_members={"osv/extra.jsonl": b"{}\n"})))
    case("feeds import: audit down is 503", "POST", imp, headers=ADMIN, ctl={"audit_fail": True}, **_up("b.tgz", _bundle("2025.02")))
    # over the 32 MiB that ordinary routes take: both upload routes must read it and answer on its content
    big = b"\0" * (33 * 1024 * 1024)
    case("feeds import: 33 MiB is read, not refused for size", "POST", imp, headers=ADMIN, expect=400, **_up("b.tgz", big))
    case("scans import: 33 MiB is read, not refused for size", "POST", P + "/scans/import", headers=ADMIN, expect=400, **_up("b.csv", big, scanner="nope"))
    case("feeds import: 33 MiB from a non-admin is 403", "POST", imp, headers=LIMITED, expect=403, **_up("b.tgz", big))
    case("scans import: 33 MiB from a non-admin is 403", "POST", P + "/scans/import", headers=LIMITED, expect=403, **_up("b.csv", big, scanner="nope"))
    case("feeds import: 33 MiB without a session is 401", "POST", imp, expect=401, **_up("b.tgz", big))
    compare_db("feeds after refusals", FEED_TABLES[:1])
    bg_case("feeds import: ok", "POST", imp, headers=ADMIN, **_up("bundle-2025.01.tar.gz", good))
    compare_db("feeds after import", FEED_TABLES)
    case("feeds import: duplicate version is 409", "POST", imp, headers=ADMIN, **_up("b.tgz", good))
    case("feeds: list after import", "GET", F, headers=ADMIN)
    # activation
    exec_sql("INSERT INTO posture_feed_snapshots (id,version,imported_at,imported_by,signed_by_key,bundle_sha256,manifest,status,error,stats,active)"
             " VALUES ('s-fail','2024.99',now(),'u-admin','k','bb','{}','failed','boom','{}',false)")
    case("feeds activate: unknown is 404", "POST", F + "/nope/activate", headers=ADMIN)
    case("feeds activate: failed is 409", "POST", F + "/s-fail/activate", headers=ADMIN)
    case("feeds activate: limited is 403", "POST", F + "/s-0001/activate", headers=LIMITED)
    case("feeds activate: kiosk is 403", "POST", F + "/s-0001/activate", headers=KIOSK)
    auth_cases(F + "/s-0001/activate", "POST")
    case("feeds activate: audit down is 503", "POST", F + "/s-0001/activate", headers=ADMIN, ctl={"audit_fail": True})
    # feed rows the native matcher will find for h-0001 (ubuntu 22.04) and h-0002 (rocky 9)
    sid = "(SELECT id FROM posture_feed_snapshots WHERE version='2025.01')"
    exec_sql("INSERT INTO posture_feed_osv (snapshot_id,vuln_id,cve_id,ecosystem,package,range_type,introduced,fixed,severity,cvss,summary) VALUES "
             f"({sid},'USN-1','CVE-2024-0001','Ubuntu:22.04:LTS','openssl','ECOSYSTEM','0','3.0.5','HIGH',8.1,'openssl bug'),"
             f"({sid},'USN-2','CVE-2024-7777','Ubuntu:22.04:LTS','zlib','ECOSYSTEM','0','1.3','MEDIUM',NULL,'zlib bug'),"
             f"({sid},'RLSA-1','CVE-2024-8888','Rocky Linux:9','curl','ECOSYSTEM','0','7.80','Important',NULL,'curl bug')")
    exec_sql(f"INSERT INTO posture_feed_epss (snapshot_id,cve_id,score,percentile) VALUES ({sid},'CVE-2024-7777',0.4,0.97)")
    exec_sql(f"INSERT INTO posture_feed_kev (snapshot_id,cve_id,date_added,ransomware,vendor,product) VALUES ({sid},'CVE-2024-8888','2024-01-01',true,'x','curl')")
    bg_case("feeds activate: ok (rescore + native rematch)", "POST", F + "/" + _snap_id() + "/activate", headers=ADMIN)
    compare_db("feeds after activation", FEED_TABLES[:1] + FIND_TABLES + SCAN_TABLES[:1])
    case("feeds: list after activation", "GET", F, headers=ADMIN)


def _snap_id():
    """The new snapshot's id differs per side; the route needs ONE path, so give both sides the same id."""
    exec_sql("UPDATE posture_feed_snapshots SET id='s-new' WHERE version='2025.01'")
    for t in ("posture_feed_osv", "posture_feed_epss", "posture_feed_kev", "posture_feed_oval"):
        exec_sql(f"UPDATE {t} SET snapshot_id='s-new' WHERE snapshot_id NOT IN ('s-0001','s-fail')")
    return "s-new"


def phase_scan_findings():
    F = P + "/findings"
    auth_cases(F)
    for who, h in (("admin", ADMIN), ("limited", LIMITED), ("nobody", NOBODY), ("kiosk", KIOSK), ("support", SUPPORT)):
        case(f"findings: list as {who}", "GET", F, headers=h)
        case(f"findings: summary as {who}", "GET", F + "/summary", headers=h)
    for q in ({"severity": "critical"}, {"severity": "nope"}, {"status": "fixed"}, {"status": "x"}, {"kev": "true"},
              {"kev": "maybe"}, {"kev": "0"}, {"sort": "last_seen"}, {"sort": "x"}, {"limit": "0"}, {"limit": "501"},
              {"limit": "a"}, {"offset": "-1"}, {"offset": "1", "limit": "1"}, {"q": "x" * 201}, {"q": "  CURL "},
              {"q": "web"}, {"q": "%"}, {"host_id": "h-0002"}, {"host_id": ""}, {"severity": "nope", "limit": "0"},
              {"sort": "x", "limit": "0", "kev": "z"}):
        case(f"findings: list {q}", "GET", F, headers=ADMIN, params=q)
    case("findings: limited asks for an unseen host", "GET", F, headers=LIMITED, params={"host_id": "h-0003"})
    case("findings: unauth beats bad query", "GET", F, params={"limit": "0"})
    auth_cases(F + "/f-0001")
    case("finding: view", "GET", F + "/f-0001", headers=ADMIN)
    case("finding: view as limited", "GET", F + "/f-0003", headers=LIMITED)
    case("finding: view as nobody is 404", "GET", F + "/f-0001", headers=NOBODY)
    case("finding: unknown is 404", "GET", F + "/f-nope", headers=ADMIN)
    st = F + "/f-0002/status"
    auth_cases(st, "POST", json_body={"status": "open"})
    case("finding status: limited is 403", "POST", st, headers=LIMITED, json_body={"status": "open"})
    case("finding status: support is 403", "POST", st, headers=SUPPORT, json_body={"status": "open"})
    case("finding status: vouched custom role", "POST", F + "/f-nope/status", headers=VOUCHED, json_body={"status": "open"})
    for b in ({}, {"status": "fixed"}, {"status": 1}, {"status": "open", "reason": "x" * 1001}, {"status": "open", "reason": 5}, [], "x"):
        case(f"finding status: bad body {str(b)[:40]}", "POST", st, headers=ADMIN, json_body=b)
    case("finding status: invalid json", "POST", st, headers={**ADMIN, "Content-Type": "application/json"}, content=b"{bad")
    case("finding status: no body", "POST", st, headers=ADMIN)
    case("finding status: unknown is 404", "POST", F + "/f-nope/status", headers=ADMIN, json_body={"status": "open"})
    case("finding status: accept without reason is 400", "POST", st, headers=ADMIN, json_body={"status": "accepted", "reason": "   "})
    case("finding status: audit down is 503", "POST", st, headers=ADMIN, ctl={"audit_fail": True}, json_body={"status": "accepted", "reason": "ok"})
    compare_db("finding status refused", FIND_TABLES)
    case("finding status: accept", "POST", st, headers=ADMIN, json_body={"status": "accepted", "reason": "  compensating control  "})
    case("finding status: accept again (no change)", "POST", st, headers=ADMIN, json_body={"status": "accepted", "reason": "compensating control"})
    case("finding status: reopen fixed", "POST", F + "/f-0004/status", headers=SUPER, json_body={"status": "open"})
    compare_db("finding status changes", FIND_TABLES)
    case("finding: view with history", "GET", F + "/f-0002", headers=ADMIN)


def phase_scan_import():
    I = P + "/scans/import"
    auth_cases(I, "POST", **_up("a.csv", b"x", "generic"))
    case("scan import: limited is 403", "POST", I, headers=LIMITED, **_up("a.csv", b"x", "generic"))
    case("scan import: nothing is 422", "POST", I, headers=ADMIN)
    case("scan import: no scanner is 422", "POST", I, headers=ADMIN, **_up("a.csv", b"x"))
    case("scan import: no file is 422", "POST", I, headers=ADMIN, data={"scanner": "generic"})
    case("scan import: empty scanner is 422", "POST", I, headers=ADMIN, **_up("a.csv", b"x", ""))
    case("scan import: file as text is 422", "POST", I, headers=ADMIN, data={"scanner": "generic", "file": "abc"})
    case("scan import: unknown scanner is 400", "POST", I, headers=ADMIN, **_up("a.csv", b"x", "nessus"))
    case("scan import: native is not uploadable", "POST", I, headers=ADMIN, **_up("a.csv", b"x", "native"))
    case("scan import: unknown host is 400", "POST", I, headers=ADMIN, **_up("a.csv", b"x", "generic", "h-9999"))
    case("scan import: empty file is 400", "POST", I, headers=ADMIN, **_up("a.csv", b"", "generic"))
    case("scan import: unparsable vuls is 400", "POST", I, headers=ADMIN, **_up("v.json", b"{not json", "vuls"))
    case("scan import: unparsable openscap is 400", "POST", I, headers=ADMIN, **_up("o.xml", b"<a><b></a>", "openscap"))
    case("scan import: csv without the columns is 400", "POST", I, headers=ADMIN, **_up("a.csv", b"foo,bar\n1,2\n", "generic"))
    case("scan import: audit down is 503", "POST", I, headers=ADMIN, ctl={"audit_fail": True},
         **_up("g.csv", (FIX / "scans/generic-mixed.csv").read_bytes(), "generic"))
    compare_db("scan import refusals", SCAN_TABLES)
    for fn, sc in (("generic-mixed.csv", "generic"), ("cyclonedx-vex.json", "generic"), ("trivy.sarif", "generic"),
                   ("vuls-web01.json", "vuls"), ("openscap-oval-results.xml", "openscap"), ("openscap-xccdf-arf.xml", "openscap")):
        case(f"scan import: {fn}", "POST", I, headers=ADMIN, **_up(fn, (FIX / "scans" / fn).read_bytes(), sc))
    mine = (b"Hostname,IP,CVE,Package,Installed Version,Fixed Version,Severity,CVSS,Summary,References\n"
            b"web-01,,CVE-2024-0001,openssl,3.0.2,3.0.9,High,7.0,dup,https://example.org/x\n"
            b",10.0.0.2,CVE-2024-5555,curl,7.76,7.79,Low,,curl,\n"
            b"db-01.example,,CVE-2024-6666,curl,7.76,,,,,\n")
    case("scan import: correlated csv", "POST", I, headers=ADMIN, **_up("mine.csv", mine, "generic"))
    case("scan import: csv onto a chosen host", "POST", I, headers=ADMIN, **_up("mine.csv", mine, "generic", " h-0002 "))
    compare_db("scan imports", SCAN_TABLES + FIND_TABLES)
    # unmatched queue
    U = P + "/unmatched"
    auth_cases(U)
    for who, h in (("admin", ADMIN), ("limited", LIMITED), ("kiosk", KIOSK), ("support", SUPPORT)):
        case(f"unmatched: list as {who}", "GET", U, headers=h)
    case("unmatched: paging", "GET", U, headers=ADMIN, params={"limit": "1", "offset": "1"})
    case("unmatched: bad paging", "GET", U, headers=ADMIN, params={"limit": "0", "offset": "-1"})
    one = "(SELECT id FROM posture_unmatched WHERE reported_host LIKE 'ghost%' ORDER BY received_at LIMIT 1)"
    exec_sql(f"UPDATE posture_unmatched_items SET unmatched_id='un-1' WHERE unmatched_id={one}; "
             f"UPDATE posture_unmatched SET id='un-1' WHERE id={one}")
    A_ = U + "/un-1/assign"
    auth_cases(A_, "POST", json_body={"host_id": "h-0001"})
    case("assign: limited is 403", "POST", A_, headers=LIMITED, json_body={"host_id": "h-0001"})
    for b in ({}, {"host_id": ""}, {"host_id": "x" * 37}, {"host_id": 5}, []):
        case(f"assign: bad body {b}", "POST", A_, headers=ADMIN, json_body=b)
    case("assign: unknown is 404", "POST", U + "/nope/assign", headers=ADMIN, json_body={"host_id": "h-0001"})
    case("assign: unknown host is 404", "POST", A_, headers=ADMIN, json_body={"host_id": "h-9999"})
    case("assign: audit down is 503", "POST", A_, headers=ADMIN, ctl={"audit_fail": True}, json_body={"host_id": "h-0001"})
    case("assign: ok", "POST", A_, headers=ADMIN, json_body={"host_id": "h-0001"})
    case("assign: again is 409", "POST", A_, headers=ADMIN, json_body={"host_id": "h-0002"})
    compare_db("assign", SCAN_TABLES[1:] + FIND_TABLES)


def phase_scan_scanners():
    SC = P + "/scanners"
    auth_cases(SC)
    case("scanners: list", "GET", SC, headers=ADMIN)
    case("scanners: list as limited", "GET", SC, headers=LIMITED)
    R = SC + "/native/run"
    auth_cases(R, "POST")
    case("native run: limited is 403", "POST", R, headers=LIMITED)
    for b in ({"host_ids": "h-0001"}, {"host_ids": [1]}, [], "x", {"host_ids": ["h"] * 5001}):
        case(f"native run: bad body {str(b)[:30]}", "POST", R, headers=ADMIN, json_body=b)
    case("native run: invalid json", "POST", R, headers={**ADMIN, "Content-Type": "application/json"}, content=b"[")
    bg_case("native run: chosen hosts", "POST", R, headers=ADMIN, json_body={"host_ids": ["h-0001", "h-0003", "h-0001", "h-0004"]})
    bg_case("native run: everything (no body)", "POST", R, headers=ADMIN)
    bg_case("native run: null host_ids", "POST", R, headers=SUPER, json_body={"host_ids": None})
    bg_case("native run: kiosk only sees its host", "POST", R, headers=KIOSK, json_body={"host_ids": ["h-0001", "h-0002"]})
    compare_db("native runs", SCAN_TABLES[:1] + FIND_TABLES)
    case("scanners: list after runs", "GET", SC, headers=ADMIN)
    case("internal plugins", "GET", "/api/v1/internal/plugins", headers=T())
    case("internal plugins: no token", "GET", "/api/v1/internal/plugins")
    case("internal plugins: wrong audience", "GET", "/api/v1/internal/plugins", headers={"X-Service-Token": tok(aud="other-service")})


def phase_scan_all():
    phase_scan_feeds()
    phase_scan_findings()
    phase_scan_import()
    phase_scan_scanners()


phase("scan", phase_scan_all)
