"""CIS scans that SeyalRun runs itself (4.3): the fixed script with a stand-in for oscap, the
reader of its output, and the schedule. The engine and the routes: test_compliance_db.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

CORE = Path(__file__).resolve().parent.parent
AUTO = CORE / "services/automation-service/app"
POS = CORE / "services/posture-service/app"
WORKER = (AUTO / "plugins/executors/benchmark_scan.sh").read_text()
CASES = json.loads((CORE / "tests/fixtures/compliance/scan_engine_cases.json").read_text(encoding="utf-8"))      # also read by the Rust tests


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ops = _load("host_ops_scans", AUTO / "_host_ops.py")
res = _load("posture_scan_result", POS / "scan_result.py")


@pytest.mark.parametrize("level", [1, 2])
def test_arguments(level):
    assert ops.argv_for("benchmark_scan", "cis_scan", {"level": level}) == ["cis_scan", str(level)]
    assert "cis_scan" in ops.READ_ONLY_OPS and "benchmark_scan" in ops.NO_RERUN_ACTIONS


@pytest.mark.parametrize("op,args", [("cis_scan", {}), ("cis_scan", {"level": 3}), ("cis_scan", {"level": "2"}), ("cis_scan", {"level": True}),
                                     ("cis_scan", {"level": 2, "profile": "x"}), ("remediate", {"level": 2})])
def test_anything_else_is_refused(op, args):
    with pytest.raises(ops.HostOpError):
        ops.argv_for("benchmark_scan", op, args)


@pytest.mark.parametrize("case", CASES["output"], ids=lambda c: c["name"])
def test_reading_the_output(case):
    assert res.error_of(case["lines"]) == case["error_of"]
    if "raw" in case["read"]:
        assert res.read(case["lines"]).decode() == case["read"]["raw"]
    else:
        with pytest.raises(res.ScanResultError, match=f"^{re.escape(case['read']['error'])}$"):
            res.read(case["lines"])


def test_a_small_file_that_unpacks_to_a_huge_one_is_refused(monkeypatch):
    import base64
    import gzip
    import hashlib
    monkeypatch.setattr(res, "MAX_RAW", 1000)
    raw = b"x" * 100_000
    lines = [f"SEYALRUN-SCAN-BEGIN v1 gz {hashlib.sha256(raw).hexdigest()} 1", base64.b64encode(gzip.compress(raw)).decode(), "SEYALRUN-SCAN-END"]
    with pytest.raises(res.ScanResultError, match="too large"):
        res.read(lines)
    monkeypatch.setattr(res, "MAX_PACKED", 10)
    with pytest.raises(res.ScanResultError, match="too large"):
        res.read(lines)


@pytest.mark.parametrize("case", CASES["schedule"], ids=lambda c: f"{c['tz']} {c['at']}")
def test_schedule(case):
    tree = ast.parse((POS / "scan_engine.py").read_text())
    picked = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in ("_at", "next_run", "following")]
    from datetime import UTC
    ns = {"datetime": datetime, "date": date, "timedelta": timedelta, "ZoneInfo": ZoneInfo, "UTC": UTC}
    exec(compile(ast.Module(picked, []), "scan_engine", "exec"), ns)        # noqa: S102 - our own source, without its database imports
    t = datetime.fromisoformat
    try:
        tz = ZoneInfo(case["tz"])
    except KeyError:
        tz = ZoneInfo("UTC")
    assert ns["next_run"](t(case["at"]), case["hour"], tz) == t(case["next"])
    assert ns["following"](t(case["due"]), t(case["at"]), case["every_days"], case["hour"], tz) == t(case["following"])


# ── the script ───────────────────────────────────────────────────────────────

def test_script_never_changes_or_fetches_anything():
    code = "\n".join(x for x in WORKER.splitlines() if not x.lstrip().startswith("#"))
    for bad in ("remediate", "fetch-remote", "curl", "wget", "apt", "dnf", "yum", "tailoring"):
        assert bad not in code, bad
    rust = CORE.parent / "rust/crates/automation-service/scripts/benchmark_scan.sh"
    if rust.exists():
        assert rust.read_text() == WORKER


needs_linux = pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("bash"), reason="needs Linux tools")
UBUNTU = 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04"\n'
OSCAP = '''#!/bin/bash
[ "$1" = --version ] && { echo "OpenSCAP command line tool (oscap) 9.9"; exit 0; }
echo "$@" > "%(t)s/argv"
while [ $# -gt 0 ]; do [ "$1" = --results ] && printf '%%s' "$RESULT" > "$2"; shift; done
echo "it broke" >&2
exit "${OSCAP_RC:-2}"
'''


@pytest.fixture
def host(tmp_path):
    """A stand-in for the host: its own /etc/os-release, scan content and oscap."""
    content = tmp_path / "content"
    content.mkdir(mode=0o755)
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/oscap").write_text(OSCAP % {"t": tmp_path})
    (tmp_path / "bin/oscap").chmod(0o755)
    (tmp_path / "os-release").write_text(UBUNTU)
    script = WORKER
    for a, b in (("/etc/os-release", f"{tmp_path}/os-release"), ("CONTENT=/usr/share/xml/scap/ssg/content", f"CONTENT={content}"),
                 ("PATH=/usr/local/sbin", f"PATH={tmp_path}/bin:/usr/local/sbin"), ('[ "$own" = 0 ]', f'[ "$own" = {os.getuid()} ]'),
                 ("-ge 204800 ]", '-ge "${NEED_KB:-0}" ]'), ('[ "$p" = / ]', f'[ "$p" = "{tmp_path.resolve()}" ]')):
        assert a in script, a
        script = script.replace(a, b)
    (tmp_path / "run.sh").write_text(script)

    def datastream(name, *profiles):
        f = content / f"ssg-{name}-ds.xml"
        f.write_text("".join(f'<Profile id="xccdf_org.ssgproject.content_profile_{p}">' for p in profiles))
        f.chmod(0o644)
        return f

    def run(level=2, token="scan-1", **env):
        d = tmp_path / "ops" / token
        d.mkdir(parents=True, mode=0o700)
        (d / "args").write_text(f"cis_scan\n{level}\n")
        shutil.copyfile(tmp_path / "run.sh", d / "run.sh")
        p = subprocess.run(["bash", str(d / "run.sh"), str(d)], env={**os.environ, "RESULT": "<r/>", **env}, timeout=60)
        out = (d / "log").read_text().splitlines()
        assert (d / "rc").read_text().strip() == str(p.returncode)
        assert not (d / "w").exists() and not (d / "run.sh").exists()
        return p.returncode, out
    run.datastream, run.tmp = datastream, tmp_path
    return run


@needs_linux
@pytest.mark.parametrize("rc", ["0", "2"])
def test_scan(host, rc):
    f = host.datastream("ubuntu2404", "cis_level1_server", "cis_level2_server")
    code, out = host(OSCAP_RC=rc)
    assert code == 0 and res.read(out) == b"<r/>" and res.error_of(out) is None
    argv = (host.tmp / "argv").read_text().split()
    assert argv[:4] == ["xccdf", "eval", "--profile", "xccdf_org.ssgproject.content_profile_cis_level2_server"] and argv[-1] == str(f)


@needs_linux
@pytest.mark.parametrize("osr,name,level,profiles,want", [
    ("ID=rocky\nVERSION_ID=9.5\n", "rl9", 2, ("cis", "cis_server_l1"), "cis"),
    ("ID=rocky\nVERSION_ID=9.5\n", "rl9", 1, ("cis", "cis_server_l1"), "cis_server_l1"),
    ("ID=rhel\nVERSION_ID=8.10\n", "rhel8", 2, ("cis",), "cis"),
    ("ID=almalinux\nVERSION_ID=9.5\n", "almalinux9", 2, ("cis",), "cis"),
    ("ID=centos\nVERSION_ID=9\n", "cs9", 2, ("cis",), "cis"),
    ("ID=amzn\nVERSION_ID=2023\n", "al2023", 2, ("cis",), "cis"),
    ("ID=debian\nVERSION_ID=12\n", "debian12", 1, ("cis_level1_server",), "cis_level1_server"),
])
def test_content_for_each_distribution(host, osr, name, level, profiles, want):
    (host.tmp / "os-release").write_text(osr)
    host.datastream(name, *profiles)
    assert host(level)[0] == 0
    assert (host.tmp / "argv").read_text().split()[3] == f"xccdf_org.ssgproject.content_profile_{want}"


@needs_linux
def test_content_of_a_related_distribution_is_not_used(host):
    (host.tmp / "os-release").write_text("ID=rocky\nVERSION_ID=9.5\n")
    host.datastream("rhel9", "cis")
    code, out = host()
    assert code == 69 and res.error_of(out).endswith("content: install scap-security-guide") and "ssg-rl9-ds.xml is not in" in res.error_of(out)


# ── the content SeyalRun ships ───────────────────────────────────────────────

CONTENT = AUTO / "content/ssg"
MANIFEST = json.loads((CONTENT / "manifest.json").read_text())


def test_shipped_content_is_what_the_manifest_says():
    import gzip
    import hashlib
    sha = lambda b: hashlib.sha256(b).hexdigest()       # noqa: E731
    assert {p.name for p in CONTENT.iterdir()} == {"manifest.json", "LICENSE", *(f"{n}.xml.gz" for n in MANIFEST["files"])}
    assert "BSD-3-Clause" in (CONTENT / "LICENSE").read_text()
    for name, f in MANIFEST["files"].items():
        packed = (CONTENT / f"{name}.xml.gz").read_bytes()
        raw = gzip.decompress(packed)
        assert (sha(packed), sha(raw)) == (f["gz_sha256"], f["sha256"])
        for level in (1, 2):
            assert f'Profile id="xccdf_org.ssgproject.content_profile_cis_level{level}_server"'.encode() in raw
    rust = CORE.parent / "rust/crates/automation-service/content/ssg"
    if rust.exists():
        assert {p.name: p.read_bytes() for p in rust.iterdir()} == {p.name: p.read_bytes() for p in CONTENT.iterdir()}


def _ship(host, xml: bytes, name="ubuntu2404", sha=None):
    """The script as benchmark_scan.py sends it, with a small file instead of a real one."""
    import base64
    import gzip
    import hashlib
    f = host.tmp / "run.sh"
    f.write_text(f.read_text().replace("@@SHIPPED@@", f"{name} {sha or hashlib.sha256(xml).hexdigest()} 0.1.83")
                 .replace("@@CONTENT@@", base64.b64encode(gzip.compress(xml)).decode()))


L2 = b'<Profile id="xccdf_org.ssgproject.content_profile_cis_level2_server">'


@needs_linux
@pytest.mark.parametrize("own", [None, ("cis_level1_server",), ("cis_level2_server",)])
def test_shipped_content_is_used_when_the_host_has_no_such_profile(host, own):
    f = host.datastream("ubuntu2404", *own) if own else None
    _ship(host, L2)
    code, out = host()
    last = (host.tmp / "argv").read_text().split()[-1]
    assert code == 0 and res.read(out) == b"<r/>"
    if own == ("cis_level2_server",):
        assert last == str(f) and f"content: {f}" in out
    else:
        assert last.endswith("/ops/scan-1/w/ssg-ubuntu2404-ds.xml") and "content: SCAP Security Guide 0.1.83, sent by SeyalRun" in out


@needs_linux
def test_shipped_content_that_is_damaged_or_for_another_release_is_not_used(host):
    _ship(host, L2, sha="0" * 64)
    code, out = host()
    assert code == 69 and res.error_of(out) == "the scan content arrived damaged" and not (host.tmp / "argv").exists()
    (host.tmp / "os-release").write_text("ID=debian\nVERSION_ID=11\n")
    code, out = host(token="scan-2")
    assert code == 69 and res.error_of(out).endswith("content: SeyalRun has none for this release")


@needs_linux
def test_a_loosened_own_file_is_refused_and_not_replaced(host):
    f = host.datastream("ubuntu2404", "cis_level2_server")
    f.chmod(0o666)
    _ship(host, L2)
    code, out = host()
    assert code == 69 and "can be changed by a user other than root" in res.error_of(out)


@needs_linux
def test_every_failure_says_why(host):
    f = host.datastream("ubuntu2404", "cis_level1_server")
    n = iter(range(100))

    def why(level=1, **env):
        code, out = host(level, token=f"scan-{next(n)}", **env)
        assert code == 69 and "SEYALRUN-SCAN-END" not in out
        return res.error_of(out)
    assert "has no CIS Level 2 server profile" in why(2)
    assert why(3) == "unknown scan"
    assert "exit code 1: it broke" in why(OSCAP_RC="1")
    assert why(NEED_KB="9" * 12).startswith("less than 200 MB free in ")
    assert why(RESULT="") == "oscap wrote no result"
    f.chmod(0o666)
    assert why() == f"{f} can be changed by a user other than root"
    f.chmod(0o644)
    f.parent.chmod(0o777)
    assert why() == f"{f.parent} can be changed by a user other than root"
    f.parent.chmod(0o755)
    (host.tmp / "os-release").write_text("ID=arch\nPRETTY_NAME=Arch\n")
    assert why() == "no CIS content is known for Arch"
    (host.tmp / "os-release").write_text("ID='../x'\nVERSION_ID=1\n")
    assert why() == "no CIS content is known for this distribution"


@needs_linux
@pytest.mark.parametrize("version,package", [("22.04", "libopenscap8"), ("24.04", "openscap-scanner")])
def test_a_missing_scanner_names_the_package_to_install(host, version, package):
    (host.tmp / "os-release").write_text(f'ID=ubuntu\nVERSION_ID="{version}"\n')
    (host.tmp / "bin/oscap").unlink()
    code, out = host()
    assert code == 69 and res.error_of(out) == f"oscap is not installed: install the package {package}"


@needs_linux
def test_old_scan_folders_go_and_newer_ones_stay(host):
    host.datastream("ubuntu2404", "cis_level2_server")
    base = host.tmp / "ops"
    for name, age in (("scan-old", 4), ("scan-new", 1), ("op-other", 99)):
        (base / name).mkdir(parents=True)
        t = datetime.now().timestamp() - age * 3600
        os.utime(base / name, (t, t))
    assert host()[0] == 0
    assert sorted(p.name for p in base.iterdir() if p.is_dir()) == ["op-other", "scan-1", "scan-new"]
