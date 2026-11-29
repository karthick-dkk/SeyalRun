"""Package proxies on the host side: argument validation in automation-service, the
stdin hand-over of the vault login, and package_ops.sh's proxy_apply/proxy_remove
run against a temporary root (the worker's proxy functions, with the file paths
pointed at a temp dir), like the other function-level tests of the worker."""

from __future__ import annotations

import base64
import importlib.util
import os
import re
import stat
import subprocess
from pathlib import Path
from urllib.parse import quote

import pytest

CORE = Path(__file__).resolve().parent.parent
AUTO = CORE / "services/automation-service/app"
EXEC = AUTO / "plugins/executors"
WORKER = (EXEC / "package_ops.sh").read_text()
LAUNCHER = (EXEC / "host_op_launcher.sh").read_text()

_spec = importlib.util.spec_from_file_location("host_ops_proxy_under_test", AUTO / "_host_ops.py")
ops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ops)

KEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----"
PX = {"url": "http://proxy.internal:3128", "families": ["apt", "dnf", "zypper"], "no_proxy": ["repo.internal", "10.0.0.0/8"],
      "credential_id": "c1", "scope": "rollout"}
USER, PASSWORD = "bob", "p@ss w%rd&$x\"'`;"


# ── automation-service validation ────────────────────────────────────────────

def test_proxy_arguments():
    assert ops.package_argv("proxy_apply", {"proxy": PX}) == [
        "proxy_apply", "host", "http://proxy.internal:3128", "apt,dnf,zypper", "repo.internal,10.0.0.0/8", "rollout", "c1"]
    assert ops.package_argv("proxy_apply", {"proxy": {**PX, "no_proxy": [], "credential_id": None, "scope": "keep"}})[4:] == ["-", "keep", "-"]
    assert ops.package_argv("proxy_remove", {"only": "rollout"}) == ["proxy_remove", "host", "rollout"]
    assert ops.package_argv("proxy_remove", {}) == ["proxy_remove", "host", "rollout"]


@pytest.mark.parametrize("change", [
    {"url": "http://u:p@proxy:3128"}, {"url": "http://proxy:3128/path"}, {"url": "ftp://proxy"}, {"url": "http://proxy:99999"},
    {"url": "http://proxy;id"}, {"url": "http://pro xy"}, {"url": "http://proxy\n"}, {"families": ["apk"]}, {"families": []},
    {"no_proxy": ["a b"]}, {"no_proxy": ["$(id)"]}, {"no_proxy": ["*.x"]}, {"no_proxy": ["10.0.0.0/99"]}, {"no_proxy": ["a,b"]},
    {"scope": "forever"}, {"credential_id": "../x"}, {"credential_id": "a b"}, {"password": "x"}])
def test_unsafe_proxy_is_refused(change):
    with pytest.raises(ops.HostOpError):
        ops.package_argv("proxy_apply", {"proxy": {**PX, **change}})


def test_remove_and_unknown_arguments_are_refused():
    for args in ({"only": "all"}, {"only": "rollout", "x": 1}):
        with pytest.raises(ops.HostOpError):
            ops.package_argv("proxy_remove", args)
    with pytest.raises(ops.HostOpError):
        ops.package_argv("proxy_apply", {"proxy": PX, "packages": []})


def test_the_login_never_travels_in_argv():
    argv = ops.package_argv("proxy_apply", {"proxy": PX})
    repo = ops.package_argv("repo_apply", {"repos": [{"slug": "m", "family": "rpm", "base_url": "http://mirror/el9", "gpg_key": KEY,
                                                       "proxy": {"url": PX["url"], "credential_id": "c1"}}]})
    blob = "\n".join(argv + [base64.b64decode(a.split(":", 2)[2]).decode() for a in repo[2:]])
    assert PASSWORD not in blob and USER not in blob and "@@SRCRED:c1:p@@" in blob
    assert ops.credential_ids("proxy_apply", {"proxy": PX}) == ["c1"]
    assert ops.credential_ids("proxy_apply", {"proxy": {**PX, "credential_id": None}}) == []


def test_secrets_blob_is_one_line_per_login_and_refuses_unwritable_values():
    blob = ops.secrets_blob({"c1": (USER, PASSWORD)})
    cid, bu, bp, eu, ep = blob.rstrip("\n").split("\t")
    assert (cid, base64.b64decode(bu).decode(), base64.b64decode(bp).decode()) == ("c1", USER, PASSWORD)
    assert re.fullmatch(r"[A-Za-z0-9%._~-]+", ep) and ep == quote(PASSWORD, safe="")
    for bad in (("bob", "a\nb"), ("bob", " lead"), ("", "x"), ("bob", ""), ("b\x00b", "x"), ("bob", "x" * 2000)):
        with pytest.raises(ops.HostOpError):
            ops.secrets_blob({"c1": bad})


def test_mirror_reached_through_a_proxy():
    base = {"slug": "m", "base_url": "https://mirror.internal/x", "gpg_key": KEY, "suite": "bookworm", "components": "main"}
    via = {"url": "http://proxy.internal:3128", "credential_id": "c1"}
    deb = ops.render_repo({**base, "family": "deb", "proxy": via})
    conf = next(c for t, f, c in deb if t == "aptconf")
    assert 'Acquire::https::Proxy::mirror.internal "http://@@SRCRED:c1:eu@@:@@SRCRED:c1:ep@@@proxy.internal:3128/";' in conf
    rpm = ops.render_repo({**base, "family": "rpm", "proxy": via})[1][2]
    assert "proxy=http://proxy.internal:3128\nproxy_username=@@SRCRED:c1:u@@\nproxy_password=@@SRCRED:c1:p@@\n" in rpm
    zyp = ops.render_repo({**base, "family": "zypp", "proxy": {**via, "credential_id": None}})[1][2]
    assert "baseurl=https://mirror.internal/x?proxy=proxy.internal&proxyport=3128\n" in zyp
    assert len(ops.render_repo({**base, "family": "deb"})) == 2         # no proxy, no apt.conf file
    for bad in ({"url": "http://u:p@x"}, {"url": "http://x", "credential_id": "a;b"}, {"url": "http://x", "extra": 1}):
        with pytest.raises(ops.HostOpError):
            ops.render_repo({**base, "family": "rpm", "proxy": bad})


def test_launcher_hands_the_login_over_on_stdin_only(tmp_path):
    src = (EXEC / "package_ops.py").read_text()
    assert "launcher_script(worker, secrets)" in src and "operation_secrets(op, args, request)" in src
    # Unreplaced (as other executors and the container tests use it) or empty: nothing is written.
    assert "sr_secrets='@@SECRETS@@'" in LAUNCHER
    blob = base64.b64encode(ops.secrets_blob({"c1": (USER, PASSWORD)}).encode()).decode()
    block = re.search(r"^  sr_secrets='@@SECRETS@@'\n.*?^  sr_secrets=\n", LAUNCHER, re.M | re.S).group(0)
    for value, written in (("@@SECRETS@@", False), ("", False), (blob, True)):
        d = tmp_path / f"d{written}{len(value)}"
        d.mkdir()
        script = f'dir="{d}"\n' + block.replace("@@SECRETS@@", value)
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        f = d / "secrets"
        assert f.exists() == written
        if written:
            assert f.read_text() == ops.secrets_blob({"c1": (USER, PASSWORD)})
            assert stat.S_IMODE(f.stat().st_mode) == 0o600


# ── the worker's proxy functions against a temporary root ────────────────────

SECTION = re.search(r"^# ── package proxy.*?(?=^snap > \"\$dir/before\")", WORKER, re.M | re.S).group(0)


class Host:
    def __init__(self, root: Path, pm: str):
        self.root, self.pm = root, pm
        (root / "ops").mkdir(parents=True, exist_ok=True)
        (root / "etc").mkdir(exist_ok=True)
        self.apt, self.zyp, self.dnf = root / "etc/90seyalrun-proxy", root / "etc/sysconfig-proxy", root / "etc/dnf.conf"
        self.state = root / "proxy"

    def run(self, *argv: str, secrets: str | None = None) -> subprocess.CompletedProcess:
        sec = ops.secrets_blob({"c1": (USER, PASSWORD)}) if secrets is None else secrets
        script = (f'base="{self.root}/ops"; pm={self.pm}\n{SECTION}\n'
                  f'PX_APT="{self.apt}"; PX_ZYP="{self.zyp}"; PX_DNF="{self.dnf}"\n"$@"\n')
        return subprocess.run(["bash", "-c", 'SECRETS="$SECRETS_IN"; unset SECRETS_IN\n' + script, "x", *argv],
                              capture_output=True, text=True, env={**os.environ, "SECRETS_IN": sec})


def mode(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)


APPLY = ("px_apply", "http://proxy.internal:3128", "apt,dnf,zypper", "repo.internal,.corp.example,10.0.0.0/8")


def test_dnf_apply_is_idempotent_and_remove_restores_exactly(tmp_path):
    h = Host(tmp_path, "dnf")
    orig = "[main]\ngpgcheck=1\nproxy = http://old:1\nproxy_username=olduser\n\n[other]\nproxy=http://keep:2\n"
    h.dnf.write_text(orig)
    h.dnf.chmod(0o644)
    for _ in range(2):
        r = h.run(*APPLY, "rollout", "c1")
        assert r.returncode == 0, r.stdout + r.stderr
        assert PASSWORD not in r.stdout + r.stderr and quote(PASSWORD, safe="") not in r.stdout + r.stderr
    text = h.dnf.read_text()
    main = text.split("[other]")[0]
    assert f"proxy=http://proxy.internal:3128\nproxy_username={USER}\nproxy_password={PASSWORD}\n" in main
    assert "old" not in main and main.count("proxy=") == 1 and "proxy=http://keep:2" in text
    assert mode(h.dnf) == 0o600, "a file holding a login is 0600"
    assert (h.state / "scope").read_text().strip() == "rollout"
    assert "proxy = http://old:1" in (h.state / "dnf.orig").read_text()
    assert mode(h.state) == 0o700
    r = h.run("px_remove", "rollout")
    assert r.returncode == 0, r.stdout + r.stderr
    after = h.dnf.read_text()
    assert sorted(after.splitlines()) == sorted(orig.splitlines()) and mode(h.dnf) == 0o644
    assert PASSWORD not in after and not (h.state / "dnf.orig").exists() and not (h.state / "scope").exists()


def test_keep_proxy_survives_a_rollout_cleanup_but_not_remove_any(tmp_path):
    h = Host(tmp_path, "dnf")
    h.dnf.write_text("[main]\ngpgcheck=1\n")
    assert h.run(*APPLY, "keep", "-").returncode == 0
    assert "proxy=http://proxy.internal:3128\n" in h.dnf.read_text() and "proxy_password" not in h.dnf.read_text()
    assert mode(h.dnf) == 0o644
    r = h.run("px_remove", "rollout")
    assert r.returncode == 0 and "proxy=http" in h.dnf.read_text(), r.stdout
    assert h.run("px_remove", "any").returncode == 0
    assert h.dnf.read_text() == "[main]\ngpgcheck=1\n"


def test_apt_file_and_no_proxy(tmp_path):
    h = Host(tmp_path, "apt")
    r = h.run(*APPLY, "keep", "c1")
    assert r.returncode == 0, r.stdout + r.stderr
    body = h.apt.read_text()
    enc = f"{quote(USER, safe='')}:{quote(PASSWORD, safe='')}"
    assert f'Acquire::http::Proxy "http://{enc}@proxy.internal:3128/";' in body
    assert f'Acquire::https::Proxy "http://{enc}@proxy.internal:3128/";' in body
    assert 'Acquire::http::Proxy::repo.internal "DIRECT";' in body and 'Acquire::https::Proxy::corp.example "DIRECT";' in body
    assert "10.0.0.0" not in body and '"' not in enc
    assert mode(h.apt) == 0o600
    assert h.run(*APPLY, "keep", "-").returncode == 0
    assert mode(h.apt) == 0o644 and "@" not in h.apt.read_text()
    assert h.run("px_remove", "any").returncode == 0 and not h.apt.exists()


def test_zypper_sysconfig_is_restored(tmp_path):
    h = Host(tmp_path, "zypper")
    orig = '## Path: Network/Proxy\nPROXY_ENABLED="no"\nHTTP_PROXY=""\nHTTPS_PROXY=""\nFTP_PROXY=""\nNO_PROXY="localhost, 127.0.0.1"\n'
    h.zyp.write_text(orig)
    h.zyp.chmod(0o644)
    assert h.run(*APPLY, "rollout", "c1").returncode == 0
    text = h.zyp.read_text()
    assert 'PROXY_ENABLED="yes"' in text and text.count("PROXY_ENABLED") == 1 and 'FTP_PROXY=""' in text
    assert f'HTTP_PROXY="http://{quote(USER, safe="")}:{quote(PASSWORD, safe="")}@proxy.internal:3128"' in text
    assert 'NO_PROXY="localhost, 127.0.0.1, repo.internal, .corp.example, 10.0.0.0/8"' in text
    assert mode(h.zyp) == 0o600
    # Sourced by shell scripts: nothing in it may expand.
    out = subprocess.run(["bash", "-c", f'. "{h.zyp}"; printf %s "$HTTP_PROXY"'], capture_output=True, text=True).stdout
    assert out == f"http://{quote(USER, safe='')}:{quote(PASSWORD, safe='')}@proxy.internal:3128"
    assert h.run("px_remove", "rollout").returncode == 0
    assert sorted(h.zyp.read_text().splitlines()) == sorted(orig.splitlines()) and mode(h.zyp) == 0o644


def test_family_not_covered_only_clears_a_rollout_proxy(tmp_path):
    h = Host(tmp_path, "apt")
    assert h.run(*APPLY, "rollout", "-").returncode == 0 and h.apt.exists()
    r = h.run("px_apply", "http://other:8080", "dnf,zypper", "-", "keep", "-")
    assert r.returncode == 0 and "does not cover apt" in r.stdout and not h.apt.exists()


@pytest.mark.parametrize("argv", [
    ("px_apply", "http://u:p@proxy:1", "apt", "-", "keep", "-"), ("px_apply", "http://proxy:1/x", "apt", "-", "keep", "-"),
    ("px_apply", "http://proxy:1;id", "apt", "-", "keep", "-"), ("px_apply", "file:///etc", "apt", "-", "keep", "-"),
    ("px_apply", "http://proxy:1", "apt", "a b", "keep", "-"), ("px_apply", "http://proxy:1", "apt", "$(id)", "keep", "-"),
    ("px_apply", "http://proxy:1", "apt", "-", "always", "-"), ("px_apply", "http://proxy:1", "apt", "-", "keep", "../c"),
    ("px_remove", "everything")])
def test_worker_refuses_odd_values(tmp_path, argv):
    h = Host(tmp_path, "apt")
    r = h.run(*argv)
    assert r.returncode == 64 and not h.apt.exists(), r.stdout


def test_missing_login_is_an_error_not_a_proxy_without_one(tmp_path):
    h = Host(tmp_path, "apt")
    r = h.run(*APPLY, "keep", "c2")
    assert r.returncode == 65 and not h.apt.exists()


def test_fill_creds_puts_the_login_into_a_0600_mirror_file(tmp_path):
    h = Host(tmp_path, "dnf")
    f = tmp_path / "m.repo"
    f.write_text("[m]\nproxy_username=@@SRCRED:c1:u@@\nproxy_password=@@SRCRED:c1:p@@\nx=@@SRCRED:c1:ep@@\n")
    f.chmod(0o644)
    assert h.run("fill_creds", str(f)).returncode == 0
    assert f.read_text() == f"[m]\nproxy_username={USER}\nproxy_password={PASSWORD}\nx={quote(PASSWORD, safe='')}\n"
    assert mode(f) == 0o600
    g = tmp_path / "plain.repo"
    g.write_text("[m]\nbaseurl=http://x\n")
    assert h.run("fill_creds", str(g)).returncode == 2 and g.read_text() == "[m]\nbaseurl=http://x\n"
    f.write_text("x=@@SRCRED:nope:p@@\n")
    assert h.run("fill_creds", str(f)).returncode == 1


def test_worker_never_prints_or_passes_the_login_as_an_argument():
    body = SECTION
    # The login only ever goes through printf (a shell builtin) into files.
    for line in body.splitlines():
        if re.search(r"\$(\{)?(u|p|eu|ep|full)\b", line) and not line.lstrip().startswith("#"):
            assert re.search(r"printf|full=|eu=|ep=|u=|p=|\$\(cred_field", line), line
    assert "set -x" not in WORKER
