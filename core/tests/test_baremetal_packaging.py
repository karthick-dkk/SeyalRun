"""Bare-metal packages (packaging/): the parts that can drift from the container
install without anything failing until a customer installs the package.

The package itself is built and installed on real distributions by
packaging/test-install.sh; these checks are the cheap ones that run everywhere.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
PKG = ROOT / "packaging"
SERVICES = ROOT / "core/services"


def _load(path: Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def ctl():
    return _load(PKG / "seyalrunctl", "za_seyalrunctl")


@pytest.fixture(scope="module")
def units():
    return _load(PKG / "gen-units.py", "za_gen_units")


def _listed() -> dict[str, tuple[int, str]]:
    out = {}
    for line in (PKG / "services.txt").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, port, user = line.split()
            out[name] = (int(port), user)
    return out


def test_every_python_service_is_packaged_on_the_port_its_image_uses():
    in_images = {}
    for df in SERVICES.glob("*/Dockerfile"):
        m = re.search(r'"app\.main:app".*?"--port", "(\d+)"', df.read_text())
        if m:
            in_images[df.parent.name] = int(m.group(1))
    listed = {n: p for n, (p, _) in _listed().items()}
    assert listed == in_images, f"services.txt and the images disagree: {set(listed.items()) ^ set(in_images.items())}"


def test_every_service_address_default_is_pointed_at_this_machine(ctl):
    """config.py defaults are container names (http://identity-service:8101). A
    default nobody overrides resolves nowhere on a bare-metal host."""
    ports = {n: p for n, (p, _) in _listed().items()}
    needed = {}
    for cfg in list(SERVICES.glob("*/app/config.py")) + list(SERVICES.glob("*/app/*.py")):
        for field, host, port in re.findall(r'(\w+): str = "http://([a-z-]+):(\d+)"', cfg.read_text()):
            needed[field.upper()] = (host, int(port))
        # ...and the ones read straight from the environment (mcp-server's gateway address).
        for key, host, port in re.findall(r'os\.getenv\("(\w+)", "http://([a-z-]+):(\d+)"\)', cfg.read_text()):
            needed[key] = (host, int(port))
    assert len(needed) >= 9
    for key, (host, port) in needed.items():
        assert key in ctl.LOCAL_URLS, f"{key} (default http://{host}:{port}) has no bare-metal override"
        assert ctl.LOCAL_URLS[key] == f"http://127.0.0.1:{port}"
        assert ports[host] == port
    assert set(ctl.LOCAL_URLS) == set(needed), set(ctl.LOCAL_URLS) ^ set(needed)


def test_settings_file_format_survives_systemd_and_a_round_trip(ctl):
    lines = ctl.from_example(
        "# heading\nJWT_SECRET=               # signing key\nSESSION_IDLE_MINUTES=30          # idle\n"
        "ZABBIX_CONSOLE_URL=              # e.g. https://zabbix.example.com — shown\n#VAULT_ADDR=https://v:8200\n"
        "DB_HOST=postgres\n"
    )
    assert lines == ["# heading", "JWT_SECRET=", "SESSION_IDLE_MINUTES=30", "ZABBIX_CONSOLE_URL=",
                     "#VAULT_ADDR=https://v:8200", "DB_HOST=postgres"]
    awkward = {"DB_PASSWORD": 'p@ss "w#rd" \\ $x \'q\' ;&', "REDIS_URL": "redis://:s3cret@10.0.0.5:6379/0",
               "NEW_KEY": "added later", "DB_HOST": "db.internal"}
    out = ctl.set_values(lines, awkward)
    text = "\n".join(out)
    assert ctl.parse_env(text) == {"JWT_SECRET": "", "SESSION_IDLE_MINUTES": "30", "ZABBIX_CONSOLE_URL": "", **awkward}
    assert out[5] == "DB_HOST=db.internal"  # replaced in place, not duplicated
    assert text.count("DB_HOST=") == 1
    # systemd treats a trailing "# ..." as part of the value: there must be none.
    for line in out:
        if "=" in line and not line.startswith("#"):
            value = line.split("=", 1)[1]
            assert value.startswith('"') or " #" not in value
    assert ctl.quote("abc-123_./:@%+=,") == "abc-123_./:@%+=,"
    assert ctl.unquote(ctl.quote('a "b" \\ c')) == 'a "b" \\ c'


def test_the_real_example_file_yields_only_clean_assignments(ctl):
    lines = ctl.from_example((ROOT / ".env.example").read_text())
    parsed = ctl.parse_env("\n".join(lines))
    assert parsed["KMS_PROVIDER"] == "env" and parsed["JWT_SECRET"] == ""
    assert all("#" not in v for v in parsed.values()), {k: v for k, v in parsed.items() if "#" in v}
    # Every secret setup generates is a key the services actually read from the file.
    assert set(ctl.SECRETS) <= set(parsed)
    for make in ctl.SECRETS.values():
        assert len(make()) >= 32 and make() != make()


def test_units_bind_to_loopback_and_only_the_vault_service_gets_the_vault_user(units):
    svcs = units.services(str(PKG / "services.txt"))
    assert len(svcs) == 10
    for name, port, user in svcs:
        text = units.render(name, port, user)
        assert f"--host 127.0.0.1 --port {port}" in text and "0.0.0.0" not in text
        assert "EnvironmentFile=/etc/seyalrun/seyalrun.env" in text
        for line in ("NoNewPrivileges=true", "CapabilityBoundingSet=", "ProtectSystem=strict", "PrivateTmp=true",
                     "ProtectHome=true", "Group=seyalrun", "UMask=0007"):
            assert line in text, (name, line)
        if name == "inventory-service":
            assert "User=seyalrun-vault\n" in text
            assert "ReadWritePaths=/var/log/seyalrun\n" in text  # not the other account's data directory
            assert "RuntimeDirectoryMode=0700" in text
            assert "VAULT_LOCAL_TOKEN_FILE=/run/seyalrun-vault/local.token" in text
        else:
            assert "User=seyalrun\n" in text and "seyalrun-vault" not in text
            assert "ReadWritePaths=/var/log/seyalrun /var/lib/seyalrun\n" in text
    assert "--workers 1" in units.render("posture-service", 8108, "seyalrun")


def test_the_console_reads_the_vault_token_where_the_unit_writes_it(ctl, units):
    text = units.render("inventory-service", 8102, "seyalrun-vault")
    assert f"VAULT_LOCAL_TOKEN_FILE={ctl.VAULT_TOKEN_FILE}" in text
    assert ctl.VAULT_USER == "seyalrun-vault"


def _routes(text: str) -> dict[str, int]:
    """location -> upstream port, for the proxied locations of an nginx config."""
    names = {n: p for n, (p, _) in _listed().items()}
    out = {}
    for loc, body in re.findall(r"location (?:= )?(\S+) \{(.*?)\n    \}", text, re.S):
        m = re.search(r"proxy_pass\s+\S*?127\.0\.0\.1:(\d+)", body) or re.search(r"set \$\w+ ([a-z-]+):(\d+);", body)
        if m:
            out[loc] = int(m.group(m.lastindex))
            if m.lastindex == 2:
                assert names.get(m.group(1), int(m.group(2))) == int(m.group(2))
    return out


def test_nginx_routes_and_security_headers_match_the_container_edge():
    edge = (SERVICES / "edge-proxy/templates/default.conf.template").read_text()
    bare = (PKG / "nginx.conf.template").read_text()
    edge_routes = {k: v for k, v in _routes(edge).items() if k != "/"}  # "/" is the UI: served from disk here
    assert edge_routes and _routes(bare) == edge_routes
    headers = lambda t: sorted(re.findall(r"^\s*add_header (\S+)\s+(.*?)\s+always;", t, re.M))  # noqa: E731
    norm = lambda hs: [(k, re.sub(r"\$\{FRAME_ANCESTORS\}|@@FRAME_ANCESTORS@@", "FA", v)) for k, v in hs]  # noqa: E731
    assert norm(headers(bare)) == norm(headers(edge)) and len(headers(bare)) == 8
    for directive in ("proxy_read_timeout 3600s", "client_max_body_size 1025m", "rewrite            ^/webhook/(.*)$"):
        assert directive in bare and directive in edge


def test_nginx_locations_do_not_cancel_the_security_headers():
    """An add_header inside a location switches off the server block's headers
    for that location, which would drop CSP and HSTS from the UI's own pages."""
    bare = (PKG / "nginx.conf.template").read_text()
    https = bare[bare.index("ssl_certificate"):]
    for loc, body in re.findall(r"location (?:= )?(\S+) \{(.*?)\n    \}", https, re.S):
        assert "add_header" not in body, loc
    assert "try_files  $uri $uri/ /index.html;" in https and "root  /usr/share/seyalrun/frontend;" in https


def test_package_keeps_keys_and_data_on_removal_and_stops_services_only_on_real_removal():
    post = (PKG / "scripts/postremove.sh").read_text()
    assert "rm -rf" not in post and "/etc/seyalrun/seyalrun.env" not in post.replace("# /etc/seyalrun", "")
    pre = (PKG / "scripts/preremove.sh").read_text()
    assert "remove|purge|0)" in pre  # not on "upgrade" (deb) or 1 (rpm upgrade)
    nfpm = (PKG / "nfpm.yaml").read_text()
    for dep in ("nginx", "openssh-client", "openssh-clients"):
        assert f"- {dep}\n" in nfpm
    assert "postgresql" not in nfpm and "redis" not in nfpm  # external by decision


def test_one_service_account_cannot_feed_code_to_the_other():
    """The vault account is separate so that the other services cannot reach the
    master key. That fails if they can make its Python load their files."""
    pre = (PKG / "scripts/preinstall.sh").read_text()
    assert "--home-dir /nonexistent" in pre and "--home-dir /var/lib" not in pre
    run = (PKG / "seyalrun-run").read_text()
    assert "export PYTHONNOUSERSITE=1" in run and "python3 -s " in run
    assert "unset PYTHONSTARTUP PYTHONHOME PYTHONUSERBASE" in run


def test_root_scripts_touch_nothing_inside_a_service_writable_directory():
    """install/chown/chmod by root on a path under a directory a service account
    owns follows whatever symlink that account put there."""
    for script in ("preinstall.sh", "postinstall.sh", "preremove.sh", "postremove.sh"):
        for line in (PKG / "scripts" / script).read_text().splitlines():
            code = line.split("#", 1)[0]
            if re.search(r"\b(install|chown|chmod|mkdir|rm|cp|mv)\b", code):
                assert not re.search(r"/var/(lib|log)/seyalrun/\S", code), (script, line)
    post = (PKG / "scripts/postinstall.sh").read_text()
    assert "install -d -m 0750 -o seyalrun -g seyalrun /var/lib/seyalrun\n" in post


def test_everything_the_package_build_copies_is_tracked_by_git():
    """The build once passed locally and failed in CI in under a second: a file
    it copies matched an ignore rule (*.env) and had never been committed."""
    import subprocess

    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
    if tracked.returncode != 0:
        pytest.skip("not a git checkout")
    files = set(tracked.stdout.split("\n"))
    needed = set()
    for line in (PKG / "Dockerfile").read_text().splitlines():
        m = re.match(r"COPY (?!--from)(.+) \S+$", line.strip())
        if m:
            needed.update(src for src in m.group(1).split() if not src.startswith("--"))
    assert len(needed) >= 8, needed
    for src in needed:
        src = src.rstrip("*").rstrip("/")  # "package-lock.json*" is a glob for an optional file
        present = src in files or any(f.startswith(src + "/") for f in files)
        assert present, f"{src} is copied by packaging/Dockerfile but is not tracked by git"
        ignored = subprocess.run(["git", "check-ignore", "-q", src], cwd=ROOT).returncode == 0
        assert not ignored, f"{src} matches an ignore rule"
    for f in PKG.rglob("*"):
        if f.is_file() and "__pycache__" not in f.parts:
            rel = f.relative_to(ROOT).as_posix()
            assert rel in files, f"{rel} exists locally but is not tracked (ignored?)"


def test_terminal_service_stops_before_the_recorder():
    """Its last recordings are sent while it stops. systemd stops in the reverse of After=."""
    text = (PKG / "gen-units.py").read_text()
    gen = _load(PKG / "gen-units.py", "za_gen_units_after")
    assert "{after}" in text
    after = next(x for x in gen.render("terminal-service", 8103, "seyalrun").splitlines() if x.startswith("After="))
    assert "seyalrun-recording-service.service" in after.split()
    assert "terminal" not in gen.render("recording-service", 8104, "seyalrun").split("[Service]")[0].split("After=")[1].split("\n")[0]
