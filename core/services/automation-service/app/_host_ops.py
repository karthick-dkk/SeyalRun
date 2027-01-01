"""Package and reboot operations posture-service may ask for (3.0 M3/M4).

posture-service names an operation and its arguments; it never supplies code.
Everything that reaches a host is (a) a script fixed in this image and (b) the
arguments validated here. Validation is done on this side, not trusted from the
caller, because this is the process that holds root credentials.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from urllib.parse import quote

from libs import serverpolicy

PACKAGE_ACTION = "package_ops"
REBOOT_ACTION = "host_reboot"
POLICY_ACTION = "server_policy"
BENCHMARK_ACTION = "benchmark_scan"
HOST_OP_PARAM = "_host_op"      # "_"-prefixed: filter_caller_params refuses it from any caller
OP_TOKEN_PARAM = "_op_token"

# Runs of these are never replayed by the generic re-run button: a re-run skips
# the rollout's approval, window and checks.
# The template a rollout's hook run was created from; approving another one is refused.
HOOK_TEMPLATE_PARAM = "_hook_template_updated_at"
# Set on a run by the approve endpoint only; a continuation of the same operation keeps it.
APPROVED_BY_PARAM = "_approved_by"
NO_RERUN_ACTIONS = frozenset({PACKAGE_ACTION, REBOOT_ACTION, POLICY_ACTION, BENCHMARK_ACTION})

READ_ONLY_OPS = frozenset({"plan", "snapshot", "policy_check", "cis_scan"})
PACKAGE_OPS = frozenset({"plan", "refresh", "install", "upgrade", "remove", "purge", "hold", "unhold",
                         "pin", "rollback", "repo_apply", "proxy_apply", "proxy_remove"})
REBOOT_OPS = frozenset({"snapshot", "reboot"})
POLICY_OPS = frozenset({"policy_check", "policy_apply"})
NEEDS_PACKAGES = frozenset({"plan", "install", "upgrade", "remove", "purge", "hold", "unhold", "pin", "rollback"})
NEEDS_VERSION = frozenset({"pin", "rollback"})
MAX_PACKAGES = 2000

# Starts alphanumeric, then only what Debian and RPM names use. No "/" (apt reads
# "./x.deb" as a local file), no leading "-" (an option), no glob, no "=".
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}\Z")
_ARCH = re.compile(r"[a-z0-9_]{1,20}\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~^_-]{0,199}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{7,79}\Z")
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")
_URL = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/%+$-]*)?\Z")
_SUITE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,79}\Z")
_HEALTH = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/%+?&=-]*)?\Z")
_KEY = re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----[A-Za-z0-9+/=\s:.,()@<>_-]+-----END PGP PUBLIC KEY BLOCK-----\s*\Z")

MAX_ARGV_BYTES = 100_000

# Package proxies. The URL is scheme://host[:port] only: the login never travels in
# it (or in argv at all) but comes from the vault at run time, on the job's stdin.
PROXY_FAMILIES = ("apt", "dnf", "zypper")
_PROXY_URL = re.compile(r"(https?)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?\Z")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN = re.compile(rf"\.?{_LABEL}(?:\.{_LABEL})*\Z")
_CRED_ID = re.compile(r"[A-Za-z0-9-]{1,36}\Z")
# Where a vault login goes in a rendered file: replaced on the host from the job's stdin.
# u/p = as typed (dnf/yum keys), eu/ep = percent-encoded (inside a URL).
CRED_MARK = "@@SRCRED:{id}:{field}@@"

# Removing one of these leaves a host that cannot be reached or repaired.
PROTECTED = frozenset({
    "apt", "bash", "coreutils", "coreutils-single", "dbus", "dnf", "dpkg",
    "filesystem", "glibc", "grep", "grub2-common", "init", "kernel", "kernel-core",
    "kernel-default", "libc6", "libzypp", "login", "microdnf", "openssh", "openssh-server",
    "pam", "passwd", "rpm", "shadow", "shadow-utils", "sudo", "systemd",
    "systemd-sysv", "util-linux", "yum", "zypper",
})


class HostOpError(ValueError):
    """The requested operation is not one this service will run."""


def check_token(token: str) -> str:
    if not isinstance(token, str) or not _TOKEN.match(token):
        raise HostOpError("invalid op token")
    return token


def _package_arg(op: str, pkg: dict) -> str:
    """name | name:arch | name=version | name:arch=version — one argv word."""
    if not isinstance(pkg, dict):
        raise HostOpError("each package must be an object")
    name, arch, version = pkg.get("name") or "", pkg.get("arch") or "", pkg.get("version") or ""
    if not isinstance(name, str) or not _NAME.match(name):
        raise HostOpError(f"invalid package name {str(name)[:60]!r}")
    if arch and (not isinstance(arch, str) or not _ARCH.match(arch)):
        raise HostOpError(f"invalid architecture for {name}")
    if version and (not isinstance(version, str) or not _VERSION.match(version)):
        raise HostOpError(f"invalid version for {name}")
    if op in NEEDS_VERSION and not version:
        raise HostOpError(f"{op} needs a version for {name}")
    if op not in NEEDS_VERSION and op not in ("install", "upgrade", "plan") and version:
        raise HostOpError(f"{op} does not take a version ({name})")
    if op in ("remove", "purge") and name in PROTECTED:
        raise HostOpError(f"{name} is protected and cannot be removed")
    return name + (f":{arch}" if arch else "") + (f"={version}" if version else "")


def check_proxy_url(url: object) -> tuple[str, str, str | None]:
    """(scheme, host, port) of a plain http(s)://host[:port] proxy URL."""
    m = _PROXY_URL.match(url) if isinstance(url, str) and len(url) <= 300 else None
    if not m:
        raise HostOpError("the proxy URL must be http(s)://host[:port], without a login or path")
    host = m.group(2)
    if host.startswith("["):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError as exc:
            raise HostOpError("invalid proxy address") from exc
    if m.group(3) is not None and not 1 <= int(m.group(3)) <= 65535:
        raise HostOpError("invalid proxy port")
    return m.group(1), host, m.group(3)


def _check_cred_id(cid: object) -> str | None:
    if cid is None:
        return None
    if not isinstance(cid, str) or not _CRED_ID.match(cid):
        raise HostOpError("invalid proxy credential id")
    return cid


def _no_proxy(entry: object) -> str:
    if not isinstance(entry, str) or not entry or len(entry) > 253:
        raise HostOpError("invalid no_proxy entry")
    if "/" in entry or ":" in entry or re.fullmatch(r"[0-9.]+", entry):
        try:
            return str(ipaddress.ip_network(entry, strict=False) if "/" in entry else ipaddress.ip_address(entry))
        except ValueError as exc:
            raise HostOpError("invalid no_proxy entry") from exc
    if not _DOMAIN.match(entry):
        raise HostOpError("invalid no_proxy entry")
    return entry.lower()


def proxy_argv(op: str, args: dict) -> list[str]:
    """proxy_apply: [op, host, URL, FAMILIES, NO_PROXY|-, SCOPE, CREDENTIAL_ID|-].
    proxy_remove: [op, host, rollout|any] (rollout = only a proxy written for a rollout)."""
    if op == "proxy_remove":
        if set(args) - {"only"}:
            raise HostOpError("unknown argument(s): " + ", ".join(sorted(set(args) - {"only"})))
        only = args.get("only") or "rollout"
        if only not in ("rollout", "any"):
            raise HostOpError("only must be rollout or any")
        return [op, "host", only]
    if set(args) - {"proxy"}:
        raise HostOpError("unknown argument(s): " + ", ".join(sorted(set(args) - {"proxy"})))
    px = args.get("proxy")
    if not isinstance(px, dict) or set(px) - {"url", "families", "no_proxy", "credential_id", "scope"}:
        raise HostOpError("proxy_apply needs a proxy {url, families, no_proxy, credential_id, scope}")
    url = px.get("url")
    check_proxy_url(url)
    fams = px.get("families")
    if not isinstance(fams, list) or not fams or not all(f in PROXY_FAMILIES for f in fams):
        raise HostOpError("proxy families must list apt, dnf or zypper")
    nop = px.get("no_proxy") or []
    if not isinstance(nop, list) or len(nop) > 50:
        raise HostOpError("no_proxy must be a list of at most 50 entries")
    scope = px.get("scope") or "keep"
    if scope not in ("keep", "rollout"):
        raise HostOpError("proxy scope must be keep or rollout")
    cred = _check_cred_id(px.get("credential_id"))
    return [op, "host", url, ",".join(f for f in PROXY_FAMILIES if f in fams),
            ",".join(dict.fromkeys(_no_proxy(e) for e in nop)) or "-", scope, cred or "-"]


def credential_ids(op: str, args: dict) -> list[str]:
    """Vault credentials this operation needs on the host (proxy logins)."""
    if op == "proxy_apply":
        cid = _check_cred_id(((args or {}).get("proxy") or {}).get("credential_id"))
        return [cid] if cid else []
    if op == "repo_apply":
        out = []
        for repo in (args or {}).get("repos") or []:
            cid = _check_cred_id(((repo or {}).get("proxy") or {}).get("credential_id")) if isinstance(repo, dict) else None
            if cid and cid not in out:
                out.append(cid)
        return out
    return []


def _login_ok(value: object, limit: int) -> bool:
    # One line in an ini file or a URL: no control characters, no edge whitespace
    # (dnf would strip it and then send a different login).
    return (isinstance(value, str) and 0 < len(value) <= limit and value == value.strip()
            and not any(ord(c) < 32 or ord(c) == 127 for c in value))


def secrets_blob(logins: dict[str, tuple[str, str]]) -> str:
    """The job's stdin hand-over, one line per credential:
    id TAB b64(user) TAB b64(password) TAB pct(user) TAB pct(password).
    Encoded so no value can break the line or the file it is written into."""
    lines = []
    for cid, (user, pw) in logins.items():
        _check_cred_id(cid)
        if not _login_ok(user, 256) or not _login_ok(pw, 1024):
            raise HostOpError("the proxy login cannot be written to a package manager's configuration "
                              "(empty, too long, or contains control characters or edge spaces)")
        lines.append("\t".join((cid, base64.b64encode(user.encode()).decode(), base64.b64encode(pw.encode()).decode(),
                                quote(user, safe=""), quote(pw, safe=""))))
    return "".join(f"{x}\n" for x in lines)


def _mark(cid: str, field: str) -> str:
    return CRED_MARK.format(id=cid, field=field)


def _repo_proxy(repo: dict) -> tuple[str, str, str | None, str | None] | None:
    px = repo.get("proxy")
    if px is None:
        return None
    if not isinstance(px, dict) or set(px) - {"url", "credential_id"}:
        raise HostOpError(f"invalid proxy for repo {repo.get('slug')}")
    scheme, host, port = check_proxy_url(px.get("url"))
    return scheme, host, port, _check_cred_id(px.get("credential_id"))


def render_repo(repo: dict) -> list[tuple[str, str, str]]:
    """[(target, filename, content)] for one repo. Signature checking is not
    optional: a mirror without a key is refused, not configured unsigned.
    A mirror reached through a proxy carries it in its own definition."""
    slug, family, url = repo.get("slug") or "", repo.get("family") or "", repo.get("base_url") or ""
    key = repo.get("gpg_key") or ""
    if not _SLUG.match(slug):
        raise HostOpError("invalid repo slug")
    if family not in ("deb", "rpm", "zypp"):
        raise HostOpError("repo family must be deb, rpm or zypp")
    if not _URL.match(url):
        raise HostOpError(f"invalid repo URL for {slug}")
    if len(key) > 65536 or not _KEY.match(key.strip() + "\n"):
        raise HostOpError(f"repo {slug} needs an ASCII-armoured OpenPGP public key")
    out = [("key", f"seyalrun-{slug}.asc", key.strip() + "\n")]
    via = _repo_proxy(repo)
    if family == "deb":
        suite, comps = repo.get("suite") or "", (repo.get("components") or "").split()
        if not _SUITE.match(suite) or not all(_SUITE.match(c) for c in comps):
            raise HostOpError(f"invalid suite or components for {slug}")
        flat = suite.endswith("/")
        if not flat and not comps:
            raise HostOpError(f"repo {slug} needs at least one component")
        body = f"Types: deb\nURIs: {url}\nSuites: {suite}\n"
        if not flat:
            body += f"Components: {' '.join(comps)}\n"
        body += f"Signed-By: /etc/apt/keyrings/seyalrun-{slug}.asc\n"
        out.append(("deb", f"seyalrun-{slug}.sources", body))
        if via:
            # apt picks a proxy per mirror host: Acquire::<scheme>::Proxy::<host>.
            scheme, phost, pport, cid = via
            mscheme, rest = url.split("://", 1)
            mhost = rest.split("/", 1)[0].split(":", 1)[0]
            login = f"{_mark(cid, 'eu')}:{_mark(cid, 'ep')}@" if cid else ""
            port = f":{pport}" if pport else ""
            out.append(("aptconf", f"seyalrun-{slug}.conf", f"// Written by SeyalRun for the mirror {slug}\n"
                        f'Acquire::{mscheme}::Proxy::{mhost} "{scheme}://{login}{phost}{port}/";\n'))
    else:
        keydir = "/etc/pki/rpm-gpg" if family == "rpm" else "/etc/zypp/seyalrun-keys"
        base, extra = url, ""
        if via and family == "rpm":
            scheme, phost, pport, cid = via
            extra = f"proxy={scheme}://{phost}{':' + pport if pport else ''}\n"
            if cid:
                extra += f"proxy_username={_mark(cid, 'u')}\nproxy_password={_mark(cid, 'p')}\n"
        elif via:
            # zypper takes a mirror's proxy as URL parameters of its baseurl.
            _, phost, pport, cid = via
            base += f"?proxy={phost.strip('[]')}" + (f"&proxyport={pport}" if pport else "")
            if cid:
                base += f"&proxyuser={_mark(cid, 'eu')}&proxypass={_mark(cid, 'ep')}"
        body = (f"[seyalrun-{slug}]\nname=SeyalRun {slug}\nbaseurl={base}\nenabled=1\ngpgcheck=1\n"
                f"gpgkey=file://{keydir}/seyalrun-{slug}.asc\n{extra}")
        out.append((family, f"seyalrun-{slug}.repo", body))
    return out


def package_argv(op: str, args: dict) -> list[str]:
    """Validated worker arguments for package_ops.sh: op, repo mode, then items."""
    if op not in PACKAGE_OPS:
        raise HostOpError(f"unknown package operation {str(op)[:40]!r}")
    if op in ("proxy_apply", "proxy_remove"):
        return proxy_argv(op, args)
    unknown = set(args) - {"packages", "repo_mode", "repos"}
    if unknown:
        raise HostOpError("unknown argument(s): " + ", ".join(sorted(unknown)))
    mode = args.get("repo_mode") or "host"
    if mode not in ("host", "managed"):
        raise HostOpError("repo_mode must be host or managed")
    argv = [op, mode]
    if op == "repo_apply":
        repos = args.get("repos")
        if not isinstance(repos, list) or len(repos) > 40:
            raise HostOpError("repo_apply needs a list of at most 40 repos")
        slugs = [r.get("slug") for r in repos if isinstance(r, dict)]
        if len(slugs) != len(repos) or len(set(slugs)) != len(slugs):
            raise HostOpError("repo slugs must be unique")
        for repo in repos:
            for target, fname, content in render_repo(repo):
                argv.append(f"{target}:{fname}:{base64.b64encode(content.encode()).decode()}")
        # sshd hands the whole command to the shell as ONE argument; Linux caps that at 128 KiB.
        if sum(len(a) + 3 for a in argv) > MAX_ARGV_BYTES:
            raise HostOpError("the repo definitions are too large for one run: use smaller signing keys or fewer repos")
        return argv
    pkgs = args.get("packages") or []
    if not isinstance(pkgs, list) or len(pkgs) > MAX_PACKAGES:
        raise HostOpError(f"packages must be a list of at most {MAX_PACKAGES}")
    if op in NEEDS_PACKAGES and not pkgs:
        raise HostOpError(f"{op} needs at least one package")
    return argv + list(dict.fromkeys(_package_arg(op, p) for p in pkgs))


def reboot_argv(op: str, args: dict) -> list[str]:
    if op not in REBOOT_OPS:
        raise HostOpError(f"unknown reboot operation {str(op)[:40]!r}")
    unknown = set(args) - {"health_urls", "wait_seconds", "health_status", "health_retries"}
    if unknown:
        raise HostOpError("unknown argument(s): " + ", ".join(sorted(unknown)))
    urls = args.get("health_urls") or []
    if not isinstance(urls, list) or len(urls) > 10 or not all(isinstance(u, str) and _HEALTH.match(u) for u in urls):
        raise HostOpError("health_urls must be at most 10 plain http(s) URLs")
    # Expected status and retries: the snapshot retries a URL until it answers with the
    # expected status. Not for a reboot, whose wait loop bounds each snapshot to 90 s.
    flags = []
    status, retries = args.get("health_status"), args.get("health_retries")
    if (status is not None or retries is not None) and op != "snapshot":
        raise HostOpError("health_status and health_retries apply to a snapshot only")
    if status is not None:
        if type(status) is not int or not 100 <= status <= 599:
            raise HostOpError("health_status must be an HTTP status from 100 to 599")
        flags.append(f"--expect={status}")
    if retries is not None:
        if type(retries) is not int or not 0 <= retries <= 10:
            raise HostOpError("health_retries must be from 0 to 10")
        flags.append(f"--retries={retries}")
    return [op, *flags, *urls]


_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()-]{0,119}\Z")


def policy_argv(op: str, args: dict) -> list[str]:
    """[op, spec]: the policy validated HERE (libs/serverpolicy) and rendered as the
    worker's base64 spec. The login account and auth method are added by the executor,
    which is the only place that knows them."""
    if op not in POLICY_OPS:
        raise HostOpError(f"unknown policy operation {str(op)[:40]!r}")
    unknown = set(args) - {"content", "label"}
    if unknown:
        raise HostOpError("unknown argument(s): " + ", ".join(sorted(unknown)))
    label = args.get("label") or "server policy"
    if not isinstance(label, str) or not _LABEL.match(label):
        raise HostOpError("invalid policy label")
    try:
        spec = serverpolicy.render_spec(args.get("content"), label)
    except serverpolicy.PolicyError as exc:
        raise HostOpError(f"policy refused: {exc}") from exc
    encoded = base64.b64encode(spec.encode()).decode()
    if len(encoded) > MAX_ARGV_BYTES:
        raise HostOpError("the policy is too large for one run: split it into smaller policies")
    return [op, encoded]


def benchmark_argv(op: str, args: dict) -> list[str]:
    """[cis_scan, 1|2]. Which content and profile that means is decided on the host, from what it has installed."""
    if op != "cis_scan":
        raise HostOpError(f"unknown benchmark operation {str(op)[:40]!r}")
    if set(args) - {"level"}:
        raise HostOpError("unknown argument(s): " + ", ".join(sorted(set(args) - {"level"})))
    level = args.get("level")
    if type(level) is not int or level not in (1, 2):
        raise HostOpError("level must be 1 or 2")
    return [op, str(level)]


def argv_for(action: str, op: str, args: dict) -> list[str]:
    if action == PACKAGE_ACTION:
        return package_argv(op, args)
    if action == REBOOT_ACTION:
        return reboot_argv(op, args)
    if action == POLICY_ACTION:
        return policy_argv(op, args)
    if action == BENCHMARK_ACTION:
        return benchmark_argv(op, args)
    raise HostOpError("unknown action")


def wait_seconds(args: dict) -> int:
    return max(60, min(int(args.get("wait_seconds") or 900), 3000))
