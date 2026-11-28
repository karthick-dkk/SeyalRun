"""Server policy (3.0 M5): the desired state of a Linux host, validated and rendered.

One module for both sides: posture-service validates a policy when it is saved and
hashes its canonical form; automation-service validates it AGAIN before anything
reaches a host (it holds the root credentials, so it trusts nobody's validation but
its own) and renders the spec the fixed worker script reads.

The worker never receives free text it would have to quote: every field is either
matched by a strict pattern here (and again in the script), or base64 (file
contents). Sections that are absent (None) are not managed at all.

Sections
  users     local accounts the policy NAMES. Created password-locked; never given a
            password (rotation is M6). Other local accounts are never touched.
  groups    local groups; ``members`` are users listed in this policy.
  sudoers   rules for one SeyalRun drop-in (/etc/sudoers.d/90-seyalrun).
  sshd      allowlisted sshd_config keywords, in a drop-in or a managed block.
  password  login.defs ageing, pwquality and faillock values.
  files     owner/group/mode of explicit paths under an allowlist; never recursive.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import re
import zlib

SCHEMA_VERSION = 1
SECTIONS = ("users", "groups", "sudoers", "sshd", "password", "files")

SUDOERS_PATH = "/etc/sudoers.d/90-seyalrun"
# sshd keeps the FIRST value it reads for a keyword, and the distribution's own
# drop-ins (50-redhat.conf, 50-cloud-init.conf) sort before "90": a 90- drop-in
# would silently lose to them. 00- is read first, so the policy wins.
SSHD_DROPIN = "/etc/ssh/sshd_config.d/00-seyalrun.conf"

NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
_SHELL = re.compile(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,9}\Z")
_HOME = re.compile(r"/(?:home|srv|opt|var/lib)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,8}\Z")
_KEY = re.compile(r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com"
                  r"|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]{16,8192}={0,3}(?: [A-Za-z0-9._@+-]{1,100})?\Z")
_RUNAS = re.compile(r"(?:ALL|[a-z_][a-z0-9_-]{0,31})(?::(?:ALL|[a-z_][a-z0-9_-]{0,31}))?\Z")
# An absolute command and plain arguments. Nothing sudoers treats specially
# (, : = \ ! # ( ) and wildcards), so a rule means exactly what it says.
_CMD = re.compile(r"/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+){0,15}(?: [A-Za-z0-9_./+@%-]{1,100}){0,20}\Z")
_FILE = re.compile(r"/(?:etc|opt|srv|var/lib/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63})(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}){1,12}\Z")
_ALGO = re.compile(r"[a-z0-9][a-z0-9@.+-]{0,63}\Z")
_MODE = re.compile(r"0?[0-7]{3}\Z")

# Never managed, whatever uid the host gives them (the host also refuses any
# account below UID_MIN). SeyalRun's own login account is refused per host.
RESERVED = frozenset({
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data",
    "backup", "list", "irc", "gnats", "nobody", "nogroup", "sshd", "messagebus", "polkitd", "adm", "shutdown",
    "halt", "operator", "ftp", "dbus", "chrony", "tss", "_apt", "nfsnobody", "postfix", "systemd-network",
    "systemd-resolve", "systemd-timesync", "systemd-coredump", "syslog", "wheel", "sudo", "shadow", "utmp",
    "tty", "disk", "kmem", "audio", "video", "input", "render", "staff", "users", "admin", "seyalrun",
})
# Groups a user may be put into (they exist already) but a policy may not create
# or renumber.
SYSTEM_GROUPS_JOINABLE = frozenset({"wheel", "sudo", "adm", "admin", "users", "staff", "docker", "systemd-journal"})

# Files whose owner or mode decides who can log in, use sudo or run code as root.
# Plain string prefixes on purpose: "/etc/ssh" covers the directory itself as well as
# everything under it (and, harmlessly, look-alikes such as /etc/ssh_old). Keep this
# list and PROTECTED_RE in server_policy.sh identical.
_PROTECTED_PREFIXES = ("/etc/sudo", "/etc/ssh", "/etc/pam.d", "/etc/security", "/etc/shadow", "/etc/gshadow",
                       "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/login.defs", "/etc/cron",
                       "/etc/anacrontab", "/etc/systemd", "/etc/profile", "/etc/environment", "/etc/ld.so",
                       "/etc/rc.d", "/etc/init.d", "/var/lib/seyalrun")

_YESNO = ("yes", "no")
SSHD_KEYS: dict[str, tuple] = {
    # keyword: ("enum", values) | ("int", lo, hi) | ("names",) | ("algos",)
    "PermitRootLogin": ("enum", ("yes", "no", "prohibit-password", "forced-commands-only")),
    "PasswordAuthentication": ("enum", _YESNO),
    "PubkeyAuthentication": ("enum", _YESNO),
    "KbdInteractiveAuthentication": ("enum", _YESNO),
    "PermitEmptyPasswords": ("enum", _YESNO),
    "HostbasedAuthentication": ("enum", _YESNO),
    "IgnoreRhosts": ("enum", _YESNO),
    "GSSAPIAuthentication": ("enum", _YESNO),
    "X11Forwarding": ("enum", _YESNO),
    "AllowAgentForwarding": ("enum", _YESNO),
    "AllowTcpForwarding": ("enum", ("yes", "no", "local", "remote", "all")),
    "PermitTunnel": ("enum", ("yes", "no", "point-to-point", "ethernet")),
    "PermitUserEnvironment": ("enum", _YESNO),
    "UseDNS": ("enum", _YESNO),
    "LogLevel": ("enum", ("QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3")),
    "MaxAuthTries": ("int", 1, 100),
    "MaxSessions": ("int", 0, 100),
    "LoginGraceTime": ("int", 0, 3600),
    "ClientAliveInterval": ("int", 0, 86400),
    "ClientAliveCountMax": ("int", 0, 100),
    "AllowUsers": ("names",),
    "AllowGroups": ("names",),
    "DenyUsers": ("names",),
    "DenyGroups": ("names",),
    "Ciphers": ("algos",),
    "MACs": ("algos",),
    "KexAlgorithms": ("algos",),
}

LOGIN_DEFS = {"PASS_MAX_DAYS": (1, 99999), "PASS_MIN_DAYS": (0, 99999), "PASS_WARN_AGE": (0, 99999)}
PWQUALITY = {"minlen": (6, 128), "dcredit": (-10, 10), "ucredit": (-10, 10), "lcredit": (-10, 10), "ocredit": (-10, 10),
             "minclass": (0, 4), "maxrepeat": (0, 100), "maxclassrepeat": (0, 100), "difok": (0, 100), "retry": (1, 10)}
FAILLOCK = {"deny": (0, 100), "unlock_time": (0, 604800), "fail_interval": (0, 604800)}
PASSWORD_FILES = {"login_defs": LOGIN_DEFS, "pwquality": PWQUALITY, "faillock": FAILLOCK}

MAX_USERS, MAX_GROUPS, MAX_RULES, MAX_FILES, MAX_KEYS = 200, 100, 100, 200, 50


class PolicyError(ValueError):
    """The policy content is not one SeyalRun will apply."""


def _err(where: str, msg: str) -> PolicyError:
    return PolicyError(f"{where}: {msg}")


def _int(v, lo: int, hi: int, where: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise _err(where, f"must be a whole number from {lo} to {hi}")
    return v


def _bool(v, where: str) -> bool:
    if not isinstance(v, bool):
        raise _err(where, "must be true or false")
    return v


def _name(v, where: str) -> str:
    if not isinstance(v, str) or not NAME.match(v):
        raise _err(where, f"{str(v)[:40]!r} is not a valid name (lower-case letters, digits, _ and -, at most 32)")
    return v


def _list(v, where: str, limit: int) -> list:
    if not isinstance(v, list):
        raise _err(where, "must be a list")
    if len(v) > limit:
        raise _err(where, f"at most {limit} entries")
    return v


def _only(d: dict, allowed: set[str], where: str) -> None:
    if not isinstance(d, dict):
        raise _err(where, "must be an object")
    extra = set(d) - allowed
    if extra:
        raise _err(where, "unknown field(s): " + ", ".join(sorted(map(str, extra))[:5]))


def _users(raw, groups_in_policy: set[str]) -> list[dict]:
    out, seen = [], set()
    for i, u in enumerate(_list(raw, "users", MAX_USERS)):
        w = f"users[{i}]"
        _only(u, {"name", "uid", "shell", "home", "groups", "locked", "ssh_authorized_keys"}, w)
        name = _name(u.get("name"), f"{w}.name")
        if name in RESERVED:
            raise _err(w, f"{name!r} is a system account; system accounts are never managed")
        if name in seen:
            raise _err(w, f"{name!r} is listed twice")
        seen.add(name)
        uid = u.get("uid")
        if uid is not None:
            _int(uid, 1000, 59999, f"{w}.uid")
        shell = u.get("shell")
        if shell is not None and (not isinstance(shell, str) or not _SHELL.match(shell) or "/.." in shell):
            raise _err(f"{w}.shell", "must be an absolute path such as /bin/bash")
        home = u.get("home")
        if home is not None and (not isinstance(home, str) or not _HOME.match(home) or "/." in home):
            raise _err(f"{w}.home", "must be a path under /home, /srv, /opt or /var/lib")
        groups = u.get("groups")
        if groups is not None:
            groups = sorted({_name(g, f"{w}.groups") for g in _list(groups, f"{w}.groups", 64)})
        keys = u.get("ssh_authorized_keys")
        if keys is not None:
            keys = list(dict.fromkeys(_list(keys, f"{w}.ssh_authorized_keys", MAX_KEYS)))
            for k in keys:
                if not isinstance(k, str) or not _KEY.match(k.strip()):
                    raise _err(f"{w}.ssh_authorized_keys", "each key must be one public key line "
                                                         "(type, base64, optional comment; no options)")
            keys = [k.strip() for k in keys]
        out.append({"name": name, "uid": uid, "shell": shell, "home": home, "groups": groups,
                    "locked": _bool(u.get("locked", False), f"{w}.locked"), "ssh_authorized_keys": keys})
    return sorted(out, key=lambda x: x["name"])


def _groups(raw, user_names: set[str]) -> list[dict]:
    out, seen = [], set()
    for i, g in enumerate(_list(raw, "groups", MAX_GROUPS)):
        w = f"groups[{i}]"
        _only(g, {"name", "gid", "members"}, w)
        name = _name(g.get("name"), f"{w}.name")
        if name in RESERVED and name not in SYSTEM_GROUPS_JOINABLE:
            raise _err(w, f"{name!r} is a system group")
        if name in seen:
            raise _err(w, f"{name!r} is listed twice")
        seen.add(name)
        gid = g.get("gid")
        if gid is not None:
            if name in SYSTEM_GROUPS_JOINABLE:
                raise _err(f"{w}.gid", f"{name!r} is a system group; its gid is not managed")
            _int(gid, 1000, 59999, f"{w}.gid")
        members = sorted({_name(m, f"{w}.members") for m in _list(g.get("members") or [], f"{w}.members", MAX_USERS)})
        unknown = [m for m in members if m not in user_names]
        if unknown:
            raise _err(f"{w}.members", f"{', '.join(unknown[:5])} not listed under users; "
                                       "only accounts this policy names are managed")
        out.append({"name": name, "gid": gid, "members": members})
    return sorted(out, key=lambda x: x["name"])


def _sudoers(raw) -> dict:
    _only(raw, {"rules"}, "sudoers")
    rules = []
    for i, r in enumerate(_list(raw.get("rules") or [], "sudoers.rules", MAX_RULES)):
        w = f"sudoers.rules[{i}]"
        _only(r, {"who", "runas", "nopasswd", "commands"}, w)
        who = r.get("who")
        if not isinstance(who, str) or not NAME.match(who.removeprefix("%")):
            raise _err(f"{w}.who", "a user name, or %group")
        if who.removeprefix("%") in ("root",):
            raise _err(f"{w}.who", "root needs no sudo rule")
        runas = r.get("runas", "ALL")
        if not isinstance(runas, str) or not _RUNAS.match(runas):
            raise _err(f"{w}.runas", "ALL, ALL:ALL, user or user:group")
        cmds = _list(r.get("commands") or [], f"{w}.commands", 50)
        if not cmds:
            raise _err(f"{w}.commands", "at least one command, or ALL")
        for c in cmds:
            if not isinstance(c, str) or not (c == "ALL" or _CMD.match(c)):
                raise _err(f"{w}.commands", f"{str(c)[:60]!r}: ALL, or an absolute path with plain arguments "
                                            "(no wildcards, commas, colons, = or backslashes)")
        if "ALL" in cmds and len(cmds) > 1:
            raise _err(f"{w}.commands", "ALL already covers every command")
        rules.append({"who": who, "runas": runas, "nopasswd": _bool(r.get("nopasswd", False), f"{w}.nopasswd"),
                      "commands": list(dict.fromkeys(cmds))})
    return {"rules": rules}


def _sshd(raw) -> dict:
    _only(raw, {"settings"}, "sshd")
    settings = raw.get("settings") or {}
    if not isinstance(settings, dict) or len(settings) > len(SSHD_KEYS):
        raise _err("sshd.settings", "must be an object of sshd_config keywords")
    out: dict = {}
    for key, value in settings.items():
        spec = SSHD_KEYS.get(key)
        w = f"sshd.settings.{key}"
        if spec is None:
            raise _err("sshd.settings", f"{str(key)[:40]!r} is not a keyword SeyalRun manages "
                                        f"(supported: {', '.join(sorted(SSHD_KEYS))})")
        if spec[0] == "enum":
            if not isinstance(value, str) or value not in spec[1]:
                raise _err(w, "one of " + ", ".join(spec[1]))
            out[key] = value
        elif spec[0] == "int":
            out[key] = _int(value, spec[1], spec[2], w)
        elif spec[0] == "names":
            vals = _list(value, w, 100)
            if not vals:
                raise _err(w, "at least one name (leave the keyword out to not manage it)")
            out[key] = sorted({_name(v, w) for v in vals})
        else:
            vals = _list(value, w, 30)
            if not vals or not all(isinstance(v, str) and _ALGO.match(v) for v in vals):
                raise _err(w, "a list of algorithm names")
            out[key] = list(dict.fromkeys(vals))
    return {"settings": dict(sorted(out.items()))}


def _password(raw) -> dict:
    _only(raw, set(PASSWORD_FILES), "password")
    out: dict = {}
    for part, keys in PASSWORD_FILES.items():
        vals = raw.get(part)
        if vals is None:
            continue
        if not isinstance(vals, dict):
            raise _err(f"password.{part}", "must be an object")
        bad = set(vals) - set(keys)
        if bad:
            raise _err(f"password.{part}", f"unknown key(s) {', '.join(sorted(map(str, bad))[:5])}; "
                                           f"supported: {', '.join(keys)}")
        out[part] = {k: _int(v, *keys[k], f"password.{part}.{k}") for k, v in sorted(vals.items())}
    lmin, lmax = out.get("login_defs", {}).get("PASS_MIN_DAYS"), out.get("login_defs", {}).get("PASS_MAX_DAYS")
    if lmin is not None and lmax is not None and lmin > lmax:
        raise _err("password.login_defs", "PASS_MIN_DAYS is larger than PASS_MAX_DAYS")
    return out


def _files(raw) -> list[dict]:
    out, seen = [], set()
    for i, f in enumerate(_list(raw, "files", MAX_FILES)):
        w = f"files[{i}]"
        _only(f, {"path", "owner", "group", "mode"}, w)
        path = f.get("path")
        if not isinstance(path, str) or not _FILE.match(path) or "/." in path:
            raise _err(f"{w}.path", "an absolute path under /etc, /opt, /srv or /var/lib/<app> "
                                    "(no '..', no hidden components, no wildcards)")
        if path.startswith(_PROTECTED_PREFIXES) or path in (SUDOERS_PATH, SSHD_DROPIN):
            raise _err(f"{w}.path", f"{path} decides who can log in or use sudo; manage it with the "
                                    "sshd/sudoers/password sections instead")
        if path in seen:
            raise _err(w, f"{path} is listed twice")
        seen.add(path)
        owner, group, mode = f.get("owner"), f.get("group"), f.get("mode")
        if owner is not None:
            owner = _name(owner, f"{w}.owner") if owner != "root" else owner
        if group is not None:
            group = _name(group, f"{w}.group") if group != "root" else group
        if mode is not None:
            if not isinstance(mode, str) or not _MODE.match(mode):
                raise _err(f"{w}.mode", "three octal digits such as 0644 (setuid, setgid and sticky bits are refused)")
            mode = "0" + mode[-3:]
        if owner is None and group is None and mode is None:
            raise _err(w, "set at least one of owner, group, mode")
        out.append({"path": path, "owner": owner, "group": group, "mode": mode})
    return sorted(out, key=lambda x: x["path"])


def normalize(content) -> dict:
    """The canonical form of a policy, or PolicyError. Absent sections stay None."""
    if not isinstance(content, dict):
        raise PolicyError("policy content must be an object")
    extra = set(content) - set(SECTIONS) - {"schema"}
    if extra:
        raise PolicyError("unknown section(s): " + ", ".join(sorted(map(str, extra))[:5]))
    schema = content.get("schema", SCHEMA_VERSION)
    if schema != SCHEMA_VERSION:
        raise PolicyError(f"unsupported schema version {schema!r}")
    out: dict = {"schema": SCHEMA_VERSION}
    raw_groups = content.get("groups")
    group_names = {g.get("name") for g in raw_groups if isinstance(g, dict)} if isinstance(raw_groups, list) else set()
    out["users"] = None if content.get("users") is None else _users(content["users"], group_names)
    user_names = {u["name"] for u in out["users"] or []}
    out["groups"] = None if raw_groups is None else _groups(raw_groups, user_names)
    out["sudoers"] = None if content.get("sudoers") is None else _sudoers(content["sudoers"])
    out["sshd"] = None if content.get("sshd") is None else _sshd(content["sshd"])
    out["password"] = None if content.get("password") is None else _password(content["password"])
    out["files"] = None if content.get("files") is None else _files(content["files"])
    for r in out["sudoers"]["rules"] if out["sudoers"] else []:
        if not r["who"].startswith("%") and r["who"] in RESERVED:
            raise PolicyError(f"sudoers: {r['who']} is a system account")
    if all(out[s] is None for s in SECTIONS):
        raise PolicyError("the policy manages nothing: add at least one section")
    return out


def content_hash(canonical: dict) -> str:
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def managed_sections(canonical: dict) -> list[str]:
    return [s for s in SECTIONS if canonical.get(s) is not None]


def conflicts(a: dict, b: dict) -> list[str]:
    """What two policies would both manage on one host. Empty = they can share it."""
    out = []
    for key, sec in (("name", "users"), ("name", "groups"), ("path", "files")):
        if a.get(sec) is not None and b.get(sec) is not None:
            both = {x[key] for x in a[sec]} & {x[key] for x in b[sec]}
            out += [f"{sec}: {v}" for v in sorted(both)]
    # Two policies listing users each would report the other's accounts as "not managed".
    for sec in ("sudoers", "sshd"):
        if a.get(sec) is not None and b.get(sec) is not None:
            out.append(sec)
    pa, pb = a.get("password") or {}, b.get("password") or {}
    for part in PASSWORD_FILES:
        both = set(pa.get(part) or {}) & set(pb.get(part) or {})
        out += [f"password.{part}: {k}" for k in sorted(both)]
    return out


# ── rendering ────────────────────────────────────────────────────────────────

def render_sudoers(sec: dict, label: str) -> str:
    lines = [f"# Managed by SeyalRun ({label}). Manual changes are reported as drift and reverted.", ""]
    for r in sec["rules"]:
        tag = "NOPASSWD: " if r["nopasswd"] else ""
        lines.append(f"{r['who']} ALL=({r['runas']}) {tag}{', '.join(r['commands'])}")
    return "\n".join(lines) + "\n"


def render_sshd(sec: dict, label: str) -> str:
    lines = [f"# Managed by SeyalRun ({label}). Manual changes are reported as drift and reverted."]
    for key, value in sec["settings"].items():
        kind = SSHD_KEYS[key][0]
        if kind == "names":
            lines.append(f"{key} {' '.join(value)}")
        elif kind == "algos":
            lines.append(f"{key} {','.join(value)}")
        else:
            lines.append(f"{key} {value}")
    return "\n".join(lines) + "\n"


def sshd_effective(sec: dict) -> list[tuple[str, str]]:
    """(sshd -T keyword, expected value) as the worker normalises sshd -T output:
    lower-case, list keywords as sorted space-separated values."""
    out = []
    for key, value in sec["settings"].items():
        kind = SSHD_KEYS[key][0]
        if kind == "names":
            v = " ".join(sorted(value))
        elif kind == "algos":
            v = ",".join(value)
        else:
            v = str(value).lower()
        if key == "PermitRootLogin" and v == "prohibit-password":
            v = "without-password"     # how sshd -T prints it
        out.append((key.lower(), v))
    return out


def authorized_keys(keys: list[str]) -> str:
    return "".join(k + "\n" for k in keys)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode() if text else "!"


def user_groups(canonical: dict) -> dict[str, list[str] | None]:
    """Each listed user's exact supplementary groups, or None when not managed.
    A group of this policy always decides its own membership for listed users."""
    policy_groups = {g["name"]: set(g["members"]) for g in canonical.get("groups") or []}
    out: dict[str, list[str] | None] = {}
    for u in canonical.get("users") or []:
        if u["groups"] is None:
            out[u["name"]] = None
        else:
            out[u["name"]] = sorted(set(u["groups"]) | {g for g, m in policy_groups.items() if u["name"] in m})
    return out


def group_members(canonical: dict) -> dict[str, list[str]]:
    """Each policy group's members among the listed users."""
    listed = {u["name"]: u for u in canonical.get("users") or []}
    out = {}
    for g in canonical.get("groups") or []:
        m = set(g["members"]) | {n for n, u in listed.items() if u["groups"] and g["name"] in u["groups"]}
        out[g["name"]] = sorted(m)
    return out


def render_spec(canonical: dict, label: str) -> str:
    """The worker's input: one tab-separated record per line. Every field is a
    validated token, a number, "-" (not managed), "!" (managed and empty) or base64."""
    canonical = normalize(canonical)        # never render what was not validated here
    lines = [f"V\t{SCHEMA_VERSION}"]
    if canonical["users"] is not None:
        lines.append("M\tusers")
        exact = user_groups(canonical)
        for u in canonical["users"]:
            g = exact[u["name"]]
            keys = u["ssh_authorized_keys"]
            lines.append("\t".join([
                "U", u["name"], str(u["uid"]) if u["uid"] is not None else "-", u["shell"] or "-", u["home"] or "-",
                "1" if u["locked"] else "0", "-" if g is None else (",".join(g) or "!"),
                "-" if keys is None else _b64(authorized_keys(keys))]))
    if canonical["groups"] is not None:
        members = group_members(canonical)
        for g in canonical["groups"]:
            lines.append("\t".join(["G", g["name"], str(g["gid"]) if g["gid"] is not None else "-",
                                    ",".join(members[g["name"]]) or "!"]))
    if canonical["sudoers"] is not None:
        rules = canonical["sudoers"]["rules"]
        lines.append("S\t" + (_b64(render_sudoers(canonical["sudoers"], label)) if rules else "!"))
    if canonical["sshd"] is not None:
        sec = canonical["sshd"]
        lines.append("D\t" + (_b64(render_sshd(sec, label)) if sec["settings"] else "!"))
        for key, value in sshd_effective(sec):
            lines.append(f"E\t{key}\t{_b64(value)}")
    for part, vals in (canonical["password"] or {}).items():
        for k, v in vals.items():
            lines.append(f"P\t{part}\t{k}\t{v}")
    for f in canonical["files"] or []:
        lines.append("\t".join(["F", f["path"], f["owner"] or "-", f["group"] or "-", f["mode"] or "-"]))
    return "\n".join(lines) + "\n"


# ── SeyalRun's own login ─────────────────────────────────────────────────────

def lockout_problems(canonical: dict, login: str, auth: str) -> list[str]:
    """What in this policy would cut off SeyalRun's own login to the host (as far as
    it can be seen without the host; the worker checks the rest with sshd -T)."""
    out = []
    users = {u["name"] for u in canonical.get("users") or []}
    if login in users:
        out.append(f"SeyalRun logs in to this host as {login!r}; a policy cannot manage that account")
    s = (canonical.get("sshd") or {}).get("settings") or {}
    if login == "root":
        prl = s.get("PermitRootLogin")
        if prl in ("no", "forced-commands-only") or (prl == "prohibit-password" and auth != "publickey"):
            out.append(f"PermitRootLogin {prl} would refuse SeyalRun's root login")
    if auth == "publickey" and s.get("PubkeyAuthentication") == "no":
        out.append("PubkeyAuthentication no would refuse SeyalRun's key login")
    if auth == "password" and s.get("PasswordAuthentication") == "no" and s.get("KbdInteractiveAuthentication") != "yes":
        out.append("PasswordAuthentication no would refuse SeyalRun's password login")
    if "AllowUsers" in s and login not in s["AllowUsers"]:
        out.append(f"AllowUsers does not include {login!r}, the account SeyalRun logs in with")
    if login in s.get("DenyUsers", []):
        out.append(f"DenyUsers includes {login!r}, the account SeyalRun logs in with")
    return out


# ── the worker's report ──────────────────────────────────────────────────────

class ReportError(ValueError):
    """The run did not produce a complete, readable policy report."""


_PREFIX = re.compile(r"^\[host:[^\]]*\] ")
MAX_REPORT = 8 * 1024 * 1024


def _d(field: str) -> str:
    try:
        return base64.b64decode(field, validate=True).decode("utf-8", "replace") if field else ""
    except (ValueError, TypeError) as exc:
        raise ReportError("the policy report is damaged") from exc


def parse_report(lines: list[str]) -> dict:
    """The LAST complete SEYALRUN-POLICY payload in a run's output."""
    clean = [_PREFIX.sub("", str(ln)) for ln in lines]
    try:
        end = len(clean) - 1 - clean[::-1].index("SEYALRUN-POLICY-END")
        begin = next(i for i in range(end, -1, -1) if clean[i].startswith("SEYALRUN-POLICY-BEGIN v1"))
    except (ValueError, StopIteration) as exc:
        raise ReportError("the run produced no policy report") from exc
    try:
        raw = base64.b64decode("".join(clean[begin + 1:end]), validate=True)
        raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MAX_REPORT + 1)
    except (ValueError, OSError, EOFError, zlib.error) as exc:
        raise ReportError("the policy report is damaged") from exc
    if len(raw) > MAX_REPORT:
        raise ReportError("the policy report is too large")
    recs = [ln.split("\t") for ln in raw.decode("utf-8", "replace").splitlines() if ln]
    if not recs or recs[-1] != ["Z", "end"] or recs[0] != ["V", "1"]:
        raise ReportError("the policy report is incomplete")
    out: dict = {"op": "", "changed": 0, "items": [], "unmanaged": [], "changes": [], "backup": ""}
    for r in recs[1:-1]:
        kind = r[0]
        if kind == "O" and len(r) == 2:
            out["op"] = r[1]
        elif kind == "C" and len(r) == 2 and r[1].isdigit():
            out["changed"] = int(r[1])
        elif kind == "I" and len(r) == 7:
            out["items"].append({"section": r[1], "key": r[2], "status": r[3], "expected": _d(r[4]),
                                 "actual": _d(r[5]), "note": _d(r[6])})
        elif kind == "N" and len(r) == 3:
            out["unmanaged"].append({"name": r[1], "uid": int(r[2]) if r[2].isdigit() else None})
        elif kind == "X" and len(r) == 4:
            out["changes"].append({"section": r[1], "key": r[2], "detail": _d(r[3])})
        elif kind == "B" and len(r) == 2:
            out["backup"] = r[1]
        else:
            raise ReportError("the policy report is damaged")
    return out


def report_status(report: dict) -> str:
    """compliant | drift | error for one host, from its items."""
    st = {i["status"] for i in report["items"]}
    return "error" if "error" in st else ("drift" if "drift" in st else "compliant")
