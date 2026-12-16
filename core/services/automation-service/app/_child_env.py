"""The environment a child process of this service gets (4.2 security review H-3).

ansible-playbook, ansible-vault, ssh-agent, ssh-add, salt-ssh and a run_local bash script
used to inherit this service's whole environment, which holds AUTOMATION_SIGNING_KEY
(it signs the requests that fetch vault credentials), SERVICE_JWT_SECRET and the database
and Redis passwords. A playbook or script is written by a template author, so that was
"template author = holder of every service secret".

A child now starts from an empty environment plus this allowlist:

  * PATH, HOME, LANG, LANGUAGE, LC_*, TZ, TMPDIR/TEMP/TMP, USER, LOGNAME, SHELL, TERM;
  * PYTHONPATH, PYTHONDONTWRITEBYTECODE, PYTHONNOUSERSITE, PYTHONUNBUFFERED: on a
    bare-metal install ansible-playbook is a console script that finds Ansible through
    PYTHONPATH (packaging/seyalrun-run);
  * SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE: CA locations, not secrets;
  * whatever the caller sets itself (HOME, ANSIBLE_*, SSH_AUTH_SOCK, ...).

Nothing else is passed, ANSIBLE_* from the service environment included. An operator who
needs more (a proxy for controller-side tasks, say) names the variables in
AUTOMATION_EXEC_ENV_PASSTHROUGH (comma separated); a name that looks like a secret is
refused there as well, so the list cannot be used to hand the secrets back.

Stdlib only: unit-tested without the service's dependencies.
"""

from __future__ import annotations

import os

ALLOWED = frozenset({
    "PATH", "HOME", "LANG", "LANGUAGE", "TZ", "TMPDIR", "TEMP", "TMP", "USER", "LOGNAME", "SHELL", "TERM",
    "PYTHONPATH", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE", "PYTHONUNBUFFERED",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
})
ALLOWED_PREFIXES = ("LC_",)
PASSTHROUGH_VAR = "AUTOMATION_EXEC_ENV_PASSTHROUGH"

_SECRET_WORDS = ("SECRET", "PASSWORD", "PASSWD", "TOKEN", "PEPPER", "CREDENTIAL", "PRIVATE")
_SECRET_PREFIXES = ("DB_", "REDIS_", "VAULT_", "ZA_VAULT_", "S3_", "AWS_", "KMS_")
_SECRET_SUFFIXES = ("_KEY", "_KEY_ID", "_SALT", "_DSN", "_URL")


def looks_secret(name: str) -> bool:
    """A variable name the passthrough list may never re-open."""
    n = name.upper()
    return (any(w in n for w in _SECRET_WORDS) or n.startswith(_SECRET_PREFIXES)
            or n.endswith(_SECRET_SUFFIXES) or n == PASSTHROUGH_VAR)


def passthrough(environ) -> set[str]:
    names = {p.strip() for p in (environ.get(PASSTHROUGH_VAR) or "").split(",")}
    return {n for n in names if n and not looks_secret(n)}


def allowed(name: str, extra: set[str] | frozenset[str] = frozenset()) -> bool:
    return name in ALLOWED or name.startswith(ALLOWED_PREFIXES) or name in extra


def child_env(over: dict | None = None, environ=None) -> dict:
    """The child's whole environment: the allowlisted part of this process's, in its
    order, then ``over`` (an overridden name keeps its place, a new one goes last)."""
    environ = os.environ if environ is None else environ
    extra = passthrough(environ)
    env = {k: v for k, v in environ.items() if allowed(k, extra)}
    env.update(over or {})
    return env


def harden_process() -> bool:
    """Mark this process non-dumpable (Linux prctl PR_SET_DUMPABLE 0). A child runs as
    the same user, and without this it could read the service's secrets straight out of
    /proc/<service pid>/environ or its memory, whatever environment the child itself was
    given. execve resets the flag for the child, so children are unaffected. Returns
    whether it took effect; never raises."""
    try:
        import ctypes
        import sys

        if not sys.platform.startswith("linux"):
            return False
        return ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) == 0  # PR_SET_DUMPABLE = 4
    except Exception:  # noqa: BLE001 - hardening must never stop the service
        return False
