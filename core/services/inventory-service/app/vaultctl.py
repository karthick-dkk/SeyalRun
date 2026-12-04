"""Host-console control of the sealed vault.

Run inside the inventory-service container (seyalrunctl does this for you):

    docker compose exec inventory-service python -m app.vaultctl status|init|unseal|seal

Recovery shares are read from a prompt with echo off, or from stdin one per line
when stdin is not a terminal. They are never taken from the command line: argv
is visible in `ps` and lands in shell history.

Standard library only, so it starts quickly and imports nothing from the service.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
import urllib.error
import urllib.request

_SCHEME = "https" if os.environ.get("UVICORN_SSL_CERTFILE") else "http"
_BASE = f"{_SCHEME}://localhost:{os.environ.get('PORT', '8102')}/internal/vault"


def _local_token() -> dict:
    """The token inventory-service wrote for its console tools (0600, this container only)."""
    path = os.environ.get("VAULT_LOCAL_TOKEN_FILE", "/tmp/seyalrun-vault-local.token")
    try:
        with open(path) as f:
            return {"X-Vault-Local-Token": f.read().strip()}
    except OSError:
        return {}


def _call(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        _BASE + path, data=data, method=method, headers={"Content-Type": "application/json", **_local_token()}
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except ValueError:
            return exc.code, {"detail": exc.reason}
    except urllib.error.URLError as exc:
        print(f"cannot reach inventory-service on {_BASE}: {exc.reason}", file=sys.stderr)
        raise SystemExit(2) from exc
    except OSError as exc:  # a read timeout is a bare TimeoutError, not a URLError
        print(f"inventory-service did not answer on {_BASE}: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def _detail(body: dict) -> str:
    d = body.get("detail", body)
    return d if isinstance(d, str) else json.dumps(d)


def _print_status(s: dict) -> None:
    line = f"key provider: {s.get('provider')}   vault: {s.get('state')}"
    if s.get("provider") == "sealed" and s.get("state") == "sealed":
        line += f"   shares entered: {s.get('shares_entered', 0)} of {s.get('threshold', '?')}"
    print(line)
    sv = s.get("sealed_vault") or {}
    if s.get("provider") != "sealed" and sv.get("state") in ("sealed", "unsealed"):
        # A sealed vault that is no longer the active provider but still exists:
        # secrets may still be under it until the re-wrap has run.
        extra = f" ({sv.get('shares_entered', 0)} of {sv.get('threshold', '?')} shares entered)" if sv["state"] == "sealed" else ""
        print(f"sealed vault (not the active provider): {sv['state']}{extra}")


def cmd_status() -> int:
    code, body = _call("GET", "/status")
    if code != 200:
        print(_detail(body), file=sys.stderr)
        return 1
    _print_status(body)
    # Exit status lets scripts and monitoring ask "is the vault open?" directly.
    return 0 if body.get("ready") else 3


def _read_share(prompt: str) -> str:
    if sys.stdin.isatty():
        return getpass.getpass(prompt).strip()
    return sys.stdin.readline().strip()


def cmd_unseal() -> int:
    code, st = _call("GET", "/status")
    if code != 200:
        print(_detail(st), file=sys.stderr)
        return 1
    # Decide from the sealed vault's own state, not from which provider is active:
    # on the way back to `env` the active provider is already `env`, and the
    # sealed vault still has to be opened to hand its secrets over.
    sv = st.get("sealed_vault") or st
    if sv.get("state") == "uninitialised":
        if st.get("provider") != "sealed":
            print(f"key provider is {st.get('provider')!r} and no sealed vault exists: there is nothing to unseal.")
            return 0
        print("the vault has not been initialised. Run: seyalrunctl vault init", file=sys.stderr)
        return 1
    while sv.get("state") != "unsealed":
        entered, need = sv.get("shares_entered", 0), sv.get("threshold", 0)
        share = _read_share(f"Recovery share {entered + 1} of {need} (hidden, empty to stop): ")
        if not share:
            print(f"stopped. {entered} of {need} shares entered; they are kept for 15 minutes.")
            return 3
        code, body = _call("POST", "/unseal", {"share": share})
        if code == 400:
            print(f"  not accepted: {_detail(body)}", file=sys.stderr)
            if not sys.stdin.isatty():
                return 1
            continue
        if code == 403:
            print(f"  {_detail(body)} The shares entered were discarded; start again.", file=sys.stderr)
            if not sys.stdin.isatty():
                return 1
            _, st = _call("GET", "/status")
            sv = st.get("sealed_vault") or st
            continue
        if code != 200:
            print(_detail(body), file=sys.stderr)
            return 1
        sv = body.get("sealed_vault") or body
    print("vault unsealed.")
    return 0


def cmd_init(argv: list[str]) -> int:
    shares, threshold = 5, 3
    for a in argv:
        if a.startswith("--shares="):
            shares = int(a.split("=", 1)[1])
        elif a.startswith("--threshold="):
            threshold = int(a.split("=", 1)[1])
        else:
            print(f"unknown option {a!r} (use --shares=N --threshold=K)", file=sys.stderr)
            return 2
    code, body = _call("POST", "/init", {"shares": shares, "threshold": threshold})
    if code != 200:
        print(_detail(body), file=sys.stderr)
        return 1
    print(f"\nVault initialised. {shares} recovery shares; any {threshold} of them open the vault.\n")
    for i, s in enumerate(body["shares"], 1):
        print(f"  share {i}:  {s}")
    print(
        "\nThese are shown ONCE and are stored nowhere. Give each share to a different\n"
        f"person. If fewer than {threshold} can be produced, every secret in the vault is lost\n"
        "for good; nobody, including the vendor, can recover it.\n"
        f"\nThe vault is sealed. Enter {threshold} of the shares now to open it and to prove\n"
        "they were recorded correctly:\n"
    )
    return cmd_unseal()


def cmd_seal() -> int:
    code, body = _call("POST", "/seal")
    if code != 200:
        print(_detail(body), file=sys.stderr)
        return 1
    _print_status(body)
    return 0


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "status"
    if cmd == "status":
        return cmd_status()
    if cmd == "unseal":
        return cmd_unseal()
    if cmd == "init":
        return cmd_init(argv[1:])
    if cmd == "seal":
        return cmd_seal()
    print("usage: python -m app.vaultctl status|init [--shares=N --threshold=K]|unseal|seal", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
