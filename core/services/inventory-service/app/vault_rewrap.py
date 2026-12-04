"""Move every stored secret to the active key provider. Both databases.

Run inside the inventory-service container (seyalrunctl does this for you):

    docker compose exec inventory-service python -m app.vault_rewrap --dry-run
    docker compose exec inventory-service python -m app.vault_rewrap --confirm-backup
    docker compose exec inventory-service python -m app.vault_rewrap --verify-only
    docker compose exec inventory-service python -m app.vault_rewrap --forget-sealed-key

Changing provider, in order:
  1. Back up the identity and inventory databases.
  2. Set KMS_PROVIDER to the new provider in .env and restart. New secrets are
     now written under it; old rows still open, because each row names the
     provider that wrapped it.
  3. Make sure both providers are usable (`seyalrunctl vault status`; unseal if
     the sealed vault is one of them).
  4. Run this. It converts every row, then reads every row back.

It always moves to the provider named by KMS_PROVIDER, never to another one:
re-wrapping towards a provider that is not active would leave new writes behind.

Safe to interrupt and run again. Each row is its own transaction and says which
provider wrapped it, so a second run picks up where the first stopped. A row that
somebody edits while the job runs is not overwritten; it is picked up on the next
pass. Nothing is declared done until every row has been read back.

The rules (which shapes exist, what "at the target" means) are in
libs/vaultkeys/rewrap.py, shared with the unit suite.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass, field

from sqlalchemy import text

from libs.dbcore import build_database_url, decrypt_secret, derive_key, encrypt_secret, make_engine
from libs.vaultkeys.rewrap import LOCATIONS, Crypto, Location, at_target, convert, opens, shape

MAX_PASSES = 3


@dataclass
class Result:
    target: str
    total: int = 0  # rows that hold a secret
    converted: int = 0
    verified: int = 0
    unreadable: list[str] = field(default_factory=list)  # "db.table.column pk" (never a secret)
    left_behind: list[str] = field(default_factory=list)
    dry_run: bool = False

    @property
    def ok(self) -> bool:
        return not self.unreadable and not self.left_behind and self.verified == self.total


def _label(loc: Location, pk) -> str:
    return f"{loc.db}.{loc.table}.{loc.secret_col} {pk}"


async def _rows(engine, loc: Location) -> list[tuple]:
    async with engine.connect() as conn:
        res = await conn.execute(text(f"SELECT {loc.pk}, {loc.secret_col}, {loc.dek_col} FROM {loc.table}"))
        return [tuple(r) for r in res.all()]


async def _swap(engine, loc: Location, pk, old: tuple, new: tuple) -> bool:
    """Write the new pair only if the row still holds the old pair."""
    where_dek = f"{loc.dek_col} IS NULL" if old[1] is None else f"{loc.dek_col} = :od"
    params = {"s": new[0], "d": new[1], "pk": pk, "os": old[0]}
    if old[1] is not None:
        params["od"] = old[1]
    async with engine.begin() as conn:
        res = await conn.execute(
            text(
                f"UPDATE {loc.table} SET {loc.secret_col} = :s, {loc.dek_col} = :d "
                f"WHERE {loc.pk} = :pk AND {loc.secret_col} = :os AND {where_dek}"
            ),
            params,
        )
        return res.rowcount == 1


async def run(engines: dict, target: str, crypto: Crypto, *, dry_run: bool = False,
              verify_only: bool = False, out=print) -> Result:
    result = Result(target=target, dry_run=dry_run)

    # 1. What is there, and can all of it be read as it stands? Nothing is written
    #    until every row has opened under the key it is under now.
    todo = 0
    for loc in LOCATIONS:
        rows = await _rows(engines[loc.db], loc)
        shapes = Counter(shape(s, d) for _, s, d in rows)
        pending = sum(1 for _, s, d in rows if not at_target(loc, s, d, target))
        todo += pending
        held = len(rows) - shapes.get("empty", 0)
        detail = ", ".join(f"{n} {k}" for k, n in sorted(shapes.items()) if k != "empty") or "none"
        out(f"  {loc.db}.{loc.table}.{loc.secret_col}: {held} secret(s) [{detail}], {pending} to move")
        for pk, s, d in rows:
            if not opens(loc, s, d, crypto):
                result.unreadable.append(_label(loc, pk))
    if result.unreadable:
        out(f"[!!] {len(result.unreadable)} secret(s) cannot be read under their current key. Nothing was changed.")
        for item in result.unreadable[:50]:
            out(f"       {item}")
        return result
    out(f"[*] every stored secret opens under its current key; {todo} to move to {target!r}")
    if dry_run:
        return result

    # 2. Move them, one row per transaction.
    if not verify_only:
        for attempt in range(1, MAX_PASSES + 1):
            moved_now = skipped = 0
            for loc in LOCATIONS:
                for pk, s, d in await _rows(engines[loc.db], loc):
                    if at_target(loc, s, d, target):
                        continue
                    new_s, new_d = convert(loc, s, d, target, crypto)
                    if not opens(loc, new_s, new_d, crypto):
                        # Never write something that was not just proven readable.
                        result.unreadable.append(_label(loc, pk))
                        continue
                    if await _swap(engines[loc.db], loc, pk, (s, d), (new_s, new_d)):
                        moved_now += 1
                    else:
                        skipped += 1  # edited underneath us; the next pass sees the new value
            result.converted += moved_now
            if result.unreadable:
                out("[!!] a converted secret failed its read-back before it was stored; stopped.")
                return result
            if not skipped:
                break
            out(f"[*] pass {attempt}: {skipped} row(s) changed while the job ran; going round again")

    # 3. Read everything back. "Done" means every row is at the target AND opens.
    for loc in LOCATIONS:
        for pk, s, d in await _rows(engines[loc.db], loc):
            if shape(s, d) == "empty":
                continue
            result.total += 1
            if not at_target(loc, s, d, target):
                result.left_behind.append(_label(loc, pk))
            elif not opens(loc, s, d, crypto):
                result.unreadable.append(_label(loc, pk))
            else:
                result.verified += 1
    out(f"[*] {result.converted} moved; {result.verified} of {result.total} verified under {target!r}")
    for item in (result.left_behind + result.unreadable)[:50]:
        out(f"       NOT VERIFIED: {item}")
    return result


async def forget_sealed_key(engines: dict, active_provider: str, out=print) -> bool:
    """Delete the sealed vault's key check value so that a new master key can be
    made later. Allowed only when the sealed vault protects nothing: it is not
    the active provider and no secret in either database is wrapped by it.
    Forgetting the key of a vault that still holds secrets would orphan them."""
    if active_provider == "sealed":
        out("[!!] the sealed vault is the active key provider; it cannot be forgotten.")
        return False
    held = []
    for loc in LOCATIONS:
        for pk, s, d in await _rows(engines[loc.db], loc):
            if shape(s, d) == "sealed":
                held.append(_label(loc, pk))
    if held:
        out(f"[!!] {len(held)} secret(s) are still under the sealed vault. Re-wrap first. Nothing was changed.")
        for item in held[:50]:
            out(f"       {item}")
        return False
    async with engines["inventory"].begin() as conn:
        await conn.execute(text("DELETE FROM za_vault_meta WHERE provider = 'sealed'"))
    out("[OK] the sealed vault's key is forgotten. Its recovery shares are now worthless; destroy them.")
    return True


# ── command line ─────────────────────────────────────────────────────────────
def _local_token() -> dict:
    """The token inventory-service wrote for its console tools (0600, this container only)."""
    path = os.environ.get("VAULT_LOCAL_TOKEN_FILE", "/tmp/seyalrun-vault-local.token")
    try:
        with open(path) as f:
            return {"X-Vault-Local-Token": f.read().strip()}
    except OSError:
        return {}


def _vault_http(path: str, body: dict) -> dict:
    scheme = "https" if os.environ.get("UVICORN_SSL_CERTFILE") else "http"
    req = urllib.request.Request(
        f"{scheme}://localhost:{os.environ.get('PORT', '8102')}/internal/vault{path}",
        data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", **_local_token()},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        if exc.code == 503 and exc.headers.get("X-Vault-State") == "sealed":
            raise RuntimeError("the vault is sealed. Run `seyalrunctl unseal`, then run this again.") from exc
        if exc.code == 503 and exc.headers.get("X-Vault-State") == "unavailable":
            raise RuntimeError("the key service (Vault) is unreachable. Nothing more was changed; run this again later.") from exc
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise RuntimeError(f"the vault answered {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"cannot reach inventory-service's vault on localhost: {exc.reason}") from exc
    except OSError as exc:  # a read timeout is a bare TimeoutError, not a URLError
        raise RuntimeError(f"inventory-service's vault did not answer: {exc}") from exc


def _engines() -> dict:
    env = os.environ
    kind = env.get("DB_ENGINE", "postgres")

    def make(name: str):
        url = build_database_url(kind, env["DB_USER"], env["DB_PASSWORD"], env["DB_HOST"], env["DB_PORT"], name)
        return make_engine(url, kind, env.get("DB_SSLMODE", "require"))

    return {
        "inventory": make(env.get("INVENTORY_DB_NAME", "seyalrun_inventory")),
        "identity": make(env.get("IDENTITY_DB_NAME", "seyalrun_identity")),
    }


async def _main(argv: list[str]) -> int:
    flags = set(argv)
    unknown = flags - {"--dry-run", "--verify-only", "--confirm-backup", "--forget-sealed-key"}
    if unknown:
        print(f"unknown option(s): {' '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    if "--forget-sealed-key" in flags:
        engines = _engines()
        try:
            done = await forget_sealed_key(engines, os.environ.get("KMS_PROVIDER", "env"))
        finally:
            for e in engines.values():
                await e.dispose()
        if done:
            try:
                _vault_http("/seal", {})  # drop the key from memory too
            except RuntimeError:
                pass
        return 0 if done else 1
    dry_run, verify_only = "--dry-run" in flags, "--verify-only" in flags
    if not (dry_run or verify_only or "--confirm-backup" in flags):
        print(
            "This rewrites how every stored secret is protected. Back up the identity and\n"
            "inventory databases first, then run again with --confirm-backup.\n"
            "(--dry-run shows what would move; --verify-only checks without changing anything.)",
            file=sys.stderr,
        )
        return 2
    target = os.environ.get("KMS_PROVIDER", "env")
    crypto = Crypto(
        encrypt=encrypt_secret,
        decrypt=decrypt_secret,
        env_key=derive_key(os.environ["ZA_VAULT_PASSWORD"], os.environ["ZA_VAULT_SALT"]),
        rewrap=lambda wrapped, to: _vault_http("/rewrap", {"wrapped_dek": wrapped, "to": to})["wrapped_dek"],
        check=lambda ct, wrapped, purpose: _vault_http(
            "/check", {"ciphertext": ct, "wrapped_dek": wrapped, "purpose": purpose})["ok"],
        new_dek=lambda: os.urandom(32),
    )
    print(f"[*] key provider (KMS_PROVIDER): {target}")
    engines = _engines()
    try:
        result = await run(engines, target, crypto, dry_run=dry_run, verify_only=verify_only)
    except RuntimeError as exc:
        print(f"[!!] stopped: {exc}", file=sys.stderr)
        return 1
    finally:
        for e in engines.values():
            await e.dispose()
    if dry_run:
        return 0 if not result.unreadable else 1
    if result.ok:
        print(f"[OK] every stored secret is under {target!r} and was read back.")
        return 0
    print("[!!] NOT complete. Keep the old key and the backup; fix the rows listed above and run again.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main(sys.argv[1:])))
