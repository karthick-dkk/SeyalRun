#!/usr/bin/env python3
"""Moves every secret stored under the .env vault key (ZA_VAULT_PASSWORD/SALT)
to a new .env key.

Invoked by ops/rotate-vault-key.sh inside the inventory-service container,
which has libs/ and the database drivers. It covers every secret column in BOTH
databases: the list is libs.vaultkeys.rewrap.LOCATIONS, the same one
`seyalrunctl vault rewrap` uses (tests/test_vault_rewrap.py keeps it complete).
Before 4.1 this script had its own list of three credential tables and left
identity's MFA seeds and mail secrets and the log-backend keys under the old
key, where they became unreadable once that key was gone.

What happens to a stored secret, by its shape (libs.vaultkeys.rewrap.shape):

  empty          nothing stored                            skipped
  single         ciphertext straight under the .env key    re-encrypted
  env            envelope, DEK wrapped by the .env key     DEK re-wrapped; ciphertext untouched
                                                           (it is under the DEK, not the key)
  kp1:<other>    DEK wrapped by the sealed vault / Transit not this script's business: left alone

Safe to run again: a value that already opens under the NEW key counts as
done. Every value is checked to open under the old or the new key before
anything is written, and everything is read back under the new key at the end.
"""

from __future__ import annotations

import asyncio
import os
from collections import defaultdict

from sqlalchemy import text

from libs.dbcore import build_database_url, decrypt_secret, derive_key, encrypt_secret, make_engine, make_sessionmaker
from libs.vaultkeys import ENV_PROVIDER
from libs.vaultkeys.rewrap import LOCATIONS, shape

DB_NAME_VARS = {"inventory": "INVENTORY_DB_NAME", "identity": "IDENTITY_DB_NAME"}


class RotationError(RuntimeError):
    pass


def _opens(value: str, key: bytes) -> bool:
    try:
        decrypt_secret(value, key)
        return True
    except Exception:  # noqa: BLE001 - wrong key or damaged value, either way: no
        return False


def _plan_row(secret: str | None, dek: str | None, old_key: bytes, new_key: bytes) -> str:
    """'skip' | 'done' | 'single' | 'env'. Raises when the value opens under neither key."""
    s = shape(secret, dek)
    if s == "empty":
        return "skip"
    if s not in ("single", ENV_PROVIDER):
        return "skip"  # another provider's row
    value = secret if s == "single" else dek
    if _opens(value, new_key):
        return "done"
    if _opens(value, old_key):
        return s
    raise RotationError("opens under neither the old nor the new key")


async def rotate(sessionmakers: dict, old_key: bytes, new_key: bytes, dry_run: bool = False) -> dict:
    """Rotate every LOCATION. `sessionmakers` maps "inventory"/"identity" to an
    async sessionmaker. Returns counts per location label."""
    plans: dict[int, list] = {}
    report: dict[str, dict[str, int]] = {}
    # 1. Plan and pre-flight everything, in both databases, before any write.
    for i, loc in enumerate(LOCATIONS):
        label = f"{loc.db}.{loc.table}.{loc.secret_col}"
        async with sessionmakers[loc.db]() as session:
            rows = (await session.execute(
                text(f"SELECT {loc.pk} AS pk, {loc.secret_col} AS secret, {loc.dek_col} AS dek FROM {loc.table}")
            )).all()
        counts: dict[str, int] = defaultdict(int)
        todo = []
        for r in rows:
            try:
                kind = _plan_row(r.secret, r.dek, old_key, new_key)
            except RotationError as exc:
                raise RotationError(f"{label} row {r.pk}: {exc}; nothing was written") from None
            counts[kind] += 1
            if kind in ("single", ENV_PROVIDER):
                todo.append((r.pk, kind, r.secret, r.dek))
        plans[i] = todo
        report[label] = dict(counts)
        print(f"[*] {label}: " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) if rows
              else f"[*] {label}: no rows")
    if dry_run:
        print("[*] DRY_RUN set: no changes written.")
        return report

    # 2. Write, one transaction per database.
    for db in ("inventory", "identity"):
        async with sessionmakers[db]() as session:
            for i, loc in enumerate(LOCATIONS):
                if loc.db != db:
                    continue
                for pk, kind, secret, dek in plans[i]:
                    if kind == "single":
                        sql = f"UPDATE {loc.table} SET {loc.secret_col} = :v WHERE {loc.pk} = :pk"
                        value = encrypt_secret(decrypt_secret(secret, old_key), new_key)
                    else:
                        # The DEK stays the same; only its wrapping moves to the new key.
                        sql = f"UPDATE {loc.table} SET {loc.dek_col} = :v WHERE {loc.pk} = :pk"
                        value = encrypt_secret(decrypt_secret(dek, old_key), new_key)
                    await session.execute(text(sql), {"v": value, "pk": pk})
            await session.commit()

    # 3. Read everything back on fresh sessions.
    for loc in LOCATIONS:
        async with sessionmakers[loc.db]() as session:
            rows = (await session.execute(
                text(f"SELECT {loc.pk} AS pk, {loc.secret_col} AS secret, {loc.dek_col} AS dek FROM {loc.table}")
            )).all()
        for r in rows:
            if _plan_row(r.secret, r.dek, old_key, new_key) not in ("skip", "done"):
                raise RotationError(f"{loc.db}.{loc.table}.{loc.secret_col} row {r.pk} is not under the new key")
    print("[*] Post-verification OK: every .env-key secret opens under the new key.")
    return report


async def main() -> None:
    db_engine = os.environ["DB_ENGINE"]
    engines, makers = [], {}
    for db, var in DB_NAME_VARS.items():
        url = build_database_url(db_engine, os.environ["DB_USER"], os.environ["DB_PASSWORD"],
                                 os.environ["DB_HOST"], os.environ["DB_PORT"], os.environ[var])
        engine = make_engine(url, db_engine, os.environ.get("DB_SSLMODE", "require"))
        engines.append(engine)
        makers[db] = make_sessionmaker(engine)
    old_key = derive_key(os.environ["OLD_ZA_VAULT_PASSWORD"], os.environ["OLD_ZA_VAULT_SALT"])
    new_key = derive_key(os.environ["ZA_VAULT_PASSWORD"], os.environ["ZA_VAULT_SALT"])
    dry_run = os.environ.get("DRY_RUN", "").lower() in ("1", "true", "yes")
    try:
        report = await rotate(makers, old_key, new_key, dry_run)
    finally:
        for e in engines:
            await e.dispose()
    if not dry_run:
        moved = sum(c.get("single", 0) + c.get(ENV_PROVIDER, 0) for c in report.values())
        print(f"[OK] Rotation complete across {len(LOCATIONS)} secret column(s): {moved} value(s) moved.")


if __name__ == "__main__":
    asyncio.run(main())
