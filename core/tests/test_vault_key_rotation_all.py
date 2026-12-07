""".env vault key rotation covers every secret column in both databases.

Before 4.1, ops/rotate_vault_key.py rotated three credential tables only and
left identity's MFA seeds and mail secrets, and the log-backend keys, under the
old key. Runs the real rotate() on SQLite, one table per rewrap.LOCATIONS entry.
"""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import os
from pathlib import Path

import pytest

pytest.importorskip("aiosqlite")
pytest.importorskip("sqlalchemy")

from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

from libs.dbcore import decrypt_secret, derive_key, encrypt_secret  # noqa: E402
from libs.vaultkeys import data_key  # noqa: E402
from libs.vaultkeys.rewrap import LOCATIONS  # noqa: E402

SCRIPT = Path(__file__).resolve().parents[2] / "ops/rotate_vault_key.py"
OLD = derive_key("old-password-" + "o" * 32, "00112233445566778899aabbccddeeff")
NEW = derive_key("new-password-" + "n" * 32, "ffeeddccbbaa99887766554433221100")


def _load():
    spec = importlib.util.spec_from_file_location("rotate_vault_key", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _single(plain, key):
    return encrypt_secret(plain, key), None


def _envelope(plain, key, purpose):
    dek = os.urandom(32)
    return encrypt_secret(plain, data_key(dek, purpose)), encrypt_secret(base64.b64encode(dek).decode(), key)


def _read(secret, dek, key, purpose):
    if not dek:
        return decrypt_secret(secret, key)
    return decrypt_secret(secret, data_key(base64.b64decode(decrypt_secret(dek, key)), purpose))


async def _setup():
    makers, engines = {}, []
    for db in ("inventory", "identity"):
        e = create_async_engine("sqlite+aiosqlite:///:memory:")
        engines.append(e)
        makers[db] = async_sessionmaker(e, expire_on_commit=False)
    for loc in LOCATIONS:
        async with makers[loc.db]() as s:
            cols = {loc.pk, loc.secret_col, loc.dek_col}
            existing = (await s.execute(text(
                f"SELECT name FROM pragma_table_info('{loc.table}')"))).scalars().all()
            if not existing:
                await s.execute(text(f"CREATE TABLE {loc.table} ({loc.pk} TEXT PRIMARY KEY)"))
            for c in cols - set(existing) - {loc.pk}:
                await s.execute(text(f"ALTER TABLE {loc.table} ADD COLUMN {c} TEXT"))
            await s.commit()
    return makers, engines


def test_rotation_moves_every_location_and_resumes():
    rot = _load()

    async def run():
        makers, engines = await _setup()
        expected = {}  # (loc index, pk) -> plaintext
        n = 0
        for i, loc in enumerate(LOCATIONS):
            async with makers[loc.db]() as s:
                rows = {
                    "single": _single(f"s{i}", OLD),
                    "env": _envelope(f"e{i}", OLD, loc.purpose),
                    "empty": (None, None),
                    "foreign": (f"ct{i}", "kp1:sealed:opaque"),
                }
                for kind, (sec, dek) in rows.items():
                    pk = f"{kind}-{i}"
                    if loc.table in ("za_log_backend_config", "za_mail_settings"):
                        pk = f"{kind}-{i}-{loc.secret_col}"
                    # Tables with two secret columns share rows: write only this column.
                    await s.execute(text(
                        f"INSERT INTO {loc.table} ({loc.pk}, {loc.secret_col}, {loc.dek_col}) "
                        f"VALUES (:pk, :s, :d)"), {"pk": pk, "s": sec, "d": dek})
                    if kind in ("single", "env"):
                        expected[(i, pk)] = (rows[kind][0] if kind == "single" else None, f"{kind[0]}{i}")
                        n += 1
                await s.commit()

        # Interrupted run: the identity DB is already rotated, inventory is not.
        async with makers["identity"]() as s:
            for loc in [x for x in LOCATIONS if x.db == "identity"]:
                for r in (await s.execute(text(
                        f"SELECT {loc.pk} pk, {loc.secret_col} sec, {loc.dek_col} dek FROM {loc.table}"))).all():
                    if r.sec and not (r.dek or "").startswith("kp1:"):
                        if r.dek:
                            await s.execute(text(f"UPDATE {loc.table} SET {loc.dek_col}=:v WHERE {loc.pk}=:pk"),
                                            {"v": encrypt_secret(decrypt_secret(r.dek, OLD), NEW), "pk": r.pk})
                        else:
                            await s.execute(text(f"UPDATE {loc.table} SET {loc.secret_col}=:v WHERE {loc.pk}=:pk"),
                                            {"v": encrypt_secret(decrypt_secret(r.sec, OLD), NEW), "pk": r.pk})
            await s.commit()

        report = await rot.rotate(makers, OLD, NEW)
        assert len(report) == len(LOCATIONS)

        for i, loc in enumerate(LOCATIONS):
            async with makers[loc.db]() as s:
                rows = {r.pk: r for r in (await s.execute(text(
                    f"SELECT {loc.pk} pk, {loc.secret_col} sec, {loc.dek_col} dek FROM {loc.table}"))).all()}
            for kind in ("single", "env"):
                pk = f"{kind}-{i}" if loc.table not in ("za_log_backend_config", "za_mail_settings") \
                    else f"{kind}-{i}-{loc.secret_col}"
                r = rows[pk]
                assert _read(r.sec, r.dek, NEW, loc.purpose) == f"{kind[0]}{i}", (loc, kind)
                with pytest.raises(Exception):
                    _read(r.sec, r.dek, OLD, loc.purpose)
            foreign = [r for r in rows.values() if (r.dek or "").startswith("kp1:") and r.sec == f"ct{i}"]
            assert foreign, loc  # another provider's row is untouched

        # Running again changes nothing and reports everything as done.
        again = await rot.rotate(makers, OLD, NEW)
        assert all(c.get("single", 0) == 0 and c.get("env", 0) == 0 for c in again.values())

        # A value under neither key aborts before any write.
        loc = LOCATIONS[0]
        async with makers[loc.db]() as s:
            await s.execute(text(f"INSERT INTO {loc.table} ({loc.pk}, {loc.secret_col}, {loc.dek_col}) "
                                 "VALUES ('bad', :s, NULL)"),
                            {"s": encrypt_secret("x", derive_key("z" * 40, "0" * 32))})
            await s.commit()
        with pytest.raises(rot.RotationError):
            await rot.rotate(makers, OLD, NEW)
        for e in engines:
            await e.dispose()

    asyncio.run(run())
