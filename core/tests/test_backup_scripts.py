"""ops/backup-db.sh and restore-db.sh: every database is in, on both install types."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = (ROOT / "ops/_db-lib.sh").read_text()
SCRIPTS = ("_db-lib.sh", "backup-db.sh", "restore-db.sh")


def test_every_database_is_backed_up():
    declared = set(re.findall(r"^([A-Z]+_DB_NAME)=(\w+)", (ROOT / ".env.example").read_text(), re.M))
    assert len(declared) >= 5
    dbs = LIB[LIB.index("\nDBS=("):LIB.index("\n)", LIB.index("\nDBS=("))]
    assert set(re.findall(r"env_get ([A-Z]+_DB_NAME) (\w+)", dbs)) == declared


def test_the_password_is_never_an_argument():
    for name in SCRIPTS:
        code = "\n".join(line for line in (ROOT / "ops" / name).read_text().splitlines() if not line.lstrip().startswith("#"))
        assert not re.search(r"(-p|--password=?)\s*\"?\$\{?DB_PASSWORD", code), name


def test_restore_changes_nothing_before_every_dump_has_loaded():
    s = (ROOT / "ops/restore-db.sh").read_text()
    assert s.index("SEAL") < s.index("sha256 -c") < s.index('!= --yes') < s.index("CREATE DATABASE") < s.index("RENAME TO")
    assert 'swap="BEGIN;"' in s and "COMMIT;" in s


def test_both_installs_ship_and_call_them():
    installer = (ROOT / "install.sh").read_text()
    package = (ROOT / "packaging/Dockerfile").read_text()
    for name in SCRIPTS:
        assert name in installer and f"ops/{name}" in package
    ctl = (ROOT / "packaging/seyalrunctl").read_text()
    for text in (installer, ctl):
        assert "ops/backup-db.sh" in text and "ops/restore-db.sh" in text


def test_the_installer_only_fetches_files_that_exist():
    installer = (ROOT / "install.sh").read_text()
    wanted = re.findall(r'^\s*fetch "([^"$]+)"', installer, re.M)
    assert "core/schema/postgres/schema.sql" in wanted
    assert [f for f in wanted if not (ROOT / f).is_file()] == []


def test_mysql_is_refused_before_anything_is_written():
    s = (ROOT / "install.sh").read_text()
    assert s.index('"$_engine" == mysql') < s.index("\nfetch() {") < s.index("run_migration")
