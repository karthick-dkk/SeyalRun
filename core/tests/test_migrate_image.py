"""Schema migrations run from one image, seyalrun-migrate (core/services/migrate).

The Rust service images are distroless: no Python, so `python -m alembic` inside
a service container cannot work. 4.2.0-alpha.1 shipped that way and a fresh
install or an upgrade failed at the migration step. These checks keep the
migrate image, the compose files, the publish workflow and the install/deploy
scripts pointing at each other.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from libs.secrets.scope import HOLDERS

ROOT = Path(__file__).resolve().parents[2]
SERVICES = ROOT / "core/services"
MIGRATE = SERVICES / "migrate"
MIGRATED = sorted(p.parent.name for p in SERVICES.glob("*/alembic.ini"))
SCRIPTS = ["install.sh", "ops/deploy-staging-images.sh", "ops/_staging-bootstrap.sh", "ops/verify-staging.sh",
           "ops/rebaseline-identity-db.sh", "ops/init-db.sh", "README.md"]


def _pins(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name = re.split(r"[=<>\[;]", line)[0].strip().replace("_", "-").lower()
            out[name] = line
    return out


def test_services_with_migrations_are_found():
    assert len(MIGRATED) == 8, MIGRATED


@pytest.mark.parametrize("service", MIGRATED)
def test_image_carries_each_service(service):
    dockerfile = (MIGRATE / "Dockerfile").read_text()
    for part in ("app", "migrations", "alembic.ini"):
        assert f"COPY services/{service}/{part} ./{service}/{part}" in dockerfile, (service, part)
    assert "COPY libs ./libs" in dockerfile


@pytest.mark.parametrize("service", MIGRATED)
def test_image_pins_match_the_service(service):
    """Same Alembic / SQLAlchemy / driver versions as the image that used to run them."""
    theirs = _pins(SERVICES / service / "requirements.txt")
    for name, line in _pins(MIGRATE / "requirements.txt").items():
        assert theirs.get(name) == line, f"{service} pins {theirs.get(name)!r}, migrate pins {line!r}"


def test_image_fails_its_build_when_a_migration_cannot_be_loaded():
    dockerfile = (MIGRATE / "Dockerfile").read_text()
    assert "check_imports.py" in dockerfile
    assert dockerfile.index("check_imports.py") < dockerfile.index('ENTRYPOINT ["seyalrun-migrate"]')


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_compose_declares_a_one_shot_migrate_service(compose):
    svc = yaml.safe_load((ROOT / compose).read_text())["services"]["migrate"]
    assert svc.get("profiles"), "without a profile, `up` would start it"
    assert svc.get("restart") == "no"
    assert not svc.get("ports") and not svc.get("depends_on")
    assert svc.get("env_file") == ".env"
    if compose == "docker-compose.prod.yml":
        assert svc["image"] == "${DOCKERHUB_NAMESPACE:-karthickdk02}/seyalrun-migrate:${SEYALRUN_VERSION:-latest}"
    else:
        assert svc["build"] == {"context": "./core", "dockerfile": "services/migrate/Dockerfile"}
    # Blanked here: what no migrated service may hold. The entrypoint blanks the rest per service.
    env = svc.get("environment") or {}
    nobody = {k for k, holders in HOLDERS.items() if not holders & set(MIGRATED)}
    assert {k for k, v in env.items() if k in HOLDERS and v in ("", None)} == nobody
    assert set(env) <= set(HOLDERS), "no settings of its own: it must see the .env the services see"


def test_entrypoint_gives_each_migration_its_services_secrets():
    src = (MIGRATE / "migrate.py").read_text()
    assert "withheld_from(svc)" in src and 'os.environ[key] = ""' in src
    assert '"upgrade", "head"' in src


def test_publish_workflow_builds_the_image():
    wf = yaml.safe_load((ROOT / ".github/workflows/docker-publish.yml").read_text())
    for job in ("build", "merge"):
        assert "migrate" in wf["jobs"][job]["strategy"]["matrix"]["service"], job


@pytest.mark.parametrize("path", SCRIPTS)
def test_nothing_runs_alembic_inside_a_service_container(path):
    src = (ROOT / path).read_text()
    assert "python -m alembic" not in src, f"{path}: the service images have no Python; use the migrate service"
    assert re.search(r"run --rm --no-deps -T migrate\b", src), path


def test_pulls_include_the_profiled_migrate_image():
    """A plain `compose pull` skips profiled services; the first `run migrate` would
    then pull (or, air-gapped, fail) in the middle of the migration step."""
    for path in ("install.sh", "ops/deploy-staging-images.sh"):
        src = (ROOT / path).read_text()
        pulls = [l for l in src.splitlines() if re.search(r"\bpull\b", l) and "compose" in l.lower()
                 and not l.lstrip().startswith("#") and "update)" not in l]
        assert pulls and all("--profile migrate" in l for l in pulls), (path, pulls)
