"""Shared test setup.

Puts the repo root on sys.path (so ``libs.*`` imports resolve) and provides a
``load_module`` fixture that imports a single source file by path. We load
service-internal modules (e.g. api-gateway's ``app.rbac``) by file path because
every service ships a package literally named ``app`` — importing them normally
would collide. The modules under test here are deliberately dependency-light
(stdlib + pyjwt + cryptography only) so the security-invariant suite runs
without a database, redis, or the FastAPI apps.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))



def _load(relpath: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relpath)
    assert spec and spec.loader, f"cannot load {relpath}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def load_module():
    return _load


def pytest_runtest_setup(item):
    """Several tests load a service's models onto the one declarative Base and remove the
    tables afterwards, but the mapped classes stay registered, and the next test that uses
    any model then fails on relationships to tables that are gone. Drop those classes."""
    if "libs.dbcore" not in sys.modules:
        return
    from libs.dbcore import Base
    registry, known = Base.registry, {id(t) for t in Base.metadata.tables.values()}
    for manager in list(registry._managers):
        if "mapper" in manager.__dict__ and id(manager.mapper.local_table) not in known:
            registry._managers.pop(manager)
            registry._dispose_manager_and_mapper(manager)
