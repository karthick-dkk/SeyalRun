"""Shared helpers for the automation-service tests (imported by name, not a conftest: core/tests has its own).

The repo's ``core`` directory goes on sys.path (so ``libs.*`` resolves) and service
modules are loaded by file path: every service ships a package named ``app``, so
importing one normally would collide with the others in the same test session.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SERVICE = Path(__file__).resolve().parent.parent
APP = SERVICE / "app"
CORE = SERVICE.parent.parent
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))


def load(relpath: str, name: str):
    spec = importlib.util.spec_from_file_location(name, APP / relpath)
    assert spec and spec.loader, f"cannot load {relpath}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
