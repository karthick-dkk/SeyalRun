"""No service refers to a name that does not exist.

A missing import is invisible until the one code path that uses it runs. The
module switches shipped to staging with exactly that: the gateway's "this module
is switched off" answer used JSONResponse without importing it, so every refused
call was a 500 instead of a 404. The tests of that feature read the source for
the right lines and passed; none of them executed the line.

pyflakes reports undefined names without importing anything, so this covers
every service and library, including the ones the unit suite cannot import.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent


def test_no_undefined_names_in_services_libs_and_packaging():
    pytest.importorskip("pyflakes")
    targets = [str(p) for p in sorted((ROOT / "core/services").glob("*/app"))]
    targets += [str(ROOT / "core/libs"), str(ROOT / "ops"), str(ROOT / "packaging/gen-units.py"),
                str(ROOT / "packaging/seyalrunctl")]
    assert len(targets) > 12
    out = subprocess.run([sys.executable, "-m", "pyflakes", *targets], capture_output=True, text=True)
    undefined = [line for line in (out.stdout + out.stderr).splitlines() if "undefined name" in line]
    assert not undefined, "undefined names:\n" + "\n".join(undefined)
