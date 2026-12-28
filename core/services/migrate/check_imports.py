"""Build-time check: can this image load the service's migrations?

Run from a service directory. Executes the imports of migrations/env.py (settings,
models, libs) and imports every revision file, without touching a database. A
missing module fails the image build instead of a customer's upgrade.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path

sys.path.insert(0, ".")
env = Path("migrations/env.py")
tree = ast.parse(env.read_text())
imports = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
exec(compile(ast.Module(body=imports, type_ignores=[]), str(env), "exec"), {"__name__": "env_imports"})

versions = sorted(Path("migrations/versions").glob("*.py"))
for f in versions:
    spec = importlib.util.spec_from_file_location(f"rev_{f.stem}", f)
    spec.loader.exec_module(importlib.util.module_from_spec(spec))

from app.config import get_settings  # noqa: E402

get_settings()
print(f"ok: {Path.cwd().name} ({len(versions)} revision files)")
