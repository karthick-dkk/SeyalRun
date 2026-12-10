"""Python-vs-Rust identity-service differential test. Entry: run_identity_parity.sh (executes this inside
the Python service container). Sections live in identity_<name>.py and expose run(h)."""
import importlib, os, sys, traceback
sys.path.insert(0, "/parity")
from identity_lib import Harness

SECTIONS = os.environ.get("SECTIONS", "routes,auth,users,internal,authz,settings,misc").split(",")
h = Harness()
for name in SECTIONS:
    try:
        mod = importlib.import_module(f"identity_{name}")
    except ModuleNotFoundError as e:
        if e.name == f"identity_{name}":
            print(f"SKIP section {name} (not present)"); continue
        raise
    print(f"== section {name}")
    try:
        mod.run(h)
    except Exception:
        h.fails += 1
        print("FAIL section crashed:", name); traceback.print_exc()
print(f"CHECKS: {h.checks}")
print(f"KNOWN-DIFFS: {h.known}")
print(f"FAILS: {h.fails}")
