"""Python-vs-Rust identity-service differential test. Entry: run_identity_parity.sh (executes this inside
the Python service container). Sections live in identity_<name>.py and expose run(h)."""
import importlib, os, sys, traceback
sys.path.insert(0, "/parity")
from identity_lib import Harness

DEFAULT = "routes,auth,users,internal,authz,tokens,settings,misc"
SECTIONS = os.environ.get("SECTIONS", DEFAULT).split(",")
h = Harness()
for name in SECTIONS:
    try:
        mod = importlib.import_module(f"identity_{name}")
    except ModuleNotFoundError as e:
        if e.name == f"identity_{name}":
            h.fails += 1
            print(f"FAIL section {name} is not present"); continue
        raise
    print(f"== section {name}")
    try:
        mod.run(h)
    except Exception:
        h.fails += 1
        print("FAIL section crashed:", name); traceback.print_exc()
if set(DEFAULT.split(",")) <= set(SECTIONS):
    h.coverage()
print(f"CHECKS: {h.checks}")
print(f"KNOWN-DIFFS: {h.known}")
print(f"FAILS: {h.fails}")
