#!/usr/bin/env python3
"""Route diff: every route the Python inventory-service registers vs the Rust port's ROUTES table.

Reads the sources only (no service needed):
  core/services/inventory-service/app/main.py + app/api/*.py   (decorators, APIRouter prefixes, include_router prefixes)
  rust/crates/inventory-service/src/main.rs                     (const ROUTES)
Path parameters are compared by position ({host_id} == {p}). Also checks that the registration ORDER
matches (FastAPI's first match decides 404/405 and which handler wins a shadowed path).
Prints MISSING / EXTRA / ORDER lines and a summary; exit 1 on any missing or extra route.
"""
import ast
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PY = ROOT / "core/services/inventory-service/app"
RS = ROOT / "rust/crates/inventory-service/src/main.rs"
METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def norm(path):
    return re.sub(r"\{[^}]+\}", "{}", path)


def router_prefixes(tree):
    """name -> prefix for `x = APIRouter(prefix=...)` assignments."""
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            f = node.value.func
            if isinstance(f, ast.Name) and f.id == "APIRouter":
                pre = ""
                for kw in node.value.keywords:
                    if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                        pre = kw.value.value
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        out[t.id] = pre
    return out


def decorated(tree):
    """[(router_name, method, path)] in source order."""
    out = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for d in node.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in METHODS \
                    and isinstance(d.func.value, ast.Name) and d.args and isinstance(d.args[0], ast.Constant):
                out.append((d.func.value.id, d.func.attr.upper(), d.args[0].value))
    return out


def fastapi_defaults(main):
    """FastAPI(...) serves /openapi.json, /docs, /docs/oauth2-redirect and /redoc unless told not to;
    they are registered in FastAPI.__init__, before any router."""
    kws = {}
    for node in ast.walk(main):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "FastAPI":
            kws = {k.arg: k.value for k in node.keywords}
    def opt(name, default):
        v = kws.get(name)
        if v is None:
            return default
        return v.value if isinstance(v, ast.Constant) else default
    out = []
    openapi = opt("openapi_url", "/openapi.json")
    if openapi:
        out.append(("GET", openapi))
        docs = opt("docs_url", "/docs")
        if docs:
            out.append(("GET", docs))
            redirect = opt("swagger_ui_oauth2_redirect_url", "/docs/oauth2-redirect")
            if redirect:
                out.append(("GET", redirect))
        redoc = opt("redoc_url", "/redoc")
        if redoc:
            out.append(("GET", redoc))
    return out


def python_routes():
    main = ast.parse((PY / "main.py").read_text())
    routes = [(m, p) for r, m, p in decorated(main) if r == "app"]
    app_routes_first = list(routes)
    included = []  # (module, router attr, prefix)
    for node in ast.walk(main):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "include_router":
            arg = node.args[0]
            pre = ""
            for kw in node.keywords:
                if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                    pre = kw.value.value
            if isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name):
                included.append((arg.value.id, arg.attr, pre, node.lineno))
    included.sort(key=lambda t: t[3])
    inc_routes = []
    for mod, attr, pre, _ in included:
        tree = ast.parse((PY / "api" / f"{mod}.py").read_text())
        rp = router_prefixes(tree)
        for r, m, p in decorated(tree):
            if r == attr:
                inc_routes.append((m, pre + rp.get(attr, "") + p))
    # main.py's own @app routes are registered when their decorators run: /health and /metrics and
    # /api/v1/internal/plugins come after include_router in the source, so after every router route.
    return fastapi_defaults(main) + inc_routes + app_routes_first


def rust_routes():
    src = RS.read_text()
    block = src[src.index("const ROUTES"):]
    block = block[:block.index("];")]
    return re.findall(r'\("([A-Z]+)",\s*"([^"]+)",\s*R::\w+\)', block)


def main():
    py = [(m, norm(p)) for m, p in python_routes()]
    rs = [(m, norm(p)) for m, p in rust_routes()]
    missing = [r for r in py if r not in rs]
    extra = [r for r in rs if r not in py]
    for m, p in missing:
        print(f"MISSING {m} {p}")
    for m, p in extra:
        print(f"EXTRA   {m} {p}")
    common_py = [r for r in py if r in rs]
    common_rs = [r for r in rs if r in py]
    order = 0
    if common_py != common_rs:
        for i, (a, b) in enumerate(zip(common_py, common_rs)):
            if a != b:
                print(f"ORDER   #{i}: python {a[0]} {a[1]} / rust {b[0]} {b[1]}")
                order += 1
    print(f"python routes: {len(py)}  rust routes: {len(rs)}  missing: {len(missing)}  extra: {len(extra)}  order mismatches: {order}")
    sys.exit(1 if missing or extra or order else 0)


if __name__ == "__main__":
    main()
