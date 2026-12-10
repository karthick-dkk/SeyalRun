"""Route-table diff: Python identity-service (FastAPI app.routes, the oracle) vs the Rust port
(`identity-service --routes`: one `METHOD /path/{param}` line per route, registration order).

Run inside the Python service image with the Rust dump on stdin or as argv[1]:
  docker run --rm -v sr-identity-cache:/cache seyalrun-rust-dev /cache/target/debug/identity-service --routes \
    | docker exec -i -e PYTHONPATH=/parity:/app sr-identity-py python /parity/identity_routes_diff.py
(run_identity_parity.sh does this first.) Exit 0 only when no Python route is missing in Rust, Rust has
no route Python lacks, and the routes are registered in the same relative order (both routers are
first-full-match, so order decides static-vs-{param} dispatch)."""
import re, sys

DOCS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}  # FastAPI auto-docs: not ported


def norm(path):
    return re.sub(r"\{[^}]+\}", "{}", path)


def python_routes():
    from app.main import app
    out = []
    for r in app.routes:
        methods = getattr(r, "methods", None)
        path = getattr(r, "path", "")
        if not methods or path in DOCS:
            continue
        for m in sorted(methods - {"HEAD"}):
            out.append((m, norm(path)))
    return out


def rust_routes(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m, p = line.split(" ", 1)
        if m != "HEAD":
            out.append((m, norm(p)))
    return out


def main():
    text = open(sys.argv[1]).read() if len(sys.argv) > 1 else sys.stdin.read()
    py, rs = python_routes(), rust_routes(text)
    missing = [r for r in py if r not in set(rs)]
    extra = [r for r in rs if r not in set(py)]
    for m, p in missing:
        print(f"MISSING in Rust: {m} {p}")
    for m, p in extra:
        print(f"EXTRA in Rust:   {m} {p}")
    # order: compare the sequence of common routes path by path (methods of one path may be registered
    # in any order: a path+method pair is unique on both sides)
    common = set(py) & set(rs)
    seq = lambda rs_: [p for i, (m, p) in enumerate(rs_) if (m, p) in common and p not in [q for _, q in rs_[:i] if (_, q) in common]]
    a, b = seq(py), seq(rs)
    order_ok = a == b
    if not order_ok:
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                print(f"ORDER differs at #{i}: python {x} / rust {y}")
                break
    dup = len(py) - len(set(py))
    print(f"ROUTE-DIFF: python={len(py)} (duplicates={dup}) rust={len(rs)} missing={len(missing)} extra={len(extra)} order={'same' if order_ok else 'DIFFERENT'}")
    sys.exit(0 if not missing and not extra and order_ok else 1)


if __name__ == "__main__":
    main()
