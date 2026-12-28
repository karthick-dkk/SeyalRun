"""Coverage gate: every route of the Python app (from its own route table) must exist on the Rust
side: a request with a valid service token must NOT come back as the router's own 404/405."""
import sys

DOCS = ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc")

def run(h):
    from app.main import app  # the Python original's route table
    seen = 0
    for r in app.routes:
        methods = getattr(r, "methods", None)
        path = getattr(r, "path", "")
        if not methods:
            continue
        for m in sorted(methods - {"HEAD"}):
            p = path
            import re
            p = re.sub(r"\{[^}]+\}", "x", p)
            for side in (h.py, h.rs):
                resp = side.req(m, p, json={} if m in ("POST", "PUT", "PATCH") else None)
                routed = not (resp.status in (404, 405) and (resp.json() or {}).get("detail") in ("Not Found", "Method Not Allowed"))
                if side.name == "rs" and not routed:
                    h.check(f"route exists {m} {path}", False, f"rust answered {resp.status} {resp.text[:80]}")
                    continue
                if side.name == "rs":
                    seen += 1
                    h.check(f"route exists {m} {path}", True)
    # FastAPI's generated docs (frozen copies in the Rust crate's src/docs/): byte for byte, no credentials,
    # HEAD as well (they are plain Starlette routes). A refreshed Python schema without a refreshed copy fails here.
    for p in DOCS:
        for m in ("GET", "HEAD"):
            got = {}
            for side in (h.py, h.rs):
                resp = side.req(m, p, token=False)
                got[side.name] = (resp.status, resp.headers.get("content-type"), resp.headers.get("content-length"),
                                  resp.raw.content if resp.raw is not None else resp.text)
            a, b = got["py"], got["rs"]
            h.check(f"docs {m} {p}", a == b and a[0] == 200,
                    f"py={a[:3]} {len(a[3])} bytes / rs={b[:3]} {len(b[3])} bytes")
    print("routes covered:", seen)
