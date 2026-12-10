"""Coverage gate: every route of the Python app (from its own route table) must exist on the Rust
side: a request with a valid service token must NOT come back as the router's own 404/405."""
import sys

def run(h):
    from app.main import app  # the Python original's route table
    seen = 0
    for r in app.routes:
        methods = getattr(r, "methods", None)
        path = getattr(r, "path", "")
        if not methods or path in ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"):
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
    h.known_diff("/openapi.json /docs /redoc", "auto-generated API docs are not served by the Rust port")
    print("routes covered:", seen)
