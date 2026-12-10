# Stub extension for the patching phase (posture_phase_patch.py), exec'd by posture_stub.py.
# Package operations (token "op-<uuid>") get run "hr-<n>"; the job run stays pending and live, so the
# Python engine (which polls package operations every second) leaves the row as the API wrote it.
# CTL["routes"] overrides still win over this file (they are matched before the defaults).
import hashlib as _hl

P_RUNS = {}


_TOKENS = {}


def _prid(tok):
    # numbered in order of first use: the token carries a per-side uuid
    if tok not in _TOKENS:
        _TOKENS[tok] = "hr-%04d" % (len(_TOKENS) + 1)
    return _TOKENS[tok]


HOOKS = {
    "t-drain": {"id": "t-drain", "name": "Drain LB", "enabled": True, "editor_ids": ["u-hook"], "updated_at": "2024-01-01T00:00:00+00:00"},
    "t-undrain": {"id": "t-undrain", "name": "Undrain LB", "enabled": True, "editor_ids": [], "updated_at": "2024-01-01T00:00:00+00:00"},
    "t-check": {"id": "t-check", "name": "Health check", "enabled": True, "editor_ids": ["u-hook2"], "updated_at": "2024-01-02T00:00:00+00:00"},
    "t-off": {"id": "t-off", "name": "Disabled one", "enabled": False, "editor_ids": [], "updated_at": "2024-01-03T00:00:00+00:00"},
}


def default_patch(method, path, q, body):
    body = body if isinstance(body, dict) else {}
    if method == "POST" and path == "/api/v1/internal/posture/host-runs":
        tok = str(body.get("token"))
        if not tok.startswith("op-"):
            return None
        rid = _prid(tok)
        st = "pending_approval" if body.get("op") in ("purge", "proxy_remove") else "pending"
        P_RUNS[rid] = st
        return 200, {"run_id": rid, "status": st}
    if method == "GET" and path.startswith("/api/v1/internal/job-runs/hr-"):
        rid = path.rsplit("/", 1)[1]
        return 200, {"id": rid, "status": P_RUNS.get(rid, "pending"), "live": True}
    if method == "GET" and path.startswith("/api/v1/internal/posture/hook-templates/"):
        tid = path.rsplit("/", 1)[1]
        h = HOOKS.get(tid)
        return (200, h) if h else (404, {"detail": "job template not found"})
    return None
