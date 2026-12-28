# Stub extension for the change-request phase (posture_phase_chg.py), exec'd by posture_stub.py.
# identity-service: people resolve / directory, mail send, platform settings; automation-service:
# notifications (the bell). Answers are deterministic so both sides see the same.

CHG_USERS = [
    {"id": "u-admin", "username": "admin", "display_name": "Admin One", "email": "admin@ex.com", "active": True},
    {"id": "u-super", "username": "super", "display_name": "", "email": "super@ex.com", "active": True},
    {"id": "u-l3", "username": "l3", "display_name": "L3 Reviewer", "email": "l3@ex.com", "active": True},
    {"id": "u-appr1", "username": "appr1", "display_name": "Approver One", "email": "appr1@ex.com", "active": True},
    {"id": "u-appr2", "username": "appr2", "display_name": "Approver Two", "email": "appr2@ex.com", "active": True},
    {"id": "u-notify", "username": "notify", "display_name": "Notify Me", "email": "notify@ex.com", "active": True},
    {"id": "u-nomail", "username": "nomail", "display_name": "No Mail", "email": "", "active": True},
    {"id": "u-owner", "username": "owner", "display_name": "Owner <&> 'O'", "email": "owner@ex.com", "active": True},
    {"id": "u-limited", "username": "limited", "display_name": "Limited", "email": "limited@ex.com", "active": True},
    {"id": "u-gone", "username": "gone", "display_name": "Gone", "email": "gone@ex.com", "active": False},
]
CHG_GROUPS = {"g-approvers": ["u-appr1", "u-appr2"], "g-l3": ["u-l3"], "g-empty": []}


def _chg_user(u):
    return {k: u[k] for k in ("id", "username", "display_name", "email")}


def default_chg(method, path, q, body):
    if method == "POST" and path == "/api/v1/internal/people/resolve":
        want = list((body or {}).get("user_ids") or [])
        for g in (body or {}).get("group_ids") or []:
            want += CHG_GROUPS.get(g, [])
        out, seen = [], set()
        for uid in want:
            u = next((u for u in CHG_USERS if u["id"] == uid and u["active"]), None)
            if u and uid not in seen:
                seen.add(uid)
                out.append(_chg_user(u))
        return 200, {"users": out}
    if method == "GET" and path == "/api/v1/internal/people/directory":
        return 200, {"users": [_chg_user(u) for u in CHG_USERS if u["active"]],
                     "groups": [{"id": k, "name": k[2:], "members": len(v)} for k, v in CHG_GROUPS.items()]}
    if method == "POST" and path == "/api/v1/internal/mail/send":
        return 200, {"sent": list((body or {}).get("to") or []), "failed": [], "configured": True}
    if method == "GET" and path == "/api/v1/internal/settings/platform":
        return 200, {"app_public_url": "https://sr.example/", "default_timezone": "Asia/Kolkata"}
    if method == "POST" and path == "/api/v1/internal/notifications":
        return 200, {"ok": True}
    return None
