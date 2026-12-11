# Change-request phase (app/api/changes.py, changes_core.py, changes_engine.py, apptime.py), exec'd
# into posture_diff.py's globals. Upstreams (identity people / mail / platform settings, automation
# notifications) come from posture_stub_chg.py.
#
# Per side: policy ids (uuids) and the mailed email-action tokens are each side's own, so those cases
# are built per side (tokens read from that side's mail/send bodies). Masked when compared: the
# token in mailed links, the event hashes (they cover the event time), and, for actions stamped with
# "now" in the mail text, the HH:MM clock. GET /settings/platform is dropped from the compared
# calls: the engine refreshes the zone from it at times no request controls.
import re as _re
import time as _time
from datetime import datetime as _dt, timedelta as _td, timezone as _tz

C = "/api/v1/changes"
_TOKRX = _re.compile(r"token=[A-Za-z0-9_\-]+")
_HMRX = _re.compile(r"\b\d\d:\d\d\b")
_HASHRX = _re.compile(r'"hash":"[0-9a-f]{12}"')
CHG_TOK = {"py": {}, "rs": {}}       # (email, label) -> raw token, from the last mails per side
CHG_POL = {"py": {}, "rs": {}}       # policy name -> id per side

U = {k: A("admin", "u-" + k, name=k) for k in ("l3", "appr1", "appr2", "owner", "notify")}
OWNER_W = A("user", "u-owner", name="owner", real="operator")


def _iso(delta_h, tz="+05:30"):
    t = (_dt.now(_tz.utc) + _td(hours=delta_h)).replace(second=0, microsecond=0)
    if tz == "Z":
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")
    if tz == "":
        return t.strftime("%Y-%m-%dT%H:%M:%S")
    sign = 1 if tz[0] == "+" else -1
    off = _td(hours=int(tz[1:3]), minutes=int(tz[4:6])) * sign
    return (t + off).strftime("%Y-%m-%dT%H:%M:%S") + tz


def _mask_s(v, hm):
    v = _TOKRX.sub("token=<TOK>", v)
    v = TS.sub("<TS>", v)
    v = _re.sub(r"\b[0-9a-f]{64}\b", "<H64>", v)
    v = _re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", "<LT>", v)
    return _HMRX.sub("<HM>", v) if hm else v


def _mask(o, hm=False):
    if isinstance(o, str):
        return _mask_s(o, hm)
    if isinstance(o, list):
        return [_mask(x, hm) for x in o]
    if isinstance(o, dict):
        return {k: ("<HASH>" if k in ("hash", "prev_hash", "token_hash") and isinstance(v, str) else _mask(v, hm)) for k, v in o.items()}
    return o


def _grab_tokens(k, log):
    for e in log:
        if e["path"] == "/api/v1/internal/mail/send" and isinstance(e.get("body"), dict):
            to = (e["body"].get("to") or [""])[0]
            for m in _re.finditer(r"^([A-Za-z ]+): \S*email-action\?token=([A-Za-z0-9_\-]+)$", e["body"].get("body") or "", _re.M):
                CHG_TOK[k][(to, m.group(1))] = m.group(2)


def ccase(name, method, path, headers=None, json_body=None, content=None, params=None, ctl=None, hm=False, data=None,
          expect=None, cover=None):
    """case() with per-side paths/params (callables of the side), masked tokens / clock, token capture."""
    res = {}
    for k, s in S.items():
        s.reset()
        if ctl:
            s.ctl(**ctl)
        pth = path(k) if callable(path) else path
        prm = params(k) if callable(params) else params
        COVERED.add((method, cover or pth.split("?")[0]))
        r, body = s.send(method, pth, headers, json_body, content, prm, None, data)
        log = [e for e in noise(s.log()) if e["path"] != "/api/v1/internal/settings/platform"]
        _grab_tokens(k, log)
        hdrs = {h: r.headers.get(h) for h in ("content-type", "content-disposition", "cache-control", "referrer-policy",
                                              "x-frame-options", "content-security-policy")}
        res[k] = dict(status=r.status_code, hdrs=hdrs, body=s.norm(_mask(body, hm)), calls=s.norm(_mask(log, hm)), raw=body)
    p, q = res["py"], res["rs"]
    if q["status"] == 501 and isinstance(q["body"], dict) and str(q["body"].get("detail", "")).startswith("UNPORTED"):
        print(f"UNPORTED {name}")
        report(False, name, "Rust answered UNPORTED")
        return p
    why = []
    for f in ("status", "hdrs"):
        if p[f] != q[f]:
            why.append(f"{f}: py={p[f]!r} rs={q[f]!r}")
    for f in ("body", "calls"):
        if ordered(p[f]) != ordered(q[f]):
            why.append(f"{f}:\n     py={ordered(p[f])[:2500]}\n     rs={ordered(q[f])[:2500]}")
    if expect is not None and p["status"] != expect:
        why.append(f"expected status {expect}, python answered {p['status']}")
    report(not why, f"{name} [{p['status']}]", "; ".join(why))
    return res


def _tok(email, label):
    return lambda k: {"token": CHG_TOK[k].get((email, label), "missing")}


def _pol(name, suffix=""):
    return lambda k: f"{C}/policies/{CHG_POL[k].get(name, 'missing')}{suffix}"


async def _chg_dump():
    tabs = [("posture_change_policies", "name"), ("posture_change_requests", "id"), ("posture_change_events", "id"),
            ("posture_change_decisions", "at"), ("posture_change_tokens", "created_at, step, user_id, action"),
            ("posture_change_updates", "at"), ("posture_change_mails", "id"), ("posture_rollouts", "id"),
            ("posture_rollout_events", "id")]
    return tabs, await dump(tabs)


def _by_cr(rows):
    """The engine walks the live CRs in heap order (its SELECT has no ORDER BY), so the global id
    sequence of engine-written rows may interleave differently: compare per CR, in id order."""
    if not rows or "change_id" not in rows[0]:
        return rows
    return [{k: v for k, v in r.items() if k != "id"} for r in sorted(rows, key=lambda r: (r["change_id"], r.get("id") or 0))]


def chg_db(name, per_cr=False):
    tabs, d = asyncio.run(_chg_dump())
    for t, _ in tabs:
        pa, pb = _mask(d["py"][t]), _mask(d["rs"][t])
        if per_cr:
            pa, pb = _by_cr(pa), _by_cr(pb)
        a, b = ordered(pa), ordered(pb)
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(pa, pb)) if x != y][:4]
        report(a == b, f"db {name}: {t}", f"rows py={len(pa)} rs={len(pb)} first diffs: {diff}")


def _policy_ids():
    async def go():
        for k, s in S.items():
            conn = await s.db()
            try:
                CHG_POL[k] = {r["name"]: r["id"] for r in await conn.fetch("SELECT id, name FROM posture_change_policies")}
            finally:
                await conn.close()
    asyncio.run(go())


def _cr(**kw):
    b = {"title": "Reboot   web\tservers", "activity": "reboot", "change_type": "normal", "purpose": "kernel fix",
         "plan": "1. drain\n2. reboot", "rollback": "boot old kernel", "users_notice": "internal",
         "planned_start": _iso(48), "planned_end": _iso(50), "host_ids": ["h-0001"]}
    b.update(kw)
    return b


def phase_chg():
    # ── auth and validation basics ──
    auth_cases(C)
    auth_cases(C + "/email-action", params={"token": "x"})
    ccase("chg match before any policy", "GET", C + "/policies/match", ADMIN, params={"activity": "reboot", "host_ids": "h-0001"})
    ccase("chg match no activity", "GET", C + "/policies/match", ADMIN)
    ccase("chg match bad activity", "GET", C + "/policies/match", ADMIN, params={"activity": "nope"})
    ccase("chg people admin", "GET", C + "/people", ADMIN)
    ccase("chg people limited", "GET", C + "/people", LIMITED)
    ccase("chg people upstream down", "GET", C + "/people", ADMIN,
          ctl={"routes": {"GET /api/v1/internal/people/directory": {"status": 500, "body": {"detail": "db gone"}}}})
    ccase("chg policies empty", "GET", C + "/policies", LIMITED)
    ccase("chg list empty", "GET", C, ADMIN)
    ccase("chg summary empty", "GET", C + "/summary", ADMIN)

    # ── policies ──
    pol = {"name": "Reboot web", "activity": "reboot", "group_ids": ["g-web"], "priority": 10, "notice_hours": 24,
           "consulted": {"user_ids": ["u-l3"]},
           "approver_steps": [{"user_ids": ["u-appr1"], "name": "Lead"}, {"group_ids": ["g-approvers"]}],
           "notify": {"user_ids": ["u-notify", "u-nomail"]},
           "mail_events": {"approved": ["raiser", "notify", "bogus", "notify"], "nonsense": ["raiser"]}}
    bad = [
        ("empty", {}), ("short name", {"name": ""}), ("bad activity", {"name": "x", "activity": "nope"}),
        ("no types", {"name": "x", "allowed_types": []}), ("unknown types", {"name": "x", "allowed_types": ["weird"]}),
        ("types not list", {"name": "x", "allowed_types": "normal"}),
        ("notice neg", {"name": "x", "notice_hours": -1}), ("expiry zero", {"name": "x", "expiry_hours": 0}),
        ("consult big", {"name": "x", "consult_hours": 9999}), ("priority str", {"name": "x", "priority": "a"}),
        ("steps many", {"name": "x", "approver_steps": [{"user_ids": [1]}] * 7}),
        ("steps bad item", {"name": "x", "approver_steps": ["x", {"user_ids": 5, "name": 3}, {"group_ids": [1], "name": "y" * 81}]}),
        ("people not dict", {"name": "x", "raisers": "x", "owners": [], "consulted": None}),
        ("people too long", {"name": "x", "notify": {"user_ids": [1] * 501, "group_ids": [None] * 2}}),
        ("mail events not dict", {"name": "x", "mail_events": ["a"]}),
        ("mail events bad value", {"name": "x", "mail_events": {"approved": "raiser", "x": [1]}}),
        ("many errors", {"name": 5, "activity": 1, "group_ids": "g", "required": "maybe", "enabled": [], "notice_hours": 1.5}),
        ("not object", [1]),
    ]
    for n, b in bad:
        ccase(f"chg policy create invalid: {n}", "POST", C + "/policies", ADMIN, b)
    ccase("chg policy create bad json", "POST", C + "/policies", {**ADMIN, "content-type": "application/json"}, content=b"{x")
    ccase("chg policy create limited", "POST", C + "/policies", LIMITED, pol)
    ccase("chg policy create limited invalid", "POST", C + "/policies", LIMITED, {})
    ccase("chg policy create", "POST", C + "/policies", ADMIN, pol)
    ccase("chg policy create dup", "POST", C + "/policies", ADMIN, {"name": "  Reboot web "})
    ccase("chg policy create any", "POST", C + "/policies", ADMIN,
          {"name": "Manual any", "activity": "any", "priority": 50, "notice_hours": 0, "allowed_types": ["standard", "normal", "emergency", "normal"],
           "approver_steps": [{"user_ids": ["u-appr2", "u-owner"]}], "owners": {"user_ids": ["u-owner"]}})
    ccase("chg policy create patching", "POST", C + "/policies", ADMIN,
          {"name": "Patching restricted", "activity": "patching", "priority": 5, "allowed_types": ["standard"],
           "raisers": {"user_ids": ["u-owner"]}, "required": False})
    ccase("chg policy create policy-act", "POST", C + "/policies", ADMIN,
          {"name": "Policy nobody", "activity": "policy", "priority": 6, "approver_steps": [{"user_ids": ["u-gone"], "name": ""}],
           "notice_hours": 0, "expiry_hours": 1})
    ccase("chg policy create temp", "POST", C + "/policies", ADMIN, {"name": "Temp", "enabled": False})
    _policy_ids()
    ccase("chg policies list", "GET", C + "/policies", ADMIN)
    ccase("chg policy update", "PUT", _pol("Temp"), ADMIN, {"name": "Temp2", "priority": 7, "enabled": False, "mail_events": {"update": []}},
          cover=C + "/policies/x")
    _policy_ids()
    ccase("chg policy update same", "PUT", _pol("Temp2"), ADMIN, {"name": "Temp2", "priority": 7, "enabled": False, "mail_events": {"update": []}},
          cover=C + "/policies/x")
    ccase("chg policy update clash", "PUT", _pol("Temp2"), ADMIN, {"name": "Manual any"}, cover=C + "/policies/x")
    ccase("chg policy update missing", "PUT", C + "/policies/nope", ADMIN, {"name": "zz"})
    ccase("chg policy update invalid", "PUT", C + "/policies/nope", ADMIN, {"name": ""})
    ccase("chg policy update limited", "PUT", C + "/policies/nope", LIMITED, {"name": "zz"})
    ccase("chg policy delete limited", "DELETE", _pol("Temp2"), LIMITED, cover=C + "/policies/x")
    ccase("chg policy delete", "DELETE", _pol("Temp2"), ADMIN, cover=C + "/policies/x")
    ccase("chg policy delete again", "DELETE", _pol("Temp2"), ADMIN, cover=C + "/policies/x")
    for n, prm in [("reboot web", {"activity": "reboot", "host_ids": "h-0001"}), ("reboot no host", {"activity": "reboot"}),
                   ("patching", {"activity": "patching", "host_ids": "h-0002,,h-0001"}), ("playbook", {"activity": "playbook"})]:
        ccase(f"chg match {n}", "GET", C + "/policies/match", ADMIN, params=prm)
    ccase("chg match as owner", "GET", C + "/policies/match", U["owner"], params={"activity": "patching"})

    # ── create ──
    badc = [
        ("empty", {}), ("short title", {"title": "ab"}), ("bad enums", {"title": "abc", "activity": "x", "change_type": "y", "users_notice": "z"}),
        ("bad start", {"title": "abc", "planned_start": "tomorrow"}), ("bad start month", {"title": "abc", "planned_start": "2030-13-01T00:00"}),
        ("bad start 24h", {"title": "abc", "planned_start": "2030-01-01T24:00:00"}), ("start bool", {"title": "abc", "planned_start": True}),
        ("start short", {"title": "abc", "planned_start": "2030-01"}), ("end list", {"title": "abc", "planned_end": []}),
        ("hosts str", {"title": "abc", "host_ids": "h-0001"}), ("hosts items", {"title": "abc", "host_ids": [1, None], "group_ids": [2]}),
        ("owner long", {"title": "abc", "owner_id": "x" * 37}), ("bool str", {"title": "abc", "downtime_required": "maybe", "submit": "no"}),
        ("not object", "x"),
    ]
    for n, b in badc:
        ccase(f"chg create invalid: {n}", "POST", C, ADMIN, b)
    ccase("chg create limited", "POST", C, LIMITED, _cr())
    ccase("chg create end before start", "POST", C, ADMIN, _cr(planned_start=_iso(50), planned_end=_iso(48)))
    ccase("chg create naive vs aware", "POST", C, ADMIN, _cr(planned_start=_iso(48, ""), planned_end=_iso(50)))
    ccase("chg create hidden host", "POST", C, LIMITED, _cr(host_ids=["h-0004"]))
    ccase("chg create no window", "POST", C, ADMIN, _cr(window_id="w-nope"))
    ccase("chg create no owner", "POST", C, ADMIN, _cr(owner_id="u-gone"))
    ccase("chg create type not allowed", "POST", C, ADMIN, _cr(activity="patching", change_type="normal"))
    ccase("chg create not a raiser", "POST", C, ADMIN, _cr(activity="patching", change_type="standard"))
    ccase("chg create submit missing", "POST", C, ADMIN, _cr(purpose=" ", plan="", planned_end=None, submit=True))
    ccase("chg create submit notice", "POST", C, ADMIN, _cr(planned_start=_iso(2), planned_end=_iso(3), submit=True))
    # 1: draft (reboot web), owner, window, downtime text dropped when not required
    ccase("chg create draft", "POST", C, ADMIN, _cr(owner_id="u-owner", window_id="w-0001", downtime="2 min", services="web",
                                                    pre_check="ping", post_check="curl", health_check="ok", group_ids=["g-web"]))
    # 2: submitted normal with L3 -> review (mails to l3)
    ccase("chg create submit review", "POST", C, ADMIN, _cr(title="Reboot db", downtime_required=True, downtime="5 min", submit=True,
                                                            users_notice="customer", planned_start=_iso(48, "Z"), planned_end=_iso(49, "-03:00")))
    # 3: emergency (manual any) -> in progress, approval afterwards
    ccase("chg create emergency", "POST", C, ADMIN, _cr(title="Hotfix now", activity="manual", change_type="emergency", host_ids=[],
                                                        planned_start=None, planned_end=None, submit=True), hm=True)
    # 4: standard (manual any) -> scheduled at once
    ccase("chg create standard", "POST", C, ADMIN, _cr(title="Standard job", activity="manual", change_type="standard", host_ids=[],
                                                       users_notice="none", submit=True))
    # 5: normal manual any (no L3) -> approval step 1 (u-appr2; the owner is skipped)
    ccase("chg create approval", "POST", C, ADMIN, _cr(title="Manual normal", activity="manual", host_ids=[], owner_id="u-owner", submit=True))
    # 6: policy activity, the only approver is inactive -> stuck with a reason
    ccase("chg create nobody", "POST", C, ADMIN, _cr(title="Policy push", activity="policy", host_ids=[], submit=True))
    # 7: no policy at all (playbook) -> approved at once (no steps)
    ccase("chg create no policy", "POST", C, ADMIN, _cr(title="Playbook run", activity="playbook", host_ids=["h-0002"], submit=True,
                                                        planned_start=_iso(1000, "+00:00"), planned_end=_iso(1001, "+00:00")))
    # 8: draft to cancel; 9: draft for the owner to edit
    ccase("chg create draft2", "POST", C, ADMIN, _cr(title="To cancel", activity="manual", host_ids=[]))
    ccase("chg create draft3", "POST", C, ADMIN, _cr(title="Owner edits", activity="manual", host_ids=[], owner_id="u-owner",
                                                     planned_start=_iso(30, "+0530"), planned_end=_iso(31, "+05:30")))

    # ── reads ──
    for n, prm, h in [("all", None, ADMIN), ("status", {"status": "review,approval"}, ADMIN), ("mine", {"scope": "mine"}, U["owner"]),
                      ("needs l3", {"scope": "needs_me"}, U["l3"]), ("needs appr2", {"scope": "needs_me"}, U["appr2"]),
                      ("q", {"q": "REBOOT"}, ADMIN), ("q id", {"q": "cr-2"}, ADMIN), ("q num", {"q": "3"}, ADMIN),
                      ("limit", {"limit": "2"}, ADMIN), ("limit neg", {"limit": "-7"}, ADMIN), ("limit big", {"limit": "1001"}, ADMIN),
                      ("limit bad", {"limit": "x"}, ADMIN), ("limited", None, LIMITED), ("limited owner", None, OWNER_W)]:
        ccase(f"chg list {n}", "GET", C, h, params=prm)
    for h, n in [(ADMIN, "admin"), (U["appr2"], "appr2"), (LIMITED, "limited")]:
        ccase(f"chg summary {n}", "GET", C + "/summary", h)
    for cid in ("1", "2", "3", "5", "6", "7"):
        ccase(f"chg get {cid}", "GET", f"{C}/{cid}", ADMIN)
    ccase("chg get as l3", "GET", f"{C}/2", U["l3"])
    ccase("chg get limited", "GET", f"{C}/2", LIMITED)
    ccase("chg get owner limited role", "GET", f"{C}/1", OWNER_W)
    ccase("chg get missing", "GET", f"{C}/999", ADMIN)
    ccase("chg get bad id", "GET", f"{C}/abc", ADMIN)
    ccase("chg get huge id", "GET", f"{C}/99999999999999999999", ADMIN)
    ccase("chg audit csv", "GET", f"{C}/2/audit.csv", ADMIN)
    ccase("chg audit csv missing", "GET", f"{C}/999/audit.csv", ADMIN)

    # ── email actions ──
    ccase("chg action no token", "GET", C + "/email-action", T())
    ccase("chg action bad token", "GET", C + "/email-action", T(), params={"token": "nope"})
    ccase("chg action bad token post", "POST", C + "/email-action", T(), params={"token": "nope"}, data={"note": "x"})
    ccase("chg action objection page", "GET", C + "/email-action", T(), params=_tok("l3@ex.com", "Object"))
    ccase("chg action objection no reason", "POST", C + "/email-action", T(), params=_tok("l3@ex.com", "Object"), data={"note": "  "})
    ccase("chg action no objection page", "GET", C + "/email-action", T(), params=_tok("l3@ex.com", "No objection"))
    ccase("chg action no objection", "POST", C + "/email-action", T(), params=_tok("l3@ex.com", "No objection"), data={"note": "fine <b>"})
    ccase("chg action used link", "GET", C + "/email-action", T(), params=_tok("l3@ex.com", "Object"))
    ccase("chg get 2 after review", "GET", f"{C}/2", ADMIN)
    ccase("chg action approve page", "GET", C + "/email-action", T(), params=_tok("appr1@ex.com", "Approve"))
    ccase("chg action propose page", "GET", C + "/email-action", T(), params=_tok("appr1@ex.com", "Propose new time"))
    ccase("chg action propose no time", "POST", C + "/email-action", T(), params=_tok("appr1@ex.com", "Propose new time"), data={"start": "soon"})
    ccase("chg action propose past", "POST", C + "/email-action", T(), params=_tok("appr1@ex.com", "Propose new time"), data={"start": "2020-01-01T10:00"})
    ccase("chg action propose", "POST", C + "/email-action", T(), params=_tok("appr1@ex.com", "Propose new time"),
          data={"start": "2031-03-04T09:30", "note": "after freeze"})
    ccase("chg action approve step1", "POST", C + "/email-action", T(), params=_tok("appr1@ex.com", "Approve"), data={})
    ccase("chg action wrong step (appr1 old link)", "GET", C + "/email-action", T(), params=_tok("appr1@ex.com", "Reject"))
    ccase("chg action approve step2 appr2", "POST", C + "/email-action", T(), params=_tok("appr2@ex.com", "Approve"), data={"note": "ok"})
    ccase("chg get 2 approved", "GET", f"{C}/2", ADMIN)
    # CR 5: reject with a reason
    ccase("chg resend 5", "POST", f"{C}/5/resend", ADMIN)
    ccase("chg action reject page", "GET", C + "/email-action", T(), params=_tok("appr2@ex.com", "Reject"))
    ccase("chg action reject", "POST", C + "/email-action", T(), params=_tok("appr2@ex.com", "Reject"), data={"note": "not now"})
    # CR 3 (emergency, in progress): approved afterwards
    ccase("chg resend 3", "POST", f"{C}/3/resend", ADMIN)
    ccase("chg action approve after", "POST", C + "/email-action", T(), params=_tok("appr2@ex.com", "Approve"), data={"note": ""})

    # ── lifecycle ──
    ccase("chg edit draft", "PUT", f"{C}/1", ADMIN, _cr(title="Reboot web v2", owner_id="u-owner", group_ids=["g-web"]))
    ccase("chg edit bad", "PUT", f"{C}/abc", ADMIN, {"title": "x"})
    ccase("chg edit missing", "PUT", f"{C}/999", ADMIN, _cr())
    ccase("chg edit not mine", "PUT", f"{C}/1", U["appr1"], _cr())
    ccase("chg edit owner", "PUT", f"{C}/9", OWNER_W, _cr(title="Owner edits v2", activity="manual", host_ids=[], owner_id="u-owner"))
    ccase("chg edit rejected", "PUT", f"{C}/5", ADMIN, _cr(activity="manual", host_ids=[]))
    ccase("chg submit 1", "POST", f"{C}/1/submit", ADMIN)
    ccase("chg submit 1 again", "POST", f"{C}/1/submit", ADMIN)
    ccase("chg submit bad id", "POST", f"{C}/x/submit", ADMIN)
    ccase("chg action objection", "POST", C + "/email-action", T(), params=_tok("l3@ex.com", "Object"), data={"note": "too risky"})
    ccase("chg submit 1 after objection", "POST", f"{C}/1/submit", ADMIN)
    ccase("chg edit live (review)", "PUT", f"{C}/1", ADMIN, _cr(title="Reboot web v3", owner_id="u-owner", planned_start=_iso(60), planned_end=_iso(61)))
    ccase("chg postpone invalid", "POST", f"{C}/1/postpone", ADMIN, {"planned_start": "x", "note": 5})
    ccase("chg postpone missing start", "POST", f"{C}/1/postpone", ADMIN, {})
    ccase("chg postpone end before", "POST", f"{C}/1/postpone", ADMIN, {"planned_start": _iso(80), "planned_end": _iso(70)})
    ccase("chg postpone review", "POST", f"{C}/1/postpone", ADMIN, {"planned_start": _iso(80, "Z"), "note": "freeze"})
    ccase("chg postpone draft", "POST", f"{C}/8/postpone", ADMIN, {"planned_start": _iso(80)})
    ccase("chg postpone standard", "POST", f"{C}/4/postpone", ADMIN, {"planned_start": _iso(90), "planned_end": _iso(91)})
    ccase("chg resend draft", "POST", f"{C}/8/resend", ADMIN)
    ccase("chg start draft", "POST", f"{C}/8/start", ADMIN)
    ccase("chg start 4", "POST", f"{C}/4/start", U["owner"])
    ccase("chg start 4 admin", "POST", f"{C}/4/start", ADMIN, hm=True)
    ccase("chg update invalid", "POST", f"{C}/4/updates", ADMIN, {"status": "meh", "message": "", "roles": "x"})
    ccase("chg update", "POST", f"{C}/4/updates", ADMIN, {"status": "warn", "message": "  slow  disk \n", "roles": ["notify", "raiser", "bogus"]}, hm=True)
    ccase("chg update default roles", "POST", f"{C}/4/updates", ADMIN, {"message": "fine"}, hm=True)
    ccase("chg update draft", "POST", f"{C}/8/updates", ADMIN, {"message": "x"})
    ccase("chg complete invalid", "POST", f"{C}/4/complete", ADMIN, {"outcome": "meh"})
    ccase("chg complete missing", "POST", f"{C}/4/complete", ADMIN, {"note": "x"})
    ccase("chg complete draft", "POST", f"{C}/8/complete", ADMIN, {"outcome": "success"})
    ccase("chg complete", "POST", f"{C}/4/complete", ADMIN, {"outcome": "failed", "note": "disk full"}, hm=True)
    ccase("chg complete 3", "POST", f"{C}/3/complete", ADMIN, {"outcome": "success"}, hm=True)
    ccase("chg cancel invalid", "POST", f"{C}/8/cancel", ADMIN, {"reason": 5})
    ccase("chg cancel draft", "POST", f"{C}/8/cancel", ADMIN, {"reason": "not needed"})
    ccase("chg cancel closed", "POST", f"{C}/8/cancel", ADMIN, {})
    ccase("chg cancel live", "POST", f"{C}/7/cancel", ADMIN, {"reason": ""})
    ccase("chg cancel not mine", "POST", f"{C}/6/cancel", U["appr1"], {})
    ccase("chg list final", "GET", C, ADMIN)
    ccase("chg summary final", "GET", C + "/summary", ADMIN)
    for cid in ("1", "3", "4", "5", "9"):
        ccase(f"chg get {cid} final", "GET", f"{C}/{cid}", ADMIN)
    ccase("chg audit csv 4", "GET", f"{C}/4/audit.csv", ADMIN, hm=True)
    chg_db("after api")

    # ── engine (runs once a minute on both sides): reminder, L3 timeout, linked rollouts ──
    exec_sql("""
INSERT INTO posture_rollouts (id,name,status,status_reason,plan,plan_hash,current_wave,waiting,created_by,created_by_name,accountable_ids,approved_by_name,feed_version,created_at) VALUES
 ('chg-r1','Done run','completed','all good','{}','h',0,'','u-admin','admin','[]','','2024.01',now()),
 ('chg-r2','Stopped run','cancelled','by admin','{}','h',0,'','u-admin','admin','[]','','2024.01',now()),
 ('chg-r3','Halted run','halted','disk','{}','h',0,'','u-admin','admin','[]','','2024.01',now());
INSERT INTO posture_rollout_hosts (id,rollout_id,host_id,active_host_id,hostname,wave,status,step,attempt,error,drained,changed,runs,data,checks) VALUES
 ('chg-rh1','chg-r1','h-0002',NULL,'db-01',0,'done','done',1,'',false,true,'{}','{}','[]'),
 ('chg-rh2','chg-r1','h-0001',NULL,'',0,'failed','x',1,'boom','false',false,'{}','{}','[]');
INSERT INTO posture_change_requests (title,activity,change_type,status,status_reason,risk,users_notice,purpose,services,downtime_required,downtime,plan,pre_check,post_check,health_check,rollback,
  planned_start,planned_end,host_ids,group_ids,owner_id,owner_name,raised_by,raised_by_name,people,current_step,revision,linked_rollout_id,result,review_until,created_at,updated_at) VALUES
 ('Soon','manual','normal','scheduled','','low','none','p','',false,'','plan','','','','rb',now() + interval '10 minutes',now() + interval '40 minutes','[]','[]',NULL,'','u-admin','admin',
  '{"raiser":[{"id":"u-admin","name":"Admin One","email":"admin@ex.com"}],"owner":[],"consulted":[],"steps":[],"notify":[]}',0,1,NULL,'{}',NULL,now(),now()),
 ('Late L3','manual','normal','review','','low','none','p','',false,'','plan','','','','rb',now() + interval '3 days',now() + interval '4 days','[]','[]',NULL,'','u-admin','admin',
  '{"raiser":[{"id":"u-admin","name":"Admin One","email":"admin@ex.com"}],"owner":[],"consulted":[{"id":"u-l3","name":"L3","email":"l3@ex.com"}],"steps":[{"name":"S","users":[{"id":"u-appr1","name":"A1","email":"appr1@ex.com"}]}],"notify":[]}',-1,1,NULL,'{}',now() - interval '1 minute',now(),now()),
 ('Follow done','patching','standard','scheduled','','low','none','p','',false,'','plan','','','','rb',now() + interval '5 days',now() + interval '6 days','[]','[]',NULL,'','u-admin','admin',
  '{"raiser":[{"id":"u-admin","name":"Admin One","email":"admin@ex.com"}],"owner":[],"consulted":[],"steps":[],"notify":[]}',0,1,'chg-r1','{}',NULL,now(),now()),
 ('Follow cancel','patching','standard','in_progress','','low','none','p','',false,'','plan','','','','rb',now() + interval '5 days',now() + interval '6 days','[]','[]',NULL,'','u-admin','admin',
  '{"raiser":[{"id":"u-admin","name":"Admin One","email":"admin@ex.com"}],"owner":[],"consulted":[],"steps":[],"notify":[]}',0,1,'chg-r2','{}',NULL,now(),now()),
 ('Follow halt','patching','standard','in_progress','','low','none','p','',false,'','plan','','','','rb',now() + interval '5 days',now() + interval '6 days','[]','[]',NULL,'','u-admin','admin',
  '{"raiser":[{"id":"u-admin","name":"Admin One","email":"admin@ex.com"}],"owner":[],"consulted":[],"steps":[],"notify":[]}',0,1,'chg-r3','{"x":1}',NULL,now(),now());
""")
    for k, s in S.items():
        s.reset()
    deadline = _time.time() + 150
    while _time.time() < deadline:
        _time.sleep(5)
        done = asyncio.run(_engine_done())
        if done:
            break
    _time.sleep(3)
    calls = {}
    for k, s in S.items():
        log = [e for e in noise(s.log()) if e["path"] != "/api/v1/internal/settings/platform"]
        calls[k] = sorted(ordered(x) for x in s.norm(_mask(log, True)))
    report(calls["py"] == calls["rs"], "chg engine: upstream calls", f"\n     py={calls['py']}\n     rs={calls['rs']}")
    chg_db("after engine", per_cr=True)


async def _engine_done():
    for k, s in S.items():
        conn = await s.db()
        try:
            n = await conn.fetchval("SELECT count(*) FROM posture_change_requests WHERE title IN ('Soon','Late L3','Follow done','Follow cancel','Follow halt') "
                                    "AND (reminded_at IS NOT NULL OR status IN ('approval','completed','failed') OR (result->>'halt_noted') = 'true')")
            if n < 5:
                return False
        finally:
            await conn.close()
    return True


phase("chg", phase_chg)
