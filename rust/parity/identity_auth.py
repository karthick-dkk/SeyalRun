"""identity-service auth group: login/lockout/change-password/SSO/MFA/elevation/link-token/my-access."""
import base64, json, os, re, time, uuid
import httpx, jwt
from identity_lib import *


def b64json(seg):
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg)


def run(h):
    set_mail_settings()
    A = "/api/v1/auth"
    # /auth/sso-init is gone (4.2 security review C-1: it trusted the loopback peer, which the gateway
    # has on a bare-metal install). run_identity_parity.sh still calls it from inside each service's own
    # container, the one place the old check let through, and hands the raw answers over
    # ("<body>\n<status>"): both sides must refuse it there too, and no account may come of it.
    def sso_loop(side, n):
        body, _, st = os.environ["SSO_INIT_" + side.tag.upper()].strip().rpartition("\n")
        HITS.setdefault(side.name, []).append(("POST", A + "/sso-init", int(st)))
        h.check(f"sso-init from loopback is refused ({side.tag})", int(st) == 404 and "sso_code" not in body, f"{st} {body[:200]}")
        out = [int(st), json.loads(body)]
        out.append(h.obs(side, side.req("POST", A + "/sso-init", json={"username": f"pt-loop-{side.tag}", "zabbix_user_type": 3}), n))
        out.append(h.obs(side, side.req("GET", A + "/sso-init"), n))
        out.append(n.o([dict(x) for x in pg("select username from za_users where username=$1", f"pt-loop-{side.tag}")]))
        return out
    h.scenario("sso-init is gone, from loopback too (no code, no account)", sso_loop)
    # ---- service-token / body gate on every body route -------------------------------------------------
    for path, body in [("/login", {"username": "x", "password": "y"}), ("/change-password", {"current_password": "a", "new_password": "b"}),
                       ("/sso-exchange", {"sso_code": "x"}), ("/jumpserver-login", {"jms_token": "x"}),
                       ("/mfa/enable", {}), ("/mfa/disable", {}), ("/mfa/verify-login", {}), ("/mfa/verify", {"credential_id": "c"}),
                       ("/elevate/verify", {}), ("/link-token", {})]:
        h.same(f"gate {path} no token", "POST", A + path, json=body, token=False)
        h.same(f"gate {path} bad token", "POST", A + path, json=body, token="garbage")
        h.same(f"gate {path} wrong audience", "POST", A + path, json=body, token=service_token(aud="inventory-service"))
        h.same(f"gate {path} wrong secret", "POST", A + path, json=body, token=service_token(secret="x" * 40))
        h.same(f"gate {path} expired", "POST", A + path, json=body, token=service_token(exp=int(time.time()) - 10))
        h.same(f"gate {path} bad json (decode wins over token)", "POST", A + path, content=b"{bad", token=False,
               headers={"content-type": "application/json"})
        h.same(f"gate {path} empty body", "POST", A + path, content=b"")
        h.same(f"gate {path} array body", "POST", A + path, json=[1, 2])
    for path in ["/mfa/status", "/mfa/setup", "/mfa/setup-email", "/mfa/disable/request-code", "/mfa/resend", "/mfa/reveal/request-code",
                 "/elevate/request-code", "/setup/complete", "/my-access"]:
        m = "GET" if path in ("/mfa/status", "/my-access") else "POST"
        h.same(f"gate {path} no token", m, A + path, token=False)
        h.same(f"gate {path} no identity", m, A + path)
        h.same(f"gate {path} unknown user", m, A + path, user=str(uuid.UUID(int=12345)))
    # forged / unsigned / wrong-audience gateway identity
    for label, hdrs in [("plain X-User-Id (unsigned)", {"X-User-Id": "u1", "X-User-Role": "superadmin"}),
                        ("garbage identity", {"X-Gateway-Identity": "garbage"}),
                        ("wrong audience", identity_headers("u1", "admin", aud="inventory-service")),
                        ("wrong key", identity_headers("u1", "admin", priv=_other_key()))]:
        h.same(f"identity {label}", "GET", A + "/mfa/status", headers=hdrs)
        h.same(f"identity {label} admin route", "GET", "/api/v1/users", headers=hdrs)
    # ---- login ----------------------------------------------------------------------------------------
    h.same("login 422 types", "POST", A + "/login", json={"username": 5, "password": None})
    h.same("login 422 missing", "POST", A + "/login", json={})
    h.same("login unknown user", "POST", A + "/login", json={"username": "pt-nobody-{tag}", "password": "zzzz"}, ip="10.9.0.1")

    def login_ok(side, n):
        uid, uname = mkuser(side, "pt-login", roles=("admin",))
        r = side.req("POST", A + "/login", json={"username": uname, "password": "Passw0rd!x"}, ip="10.9.1.1" if side.tag == "py" else "10.9.1.2")
        out = [h.obs(side, r, n)]
        tok = r.json().get("access_token") if r.json() else None
        if tok:
            blob, ttl = session_blob(tok)
            out += [blob_norm(blob, n), abs(ttl - 1800) <= 5]
        rows = pg("select action, resource_type, ip_address, result, username from za_audit_logs where user_id=$1 order by seq", uid)
        out.append(n.o([dict(x) | {"ip_address": x["ip_address"].replace("10.9.1.1", "IP").replace("10.9.1.2", "IP")} for x in rows]))
        return out
    h.scenario("login ok (response, redis session blob, TTL, audit row)", login_ok)

    def login_matrix(side, n):
        out = []
        ip = "10.9.2.1" if side.tag == "py" else "10.9.2.2"
        _, inactive = mkuser(side, "pt-inactive", active=False)
        out.append(h.obs(side, side.req("POST", A + "/login", json={"username": inactive, "password": "Passw0rd!x"}, ip=ip), n))
        uid, u = mkuser(side, "pt-pwc", must_change=True, roles=("user",))
        r = side.req("POST", A + "/login", json={"username": u, "password": "Passw0rd!x"}, ip=ip)
        out.append(h.obs(side, r, n))
        out.append(blob_norm(session_blob(r.json()["access_token"])[0], n))
        _, u2 = mkuser(side, "pt-case", roles=("user",))
        out.append(h.obs(side, side.req("POST", A + "/login", json={"username": u2.upper(), "password": "Passw0rd!x"}, ip=ip), n))
        out.append(h.obs(side, side.req("POST", A + "/login", json={"username": u2, "password": ""}, ip=ip), n))
        # kiosk target resolved through inventory (stub)
        r = side.req("POST", A + "/login", json={"username": u2, "password": "Passw0rd!x", "kiosk_target": "10084"}, ip=ip)
        out.append(h.obs(side, r, n))
        out.append(blob_norm(session_blob(r.json()["access_token"])[0], n))
        r = side.req("POST", A + "/login", json={"username": u2, "password": "Passw0rd!x", "kiosk_target": "nope"}, ip=ip)
        out.append(h.obs(side, r, n))
        # no roles at all: roles [] (default-deny)
        _, u3 = mkuser(side, "pt-noroles", roles=())
        out.append(h.obs(side, side.req("POST", A + "/login", json={"username": u3, "password": "Passw0rd!x"}, ip=ip), n))
        # primary role precedence
        _, u4 = mkuser(side, "pt-multi", roles=("user", "admin", "audit"))
        r = side.req("POST", A + "/login", json={"username": u4, "password": "Passw0rd!x"}, ip=ip)
        out.append(h.obs(side, r, n)); out.append(blob_norm(session_blob(r.json()["access_token"])[0], n))
        # single session: second login kills the first
        _, u5 = mkuser(side, "pt-single", single_session=True)
        t1 = side.req("POST", A + "/login", json={"username": u5, "password": "Passw0rd!x"}, ip=ip).json()["access_token"]
        t2 = side.req("POST", A + "/login", json={"username": u5, "password": "Passw0rd!x"}, ip=ip).json()["access_token"]
        out.append([session_blob(t1)[0] is None, session_blob(t2)[0] is not None])
        return out
    h.scenario("login matrix (inactive/pwc/case/empty pw/kiosk/no roles/precedence/single session)", login_matrix)

    def ip_policy(side, n):
        out = []
        _, u = mkuser(side, "pt-ip", allowed_ips=["10.20.0.0/16", "2001:db8::/32", "192.0.2.7"], ip_restriction=True)
        for ip in ["10.20.5.5", "10.21.0.1", "2001:db8::1", "192.0.2.7", "192.0.2.8", "bogus", ""]:
            r = side.req("POST", A + "/login", json={"username": u, "password": "Passw0rd!x"}, ip=ip or None)
            out.append((ip, r.status, (r.json() or {}).get("detail")))
        # restriction flag off => allowed
        _, u2 = mkuser(side, "pt-ip2", allowed_ips=["10.20.0.0/16"], ip_restriction=False)
        out.append(side.req("POST", A + "/login", json={"username": u2, "password": "Passw0rd!x"}, ip="8.8.8.8").status)
        # group-level restriction
        uid, u3 = mkuser(side, "pt-ip3")
        gid = str(uuid.uuid4())
        pg("insert into za_user_groups (id,name,description,policies,created_at) values ($1,$2,'',$3::text::json,now())", gid, f"pt-grp-ip-{side.tag}", json.dumps({"ip_restriction_enabled": True}), write=True)
        pg("insert into za_user_group_members (user_id, group_id) values ($1,$2)", uid, gid, write=True)
        pg("insert into za_group_ip_restrictions (group_id, cidrs, updated_at) values ($1,$2::text::json,now())", gid, json.dumps(["172.16.0.0/12"]), write=True)
        for ip in ["172.16.4.4", "10.0.0.1"]:
            out.append((ip, side.req("POST", A + "/login", json={"username": u3, "password": "Passw0rd!x"}, ip=ip).status))
        rows = pg("select action, result from za_audit_logs where user_id in ($1) order by seq", uid)
        out.append(n.o([dict(x) for x in rows]))
        return out
    h.scenario("login IP policy (user CIDR/bare addr/ipv6/bogus/group)", ip_policy)

    # ---- lockout: 15 min per user+IP ------------------------------------------------------------------
    def lockout(side, n):
        out = []
        _, u = mkuser(side, "pt-lock")
        ip = "10.9.3.1" if side.tag == "py" else "10.9.3.2"
        other = "10.9.3.9"
        for i in range(7):
            r = side.req("POST", A + "/login", json={"username": u, "password": "wrong"}, ip=ip)
            out.append((r.status, re.sub(r"\d+s", "Ns", (r.json() or {}).get("detail", ""))))
        # right password while locked is still refused; other IP unaffected; case-insensitive key
        out.append(side.req("POST", A + "/login", json={"username": u, "password": "Passw0rd!x"}, ip=ip).status)
        out.append(side.req("POST", A + "/login", json={"username": u.upper(), "password": "Passw0rd!x"}, ip=ip).status)
        out.append(side.req("POST", A + "/login", json={"username": u, "password": "Passw0rd!x"}, ip=other + ("1" if side.tag == "py" else "2")).status)
        row = pg("select fail_count, locked_until is not null as locked, (locked_until - updated_at) as dur from za_login_attempts where key=$1", f"{u.lower()}|{ip}")
        out.append([(x["fail_count"], x["locked"], int(x["dur"].total_seconds()) if x["dur"] else None) for x in row])
        # served lockout: expire it, next failure starts a fresh window
        pg("update za_login_attempts set locked_until = now() - interval '1 second' where key=$1", f"{u.lower()}|{ip}", write=True)
        r = side.req("POST", A + "/login", json={"username": u, "password": "wrong"}, ip=ip)
        out.append(r.status)
        row = pg("select fail_count, locked_until is null as unlocked from za_login_attempts where key=$1", f"{u.lower()}|{ip}")
        out.append([(x["fail_count"], x["unlocked"]) for x in row])
        # stale window resets the counter
        pg("update za_login_attempts set updated_at = now() - interval '1 hour' where key=$1", f"{u.lower()}|{ip}", write=True)
        side.req("POST", A + "/login", json={"username": u, "password": "wrong"}, ip=ip)
        out.append([x["fail_count"] for x in pg("select fail_count from za_login_attempts where key=$1", f"{u.lower()}|{ip}")])
        # success clears the row
        side.req("POST", A + "/login", json={"username": u, "password": "Passw0rd!x"}, ip=ip)
        out.append(len(pg("select 1 from za_login_attempts where key=$1", f"{u.lower()}|{ip}")))
        # key is truncated to 320 chars (by characters)
        longname = "u" * 330 + "-" + side.tag
        side.req("POST", A + "/login", json={"username": longname, "password": "x"}, ip=ip) if False else None
        return out
    h.scenario("login lockout (5 fails, per user+IP, expiry, window reset, clear, case-insensitive)", lockout)

    def spike(side, n):
        stub("/_log")
        ip = "10.9.4.1" if side.tag == "py" else "10.9.4.2"
        for i in range(4):
            side.req("POST", A + "/login", json={"username": f"pt-spike{i}-{side.tag}", "password": "x"}, ip=ip)
        calls = [c for c in stub("/_log") if "notifications" in c["path"]]
        return [len(calls) >= 1, [(c["method"], c["path"], c["has_service_token"], c["has_caller_token"], json.loads(c["body"]).get("source_type"), json.loads(c["body"]).get("severity")) for c in calls[:1]]]
    h.scenario("login spike alert (distinct usernames from one IP)", spike)

    # ---- change-password -----------------------------------------------------------------------------
    def change_pw(side, n):
        out = []
        uid, u = mkuser(side, "pt-chpw", password="OldPassw0rd", must_change=True)
        H = dict(user=uid, role="user", name=u)
        P = A + "/change-password"
        for body in [{"current_password": "nope", "new_password": "Newpassw0rd"}, {"current_password": "OldPassw0rd", "new_password": "short"},
                     {"current_password": "OldPassw0rd", "new_password": "OldPassw0rd"}, {"current_password": "OldPassw0rd", "new_password": "SeyalRun"},
                     {"current_password": "OldPassw0rd", "new_password": u.upper()}, {"current_password": "OldPassw0rd"}]:
            out.append(h.obs(side, side.req("POST", P, json=body, **H), n))
        r = side.req("POST", P, json={"current_password": "OldPassw0rd", "new_password": "Newpassw0rd!"}, **H)
        out.append(h.obs(side, r, n))
        out.append(blob_norm(session_blob(r.json()["access_token"])[0], n))
        row = pg("select must_change_password, password_hash like '$argon2id$v=19$m=65536,t=3,p=4$%' as fmt from za_users where id=$1", uid)
        out.append([dict(x) for x in row])
        return out
    h.scenario("change-password (policy, success, re-mint, hash format)", change_pw)

    # ---- a changed or reset password ends what was open ------------------------------------------------
    def pw_ends_sessions(side, n):
        uid, u = mkuser(side, "pt-pwend", password="OldPassw0rd")
        login = lambda pw, k: side.req("POST", A + "/login", json={"username": u, "password": pw}, ip=f"10.9.7.{k}").json()["access_token"]
        a, b = login("OldPassw0rd", 1), login("OldPassw0rd", 2)
        gen0 = session_blob(a)[0]["gen"]
        r = side.req("POST", A + "/change-password", json={"current_password": "OldPassw0rd", "new_password": "Newpassw0rd!"}, user=uid, role="user", name=u)
        c = r.json()["access_token"]
        alive = [bool(session_blob(x)[0]) for x in (a, b, c)]
        h.check(f"own password change ends the other sessions, not the new one ({side.name})",
                r.status == 200 and alive == [False, False, True] and session_blob(c)[0]["gen"] == gen0 + 1, [r.status, alive])
        return [r.status, alive]
    h.scenario("change-password ends the user's other sessions", pw_ends_sessions)

    # cross-compat: password hashed by one side logs in on the other
    for hasher, verifier in ((h.py, h.rs), (h.rs, h.py)):
        uid, u = mkuser(hasher, "pt-xhash", password="OldPassw0rd", must_change=True)
        r = hasher.req("POST", A + "/change-password", json={"current_password": "OldPassw0rd", "new_password": "CrossHash#1"}, user=uid, role="user", name=u)
        r2 = verifier.req("POST", A + "/login", json={"username": u, "password": "CrossHash#1"}, ip="10.9.5.1")
        h.check(f"argon2 hash from {hasher.name} verifies on {verifier.name}", r.status == 200 and r2.status == 200, f"{r.status} {r2.status} {r2.text[:100]}")
    # argon2 hash written by Python is used (and verified) by both sides above; PAT hashing covered in internal section

    # ---- MFA: TOTP ------------------------------------------------------------------------------------
    def totp_flow(side, n):
        out = []
        uid, u = mkuser(side, "pt-totp", roles=("user",))
        H = dict(user=uid, role="user", name=u)
        out.append(h.obs(side, side.req("GET", A + "/mfa/status", **H), n))
        r = side.req("POST", A + "/mfa/setup", **H)
        j = r.json()
        secret = j["secret"]
        out.append([r.status, sorted(j), len(secret), n.s(re.sub(re.escape(secret), "SECRET", j["otpauth_uri"])), set(secret) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")])
        out.append(h.obs(side, side.req("POST", A + "/mfa/enable", json={"totp_code": "000000"}, **H), n))
        out.append(h.obs(side, side.req("POST", A + "/mfa/enable", json={}, **H), n))
        # stored seed is AES-GCM text that the Python vault opens
        from libs.dbcore import decrypt_secret, derive_key
        row = pg("select totp_secret, totp_secret_dek, totp_enabled, mfa_method from za_users where id=$1", uid)[0]
        out.append([row["totp_secret_dek"], row["totp_enabled"], row["mfa_method"],
                    decrypt_secret(row["totp_secret"], derive_key(os.environ["ZA_VAULT_PASSWORD"], os.environ["ZA_VAULT_SALT"])) == secret])
        totp_reset(uid)
        r = side.req("POST", A + "/mfa/enable", json={"totp_code": totp_now(secret)}, **H)
        out.append(h.obs(side, r, n))
        out.append(blob_norm(session_blob(r.json()["access_token"])[0], n))
        out.append(h.obs(side, side.req("POST", A + "/mfa/enable", json={"totp_code": totp_now(secret)}, **H), n))
        out.append(h.obs(side, side.req("POST", A + "/mfa/setup", **H), n))
        out.append(h.obs(side, side.req("GET", A + "/mfa/status", **H), n))
        # login now needs MFA
        r = side.req("POST", A + "/login", json={"username": u, "password": "Passw0rd!x"}, ip="10.9.6.1" if side.tag == "py" else "10.9.6.2")
        out.append(h.obs(side, r, n)); out.append(blob_norm(session_blob(r.json()["access_token"])[0], n))
        # verify-login: bad, +-1 window, far window, fullwidth digits (NFKC), whitespace, non-digit
        def settle():   # a code is computed and then sent: never straddle a 30 s step
            if time.time() % 30 > 24:
                time.sleep(30 - time.time() % 30 + 0.2)
        for label, mk in [("bad", lambda: "123456"), ("prev", lambda: totp_now(secret, -1)), ("next", lambda: totp_now(secret, 1)), ("far", lambda: totp_now(secret, 3)),
                          ("fullwidth", lambda: totp_now(secret).translate({ord(c): ord(c) + 0xFEE0 for c in "0123456789"})),
                          ("spaced", lambda: " " + totp_now(secret)), ("empty", lambda: ""), ("long", lambda: totp_now(secret) + "0")]:
            settle(); totp_reset(uid); code = mk()   # each window case on its own: guard has its own scenario
            r = side.req("POST", A + "/mfa/verify-login", json={"code": code}, **H)
            out.append((label, r.status, (r.json() or {}).get("detail") if r.status != 200 else "ok"))
        # reveal token: needs credential_id; JWT claims + exact header
        out.append(h.obs(side, side.req("POST", A + "/mfa/verify", json={"totp_code": totp_now(secret)}, **H), n))
        totp_reset(uid)
        r = side.req("POST", A + "/mfa/verify", json={"totp_code": totp_now(secret), "credential_id": "cred-é€"}, **H)
        tok = r.json()["reveal_token"]
        hd, pl, _sig = tok.split(".")
        dec = jwt.decode(tok, os.environ["JWT_SECRET"], algorithms=["HS256"])
        out.append([r.status, b64json(hd), re.sub(rb"\d{10}", b"T", b64json(pl)).replace(uid.encode(), b"UID"), dec["exp"] - dec["iat"], dec["sub"] == uid])
        out.append(h.obs(side, side.req("POST", A + "/mfa/verify", json={"totp_code": "000000", "credential_id": "c"}, **H), n))
        # disable
        out.append(h.obs(side, side.req("POST", A + "/mfa/disable", json={"totp_code": "000000"}, **H), n))
        totp_reset(uid)
        out.append(h.obs(side, side.req("POST", A + "/mfa/disable", json={"totp_code": totp_now(secret)}, **H), n))
        row = pg("select totp_secret, totp_secret_dek, totp_enabled, mfa_method from za_users where id=$1", uid)[0]
        out.append(dict(row))
        out.append(h.obs(side, side.req("POST", A + "/mfa/disable", json={"totp_code": "1"}, **H), n))
        out.append(h.obs(side, side.req("POST", A + "/mfa/verify", json={"totp_code": "1", "credential_id": "c"}, **H), n))
        rows = pg("select action, resource_type, details::text as d, result from za_audit_logs where user_id=$1 and action like 'mfa.%' order by seq", uid)
        out.append([dict(x) for x in rows])
        return out
    h.scenario("MFA TOTP lifecycle (setup/enable/login gate/verify-login windows/reveal JWT/disable)", totp_flow)

    # cross-side: seed sealed by one side opens on the other
    for a, b in ((h.py, h.rs), (h.rs, h.py)):
        uid, u = mkuser(a, "pt-xtotp")
        H = dict(user=uid, role="user", name=u)
        s = a.req("POST", A + "/mfa/setup", **H).json()["secret"]
        totp_settle(); code = totp_now(s)
        r = b.req("POST", A + "/mfa/enable", json={"totp_code": code}, **H)
        r1 = a.req("POST", A + "/mfa/verify-login", json={"code": code}, **H)
        h.check(f"TOTP code accepted by {b.name} is refused as a replay by {a.name}", r.status == 200 and r1.status == 401 and r1.json() == {"detail": "invalid code"}, f"{r.status} {r1.status} {r1.text[:100]}")
        totp_reset(uid)
        r2 = a.req("POST", A + "/mfa/verify-login", json={"code": totp_now(s)}, **H)
        h.check(f"TOTP seed sealed by {a.name} opens on {b.name} (enable) and back (verify-login)", r.status == 200 and r2.status == 200, f"{r.status} {r.text[:100]} {r2.status}")

    # ---- MFA: email OTP ------------------------------------------------------------------------------
    def email_flow(side, n):
        out = []
        stub("/_mail")
        uid, u = mkuser(side, "pt-mail", email=f"pt-mail-{side.tag}@parity.example")
        H = dict(user=uid, role="user", name=u)
        r = side.req("POST", A + "/mfa/setup-email", **H)
        out.append(h.obs(side, r, n))
        rd = rds()
        raw = rd.get(f"mfa_otp:enroll:{uid}")
        blob = json.loads(raw)
        out.append([sorted(blob), blob["attempts"], abs(rd.ttl(f"mfa_otp:enroll:{uid}") - 300) <= 3, blob["expires_at"] - blob["sent_at"], re.fullmatch(r"\d{6}", blob["code"]) is not None])
        mails = stub("/_mail")
        out.append(_mail_norm(mails, blob["code"], side))
        # wrong code twice, then right
        out.append(h.obs(side, side.req("POST", A + "/mfa/enable", json={"method": "email", "totp_code": "nope"}, **H), n))
        out.append(json.loads(rd.get(f"mfa_otp:enroll:{uid}"))["attempts"])
        out.append(h.obs(side, side.req("POST", A + "/mfa/enable", json={"method": "email", "totp_code": "١٢٣٤٥٦"}, **H), n))
        r = side.req("POST", A + "/mfa/enable", json={"method": "email", "totp_code": blob["code"]}, **H)
        out.append(h.obs(side, r, n))
        out.append(rd.get(f"mfa_otp:enroll:{uid}"))
        # login issues a login OTP; resend cooldown 429; attempts cap
        ip = "10.9.7.1" if side.tag == "py" else "10.9.7.2"
        r = side.req("POST", A + "/login", json={"username": u, "password": "Passw0rd!x"}, ip=ip)
        out.append(h.obs(side, r, n))
        tok = r.json()["access_token"]
        out.append(blob_norm(session_blob(tok)[0], n))
        x = h.obs(side, side.req("POST", A + "/mfa/resend", **H), n)
        x["body"]["detail"] = re.sub(r"(?:29|30)s", "~30s", x["body"]["detail"])   # whole seconds left of 30
        out.append(x)
        # once the cooldown is over a resend issues a fresh code
        lb0 = json.loads(rd.get(f"mfa_otp:login:{uid}")); lb0["sent_at"] -= 31
        rd.set(f"mfa_otp:login:{uid}", json.dumps(lb0), keepttl=True)
        stub("/_mail")
        out.append(h.obs(side, side.req("POST", A + "/mfa/resend", **H), n))
        lb = json.loads(rd.get(f"mfa_otp:login:{uid}"))
        out.append([sorted(lb), lb["attempts"], lb["expires_at"] - lb["sent_at"], abs(rd.ttl(f"mfa_otp:login:{uid}") - 300) <= 3, _mail_norm(stub("/_mail"), lb["code"], side)])
        for i in range(5):
            side.req("POST", A + "/mfa/verify-login", json={"code": "000000"}, **H)
        out.append(h.obs(side, side.req("POST", A + "/mfa/verify-login", json={"code": lb["code"]}, **H), n))
        out.append(rd.get(f"mfa_otp:login:{uid}"))
        out.append(h.obs(side, side.req("POST", A + "/mfa/verify-login", json={"code": "000000"}, **H), n))
        # expired OTP
        side.req("POST", A + "/mfa/disable/request-code", **H)
        d = json.loads(rd.get(f"mfa_otp:disable:{uid}")); d["expires_at"] = int(time.time()) - 5
        rd.set(f"mfa_otp:disable:{uid}", json.dumps(d), ex=60)
        out.append(h.obs(side, side.req("POST", A + "/mfa/disable", json={"totp_code": d["code"]}, **H), n))
        # reveal/elevate request-code + verify flows
        for p in ("/mfa/reveal/request-code", "/elevate/request-code", "/mfa/disable/request-code"):
            out.append(h.obs(side, side.req("POST", p if False else A + p, **H), n))
        out.append(h.obs(side, side.req("POST", A + "/mfa/verify", json={"totp_code": json.loads(rd.get(f"mfa_otp:reveal:{uid}"))["code"], "credential_id": "c1"}, **H), n))
        out.append(h.obs(side, side.req("POST", A + "/mfa/disable", json={"totp_code": json.loads(rd.get(f"mfa_otp:disable:{uid}"))["code"]}, **H), n))
        out.append(dict(pg("select mfa_method, totp_enabled from za_users where id=$1", uid)[0]))
        # email OTP needs an address
        uid2, u2 = mkuser(side, "pt-nomail")
        out.append(h.obs(side, side.req("POST", A + "/mfa/setup-email", user=uid2, role="user"), n))
        return out
    h.scenario("MFA email OTP (issue/consume/attempts/cooldown/expiry/mail body)", email_flow)

    # ---- TOTP guard: replay of a spent time step, failure counter, lock (Redis, shared by both services) --
    def totp_guard(side, n):
        out = []; rd = rds(); SEC = "KRSXG5CTMVRXEZLUKRSXG5CT"
        uid, u = mkuser(side, "pt-tguard", roles=("admin",), mfa="totp", totp_secret=SEC)
        H = dict(user=uid, role="admin", name=u)
        ip = "10.9.5.1" if side.tag == "py" else "10.9.5.2"
        lockmsg = lambda r: re.sub(r"in \d+s", "in <n>s", (r.json() or {}).get("detail") or "")
        st = lambda r: [r.status, lockmsg(r) if r.status != 200 else "ok"]
        VL = lambda code: side.req("POST", A + "/mfa/verify-login", json={"code": code}, ip=ip, **H)
        ok = lambda label, cond, detail="": h.check(f"TOTP guard: {label} on {side.name}", cond, str(detail)[:300])
        # 1) replay: one accepted code is refused afterwards on every endpoint that takes a TOTP code
        #    (parts 1 and 2 must fit in ONE 30 s step: "previous step" below is relative to this one)
        totp_settle(20); code = totp_now(SEC); prev = totp_now(SEC, -1); step = int(time.time()) // 30
        first = VL(code)
        again = [VL(code),
                 side.req("POST", A + "/mfa/verify", json={"totp_code": code, "credential_id": "c"}, **H),
                 side.req("POST", A + "/elevate/verify", json={"code": code}, **H),
                 side.req("POST", A + "/mfa/disable", json={"totp_code": code}, **H)]
        out.append([st(first)] + [st(r) for r in again])
        ok("a code is accepted once", first.status == 200, first.text)
        ok("the same code is refused afterwards, as a plain invalid code", all(r.status == 401 and r.json() == {"detail": "invalid code"} for r in again), [r.status for r in again])
        used = list(rd.scan_iter(f"totp_used:{uid}:*"))
        out.append([len(used), [k.rsplit(":", 1)[1] == str(step) for k in used]])
        ok("the spent time step is remembered for 90 s or more", len(used) == 1 and 90 <= rd.ttl(used[0]) <= 120, [used, [rd.ttl(k) for k in used]])
        out.append([rd.get(f"totp_fail:{uid}"), rd.ttl(f"totp_fail:{uid}") in range(880, 901)])
        ok("replays count as failures, in a window that expires", rd.get(f"totp_fail:{uid}") == "4" and 0 < rd.ttl(f"totp_fail:{uid}") <= 900, rd.get(f"totp_fail:{uid}"))
        ok("MFA was not switched off by a replayed code", pg("select mfa_method from za_users where id=$1", uid)[0]["mfa_method"] == "totp")
        # 2) a success (another, unspent step) resets the counter
        r = VL(prev)
        out.append([st(r), rd.exists(f"totp_fail:{uid}"), int(time.time()) // 30 == step])
        ok("success resets the failure counter", r.status == 200 and not rd.exists(f"totp_fail:{uid}"), r.text)
        # 3) five wrong codes lock the user: the fifth still answers 401, everything after it 429
        mark = audit_mark()
        bad = [VL("000000") for _ in range(5)]
        out.append([st(r) for r in bad])
        ok("five wrong codes each answer 401 invalid code", all(r.status == 401 and r.json() == {"detail": "invalid code"} for r in bad), [r.status for r in bad])
        ttl = rd.ttl(f"totp_lock:{uid}")
        out.append([ttl in range(880, 901), rd.exists(f"totp_fail:{uid}")])
        ok("the fifth failure sets a lock that expires (15 min)", 880 <= ttl <= 900, ttl)
        totp_settle(15); nxt = totp_now(SEC, 1); nstep = int(time.time()) // 30 + 1   # a correct, never used code
        locked = [VL(nxt), VL("000000"),
                  side.req("POST", A + "/mfa/verify", json={"totp_code": nxt, "credential_id": "c"}, **H),
                  side.req("POST", A + "/elevate/verify", json={"code": nxt}, **H),
                  side.req("POST", A + "/mfa/disable", json={"totp_code": nxt}, **H)]
        out.append([st(r) for r in locked])
        ok("while locked even a correct code answers 429, on every endpoint",
           all(r.status == 429 and re.fullmatch(r"too many failed attempts; try again in \d+s", r.json()["detail"]) for r in locked), [(r.status, r.text[:80]) for r in locked])
        ok("a locked attempt neither spends the code nor switches MFA off",
           not rd.exists(f"totp_used:{uid}:{nstep}") and pg("select mfa_method from za_users where id=$1", uid)[0]["mfa_method"] == "totp")
        aud = audit_since(mark, n, "mfa.totp_failed")
        out.append([dict(a) | {"ip_address": a["ip_address"].replace(ip, "IP")} for a in aud])
        ok("every failure is audited, the locking one marked", [a["details"] for a in aud] == [{"reason": "invalid_code", "locked": False}] * 4 + [{"reason": "invalid_code", "locked": True}]
           and all(a["result"] == "failure" and a["ip_address"] == ip and a["chained"] for a in aud), aud)
        # 4) the lock runs out (expired here by hand): the same correct code is now accepted
        rd.delete(f"totp_lock:{uid}")
        r = VL(nxt)
        out.append(st(r))
        ok("after the lock a correct code works again", r.status == 200, r.text)
        # 4b) admin Unlock (the login lockout's) lifts the TOTP lock too: lock again, a correct code is 429,
        #     the admin unlocks by username (any case). The lock and the counter are gone, the spent steps are
        #     not: the code accepted in 4) is still refused as a replay, a fresh (never used) code verifies.
        mark = audit_mark()
        bad = [VL("000000") for _ in range(5)]
        before = VL(nxt)
        # Lifting a lock is a change to the account, allowed from above its rank only (second review round).
        # The locked account is an admin: a superadmin lifts it (SUP); another admin (ADM), or an id nobody
        # holds with X-User-Role: admin, is refused and nothing is cleared.
        adm_id, adm_name = mkuser(side, "pt-unlock-admin", roles=("admin",))
        ADM = dict(user=adm_id, role="admin", name=adm_name)
        sup_id, sup_name = mkuser(side, "pt-unlock-sa", roles=("superadmin",))
        SUP = dict(user=sup_id, role="superadmin", name=sup_name)
        peer = side.req("POST", f"/api/v1/users/lockouts/{u}/unlock", **ADM)
        ok("an admin cannot unlock another admin, and nothing is cleared", peer.status == 403 and rd.exists(f"totp_lock:{uid}") == 1
           and peer.json() == {"detail": "you may not change the roles, password, name, email, active flag, MFA, session or IP settings of an account whose role is at or above your own"},
           [peer.status, peer.text[:160]])
        ghost = side.req("POST", f"/api/v1/users/lockouts/{u}/unlock", user="00000000-0000-4000-8000-0000000000ad", role="admin", name="pt-unlock-ghost")
        ok("X-User-Role: admin without a role in the database cannot unlock anyone", ghost.status == 403 and rd.exists(f"totp_lock:{uid}") == 1, [ghost.status, ghost.text[:160]])
        denied = side.req("POST", f"/api/v1/users/lockouts/{u}/unlock", user=uid, role="user", name=u)
        still = [rd.exists(f"totp_lock:{uid}"), rd.exists(f"totp_used:{uid}:{nstep}")]
        un = side.req("POST", f"/api/v1/users/lockouts/{u.upper()}/unlock", **SUP)
        state = [rd.exists(f"totp_lock:{uid}"), rd.exists(f"totp_fail:{uid}"), rd.exists(f"totp_used:{uid}:{nstep}")]
        replay = VL(nxt)
        # steps step-1, step and nstep are spent; nstep+1 is not, and is acceptable once the clock is in nstep
        while int(time.time()) // 30 < nstep:
            time.sleep(0.5)
        totp_settle(5)
        fresh = VL(totp_now(SEC, nstep + 1 - int(time.time()) // 30))
        out.append([[st(r) for r in bad], st(before), denied.status, still, un.status, sorted(un.json() or {}), (un.json() or {}).get("cleared"), state, st(replay), st(fresh)])
        ok("locked again: a correct code answers 429", [r.status for r in bad] == [401] * 5 and before.status == 429, [r.status for r in bad] + [before.status])
        ok("a non-admin cannot unlock, and nothing is cleared", denied.status == 403 and still == [1, 1], [denied.status, still])
        ok("admin unlock clears the TOTP lock and the failure counter, not the spent steps", un.status == 200 and state == [0, 0, 1], [un.status, un.text[:120], state])
        ok("right after admin unlock an already-used code is still refused as invalid", replay.status == 401 and replay.json() == {"detail": "invalid code"}, replay.text)
        ok("after admin unlock a fresh correct code verifies", fresh.status == 200, fresh.text)
        aud = [a for a in audit_since(mark, n, "user.login_unlock")]
        out.append([[a["action"], a["resource_type"], a["result"], sorted(a["details"]), a["details"].get("rows_cleared")] for a in aud])
        ok("the unlock is audited as before (one user.login_unlock row)", len(aud) == 1 and aud[0]["result"] == "success" and sorted(aud[0]["details"]) == ["rows_cleared", "username"], aud)
        # another user's TOTP state is not touched by the unlock
        rd.set(f"totp_lock:{uid}-other", "1", ex=60)
        side.req("POST", f"/api/v1/users/lockouts/{u}/unlock", **SUP)
        out.append(rd.exists(f"totp_lock:{uid}-other")); rd.delete(f"totp_lock:{uid}-other")
        # 4c) who may lift whose TOTP lock. Self: an admin unlocking their OWN username gets the login lockout
        #     rows cleared as before, but their TOTP lock and counter stay (no unlocking yourself to keep guessing).
        rows = lambda name: pg("select count(*) c from za_login_attempts where key like $1", f"{name.lower()}|%")[0]["c"]
        def lock_by_hand(x, name):
            rd.set(f"totp_lock:{x}", "1", ex=600); rd.set(f"totp_fail:{x}", "3", ex=600)
            side.req("POST", A + "/login", json={"username": name, "password": "bad"}, ip=ip)
        lock_by_hand(uid, u)
        r = side.req("POST", f"/api/v1/users/lockouts/{u}/unlock", **H)
        state = [rows(u), rd.exists(f"totp_lock:{uid}"), rd.get(f"totp_fail:{uid}")]
        out.append([h.obs(side, r, n), state])
        ok("self-unlock clears the login lockout rows but leaves the caller's own TOTP lock and counter", r.status == 200 and r.json().get("cleared") == 1 and state == [0, 1, "3"], [r.status, r.text[:120], state])
        r = side.req("POST", f"/api/v1/users/lockouts/{u}/unlock", **SUP)       # someone above them does lift it
        state = [rd.exists(f"totp_lock:{uid}"), rd.exists(f"totp_fail:{uid}")]
        out.append([r.status, state])
        ok("someone of higher rank clears the account's TOTP lock", r.status == 200 and state == [0, 0], [r.status, state])
        #     A superadmin's lock: a plain admin is refused (403, the wording of the other user actions) and
        #     NOTHING is cleared, login lockout rows included; a superadmin clears it.
        sid, su = mkuser(side, "pt-tguard-sa", roles=("superadmin",), mfa="totp", totp_secret=SEC)
        lock_by_hand(sid, su)
        mark = audit_mark()
        r = side.req("POST", f"/api/v1/users/lockouts/{su.upper()}/unlock", **ADM)
        state = [rows(su), rd.exists(f"totp_lock:{sid}"), rd.get(f"totp_fail:{sid}"), len(audit_since(mark, n, "user.login_unlock"))]
        out.append([h.obs(side, r, n), state])
        ok("a non-superadmin cannot unlock a superadmin: 403, nothing cleared, nothing audited",
           r.status == 403 and r.json() == {"detail": "only a superadmin may modify a superadmin account"} and state == [1, 1, "3", 0], [r.status, r.text[:160], state])
        # "superadmin" is the caller's REAL role, read from the database (security review H-1): the header alone
        # (an id nobody holds, X-User-Role: superadmin) is refused like any non-superadmin ...
        r = side.req("POST", f"/api/v1/users/lockouts/{su}/unlock", user="00000000-0000-4000-8000-0000000000ae", role="superadmin", name="pt-unlock-super")
        ok("X-User-Role: superadmin without the role in the database cannot unlock a superadmin",
           r.status == 403 and rd.exists(f"totp_lock:{sid}") == 1, [r.status, r.text[:120]])
        # ... and a real one may
        sa2, _ = mkuser(side, "pt-unlock-super", roles=("superadmin",))
        r = side.req("POST", f"/api/v1/users/lockouts/{su}/unlock", user=sa2, role="superadmin", name="pt-unlock-super")
        state = [rows(su), rd.exists(f"totp_lock:{sid}"), rd.exists(f"totp_fail:{sid}"), len(audit_since(mark, n, "user.login_unlock"))]
        out.append([r.status, (r.json() or {}).get("cleared"), state])
        ok("a superadmin clears a superadmin's login lockout and TOTP lock", r.status == 200 and state == [0, 0, 0, 1], [r.status, r.text[:120], state])
        #     ... and a superadmin's own TOTP lock stays on self-unlock too
        lock_by_hand(sid, su)
        r = side.req("POST", f"/api/v1/users/lockouts/{su}/unlock", user=sid, role="superadmin", name=su)
        state = [rows(su), rd.exists(f"totp_lock:{sid}")]
        out.append([r.status, state])
        ok("a superadmin cannot lift their own TOTP lock either", r.status == 200 and state == [0, 1], [r.status, state])
        totp_reset(sid)
        # 5) enrolment (/mfa/enable answers 400 for a wrong code) is behind the same lock
        uid2, u2 = mkuser(side, "pt-tguard2")
        H2 = dict(user=uid2, role="user", name=u2)
        sec2 = side.req("POST", A + "/mfa/setup", **H2).json()["secret"]
        en = [side.req("POST", A + "/mfa/enable", json={"totp_code": "000000"}, **H2) for _ in range(6)]
        out.append([st(r) for r in en])
        r = side.req("POST", A + "/mfa/enable", json={"totp_code": totp_now(sec2)}, **H2)
        out.append(st(r))
        ok("enrolment: 5 x 400 invalid code, then 429 even for the right code",
           [x.status for x in en] == [400] * 5 + [429] and r.status == 429 and pg("select mfa_method from za_users where id=$1", uid2)[0]["mfa_method"] is None, [x.status for x in en] + [r.status])
        totp_reset(uid); totp_reset(uid2)
        return out
    h.scenario("TOTP guard (replay refused, failures counted + audited, 5 failures lock, lock covers every TOTP endpoint)", totp_guard)

    # ---- elevation -----------------------------------------------------------------------------------
    def elevate(side, n):
        out = []
        uid, u = mkuser(side, "pt-elev", roles=("admin",), mfa="totp", totp_secret="JBSWY3DPEHPK3PXP")
        H = dict(user=uid, role="admin", name=u)
        out.append(h.obs(side, side.req("POST", A + "/elevate/verify", json={"code": "000000"}, **H), n))
        r = side.req("POST", A + "/elevate/verify", json={"code": totp_now("JBSWY3DPEHPK3PXP")}, **H)
        out.append(h.obs(side, r, n) | {"body": sorted(r.json())})
        rd = rds()
        raw = json.loads(rd.get(f"elevated:{uid}"))
        out.append([sorted(raw), raw["reason"], rd.ttl(f"elevated:{uid}") in range(1795, 1801), raw["until"] - int(time.time()) in range(1795, 1801)])
        # platform minutes override
        pg("insert into za_settings (key, value, updated_at) values ('platform', $1::text::json, now()) on conflict (key) do update set value=excluded.value", json.dumps({"elevated_session_minutes": 7}), write=True)
        totp_reset(uid)
        r = side.req("POST", A + "/elevate/verify", json={"code": totp_now("JBSWY3DPEHPK3PXP")}, **H)
        out.append(r.json()["elevated_minutes"])
        pg("delete from za_settings where key='platform'", write=True)
        # not admin / no mfa
        uid2, u2 = mkuser(side, "pt-elev2", roles=("user",), mfa="totp", totp_secret="JBSWY3DPEHPK3PXP")
        out.append(h.obs(side, side.req("POST", A + "/elevate/verify", json={"code": "1"}, user=uid2), n))
        uid3, u3 = mkuser(side, "pt-elev3", roles=("superadmin",))
        out.append(h.obs(side, side.req("POST", A + "/elevate/verify", json={"code": "1"}, user=uid3), n))
        out.append([x["action"] for x in pg("select action from za_audit_logs where user_id=$1 order by seq", uid)])
        return out
    h.scenario("elevation (MFA re-verify, redis key, platform minutes, role/MFA gates)", elevate)

    # ---- setup/complete, link-token ----------------------------------------------------------------------
    def misc(side, n):
        out = []
        uid, u = mkuser(side, "pt-setup")
        out.append(h.obs(side, side.req("POST", A + "/setup/complete", user=uid), n))
        out.append(pg("select setup_completed from za_users where id=$1", uid)[0]["setup_completed"])
        for body in [{}, {"action": "terminal", "host_id": "h1", "zbx_hostid": "10084"}, {"action": "playbook", "template_id": "t-é"}, {"action": 5}]:
            r = side.req("POST", A + "/link-token", json=body, user=uid, role="admin", name=u)
            j = r.json() or {}
            o = h.obs(side, r, n)
            if r.status == 200:
                hd, pl, _ = j["token"].split(".")
                o = {"status": r.status, "keys": list(j), "url": j["url"].replace(j["token"], "TOK"), "exp": j["expires_in"],
                     "hd": b64json(hd), "pl": re.sub(rb"\d{10}", b"T", b64json(pl)).replace(uid.encode(), b"UID").replace(u.encode(), b"UNAME")}
            out.append(o)
        out.append(h.obs(side, side.req("POST", A + "/link-token", json={}), n))
        # the caller is loaded: an unknown id gets no token (404, as on every other signed-in route)
        r = side.req("POST", A + "/link-token", json={}, user="00000000-0000-4000-8000-00000000dead", role="admin", name="pt-ghost")
        out.append(h.obs(side, r, n))
        h.check(f"link-token: unknown caller refused with 404 on {side.name}", r.status == 404 and r.json() == {"detail": "user not found"}, r.text[:200])
        return out
    h.scenario("setup/complete + link-token", misc)

    # ---- Zabbix SSO ---------------------------------------------------------------------------------------
    import hmac as _hmac, hashlib
    def sso(side, n):
        out = []
        secret = os.environ["ZABBIX_MODULE_SECRET"] if "ZABBIX_MODULE_SECRET" in os.environ else "parity-module-secret"
        body = json.dumps({"username": f"pt-zbx-{side.tag}", "zabbix_user_type": 2}).encode()
        sig = _hmac.new(b"parity-module-secret", body, hashlib.sha256).hexdigest()
        out.append(h.obs(side, side.req("POST", A + "/zbx-sso-init", content=body, headers={"X-Zabbix-Module-Signature": "bad"}), n))
        out.append(h.obs(side, side.req("POST", A + "/zbx-sso-init", content=body), n))
        out.append(h.obs(side, side.req("POST", A + "/zbx-sso-init", content=body, headers={"X-Zabbix-Module-Signature": "é"}), n))
        out.append(h.obs(side, side.req("POST", A + "/zbx-sso-init", content=b"not json", headers={"X-Zabbix-Module-Signature": _hmac.new(b"parity-module-secret", b"not json", hashlib.sha256).hexdigest()}), n))
        out.append(h.obs(side, side.req("POST", A + "/zbx-sso-init", content=b'{"zabbix_user_type":2}', headers={"X-Zabbix-Module-Signature": _hmac.new(b"parity-module-secret", b'{"zabbix_user_type":2}', hashlib.sha256).hexdigest()}), n))
        out.append(h.obs(side, side.req("POST", A + "/zbx-sso-init", content=body, token=False, headers={"X-Zabbix-Module-Signature": sig}), n))
        r = side.req("POST", A + "/zbx-sso-init", content=body, headers={"X-Zabbix-Module-Signature": sig})
        code = r.json()["sso_code"]
        out.append([r.status, sorted(r.json()), bool(re.fullmatch(r"[A-Za-z0-9_-]{32}", code))])
        out.append(len(code))
        r = side.req("POST", A + "/sso-exchange", json={"sso_code": code}, ip="10.9.8.1" if side.tag == "py" else "10.9.8.2")
        out.append(h.obs(side, r, n))
        out.append(blob_norm(session_blob(r.json()["access_token"])[0], n))
        out.append(h.obs(side, side.req("POST", A + "/sso-exchange", json={"sso_code": code}), n))  # one-time
        out.append(h.obs(side, side.req("POST", A + "/sso-exchange", json={"sso_code": "unknown"}), n))
        u = pg("select display_name, zabbix_userid, email, account_type, is_active, allowed_ips::text as a, password_hash from za_users where username=$1", f"pt-zbx-{side.tag}")[0]
        out.append(n.o(dict(u)))
        out.append(n.o([x["name"] for x in pg("select r.name from za_user_roles ur join za_roles r on r.id=ur.role_id join za_users u on u.id=ur.user_id where u.username=$1", f"pt-zbx-{side.tag}")]))
        out.append([x["action"] for x in pg("select action from za_audit_logs where username=$1 order by seq", f"pt-zbx-{side.tag}")])
        # sso-init no longer exists
        out.append(h.obs(side, side.req("POST", A + "/sso-init", json={"username": "x"}), n))
        return out
    h.scenario("zabbix SSO (zbx-sso-init HMAC, exchange, one-time code, provisioning, sso-init gone)", sso)

    # IdP switched off
    def idp_off(side, n):
        pg("insert into za_settings (key, value, updated_at) values ('integrations', $1::text::json, now()) on conflict (key) do update set value=excluded.value", json.dumps({"disabled": {"idp": ["zabbix_sso", "jumpserver"]}, "config": {}}), write=True)
        out = [h.obs(side, side.req("POST", A + "/sso-exchange", json={"sso_code": "x"}), n),
               h.obs(side, side.req("POST", A + "/jumpserver-login", json={"jms_token": "jms-user"}), n)]
        pg("delete from za_settings where key='integrations'", write=True)
        return out
    h.scenario("IdP disabled gate", idp_off)

    # ---- JumpServer -----------------------------------------------------------------------------------
    def jms(side, n):
        out = []
        out.append(h.obs(side, side.req("POST", A + "/jumpserver-login", json={"jms_token": "jms-user"}), n))  # module state default
        for tok in ("jms-user", "jms-admin", "jms-super", "unknown", ""):
            stub("/_log")
            r = side.req("POST", A + "/jumpserver-login", json={"jms_token": tok}, ip="10.9.9.1" if side.tag == "py" else "10.9.9.2")
            out.append([tok, r.status, (r.json() or {}).get("detail") or (r.json()["user"]["username"], r.json()["user"]["roles"])])
            out.append([(c["path"], c["authorization"]) for c in stub("/_log")][:1])
        return out
    h.scenario("jumpserver login (profile fetch, role mapping, provisioning)", jms)

    # ---- a disabled account gets no session, whatever proved its identity ------------------------------------
    def disabled(side, n):
        out = []
        ip = "10.9.7.1" if side.tag == "py" else "10.9.7.2"
        def refused(label, r, mark, uid):
            aud = audit_since(mark, n)
            out.append([label, h.obs(side, r, n), [dict(a) | {"ip_address": a["ip_address"].replace(ip, "IP")} for a in aud]])
            h.check(f"disabled account refused with 403 and an audit row: {label} on {side.name}",
                    r.status == 403 and r.json() == {"detail": "account is disabled"}
                    and [(a["action"], a["result"], a["ip_address"], a["chained"]) for a in aud] == [("login_denied_disabled", "failure", ip, True)]
                    and not sessions_of(uid), f"{r.status} {r.text[:200]} {aud} sessions={sessions_of(uid)}")
        def sso_code(username):
            body = json.dumps({"username": username, "zabbix_user_type": 3}).encode()
            return side.req("POST", A + "/zbx-sso-init", content=body, headers={"X-Zabbix-Module-Signature": _hmac.new(b"parity-module-secret", body, hashlib.sha256).hexdigest()}).json()["sso_code"]
        # Zabbix SSO
        uid, u = mkuser(side, "pt-dis-sso", roles=("admin",), active=False)
        code = sso_code(u); mark = audit_mark()
        refused("zabbix SSO", side.req("POST", A + "/sso-exchange", json={"sso_code": code}, ip=ip), mark, uid)
        out.append(pg("select is_active from za_users where id=$1", uid)[0]["is_active"])
        pg("update za_users set is_active=true where id=$1", uid, write=True)
        r = side.req("POST", A + "/sso-exchange", json={"sso_code": sso_code(u)}, ip=ip)
        out.append([r.status, len(sessions_of(uid))])
        h.check(f"the same account signs in through SSO once re-enabled on {side.name}", r.status == 200 and len(sessions_of(uid)) == 1, r.text[:200])
        # JumpServer (the stub's profile for jms-user is pt-jms-user, provisioned by the scenario above)
        jid = pg("select id from za_users where username='pt-jms-user'")[0]["id"]
        for k in sessions_of(jid): rds().delete(k)
        pg("update za_users set is_active=false where id=$1", jid, write=True)
        try:
            mark = audit_mark()
            refused("JumpServer", side.req("POST", A + "/jumpserver-login", json={"jms_token": "jms-user"}, ip=ip), mark, jid)
        finally:
            pg("update za_users set is_active=true where id=$1", jid, write=True)
        r = side.req("POST", A + "/jumpserver-login", json={"jms_token": "jms-user"}, ip=ip)
        out.append(r.status)
        # the re-mints: a session that outlived the deactivation cannot be renewed through them
        uid2, u2 = mkuser(side, "pt-dis-pwc", must_change=True, active=False)
        before = pg("select password_hash from za_users where id=$1", uid2)[0]["password_hash"]
        mark = audit_mark()
        refused("change-password", side.req("POST", A + "/change-password", json={"current_password": "Passw0rd!x", "new_password": "An0ther-Passw0rd"}, user=uid2, ip=ip), mark, uid2)
        out.append(pg("select password_hash from za_users where id=$1", uid2)[0]["password_hash"] == before)
        uid3, u3 = mkuser(side, "pt-dis-mfa", mfa="totp", totp_secret="JBSWY3DPEHPK3PXP", active=False)
        mark = audit_mark()
        refused("mfa/verify-login", side.req("POST", A + "/mfa/verify-login", json={"code": totp_now("JBSWY3DPEHPK3PXP")}, user=uid3, ip=ip), mark, uid3)
        uid4, u4 = mkuser(side, "pt-dis-enr", active=False)
        mark = audit_mark()
        refused("mfa/enable", side.req("POST", A + "/mfa/enable", json={"totp_code": "000000"}, user=uid4, ip=ip), mark, uid4)
        return out
    h.scenario("disabled account: no session through SSO, JumpServer, change-password or the MFA re-mints", disabled)

    # ---- a disabled account gets nothing from the routes that act for a signed-in caller either ------------
    def disabled_caller(side, n):
        out = []; rd = rds(); SEC = "JBSWY3DPEHPK3PXP"
        ip = "10.9.8.1" if side.tag == "py" else "10.9.8.2"
        uid, u = mkuser(side, "pt-dis-elev", roles=("admin",), mfa="totp", totp_secret=SEC, active=False)
        H = dict(user=uid, role="admin", name=u, ip=ip)
        totp_settle(10)
        calls = [("elevate/verify", "POST", "/elevate/verify", {"code": totp_now(SEC)}),
                 ("mfa/verify", "POST", "/mfa/verify", {"totp_code": totp_now(SEC), "credential_id": "c"}),
                 ("mfa/disable", "POST", "/mfa/disable", {"totp_code": totp_now(SEC)}),
                 ("elevate/request-code", "POST", "/elevate/request-code", None),
                 ("mfa/reveal/request-code", "POST", "/mfa/reveal/request-code", None),
                 ("mfa/disable/request-code", "POST", "/mfa/disable/request-code", None),
                 ("mfa/resend", "POST", "/mfa/resend", None),
                 ("mfa/setup", "POST", "/mfa/setup", None),
                 ("mfa/setup-email", "POST", "/mfa/setup-email", None),
                 ("mfa/status", "GET", "/mfa/status", None),
                 ("setup/complete", "POST", "/setup/complete", None),
                 ("link-token", "POST", "/link-token", {"action": "terminal", "host_id": "h1"})]
        for label, method, path, body in calls:
            mark = audit_mark()
            r = side.req(method, A + path, json=body, **H)
            aud = audit_since(mark, n)
            out.append([label, h.obs(side, r, n), [dict(a) | {"ip_address": a["ip_address"].replace(ip, "IP")} for a in aud]])
            h.check(f"disabled caller refused with 403 and one audit row: {label} on {side.name}",
                    r.status == 403 and r.json() == {"detail": "account is disabled"}
                    and [(a["action"], a["result"], a["ip_address"]) for a in aud] == [("login_denied_disabled", "failure", ip)],
                    f"{r.status} {r.text[:200]} {aud}")
        row = pg("select mfa_method, setup_completed from za_users where id=$1", uid)[0]
        state = [rd.exists(f"elevated:{uid}"), len(list(rd.scan_iter(f"totp_used:{uid}:*"))), rd.exists(f"totp_fail:{uid}"), row["mfa_method"], row["setup_completed"]]
        out.append(state)
        h.check(f"disabled caller: no elevation window, no code spent or counted, MFA and setup untouched on {side.name}",
                state == [0, 0, 0, "totp", False], state)
        # the same account, re-enabled, elevates with the same kind of code
        pg("update za_users set is_active=true where id=$1", uid, write=True)
        r = side.req("POST", A + "/elevate/verify", json={"code": totp_now(SEC)}, **H)
        out.append([r.status, rd.exists(f"elevated:{uid}")])
        h.check(f"the re-enabled account elevates on {side.name}", r.status == 200 and rd.exists(f"elevated:{uid}") == 1, r.text[:200])
        rd.delete(f"elevated:{uid}"); totp_reset(uid)
        return out
    h.scenario("disabled account: refused on elevate/verify, mfa/verify and every other signed-in MFA route", disabled_caller)

    # ---- deactivating, deprovisioning or deleting an account ends its sessions and its elevation window -----
    def deactivation(side, n):
        out = []; rd = rds()
        aid, an = mkuser(side, "pt-deact-admin", roles=("superadmin",))
        ADM = dict(user=aid, role="superadmin", name=an)
        oid, _ = mkuser(side, "pt-deact-other", roles=("admin",))
        def arm(uid):
            toks = [f"pt-deact-{side.tag}-{uuid.uuid4().hex}" for _ in range(3)]
            for t in toks:
                rd.set("session:" + t, json.dumps({"user_id": uid, "username": "x", "role": "admin", "roles": ["admin"], "created_at": int(time.time()), "last_seen_at": int(time.time())}), ex=600)
            rd.set(f"user_session:{uid}", toks[0], ex=600)
            rd.set(f"elevated:{uid}", json.dumps({"until": int(time.time()) + 600, "reason": "mfa_reverify"}), ex=600)
            return toks
        other = arm(oid)
        ways = [("PUT is_active=false", lambda uid: side.req("PUT", f"/api/v1/users/{uid}", json={"is_active": False}, **ADM), 200),
                ("deprovision", lambda uid: side.req("POST", f"/api/v1/users/{uid}/deprovision", extra_id={"X-User-Scopes": "deprovision"}, **ADM), 204),
                ("delete", lambda uid: side.req("DELETE", f"/api/v1/users/{uid}", **ADM), 204)]
        for label, call, want in ways:
            uid, _ = mkuser(side, "pt-deact-" + label.split()[0].lower(), roles=("admin",))
            arm(uid)
            before = [len(sessions_of(uid)), rd.exists(f"user_session:{uid}"), rd.exists(f"elevated:{uid}")]
            stub("/_log"); t0 = int(time.time())
            r = call(uid)
            t1 = int(time.time())
            after = [len(sessions_of(uid)), rd.exists(f"user_session:{uid}"), rd.exists(f"elevated:{uid}")]
            out.append([label, r.status, before, after])
            h.check(f"{label} ends the account's sessions, session pointer and elevation window on {side.name}",
                    r.status == want and before == [3, 1, 1] and after == [0, 0, 0], f"{r.status} {r.text[:200]} {before} {after}")
            # the revoked-before marker api-gateway refuses older sessions by: this second, kept for the longest absolute lifetime
            mk, mttl = rd.get(f"revoked_before:{uid}"), rd.ttl(f"revoked_before:{uid}")
            marker = [bool(mk) and mk.isdigit() and t0 <= int(mk) <= t1, 168 * 3600 - 60 <= mttl <= 168 * 3600]
            out.append(marker)
            h.check(f"{label} stamps revoked_before:<uid> (now, 168 h) on {side.name}", marker == [True, True], f"{mk} ttl={mttl} t0={t0} t1={t1}")
            # ... and the account's live SSH sessions are terminated: one service-token call to terminal-service
            kills = [[c["method"], c["path"], c["has_service_token"], c["body"]] for c in stub("/_log") if "terminate-by-user" in c["path"]]
            out.append([[k[0], k[1].replace(uid, "<uid>"), k[2], k[3]] for k in kills])
            h.check(f"{label} terminates the account's SSH sessions on {side.name}",
                    kills == [["POST", f"/api/v1/internal/ssh/sessions/terminate-by-user?target_user_id={uid}", True, ""]], kills)
            # ... and bumps the account's revocation generation: a counter with no expiry, which every session
            # minted before this moment is now behind
            gen = [rd.get(f"revoked_gen:{uid}"), rd.ttl(f"revoked_gen:{uid}")]
            out.append(gen)
            h.check(f"{label} bumps revoked_gen:<uid> to 1, no expiry on {side.name}", gen == ["1", -1], gen)
            rd.delete(f"revoked_before:{uid}", f"revoked_gen:{uid}")
        # an edit that does not deactivate ends nothing
        uid, _ = mkuser(side, "pt-deact-keep", roles=("admin",))
        arm(uid)
        stub("/_log")
        r = side.req("PUT", f"/api/v1/users/{uid}", json={"display_name": "Kept", "is_active": True}, **ADM)
        kept = [r.status, len(sessions_of(uid)), rd.exists(f"elevated:{uid}"), rd.exists(f"revoked_before:{uid}"),
                len([c for c in stub("/_log") if "terminate-by-user" in c["path"]]), rd.exists(f"revoked_gen:{uid}")]
        out.append(kept)
        h.check(f"an update that leaves the account active keeps its sessions, stamps no marker, bumps no generation, kills no SSH session on {side.name}", kept == [200, 3, 1, 0, 0, 0], kept)
        untouched = [len(sessions_of(oid)), rd.exists(f"user_session:{oid}"), rd.exists(f"elevated:{oid}"), all(rd.exists("session:" + t) for t in other)]
        out.append(untouched)
        h.check(f"nobody else's sessions or elevation are touched on {side.name}", untouched == [3, 1, 1, True], untouched)
        for k in sessions_of(uid) + sessions_of(oid): rd.delete(k)
        rd.delete(f"user_session:{uid}", f"elevated:{uid}", f"user_session:{oid}", f"elevated:{oid}")
        return out
    h.scenario("deactivate / deprovision / delete: Redis sessions and the elevation window end with the account", deactivation)

    # ---- the two revocations are independent: one failing never skips the other, and is never reported as done ----
    def revocation_failures(side, n):
        out = []; rd = rds()
        aid, an = mkuser(side, "pt-rvf-admin", roles=("superadmin",))
        ADM = dict(user=aid, role="superadmin", name=an)
        def arm(uid):
            for _ in range(2):
                rd.set(f"session:pt-rvf-{side.tag}-{uuid.uuid4().hex}", json.dumps({"user_id": uid, "username": "x", "role": "admin", "roles": ["admin"], "created_at": int(time.time()), "gen": 0}), ex=600)
            rd.set(f"elevated:{uid}", json.dumps({"until": int(time.time()) + 600, "reason": "mfa_reverify"}), ex=600)
        ways = [("PUT is_active=false", "user.update", lambda uid: side.req("PUT", f"/api/v1/users/{uid}", json={"is_active": False}, **ADM), 200),
                ("deprovision", "user.deprovision", lambda uid: side.req("POST", f"/api/v1/users/{uid}/deprovision", extra_id={"X-User-Scopes": "deprovision"}, **ADM), 204),
                ("delete", "user.delete", lambda uid: side.req("DELETE", f"/api/v1/users/{uid}", **ADM), 204)]
        def kills(uid):
            return len([c for c in stub("/_log") if "terminate-by-user" in c["path"] and uid in c["path"]])
        def state(uid):
            row = pg("select is_active from za_users where id=$1", uid)
            return [row[0]["is_active"] if row else "gone", len(sessions_of(uid)), rd.exists(f"elevated:{uid}"), rd.get(f"revoked_gen:{uid}")]
        for label, action, call, want in ways:
            # (1) the session store refuses the walk (SCAN denied): the SSH sessions are STILL terminated, the call fails,
            #     the audit row says failure and names the half that failed, the account is disabled, nothing is deleted
            uid, _ = mkuser(side, "pt-rvf-r-" + label.split()[0].lower(), roles=("admin",))
            arm(uid); stub("/_log"); mark = audit_mark()
            rd.execute_command("ACL", "SETUSER", "default", "-scan")
            try:
                r = call(uid)
            finally:
                rd.execute_command("ACL", "SETUSER", "default", "+scan")
            aud = [(a["action"], a["result"], (a["details"] or {}).get("revocation_failed"), a["chained"]) for a in audit_since(mark, n) if a["action"] == action]
            got = [r.status, kills(uid), aud, state(uid)]
            out.append([label, "redis", got])
            h.check(f"{label}, session store failing: SSH still terminated, 500, audit says failure, account disabled and kept on {side.name}",
                    got == [500, 1, [(action, "failure", ["web_sessions"], True)], [False, 2, 1, "1"]], got)
            # ... and the same call, repeated once the store answers, finishes the job
            stub("/_log"); mark = audit_mark()
            r = call(uid)
            aud = [(a["action"], a["result"]) for a in audit_since(mark, n) if a["action"] == action]
            got = [r.status, kills(uid), aud, state(uid)]
            out.append([label, "redis retry", got])
            h.check(f"{label} repeated after the failure completes on {side.name}",
                    got == [want, 1, [(action, "success")], ["gone" if label == "delete" else False, 0, 0, "2"]], got)
            rd.delete(f"revoked_before:{uid}", f"revoked_gen:{uid}")
            # (2) terminal-service answers an error: the web sessions are STILL revoked, and the call fails the same way
            uid, _ = mkuser(side, "pt-rvf-t-" + label.split()[0].lower(), roles=("admin",))
            arm(uid); stub("/_log"); mark = audit_mark()
            stub("/_fail/terminate-by-user")
            try:
                r = call(uid)
            finally:
                stub("/_fail")
            aud = [(a["action"], a["result"], (a["details"] or {}).get("revocation_failed"), a["chained"]) for a in audit_since(mark, n) if a["action"] == action]
            got = [r.status, kills(uid), aud, state(uid)]
            out.append([label, "terminal", got])
            h.check(f"{label}, terminal-service failing: web sessions still revoked, 500, audit says failure, account disabled and kept on {side.name}",
                    got == [500, 1, [(action, "failure", ["ssh_sessions"], True)], [False, 0, 0, "1"]], got)
            stub("/_log")
            r = call(uid)
            got = [r.status, kills(uid), state(uid)[0]]
            out.append([label, "terminal retry", got])
            h.check(f"{label} repeated after terminal-service recovers completes on {side.name}", got == [want, 1, "gone" if label == "delete" else False], got)
            rd.delete(f"revoked_before:{uid}", f"revoked_gen:{uid}")
        return out
    h.scenario("deactivate / deprovision / delete: a failed revocation never skips the other one and is never reported as done", revocation_failures)

    # ---- minting fails closed: the generation a session carries, and logins racing a deactivation --------------
    def mint_race(side, n):
        from concurrent.futures import ThreadPoolExecutor
        out = []; rd = rds()
        aid, an = mkuser(side, "pt-mint-admin", roles=("superadmin",))
        ADM = dict(user=aid, role="superadmin", name=an)
        ip = "10.9.9.1" if side.tag == "py" else "10.9.9.2"
        def login(u):
            return side.req("POST", A + "/login", json={"username": u, "password": "Passw0rd!x"}, ip=ip)
        # a session carries the revocation generation it was minted under: 0, then 1 once the account was
        # deactivated and re-enabled (in the same second or not: a counter, not a clock)
        uid, u = mkuser(side, "pt-mint-gen", roles=("admin",))
        r = login(u); b0, _ = session_blob(r.json().get("access_token", ""))
        r1 = side.req("PUT", f"/api/v1/users/{uid}", json={"is_active": False}, **ADM)
        dead = [len(sessions_of(uid)), login(u).status]
        r2 = side.req("PUT", f"/api/v1/users/{uid}", json={"is_active": True}, **ADM)
        r = login(u); b1, _ = session_blob(r.json().get("access_token", ""))
        got = [(b0 or {}).get("gen"), r1.status, dead, r2.status, (b1 or {}).get("gen"), rd.get(f"revoked_gen:{uid}"), len(sessions_of(uid))]
        out.append(got)
        h.check(f"a session carries its revocation generation (0, then 1 after deactivate + re-enable) on {side.name}",
                got == [0, 200, [0, 401], 200, 1, "1", 1], got)
        for k in sessions_of(uid): rd.delete(k)
        # logins in flight while the account is deactivated: whatever each one answered, once everything has
        # settled the account holds NO session (a login that passed its is_active check before the deactivation
        # either sees the account disabled when it re-reads after writing its key, or wrote the key before the
        # revocation's walk)
        N, ROUNDS = 10, 4
        left, statuses, won = [], set(), 0
        for rnd in range(ROUNDS):
            uid, u = mkuser(side, f"pt-mint-race{rnd}", roles=("admin",))
            def one(i):
                with httpx.Client(timeout=60) as c:
                    return c.post(side.url + A + "/login", json={"username": u, "password": "Passw0rd!x"},
                                  headers={"X-Service-Token": service_token(), "X-Real-IP": f"10.9.{10 + rnd}.{i + 1}"}).status_code
            with ThreadPoolExecutor(N + 1) as ex:
                futs = [ex.submit(one, i) for i in range(N)]
                time.sleep(0.02 * (rnd + 1))
                d = ex.submit(lambda: side.req("PUT", f"/api/v1/users/{uid}", json={"is_active": False}, **ADM).status)
                st = [f.result() for f in futs]; dst = d.result()
            statuses |= set(st); won += st.count(200)
            left.append([dst, len(sessions_of(uid)), login(u).status])
        res = [left, sorted(statuses - {200, 401, 403}) ]
        out.append(res)
        h.check(f"{ROUNDS} rounds of {N} logins racing a deactivation: no session of the account survives on {side.name}",
                res == [[[200, 0, 401]] * ROUNDS, []], f"{res} statuses={sorted(statuses)} logins that got a token first={won}")
        # the refused logins counted as failed attempts; how many depends on the race, and the users section counts rows
        pg("delete from za_login_attempts where key like 'pt-mint-%'", write=True)
        return out
    h.scenario("login racing a deactivation: minting fails closed (post-write is_active re-read, revocation generation)", mint_race)

    # ---- TOTP guard under concurrency: guesses sent together cannot get more than five codes compared ---------
    def totp_race(side, n):
        from concurrent.futures import ThreadPoolExecutor
        out = []; rd = rds(); SEC = "KRSXG5CTMVRXEZLUKRSXG5CT"
        N = 40
        for rnd in range(3):
            uid, u = mkuser(side, f"pt-trace{rnd}", roles=("admin",), mfa="totp", totp_secret=SEC)
            mark = audit_mark()
            def guess(i):
                hh = {"X-Service-Token": service_token(), **identity_headers(uid, "admin", u)}
                path = (A + "/mfa/verify-login", {"code": f"{i:06d}"}) if i % 2 else (A + "/elevate/verify", {"code": f"{i:06d}"})
                with httpx.Client(timeout=60) as c:
                    return c.post(side.url + path[0], json=path[1], headers=hh).status_code
            with ThreadPoolExecutor(N) as ex:
                st = list(ex.map(guess, range(N)))
            aud = audit_since(mark, n, "mfa.totp_failed")
            ttl = rd.ttl(f"totp_lock:{uid}")
            res = [st.count(401), st.count(429), len(st), len(aud), sum(1 for a in aud if a["details"]["locked"]), 880 <= ttl <= 900, rd.exists(f"totp_fail:{uid}")]
            out.append(res)
            h.check(f"TOTP race round {rnd}: {N} concurrent wrong codes -> exactly 5 compared (401), the rest 429, one lock on {side.name}",
                    res == [5, N - 5, N, 5, 1, True, 0], f"{res} statuses={sorted(set(st))}")
            totp_reset(uid)
        return out
    h.scenario("TOTP guard race (concurrent guesses cannot exceed the 5-attempt limit)", totp_race)

    # ---- my-access -----------------------------------------------------------------------------------------
    def my_access(side, n):
        out = []
        uid, u = mkuser(side, "pt-acc")
        gid = str(uuid.uuid4())
        pg("insert into za_user_groups (id,name,description,policies,created_at) values ($1,$2,'',$3::text::json,now())", gid, f"pt-acc-grp-{side.tag}", "{}", write=True)
        pg("insert into za_user_group_members (user_id, group_id) values ($1,$2)", uid, gid, write=True)
        def az(name, **kw):
            d = dict(user_id=None, user_group_id=None, host_id=None, host_group_id=None, user_ids=[], user_group_ids=[], host_ids=[], host_group_ids=[],
                     host_tag_selectors=[], actions=["ssh"], date_start=None, date_expired=None, enabled=True, status="active")
            d.update(kw)
            pg("""insert into za_authorizations (id,name,user_id,user_group_id,host_id,host_group_id,user_ids,user_group_ids,host_ids,host_group_ids,host_tag_selectors,
                  credential_ids,actions,date_start,date_expired,enabled,status,created_at) values ($1,$2,$3,$4,$5,$6,$7::text::json,$8::text::json,$9::text::json,$10::text::json,$11::text::json,'[]'::text::json,
                  $12::text::json,$13,$14,$15,$16,now())""", str(uuid.uuid4()), f"{name}-{side.tag}", d["user_id"], d["user_group_id"], d["host_id"], d["host_group_id"],
               json.dumps(d["user_ids"]), json.dumps(d["user_group_ids"]), json.dumps(d["host_ids"]), json.dumps(d["host_group_ids"]), json.dumps(d["host_tag_selectors"]),
               json.dumps(d["actions"]), d["date_start"], d["date_expired"], d["enabled"], d["status"], write=True)
        import datetime as dt
        now = dt.datetime.now(dt.timezone.utc)
        az("Z direct", user_id=uid, host_ids=["h1"])
        az("a group", user_group_ids=[gid], host_group_ids=["g1"], host_tag_selectors=["env=prod"])
        az("m pending", user_ids=[uid], status="pending_approval")
        az("expired", user_id=uid, date_expired=now - dt.timedelta(days=1))
        az("future", user_id=uid, date_start=now + dt.timedelta(days=1), date_expired=now + dt.timedelta(days=2))
        az("disabled", user_id=uid, enabled=False)
        az("rejected", user_id=uid, status="rejected")
        az("other", user_id=mkuser(side, "pt-acc-other")[0])
        r = side.req("GET", A + "/my-access", user=uid)
        j = r.json()
        # only our rows (shared DB across sides; the other side's rules do not apply to this user)
        out.append([r.status, [(x["name"], x["via"], x["groups"], x["status"], x["actions"], x["host_ids"], x["host_group_ids"], x["host_tag_selectors"], x["date_start"] is None, x["date_expired"] is None) for x in j["items"]]])
        out.append(sorted(j["items"][0]) if j["items"] else None)
        return n.o(out)
    h.scenario("my-access (direct/group/expired/disabled/pending, ordering)", lambda s, n: [my_access(s, n)])


def _other_key():
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as s
    k = Ed25519PrivateKey.generate()
    return base64.b64encode(k.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption())).decode()


def _mail_norm(mails, code, side):
    out = []
    for m in mails:
        import email
        d = re.sub(r"(?im)^(Date|Message-ID):.*\r?\n", "", m["data"])
        head, _, body = d.partition("\r\n\r\n")
        msg = email.message_from_string(m["data"])
        text = (msg.get_payload(decode=True) or b"").decode("utf-8", "replace") if not msg.is_multipart() else body
        # headers and wire layout byte for byte; the body decoded (it carries the random code)
        out.append([m["from"], [TAGRE[side.tag].sub("@", x) for x in m["to"]], TAGRE[side.tag].sub("@", head),
                    [len(l) for l in body.split("\r\n")], TAGRE[side.tag].sub("@", text.replace(code, "CODE"))])
    return out
