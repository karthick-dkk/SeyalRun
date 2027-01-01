"""identity-service parity: settings.py, mail_settings.py, modules.py, integrations.py + mailer.
Run inside the Python service container by identity_diff.py (section `settings`)."""
import base64, json, os, re, socket, ssl, tempfile, threading, time, uuid
from urllib.parse import urlparse

from identity_lib import identity_headers, pg, service_token, stub, rds

BOUNDARY = re.compile(r"=+\d{10,}==")
ROLES = ("user", "admin", "superadmin")


# ----------------------------------------------------------------------- local SMTP sink (own, so AUTH is visible)
class Sink:
    """Behaviour per port: ok (EHLO advertises STARTTLS+AUTH PLAIN LOGIN), badauth, badrcpt, badfrom, greet554, drop."""
    CAPTURE = []
    BUSY = set()  # connections whose record is not stored yet
    CERTS = {}   # mode -> (cert, key); every other mode serves CERTS["ok"]

    def __init__(self, port, mode, host):
        self.port, self.mode = port, mode
        self.cert = Sink.CERTS.get(mode, Sink.CERTS["ok"])
        self.srv = socket.socket(); self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("0.0.0.0", port)); self.srv.listen(16)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            c, _ = self.srv.accept()
            Sink.BUSY.add(id(c))
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        conn = id(c)
        rec = {"port": self.port, "cmds": [], "data": ""}
        f = c.makefile("rwb", buffering=0)
        def w(s):
            f.write((s + "\r\n").encode());
        try:
            if self.mode == "drop":
                c.close(); return
            if self.mode == "greet554":
                w("554 no service"); c.close(); return
            w("220 sink ESMTP")
            tls = False
            while True:
                line = f.readline().decode("utf-8", "replace").rstrip("\r\n")
                if not line:
                    break
                u = line.upper()
                if u.startswith("EHLO") or u.startswith("HELO"):
                    rec["cmds"].append("EHLO")
                    ext = ["250-sink"]
                    if not tls and self.mode != "nostarttls":
                        ext.append("250-STARTTLS")
                    ext.append("250 AUTH PLAIN LOGIN")
                    for e in ext: w(e)
                elif u == "STARTTLS":
                    rec["cmds"].append("STARTTLS"); w("220 go")
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(*self.cert)
                    try:
                        c = ctx.wrap_socket(c, server_side=True)
                    except Exception:   # the client refused the certificate (how it says so differs by TLS library)
                        rec["cmds"].append("TLS-HANDSHAKE-REFUSED"); break
                    f = c.makefile("rwb", buffering=0); tls = True
                elif u.startswith("AUTH PLAIN"):
                    tok = line.split(" ", 2)[2]
                    rec["cmds"].append("AUTH PLAIN " + base64.b64decode(tok).decode().replace("\0", "|"))
                    w("535 5.7.8 bad credentials" if self.mode == "badauth" else "235 ok")
                elif u.startswith("AUTH LOGIN"):
                    rec["cmds"].append("AUTH LOGIN"); w("334 UGFzc3dvcmQ6"); f.readline(); w("235 ok")
                elif u.startswith("MAIL FROM"):
                    rec["cmds"].append(line)
                    w("550 sender refused" if self.mode == "badfrom" else "250 ok")
                elif u.startswith("RCPT TO"):
                    rec["cmds"].append(line)
                    w("550 no such user" if self.mode == "badrcpt" else "250 ok")
                elif u == "DATA":
                    w("354 go"); buf = []
                    while True:
                        l = f.readline().decode("utf-8", "replace")
                        if l.rstrip("\r\n") == "." or not l:
                            break
                        buf.append(l)
                    rec["data"] = "".join(buf); w("250 queued")
                elif u == "QUIT":
                    rec["cmds"].append("QUIT"); w("221 bye"); break
                else:
                    rec["cmds"].append(line); w("250 ok")
        except Exception as e:  # sink must never crash the harness
            rec["cmds"].append("EXC " + type(e).__name__)
        finally:
            Sink.CAPTURE.append(rec)
            Sink.BUSY.discard(conn)
            try: c.close()
            except Exception: pass


def start_sinks():
    """Certificates for the STARTTLS cases. The harness CA (PARITY_CA_PEM_B64 / PARITY_CA_KEY_B64, made by
    run_identity_parity.sh) is in both services' trust store through SSL_CERT_FILE. Each bad certificate breaks
    exactly ONE property, because OpenSSL and rustls check them in different orders:
      ok          issued by the CA for the sink's host name
      untrusted   self-signed, right name
      wrongname   issued by the CA for another name
      expired     issued by the CA for the right name, expired an hour ago"""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import datetime
    ca = x509.load_pem_x509_certificate(base64.b64decode(os.environ["PARITY_CA_PEM_B64"]))
    ca_key = serialization.load_pem_private_key(base64.b64decode(os.environ["PARITY_CA_KEY_B64"]), None)
    now = datetime.datetime.now(datetime.timezone.utc)
    d = tempfile.mkdtemp()

    def leaf(tag, san, signer=None, expired=False):
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "sink-" + tag)])
        b = (x509.CertificateBuilder().subject_name(name).issuer_name(ca.subject if signer else name).public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=2))
             .not_valid_after(now - datetime.timedelta(hours=1) if expired else now + datetime.timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False))
        if signer:
            b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
        cert = b.sign(signer or k, hashes.SHA256())
        cp, kp = f"{d}/{tag}.pem", f"{d}/{tag}.key"
        open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
        open(kp, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return cp, kp
    host = sink_host()
    Sink.CERTS = {"ok": leaf("ok", host, ca_key), "untrusted": leaf("untrusted", host),
                  "wrongname": leaf("wrongname", "another-host.parity.example", ca_key), "expired": leaf("expired", host, ca_key, expired=True)}
    ports = {2601: "ok", 2602: "badauth", 2603: "badrcpt", 2604: "badfrom", 2605: "greet554", 2606: "drop", 2607: "nostarttls",
             2608: "untrusted", 2609: "wrongname", 2610: "expired"}
    for p, m in ports.items():
        Sink(p, m, "")
    return ports


def sink_host():
    return urlparse(os.environ["PY_URL"]).hostname


def drain():
    """What the sink saw. The service may answer before the sink thread has stored its record: wait for it."""
    end = time.monotonic() + 3
    while Sink.BUSY and time.monotonic() < end:
        time.sleep(0.01)
    out = list(Sink.CAPTURE); Sink.CAPTURE.clear(); return out


def norm_rec(recs, n):
    out = []
    for r in recs:
        out.append({"cmds": [n.s(c) for c in r["cmds"]], "data": BOUNDARY.sub("=B=", n.s(r["data"])).replace("\r\n", "\n")})
    return sorted(out, key=lambda x: json.dumps(x))


# ----------------------------------------------------------------------- helpers
def set_settings_row(key, value):
    pg("insert into za_settings(key,value) values($1,$2::json) on conflict (key) do update set value=excluded.value",
       key, json.dumps(value), write=True)


def get_row(key):
    r = pg("select value::text as v from za_settings where key=$1", key)
    return json.loads(r[0]["v"]) if r else None


def last_audit(n, action_prefix=None):
    rows = pg("select username, action, resource_type, resource_id, details::text as d, ip_address, result, user_id is null as nouser "
              "from za_audit_logs where seq is not null order by seq desc limit 1")
    if not rows:
        return None
    r = rows[0]
    r["d"] = json.loads(r["d"]) if r["d"] else None
    return n.o({k: v for k, v in r.items()})


def mkuser(side, role="superadmin", pw="pt-Passw0rd!"):
    from app.security import hash_password
    uid = str(uuid.uuid4())
    name = f"pt-set-{role}-{side.tag}"
    pg("delete from za_users where username=$1", name, write=True)
    pg("insert into za_users(id,username,password_hash) values($1,$2,$3)", uid, name, hash_password(pw), write=True)
    return uid, name


def reset_mail():
    pg("update za_mail_settings set provider='',enabled=false,from_address='',from_name='',smtp_host='',smtp_port=587,"
       "smtp_username='',smtp_password='',smtp_password_dek=null,smtp_use_tls=true,smtp_tls_verify=true,graph_tenant_id='',graph_client_id='',"
       "graph_client_secret='',graph_client_secret_dek=null,graph_sender_upn=''", write=True)


def mail_row(n):
    r = pg("select provider,enabled,from_address,from_name,smtp_host,smtp_port,smtp_username,smtp_password='' as nopw,"
           "smtp_password_dek is null as nodek,smtp_use_tls,smtp_tls_verify,graph_tenant_id,graph_client_id,graph_client_secret='' as nosecret,"
           "graph_sender_upn from za_mail_settings limit 1")
    return n.o(r[0]) if r else None


def run(h):
    ports = start_sinks()
    shost = sink_host()
    users = {s.tag: {} for s in (h.py, h.rs)}
    for s in (h.py, h.rs):
        for role in ("superadmin", "admin"):
            users[s.tag][role] = mkuser(s, role)

    def U(side, role="superadmin"):
        return users[side.tag][role][0]

    # ---------------------------------------------------------------- auth matrix over every route
    routes = [
        ("GET", "/api/v1/settings/integration", None), ("PUT", "/api/v1/settings/integration", {}),
        ("GET", "/api/v1/settings/platform", None), ("PUT", "/api/v1/settings/platform", {}),
        ("GET", "/api/v1/settings/zabbix-module", None), ("PUT", "/api/v1/settings/zabbix-module", {}),
        ("GET", "/api/v1/settings/mcp", None), ("PUT", "/api/v1/settings/mcp", {}),
        ("GET", "/api/v1/settings/mail", None), ("PUT", "/api/v1/settings/mail", {}),
        ("POST", "/api/v1/settings/mail/test", {"to": "a@b.c"}),
        ("GET", "/api/v1/integrations/modules", None), ("PUT", "/api/v1/integrations/modules/nope", {"enabled": True}),
        ("GET", "/api/v1/internal/modules", None),
        ("GET", "/api/v1/integrations/state", None), ("PUT", "/api/v1/integrations/plugins/kms/x", {"enabled": True}),
        ("PUT", "/api/v1/integrations/config/nope", {"values": {}}), ("GET", "/api/v1/internal/integration-state", None),
    ]
    reset_mail()
    for m, p, body in routes:
        for who in ("notoken", "badtoken", "wrongaud", "anon", "user", "admin", "superadmin"):
            def fn(side, n, m=m, p=p, body=body, who=who):
                kw = {}
                if who == "notoken": kw = dict(token=False, user="x", role="superadmin")
                elif who == "badtoken": kw = dict(token="garbage", user="x", role="superadmin")
                elif who == "wrongaud": kw = dict(token=service_token(aud="other-service"), user="x", role="superadmin")
                elif who == "anon": kw = dict(user=None)
                else: kw = dict(user=U(side, "superadmin") if who == "superadmin" else "x", role=who)
                r = side.req(m, p, json=body, **kw)
                return [h.obs(side, r, n)]
            if m == "POST" or (m == "PUT" and p.endswith(("integration", "platform", "zabbix-module", "mcp", "mail"))):
                # state-changing with an empty body: only the denial paths are compared here
                if who in ("admin", "superadmin") and p.endswith(("integration", "platform", "zabbix-module", "mcp", "mail", "test")):
                    continue
            if p.endswith("/test") and who in ("admin", "superadmin"):
                continue
            h.scenario(f"auth {m} {p} {who}", fn)

    # ---------------------------------------------------------------- body-shape errors (PUT, superadmin)
    bad_bodies = {
        "nobody": None, "notjson": b"{oops", "list": [1], "null": b"null", "str": '"x"', "nested": {"a": {"b": [1] * 3}},
    }
    for p in ("integration", "platform", "zabbix-module", "mcp", "mail"):
        for lbl, b in bad_bodies.items():
            def fn(side, n, p=p, b=b):
                kw = {}
                if isinstance(b, bytes): kw = dict(content=b, headers={"content-type": "application/json"})
                elif isinstance(b, str): kw = dict(content=b, headers={"content-type": "application/json"})
                elif b is not None: kw = dict(json=b)
                r = side.req("PUT", f"/api/v1/settings/{p}", user=U(side), role="superadmin", **kw)
                return [h.obs(side, r, n)]
            h.scenario(f"badbody PUT {p} {lbl}", fn)
        for lbl, b in {"text": b"a=b"}.items():
            def fn(side, n, p=p, b=b):
                r = side.req("PUT", f"/api/v1/settings/{p}", user=U(side), role="superadmin", content=b,
                             headers={"content-type": "text/plain"})
                return [h.obs(side, r, n)]
            h.scenario(f"badbody PUT {p} text/plain", fn)

    # ---------------------------------------------------------------- settings: integration
    def integ(side, n):
        out = []
        P = lambda b: h.obs(side, side.req("PUT", "/api/v1/settings/integration", json=b, user=U(side), role="superadmin", name="Root-" + side.tag), n)
        G = lambda role: h.obs(side, side.req("GET", "/api/v1/settings/integration", user=U(side) if role == "superadmin" else "x", role=role), n)
        out += [P({"zabbix_console_url": "  https://z.example  ", "zabbix_api_url": " http://z/api ", "zabbix_api_token": " tok-1 "}),
                last_audit(n), get_row("integration"), G("admin"), G("superadmin")]
        out += [P({"zabbix_console_url": "https://z2", "zabbix_api_url": "http://z/api"}), last_audit(n), get_row("integration")]  # blank token keeps
        out += [P({"zabbix_api_url": " http://z/api ", "zabbix_api_token": "   "}), get_row("integration")]                        # same URL: kept
        # L-5: a new API URL drops the stored token unless one comes with it
        out += [P({"zabbix_console_url": "https://z2", "zabbix_api_url": "http://evil/api"}), last_audit(n), get_row("integration"), G("superadmin")]
        out += [P({"zabbix_api_url": "http://z3/api", "zabbix_api_token": "tok-3"}), get_row("integration")]
        out += [P({"zabbix_api_token": "   "}), last_audit(n), get_row("integration")]                                              # URL left out = URL cleared: token goes too
        out += [P({"zabbix_api_url": "http://z4/api", "zabbix_api_token": "tok-4"}), P({"zabbix_api_url": "http://z4/api/"}), get_row("integration")]
        out += [P({"zabbix_api_token": 5}), P({"zabbix_console_url": None}), P({"zabbix_console_url": ["x"]}), P({"extra": 1})]
        out += [P({"zabbix_console_url": "ünï", "zabbix_api_token": "t"}), get_row("integration")]
        return out
    h.scenario("settings integration flow", integ)

    # ---------------------------------------------------------------- platform
    def plat(side, n):
        out = []
        P = lambda b, **kw: h.obs(side, side.req("PUT", "/api/v1/settings/platform", json=b, user=U(side), role="superadmin", name="Root-" + side.tag), n)
        G = lambda: h.obs(side, side.req("GET", "/api/v1/settings/platform", user=U(side), role="superadmin"), n)
        out += [G()]
        out += [P({}), get_row("platform"), last_audit(n), G()]
        out += [P({"rate_limit_requests": 1, "rate_limit_window_seconds": 99999, "session_idle_minutes": 0,
                   "session_absolute_hours": 10**6, "elevated_session_minutes": 1, "authorization_default_ttl_days": -5,
                   "log_level": "warning", "app_public_url": "  https://x  "}), get_row("platform")]
        out += [P({"log_level": "chatty"}), P({"log_level": 5}), P({"rate_limit_requests": "77"}), P({"rate_limit_requests": 77.0}),
                P({"rate_limit_requests": 7.5}), P({"rate_limit_requests": "x"}), P({"rate_limit_requests": True}), P({"rate_limit_requests": None}),
                P({"rate_limit_requests": 10**30}), P({"session_idle_minutes": [1]})]
        for tz in ("Asia/Kolkata", "UTC", " Europe/Berlin ", "", "   ", "Mars/Base", "asia/kolkata", "../etc/passwd", "/etc/passwd", "localtime",
                   "posixrules", "Etc/GMT+5", "US/Pacific", "tzdata.zi", 7, None):
            out.append([repr(tz), P({"default_timezone": tz})])
        out += [P({"rate_limit_requests": "x", "default_timezone": "bad", "log_level": 1})]
        return out
    h.scenario("settings platform flow", plat)

    # ---------------------------------------------------------------- zabbix-module
    def zm(side, n):
        P = lambda b: h.obs(side, side.req("PUT", "/api/v1/settings/zabbix-module", json=b, user=U(side), role="superadmin"), n)
        G = lambda: h.obs(side, side.req("GET", "/api/v1/settings/zabbix-module", user=U(side), role="superadmin"), n)
        pg("delete from za_settings where key='zabbix_module'", write=True)   # each side starts from the defaults
        return [G(), P({}), G(), get_row("zabbix_module"), P({"enabled": 1, "trusted_ips": [" 10.0.0.1 ", "", "  ", "::1"], "elevated_rate_limit": 5}),
                get_row("zabbix_module"), last_audit(n), P({"trusted_ips": "x"}), P({"trusted_ips": [1]}), P({"trusted_ips": None}),
                P({"enabled": "maybe"}), P({"enabled": "yes", "elevated_rate_limit": 10**9}), get_row("zabbix_module")]
    h.scenario("settings zabbix-module flow", zm)

    # ---------------------------------------------------------------- mcp
    def mcp(side, n):
        P = lambda b: h.obs(side, side.req("PUT", "/api/v1/settings/mcp", json=b, user=U(side), role="superadmin"), n)
        G = lambda: h.obs(side, side.req("GET", "/api/v1/settings/mcp", user=U(side), role="admin"), n)
        set_settings_row("mcp", {"calls_per_minute": 999, "junk": 1})
        out = [G(), P({}), get_row("mcp"), last_audit(n), G()]
        out += [P({"calls_per_minute": 61}), P({"calls_per_minute": 120, "agent_template_ids": [" a-1 ", "a-1", "bad id", "x" * 70, "ok_2"]}),
                get_row("mcp"), G(), P({"agent_template_ids": []}), P({"agent_template_ids": None}), P({"agent_template_ids": "x"}),
                P({"agent_template_ids": [1]}), P({"enabled": False, "allow_write_tools": "no", "calls_per_minute": "30"}), G()]
        set_settings_row("mcp", "notadict")
        out += [G()]
        return out
    h.scenario("settings mcp flow", mcp)

    # ---------------------------------------------------------------- mail settings
    def mail(side, n):
        reset_mail()
        P = lambda b: h.obs(side, side.req("PUT", "/api/v1/settings/mail", json=b, user=U(side), role="superadmin"), n)
        G = lambda: h.obs(side, side.req("GET", "/api/v1/settings/mail", user=U(side), role="admin"), n)
        out = [G(), P({}), mail_row(n)]
        out += [P({"provider": "smtp", "enabled": True, "from_address": "a@x", "from_name": "Ünï", "smtp_host": "h", "smtp_port": 25,
                   "smtp_username": "u", "smtp_password": "secret-" + side.tag, "smtp_use_tls": False, "graph_client_secret": "gs"}),
                mail_row(n)]
        out += [P({"provider": "smtp", "smtp_password": "••••••••", "graph_client_secret": "••••••••", "smtp_port": "587"}), mail_row(n), G()]
        out += [P({"smtp_password": None}), mail_row(n), P({"smtp_password": ""}), mail_row(n), G()]
        out += [P({"provider": "x" * 11}), P({"smtp_port": "abc"}), P({"smtp_port": 10**12}), P({"enabled": "perhaps"}), P({"smtp_password": 5}), G()]
        # smtp_tls_verify: on unless switched off explicitly; a PUT without it puts it back on (like every other field)
        reset_mail()
        d0 = side.req("GET", "/api/v1/settings/mail", user=U(side), role="admin").json()
        off = side.req("PUT", "/api/v1/settings/mail", json={"provider": "smtp", "smtp_tls_verify": False}, user=U(side), role="superadmin").json()
        row_off = mail_row(n)
        on = side.req("PUT", "/api/v1/settings/mail", json={"provider": "smtp"}, user=U(side), role="superadmin").json()
        out += [d0.get("smtp_tls_verify"), off.get("smtp_tls_verify"), row_off, on.get("smtp_tls_verify"), mail_row(n),
                list(d0).index("smtp_tls_verify") - list(d0).index("smtp_use_tls"),
                P({"smtp_tls_verify": "perhaps"}), P({"smtp_tls_verify": None}), P({"smtp_use_tls": "x", "smtp_tls_verify": "y", "graph_tenant_id": 5})]
        h.check(f"smtp_tls_verify defaults to true, can be switched off, and comes back on when left out ({side.name})",
                d0.get("smtp_tls_verify") is True and off.get("smtp_tls_verify") is False and row_off["smtp_tls_verify"] is False and on.get("smtp_tls_verify") is True,
                f"{d0.get('smtp_tls_verify')} {off.get('smtp_tls_verify')} {row_off} {on.get('smtp_tls_verify')}")
        reset_mail()
        return out
    h.scenario("settings mail flow", mail)

    # sealed secrets cross-open: sealed by one service, opened by the other (through an SMTP AUTH on the sink)
    def mail_test(side, n, to="rcpt@example.org", subject_from=("From Name", "from@example.org"), mode_port=2601, use_tls=False, user="smtpuser", extra=None):
        body = {"provider": "smtp", "enabled": True, "from_address": subject_from[1], "from_name": subject_from[0], "smtp_host": shost,
                "smtp_port": mode_port, "smtp_username": user, "smtp_use_tls": use_tls}
        body.update(extra or {})
        side.req("PUT", "/api/v1/settings/mail", json=body, user=U(side), role="superadmin")
        drain()
        r = side.req("POST", "/api/v1/settings/mail/test", json={"to": to}, user=U(side), role="superadmin")
        j = r.json() or {}
        if "latency_ms" in j: j["latency_ms"] = "<ms>"
        return [r.status, j, norm_rec(drain(), n)]
    for label, kw in {
        "plain": {}, "tls": dict(use_tls=True), "badauth": dict(mode_port=2602), "badrcpt": dict(mode_port=2603), "badfrom": dict(mode_port=2604),
        "greet554": dict(mode_port=2605), "dropped": dict(mode_port=2606), "nostarttls": dict(mode_port=2607, use_tls=True),
        "tls-untrusted": dict(mode_port=2608, use_tls=True), "tls-wrongname": dict(mode_port=2609, use_tls=True),
        "tls-expired": dict(mode_port=2610, use_tls=True),
        "tls-untrusted-verify-off": dict(mode_port=2608, use_tls=True, extra={"smtp_tls_verify": False}),
        "tls-wrongname-verify-off": dict(mode_port=2609, use_tls=True, extra={"smtp_tls_verify": False}),
        "refused": dict(mode_port=2699), "noauth": dict(user=""), "unicode-name": dict(subject_from=("Zoë Çelik", "z@example.org")),
        "long-unicode-name": dict(subject_from=("Zoë " + "very long display name " * 6, "z@example.org")),
        "unicode-to": dict(to="é@example.org"), "newline-to": dict(to="a@b.c\nBcc: x@y.z"), "dotline": dict(to="a@b.c"),
        "pw-unicode": dict(extra={"smtp_password": "pässwörd✓"}), "pw-plain": dict(extra={"smtp_password": "plainpw"}),
    }.items():
        o = h.scenario(f"mail test smtp {label}", lambda side, n, kw=kw: mail_test(side, n, **kw))
        # STARTTLS: absolute outcomes, not just "both sides alike"
        why = {"tls-untrusted": "the certificate is not issued by a trusted authority", "tls-wrongname": "the certificate does not match the server name",
               "tls-expired": "the certificate has expired"}.get(label)
        for name, (status, j, recs) in zip(("python", "rust"), o):
            cmds = [c for r in recs for c in r["cmds"]]
            after = cmds[cmds.index("STARTTLS") + 1:] if "STARTTLS" in cmds else None
            if why:
                h.check(f"STARTTLS {label}: {name} refuses the server and sends nothing after STARTTLS",
                        status == 200 and j.get("ok") is False and j.get("error") == f"SMTP send failed: server certificate verification failed: {why}"
                        and after == ["TLS-HANDSHAKE-REFUSED"] and not any(r["data"] for r in recs), f"{status} {j} {cmds}")
            elif label in ("tls", "tls-untrusted-verify-off", "tls-wrongname-verify-off"):
                h.check(f"STARTTLS {label}: {name} delivers over TLS",
                        status == 200 and j.get("ok") is True and after and any(c.startswith("AUTH PLAIN") for c in after) and any(r["data"] for r in recs), f"{status} {j} {cmds}")

    # cross-open: Python-sealed value opened by Rust and vice versa
    from app.vault import encrypt
    def cross(sealer):
        def fn(side, n):
            reset_mail()
            if sealer == "py":
                pg("update za_mail_settings set provider='smtp',enabled=true,from_address='f@x',smtp_host=$1,smtp_port=2601,smtp_username='u',"
                   "smtp_password=$2,smtp_password_dek=null,smtp_use_tls=false", shost, encrypt("py-sealed-pw"), write=True)
            else:  # sealed by the Rust service through its PUT
                h.rs.req("PUT", "/api/v1/settings/mail", user=U(h.rs), role="superadmin", json={
                    "provider": "smtp", "enabled": True, "from_address": "f@x", "smtp_host": shost, "smtp_port": 2601,
                    "smtp_username": "u", "smtp_password": "rs-sealed-pw", "smtp_use_tls": False})
            drain()
            r = side.req("POST", "/api/v1/settings/mail/test", json={"to": "c@x"}, user=U(side), role="superadmin")
            recs = drain()
            auth = [c for rec in recs for c in rec["cmds"] if c.startswith("AUTH PLAIN")]
            return [r.json()["ok"], auth]
        return fn
    o = h.scenario("mail cross-open: sealed by python", cross("py"))
    o = h.scenario("mail cross-open: sealed by rust", cross("rs"))
    h.check("cross-open python reads rust-sealed secret", any("rs-sealed-pw" in str(x) for x in o[0]), str(o))
    # also: python can decrypt what rust wrote
    pg("select 1")
    h.rs.req("PUT", "/api/v1/settings/mail", user=U(h.rs), role="superadmin", json={"provider": "smtp", "smtp_password": "rs-pw-2"})
    from app.vault import decrypt
    row = pg("select smtp_password from za_mail_settings limit 1")[0]["smtp_password"]
    h.check("python decrypts rust-sealed smtp_password", decrypt(row) == "rs-pw-2", row[:20])
    reset_mail()

    # unknown provider / not configured
    def unconf(side, n):
        reset_mail(); out = []
        T = lambda: (lambda r: [r.status, {**(r.json() or {}), "latency_ms": "<ms>"}])(side.req("POST", "/api/v1/settings/mail/test", json={"to": "a@b"}, user=U(side), role="superadmin"))
        out.append(T())
        pg("update za_mail_settings set enabled=true, provider=$1", "weird'x", write=True); out.append(T())
        pg("update za_mail_settings set provider='graph', graph_tenant_id='t', graph_client_id='c', graph_client_secret='junk-not-ciphertext'", write=True)
        out.append("graph-with-bad-secret")  # network call to microsoft: not exercised
        reset_mail()
        return out
    h.scenario("mail test: not configured / unknown provider", unconf)
    h.known_diff("mail Graph provider", "login.microsoftonline.com / graph.microsoft.com are fixed in Python: only the SMTP path is exercised end to end; Graph covered by code review")
    h.known_diff("SMTP AUTH CRAM-MD5", "Rust client uses AUTH PLAIN/LOGIN only (smtplib prefers CRAM-MD5 when the server offers it)")

    # ---------------------------------------------------------------- modules
    keys = [m["key"] for m in (h.py.req("GET", "/api/v1/integrations/modules", user=U(h.py), role="superadmin").json() or {}).get("modules", [])]
    h.check("modules list non-empty", bool(keys), str(keys))
    PW = "pt-Passw0rd!"
    def modflow(side, n):
        def mrow(n):   # stored state: who/when normalised
            return json.loads(re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[0-9.+:Z-]*", "<ts>", json.dumps(n.o(get_row("modules")))))
        K = lambda key, b, **kw: h.obs(side, side.req("PUT", f"/api/v1/integrations/modules/{key}", json=b, user=kw.get("user", U(side)), role="superadmin", name="Root-" + side.tag, ip=kw.get("ip")), n)
        set_settings_row("modules", {})   # each side starts from the same state
        out = [h.obs(side, side.req("GET", "/api/v1/integrations/modules", user=U(side), role="superadmin"), n)]
        k0 = keys[-1]
        out += [K("nope", {"enabled": True}), K(k0, {"enabled": False, "reason": "x"}), K(k0, {"enabled": False, "reason": "   ab  "}),
                K(k0, {}), K(k0, {"enabled": False, "reason": "r" * 501}), K(k0, {"enabled": False, "reason": "valid reason", "password": "p" * 1025}),
                K(k0, {"enabled": "maybe"}), K(k0, {"enabled": False, "reason": "valid reason"}, user="no-such-user"),
                K(k0, {"enabled": False, "reason": "valid reason", "password": "wrong"}, ip="9.9.9.9"), last_audit(n), mrow(n)]
        out += [K(k0, {"enabled": False, "reason": " switch off now ", "password": PW}, ip="1.2.3.4"), last_audit(n), mrow(n),
                h.obs(side, side.req("GET", "/api/v1/internal/modules"), n),
                h.obs(side, side.req("GET", "/api/v1/internal/integration-state"), n),
                K(k0, {"enabled": False, "reason": "again again", "password": PW}), last_audit(n),
                K(k0, {"enabled": True, "reason": "back on", "password": PW}), last_audit(n), mrow(n),
                h.obs(side, side.req("GET", "/api/v1/internal/modules"), n)]
        # an SSO-style account (no password) needs none
        pg("update za_users set password_hash='' where id=$1", U(side), write=True)
        out += [K(k0, {"enabled": True, "reason": "no password account"}), last_audit(n)]
        # corrupted state
        set_settings_row("modules", {"disabled": "oops", "last_change": []})
        out += [h.obs(side, side.req("GET", "/api/v1/integrations/modules", user=U(side), role="superadmin"), n),
                h.obs(side, side.req("GET", "/api/v1/internal/modules"), n)]
        set_settings_row("modules", {})
        return out
    h.scenario("modules flow", modflow)

    # ---------------------------------------------------------------- integrations
    def integ_flow(side, n):
        T = lambda axis, name, b: h.obs(side, side.req("PUT", f"/api/v1/integrations/plugins/{axis}/{name}", json=b, user=U(side), role="superadmin", name="Root-" + side.tag), n)
        C = lambda kind, b: h.obs(side, side.req("PUT", f"/api/v1/integrations/config/{kind}", json=b, user=U(side), role="superadmin", name="Root-" + side.tag), n)
        S_ = lambda: h.obs(side, side.req("GET", "/api/v1/integrations/state", user=U(side), role="admin"), n)
        set_settings_row("integrations", {})
        out = [S_(), h.obs(side, side.req("GET", "/api/v1/internal/integration-state"), n)]
        out += [T("idp", "zabbix_sso", {"enabled": False}), last_audit(n), get_row("integrations"), T("idp", "zabbix_sso", {"enabled": False}),
                T("idp", "alpha", {"enabled": False}), T("executors", "zz", {"enabled": False}), T("idp", "alpha", {"enabled": True}),
                T("kms", "x", {"enabled": False}), T("credentials", "x", {"enabled": True}), T("nope", "x", {"enabled": True}),
                T("idp", "x", {}), T("idp", "x", {"enabled": "maybe"}), T("idp", "ünï", {"enabled": False}), S_(), get_row("integrations")]
        out += [C("galaxy", {"values": {"api_key": " sekret ", "url": " http://g ", "n": 5}}), last_audit(n), get_row("integrations"), S_(),
                C("galaxy", {"values": {"url": "http://g2"}}), get_row("integrations"), C("galaxy", {"values": {"api_key": "", "x": [1]}}), get_row("integrations"),
                C("galaxy", {}), C("galaxy", {"values": None}), C("galaxy", {"values": [1]}), C("nope", {"values": {}}), C("nope", {"values": 1}),
                h.obs(side, side.req("GET", "/api/v1/internal/integration-state"), n), S_()]
        # equal answers are not enough: both sides used to hand the key to every service
        C("galaxy", {"values": {"api_key": "sekret", "url": "http://g"}})
        r = side.req("GET", "/api/v1/internal/integration-state")
        h.check(f"integration-state carries no secret ({side.tag})",
                r.status == 200 and "sekret" not in r.text and r.json()["config"]["galaxy"] == {"url": "http://g"} and "sekret" not in json.dumps(get_row("integrations")), r.text[:200])
        # stored extras survive a toggle
        set_settings_row("integrations", {"other": 1, "disabled": {"idp": ["b", "a"], "kms": ["z"]}})
        out += [T("idp", "c", {"enabled": False}), get_row("integrations")]
        set_settings_row("integrations", {})
        return out
    h.scenario("integrations flow", integ_flow)

    # ---------------------------------------------------------------- the live Zabbix token: named, signed callers only
    from libs.servicetoken.signed import mint_signed
    gw, zbx, rd = os.environ["GATEWAY_TEST_PRIV"], os.environ["PARITY_ZABBIX_PRIV"], "identity-service/read"
    callers = [("gateway", ("api-gateway", rd, gw), 200), ("zabbix", ("zabbix-integration-service", rd, zbx), 200),
               ("none", None, 403), ("garbage", "garbage", 403), ("unlisted", ("metrics-service", rd, gw), 403),
               ("unlisted, odd name", ("it's \"x\"", rd, gw), 403), ("other service's key", ("zabbix-integration-service", rd, gw), 403),
               ("other audience", ("api-gateway", "inventory-service/read", gw), 403)]
    for label, c, want in callers:
        def zbx_settings(side, n, c=c, want=want, label=label):
            set_settings_row("integration", {"zabbix_api_url": "http://z", "zabbix_api_token": "zbx-sekret"})
            hh = {} if c is None else {"X-Caller-Token": c if isinstance(c, str) else mint_signed(*c)}
            r = side.req("GET", "/api/v1/internal/settings/integration", headers=hh, user=U(side), role="superadmin")
            h.check(f"zabbix token, caller {label} ({side.tag})", r.status == want and ("zbx-sekret" in r.text) == (want == 200), f"{r.status} {r.text[:200]}")
            return [h.obs(side, r, n)]
        h.scenario(f"zabbix token, caller {label}", zbx_settings)

    # tolerance: redirect / method handling on these paths
    for m, p in (("DELETE", "/api/v1/settings/platform"), ("POST", "/api/v1/settings/mcp"), ("GET", "/api/v1/settings/platform/"), ("GET", "/api/v1/integrations/modules/")):
        h.scenario(f"dispatch {m} {p}", lambda side, n, m=m, p=p: [re.sub(r":8[12]01/", ":PORT/", json.dumps(h.obs(side, side.req(m, p, user="x", role="superadmin"), n), sort_keys=True))])
    h.same("modules key with encoded slash", "PUT", "/api/v1/integrations/modules/a%2Fb", json={"enabled": True}, user="x", role="superadmin")
