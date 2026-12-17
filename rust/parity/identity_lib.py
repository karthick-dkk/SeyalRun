"""Differential-test framework for identity-service (Python original vs Rust port), run inside the
Python service container (has libs/, httpx, jwt, pyotp, redis, asyncpg).

A section is a module `identity_<name>.py` exposing `run(h)`. `h` is a Harness: it runs the same
scenario against both sides and compares normalised outcomes.

  h.scenario("label", fn)   # fn(side) -> list of observations; run on py then rs, then compared
  h.same("label", method, path, ...)   # one request each side, compare status/body/headers
  side.req(...)             # raw request helper
Per-side isolation: both services share ONE database, so every entity name a scenario creates
must include side.tag (e.g. f"pt-user-{side.tag}"); normalisation strips the tag, maps uuids to
stable placeholders in order of appearance, timestamps to <ts>, JWT-like tokens to <jwt>.
"""
import asyncio, base64, hashlib, hmac, json, os, re, time, uuid
import logging
import httpx, jwt, redis
logging.disable(logging.INFO)

PY_URL = os.environ.get("PY_URL", "http://sr-identity-py:8101")
RS_URL = os.environ.get("RS_URL", "http://sr-identity-rs:8201")
SECRET = os.environ["SERVICE_JWT_SECRET"]
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)
from libs.servicetoken import mint

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ISO = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
# the side tag as a token of its own ("pt-user-rs", "a-rs@x", "pt.sum.rs"), never inside a word ("parsing")
TAGRE = {t: re.compile(rf"(?<![A-Za-z0-9]){t}(?![A-Za-z0-9])") for t in ("py", "rs")}
TOK = re.compile(r"(?<![A-Za-z0-9_-])(sr_[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])")


def service_token(aud="identity-service", secret=None, **kw):
    now = int(time.time())
    claims = {"iss": "api-gateway", "aud": aud, "iat": now, "exp": now + 60, **kw}
    return jwt.encode(claims, secret or SECRET, algorithm="HS256")


def identity_headers(user_id="", role="user", name="", extra=None, priv=None, aud="identity-service"):
    h = {"X-User-Id": user_id, "X-User-Role": role, "X-User-Name": name, **(extra or {})}
    h = {k: v for k, v in h.items() if v}
    if not h:
        return {}
    hdr = gateway_identity_header(aud, h, priv or os.environ["GATEWAY_TEST_PRIV"])
    return dict(hdr) if hdr else {}


HITS = {}  # side name -> [(method, path, status)]: every request sent, for the coverage gate


class Side:
    def __init__(self, name, url, tag):
        self.name, self.url, self.tag = name, url, tag
        self.ids = {}
        self.client = httpx.Client(timeout=30)

    def req(self, method, path, *, json=None, content=None, headers=None, params=None, token=True,
            user=None, role="user", name="", ip=None, extra_id=None, raw_headers=None):
        """user: user id for a gateway identity (None = no identity). token=False omits the service token."""
        hh = {}
        if token is True:
            hh["X-Service-Token"] = service_token()
        elif isinstance(token, str):
            hh["X-Service-Token"] = token
        if user is not None:
            hh.update(identity_headers(user, role, name or "", extra_id))
        if ip:
            hh["X-Real-IP"] = ip
        hh.update(headers or {})
        r = None
        for attempt in (0, 1):  # one retry: a keep-alive connection the server closed after its previous answer
            try:
                r = self.client.request(method, self.url + path, json=json, content=content, headers=hh, params=params,
                                        follow_redirects=False)
                break
            except (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError) as e:
                err = e
            except Exception as e:  # connection refused etc.
                err = e
                break
        if r is None:
            return Resp(0, {}, "ERR " + type(err).__name__, None)
        HITS.setdefault(self.name, []).append((method.upper(), path.split("?")[0], r.status_code))
        return Resp(r.status_code, dict(r.headers), r.text, r)


class Resp:
    def __init__(self, status, headers, text, raw):
        self.status, self.headers, self.text, self.raw = status, headers, text, raw

    def json(self):
        try:
            return json.loads(self.text)
        except Exception:
            return None


class Norm:
    """Per-side normaliser: uuids -> <id1>, <id2> in order of first appearance."""

    def __init__(self, side):
        self.side, self.map = side, {}

    def s(self, v):
        v = TAGRE[self.side.tag].sub("@", v)
        def u(m):
            return self.map.setdefault(m.group(0), f"<id{len(self.map)+1}>")
        v = UUID.sub(u, v)
        v = ISO.sub("<ts>", v)
        v = JWT.sub("<jwt>", v)
        v = TOK.sub("<tok>", v)
        return v

    def o(self, x):
        if isinstance(x, dict):
            return {self.s(k): self.o(v) for k, v in x.items()}
        if isinstance(x, (list, tuple)):
            return [self.o(v) for v in x]
        if isinstance(x, str):
            return self.s(x)
        return x


def _leaf_diff(a, b, limit=6):
    """The differing leaves of two observations (path, py value, rs value), not two truncated dumps."""
    out = []

    def walk(x, y, p):
        if len(out) >= limit:
            return
        if isinstance(x, dict) and isinstance(y, dict):
            for k in sorted(set(x) | set(y), key=str):
                if k not in x or k not in y:
                    out.append((f"{p}/{k}", x.get(k, "<absent>"), y.get(k, "<absent>")))
                else:
                    walk(x[k], y[k], f"{p}/{k}")
        elif isinstance(x, (list, tuple)) and isinstance(y, (list, tuple)):
            if len(x) != len(y):
                out.append((p + "#len", len(x), len(y)))
            for i, (u, v) in enumerate(zip(x, y)):
                walk(u, v, f"{p}[{i}]")
        elif x != y:
            out.append((p, x, y))
    walk(a, b, "")
    if not out:
        out.append(("", a, b))
    return "".join(f"\n  at {p or '/'}\n    py={json.dumps(x, default=str)[:700]}\n    rs={json.dumps(y, default=str)[:700]}" for p, x, y in out[:limit])


HDR_KEYS = ("content-type", "location", "x-vault-state", "allow", "www-authenticate")


class Harness:
    def __init__(self):
        self.py = Side("py", PY_URL, "py")
        self.rs = Side("rs", RS_URL, "rs")
        self.checks = 0
        self.fails = 0
        self.known = 0
        self.routes_seen = set()

    # ------------------------------------------------------------------ reporting
    def _ok(self, label, ok, detail=""):
        self.checks += 1
        if not ok:
            self.fails += 1
            print("FAIL", label, detail[:1500])
        elif os.environ.get("VERBOSE"):
            print("PASS", label)

    def known_diff(self, label, why):
        self.known += 1
        print("KNOWN-DIFF", label, "-", why)

    def check(self, label, ok, detail=""):
        self._ok(label, bool(ok), detail)

    def coverage(self):
        """Every route of the Python app must have been exercised BEHAVIOURALLY on both sides: at least one
        request that Starlette would dispatch to that route (first full match) and that the Python
        original answered with a non-error status, i.e. the handler body ran, not just a gate."""
        from app.main import app
        from starlette.routing import Match
        routes = [r for r in app.routes if getattr(r, "methods", None)]

        def owner(method, path):
            for r in routes:
                m, _ = r.matches({"type": "http", "method": method, "path": path})
                if m == Match.FULL:
                    return r
            return None
        done = {}
        for name in ("py", "rs"):
            for method, path, status in HITS.get(name, []):
                r = owner(method, path)
                if r is not None and 200 <= status < 400:
                    done.setdefault((method, r.path), set()).add(name)
        n = 0
        for r in routes:
            for m in sorted(r.methods - {"HEAD"}):
                n += 1
                got = done.get((m, r.path), set())
                self._ok(f"coverage {m} {r.path}", got == {"py", "rs"}, f"successful requests seen on: {sorted(got) or 'neither side'}")
        print("ROUTES WITH BEHAVIOURAL COVERAGE CHECKED:", n)

    # ------------------------------------------------------------------ observation
    def obs(self, side, r, n=None, *, body=True, headers=True, status=True):
        n = n or Norm(side)
        out = {}
        if status:
            out["status"] = r.status
        if headers:
            out["h"] = {k: n.s(v) for k, v in ((k.lower(), v) for k, v in r.headers.items()) if k in HDR_KEYS}
        if body:
            j = r.json()
            out["body"] = n.o(j) if j is not None else n.s(r.text)
        return out

    def scenario(self, label, fn):
        """fn(side, n) -> list of observations (anything JSON-able). n = normaliser."""
        outs = []
        for side in (self.py, self.rs):
            n = Norm(side)
            try:
                outs.append(fn(side, n))
            except Exception as e:  # a crash in the scenario is a failure of that side
                import traceback
                tb = [f for f in traceback.extract_tb(e.__traceback__) if "identity_" in f.filename]
                outs.append(["EXC", type(e).__name__, str(e)[:300], " < ".join(f"{os.path.basename(f.filename)}:{f.lineno}" for f in tb[-3:])])
        a, b, where = outs[0], outs[1], ""
        if a != b and isinstance(a, list) and isinstance(b, list) and a[:1] != ["EXC"] and b[:1] != ["EXC"]:
            i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            where = f" (first difference at step {i} of {len(a)}/{len(b)})"
            a, b = a[i:i + 1], b[i:i + 1]
        crashed = any(isinstance(x, list) and x[:1] == ["EXC"] for x in outs)   # a scenario that raised proves nothing, even if both sides raised alike
        self._ok(label + where + (" [scenario raised]" if crashed else ""), outs[0] == outs[1] and not crashed, _leaf_diff(a, b))
        return outs

    def same(self, label, method, path, **kw):
        """One identical request per side; compares normalised status+headers+body."""
        outs = []
        for side in (self.py, self.rs):
            n = Norm(side)
            kw2 = dict(kw)
            for k in ("json", "params"):
                if k in kw2 and kw2[k] is not None:
                    kw2[k] = _sub_tag(kw2[k], side.tag)
            p = path.replace("{tag}", side.tag)
            r = side.req(method, p, **kw2)
            outs.append(self.obs(side, r, n))
        self._ok(label, outs[0] == outs[1], _leaf_diff(outs[0], outs[1]))
        return outs


def _sub_tag(x, tag):
    if isinstance(x, dict):
        return {k: _sub_tag(v, tag) for k, v in x.items()}
    if isinstance(x, list):
        return [_sub_tag(v, tag) for v in x]
    if isinstance(x, str):
        return x.replace("{tag}", tag)
    return x


# ---------------------------------------------------------------------- db / redis helpers
def pg(sql, *args, write=False, db=None):
    import asyncpg

    async def run():
        c = await asyncpg.connect(host=os.environ["DB_HOST"], port=int(os.environ.get("DB_PORT", "5432")),
                                  user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"],
                                  database=db or os.environ["IDENTITY_DB_NAME"], ssl=False)
        try:
            if write:
                return await c.execute(sql, *args)
            return [dict(r) for r in await c.fetch(sql, *args)]
        finally:
            await c.close()
    return asyncio.run(run())


def rds():
    return redis.from_url(os.environ["REDIS_URL"], decode_responses=True)


def stub(path="/_log"):
    return httpx.get(os.environ.get("STUB_URL", "http://sr-identity-stub:9000") + path, timeout=5).json()


# ---------------------------------------------------------------------- fixtures
_PH = None


def hash_pw(pw):
    global _PH
    if _PH is None:
        from argon2 import PasswordHasher
        _PH = PasswordHasher()
    return _PH.hash(pw)


def role_id(name):
    r = pg("select id from za_roles where name=$1", name)
    return r[0]["id"] if r else None


def mkuser(side, base, password="Passw0rd!x", roles=("user",), email="", mfa=None, totp_secret=None,
           must_change=False, active=True, allowed_ips=None, ip_restriction=False, single_session=False,
           account_type="human"):
    """Insert a user straight into the shared DB (name = base-<tag>); returns (id, username)."""
    username = f"{base}-{side.tag}"
    uid = str(uuid.uuid4())
    secret_ct = ""
    if totp_secret:
        from libs.dbcore import derive_key, encrypt_secret
        secret_ct = encrypt_secret(totp_secret, derive_key(os.environ["ZA_VAULT_PASSWORD"], os.environ["ZA_VAULT_SALT"]))
    pg("""insert into za_users (id, username, display_name, email, password_hash, must_change_password, is_active,
          totp_secret, totp_enabled, mfa_method, allowed_ips, ip_restriction_enabled, single_session_enabled,
          is_service_account, account_type, created_at, updated_at)
          values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::text::json,$12,$13,false,$14,now(),now())""",
       uid, username, base, email, hash_pw(password), must_change, active, secret_ct,
       bool(totp_secret and mfa == "totp"), mfa, json.dumps(allowed_ips or []), ip_restriction, single_session,
       account_type, write=True)
    for r in roles:
        rid = role_id(r)
        if rid:
            pg("insert into za_user_roles (user_id, role_id) values ($1,$2)", uid, rid, write=True)
    return uid, username


def totp_now(secret, offset=0):
    import pyotp
    t = pyotp.TOTP(secret)
    return t.at(int(time.time()) + 30 * offset)


def totp_reset(uid):
    """Forget a user's TOTP guard state (failure counter, lock, spent time steps): for steps that are
    not about the guard itself and would otherwise depend on which 30 s step they happen to run in."""
    r = rds()
    keys = [f"totp_fail:{uid}", f"totp_lock:{uid}"] + list(r.scan_iter(f"totp_used:{uid}:*"))
    r.delete(*keys)


def totp_settle(need=6):
    """A code is computed and then sent: never straddle a 30 s step. `need` = seconds of the current
    step the caller wants left."""
    if time.time() % 30 > 30 - need:
        time.sleep(30 - time.time() % 30 + 0.2)


def sessions_of(uid):
    """Tokens of every live session of a user."""
    r = rds()
    return [k for k in r.scan_iter("session:*") if (json.loads(r.get(k) or "{}")).get("user_id") == uid]


def session_blob(token):
    r = rds()
    raw = r.get("session:" + token)
    return (json.loads(raw) if raw else None), (r.ttl("session:" + token) if raw else None)


def blob_norm(blob, n):
    if blob is None:
        return None
    b = dict(blob)
    for k in ("created_at", "last_seen_at"):
        b[k] = "<int>" if isinstance(b.get(k), int) else b.get(k)
    return n.o(b)


def set_mail_settings(side_suffix=""):
    host = os.environ.get("STUB_URL", "http://sr-identity-stub:9000").split("//")[1].split(":")[0]
    pg("""insert into za_mail_settings (id, provider, enabled, from_address, from_name, smtp_host, smtp_port, smtp_username,
          smtp_password, smtp_use_tls, graph_tenant_id, graph_client_id, graph_client_secret, graph_sender_upn, updated_at)
          values (1,'smtp',true,'noreply@parity.example','SeyalRun',$1,2525,'','',false,'','','','',now())
          on conflict (id) do update set provider='smtp', enabled=true, smtp_host=$1, smtp_port=2525, smtp_use_tls=false,
          from_address='noreply@parity.example', from_name='SeyalRun'""", host, write=True)


def audit_mark():
    return pg("select coalesce(max(seq),0) s from za_audit_logs")[0]["s"]


def audit_since(mark, n, prefix=None):
    """Audit rows written after `mark` (a scenario runs one side at a time, so these are that side's),
    normalised; every row must be chained."""
    rows = pg("select user_id, username, action, resource_type, resource_id, details::text as details, ip_address, "
              "session_id, result, prev_hash, entry_hash from za_audit_logs where seq > $1 order by seq", mark)
    out = []
    for r in rows:
        if prefix and not r["action"].startswith(prefix):
            continue
        ok = bool(re.fullmatch(r"[0-9a-f]{64}", r.pop("entry_hash") or "")) and bool(r.pop("prev_hash"))
        r["details"] = json.loads(r["details"])
        out.append(n.o(r) | {"chained": ok})
    return out


def mail_view(m, n):
    """A received mail, decoded: envelope, the headers that matter and each text part."""
    import email, email.header
    msg = email.message_from_string(m["data"])
    parts = [p for p in msg.walk() if not p.is_multipart()]
    return n.o({"from": m["from"], "to": m["to"],
                # decoded text (it may carry the side's tag) plus how each header was encoded on the wire
                "headers": {k: [str(email.header.make_header(email.header.decode_header(msg.get(k)))),
                                [w.lower() for w in re.findall(r"=\?[^?]+\?[bqBQ]\?", msg.get(k))], len(msg.get(k).splitlines())]
                            for k in ("Subject", "From", "To", "Reply-To", "MIME-Version") if msg.get(k) is not None},
                "type": msg.get_content_type(),
                "parts": [[p.get_content_type(), p.get_content_charset(), p.get("Content-Transfer-Encoding"),
                           (p.get_payload(decode=True) or b"").decode("utf-8", "replace")] for p in parts]})
