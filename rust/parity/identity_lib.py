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
from libs.servicetoken.gateway import gateway_identity_header
from libs.servicetoken import mint

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ISO = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
TOK = re.compile(r"\b(sr_[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{43})\b")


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
        try:
            r = self.client.request(method, self.url + path, json=json, content=content, headers=hh, params=params,
                                    follow_redirects=False)
        except Exception as e:  # connection reset etc.
            return Resp(0, {}, "ERR " + type(e).__name__, None)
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
        v = v.replace(self.side.tag, "@")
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
        if isinstance(x, list):
            return [self.o(v) for v in x]
        if isinstance(x, str):
            return self.s(x)
        return x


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
                outs.append(["EXC", type(e).__name__, str(e)[:300]])
        self._ok(label, outs[0] == outs[1], f"\n  py={json.dumps(outs[0], default=str)[:1200]}\n  rs={json.dumps(outs[1], default=str)[:1200]}")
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
        self._ok(label, outs[0] == outs[1], f"\n  py={json.dumps(outs[0], default=str)[:1200]}\n  rs={json.dumps(outs[1], default=str)[:1200]}")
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
