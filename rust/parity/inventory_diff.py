"""Python vs Rust inventory-service, differential. Runs inside the Python service container (libs/,
httpx, jwt, asyncpg) started by run_inventory_parity.sh.

Each pair of instances (py/rs) has its OWN database (same schema, same starting data), so the same
sequence of requests must produce the same responses, the same calls to the stand-in services and the
same rows. Compared, after normalisation (uuids -> <idN> in order of first appearance per side,
timestamps -> their digit shape, ciphertexts -> provider prefix + length):
  status, body text (byte for byte: key order, separators, escaping), selected headers,
  every request each side made to its stub (audit entries, authz lookups, Vault Transit, ...),
  every table of both databases.
Secrets are also cross-checked both ways: a row written by one side is copied into the other side's
database and must open there (env, sealed, vault_transit and the identity field API).

Prints FAIL lines and `FAILS: N` last.
"""
import asyncio
import base64
import json
import os
import re
import sys
import time
import traceback

import asyncpg
import httpx
import jwt

from libs.servicetoken import mint
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)
from libs.servicetoken.signed import caller_header, CREDENTIAL_AUDIENCE

KEYS = json.load(open(os.environ["KEYS_FILE"]))
SVC_SECRET = os.environ["SERVICE_JWT_SECRET"]
JWT_SECRET = os.environ["JWT_SECRET"]
FIELD_SECRET = os.environ.get("PARITY_FIELD_SECRET", "")
TCP_OPEN = os.environ.get("TCP_OPEN", "sr-inv-tcp:2222")
VERBOSE = bool(os.environ.get("VERBOSE"))
ONLY = os.environ.get("ONLY", "")

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
UUIDLIST = re.compile(r'\[\s*"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"(?:\s*,\s*"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")+\s*\]')
ISO = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?")
KP1 = re.compile(r"kp1:([a-z_]+):[A-Za-z0-9+/=:_.-]+")
B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}")
FRAC = re.compile(r"(?<=:00)\.0+(?=[+Z\"])")  # Postgres drops trailing zeros of a timestamp's fraction
TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
HDRS = ("content-type", "allow", "location", "x-vault-state", "www-authenticate")


def shape(m):
    return re.sub(r"\d", "0", m.group(0))


class Side:
    def __init__(self, tag, url, stub, relay, db, stubhost):
        self.tag, self.url, self.stub, self.relay, self.db, self.stubhost = tag, url, stub, relay, db, stubhost
        self.ids = {}
        self.v = {}
        self.selfhost = url.split("//", 1)[1]
        self.c = httpx.Client(timeout=60)

    # ---- normalisation
    def label(self, u, new=True):
        if u in self.ids:
            return self.ids[u]
        if not new:
            return "<uuid>"
        self.ids[u] = f"<id{len(self.ids) + 1}>"
        return self.ids[u]

    def norm(self, text, new=True):
        text = text.replace(self.stubhost, "<stub>").replace(self.selfhost, "<self>")
        text = UUIDLIST.sub(lambda m: self.uuid_list(m), text)
        text = UUID.sub(lambda m: self.label(m.group(0), new), text)
        text = TOKEN_RE.sub("<jwt>", text)
        text = KP1.sub(lambda m: f"<kp1:{m.group(1)}:{len(m.group(0))}>", text)
        text = B64.sub(lambda m: f"<b64:{len(m.group(0))}>", text)
        text = ISO.sub(shape, text)
        return text

    def uuid_list(self, m):
        """A JSON array of uuids: ids differ per side, so an array sorted by raw uuid is in a different
        label order on each side. Keep whether it was sorted, then order it by label, ids not seen before
        last, so the comparison is about membership and sortedness."""
        txt = m.group(0)
        items = UUID.findall(txt)
        flag = "" if items == sorted(items) else "/*unsorted*/"
        items = sorted(items, key=lambda i: int(self.ids[i][3:-1]) if i in self.ids else float("inf"))
        sep = ", " if ", " in txt else ","
        return "[" + sep.join(f'"{i}"' for i in items) + "]" + flag

    # ---- substitution of per-side values: "@name" in paths/bodies/headers
    def sub(self, x):
        if callable(x):
            return x(self)
        if isinstance(x, str):
            return re.sub(r"@([A-Za-z_][A-Za-z0-9_]*)", lambda m: str(self.v.get(m.group(1), m.group(0))), x)
        if isinstance(x, dict):
            return {self.sub(k): self.sub(v) for k, v in x.items()}
        if isinstance(x, list):
            return [self.sub(v) for v in x]
        return x

    # ---- requests
    def req(self, method, path, *, body=None, raw=None, svc=True, user=None, caller=None, headers=None,
            params=None, relay=False, ctype=None):
        h = {"Connection": "close"}
        if svc is True:
            h["X-Service-Token"] = mint("api-gateway", "inventory-service", SVC_SECRET)
        elif isinstance(svc, str):
            h["X-Service-Token"] = svc
        elif isinstance(svc, tuple):  # (issuer, audience)
            h["X-Service-Token"] = mint(svc[0], svc[1], SVC_SECRET)
        if user is not None:
            h.update(gateway_identity_header("inventory-service", self.sub(user), KEYS["GATEWAY"]["priv"]))
        if caller is not None:  # (service, audience[, subject])
            svcname, aud = caller[0], caller[1]
            sub = caller[2] if len(caller) > 2 else None
            prefix = svcname.split("-")[0].upper()
            if prefix == "ZABBIX" or svcname == "zabbix-integration-service":
                prefix = "ZABBIX"
            h.update(caller_header(svcname, aud, KEYS[prefix]["priv"], sub))
        if headers:
            h.update(self.sub(headers))
        content = None
        if raw is not None:
            content = raw if isinstance(raw, bytes) else self.sub(raw).encode()
            h.setdefault("Content-Type", ctype or "application/json")
        elif body is not None:
            content = json.dumps(self.sub(body)).encode()
            h["Content-Type"] = ctype or "application/json"
        base = self.relay if relay else self.url
        try:
            r = self.c.request(method, base + self.sub(path), content=content, headers=h,
                               params=self.sub(params) if params else None, follow_redirects=False)
        except httpx.HTTPError as e:
            return 0, {}, f"ERR {type(e).__name__}"
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text

    # ---- stub
    def stub_reset(self):
        self.c.post(self.stub + "/__reset")

    def stub_ctl(self, **kw):
        self.c.post(self.stub + "/__ctl", content=json.dumps(self.sub(kw)))

    def stub_log(self):
        return self.c.get(self.stub + "/__log").json()


UNORDERED = {"/api/v1/hosts"}


def by_name(text):
    try:
        d = json.loads(text)
    except Exception:  # noqa: BLE001
        return text
    if isinstance(d, list) and all(isinstance(x, dict) and "name" in x for x in d):
        return json.dumps(sorted(d, key=lambda x: (str(x["name"]), str(x.get("id")))), separators=(",", ":"), ensure_ascii=False)
    return text


S3_SECRETS = {"AKIA1": "s3-secret"}
SIGNED = [0, 0]  # Zabbix settings calls signed by inventory-service, python / rust
SIGS = [0, 0]  # S3 requests whose signature verified, python / rust


def sigv4_problem(e):
    """Recompute an AWS SigV4 header signature the way S3 does; '' when it holds."""
    import hashlib
    import hmac
    from urllib.parse import quote
    m = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request, "
                     r"SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})", e["auth"])
    if not m:
        return "malformed Authorization: " + e["auth"]
    akid, day, region, names, sig = m.groups()
    if akid not in S3_SECRETS:
        return "unknown access key " + akid
    hdr = e["sig_headers"]
    if hdr.get("x-amz-content-sha256") not in (e["body_sha256"], "UNSIGNED-PAYLOAD"):
        return "x-amz-content-sha256 is not the body's hash"
    if "content-md5" in hdr and hdr["content-md5"] != e["body_md5"]:
        return "content-md5 is not the body's MD5"
    if not hdr.get("x-amz-date", "").startswith(day):
        return "x-amz-date does not match the credential scope"
    names = names.split(";")
    if any(n not in hdr for n in names) or "host" not in names:
        return f"signed headers {names} not all sent"
    q = "&".join(sorted("=".join(quote(x, safe="-_.~") for x in (kv.split("=", 1) + [""])[:2])
                        for kv in e["raw_query"].split("&") if kv))
    canon = "\n".join([e["method"], e["raw_path"], q] + [f"{n}:{hdr[n].strip()}" for n in names]
                      + ["", ";".join(names), hdr["x-amz-content-sha256"]])
    scope = f"{day}/{region}/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", hdr["x-amz-date"], scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + S3_SECRETS[akid]).encode()
    for part in (day, region, "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    want = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return "" if hmac.compare_digest(want, sig) else "signature does not verify"


def not_shipper(e):
    """The log shipper runs on its own clock: its ES bulk posts and S3 uploads are not compared here."""
    p = e["path"]
    if p == "/api/v1/internal/modules":  # module-enablement lookups, cached on each side's own clock
        return False
    return not (p.endswith("/_bulk") or (p.startswith("/bkt/") and "connection-test" not in p))


class H:
    def __init__(self):
        self.checks = self.fails = 0
        self.known = []
        self.pairs = {}
        self.routes = set()

    def pair(self, name):
        return self.pairs[name]

    def ok(self, label, good, detail=""):
        self.checks += 1
        if not good:
            self.fails += 1
            print("FAIL", label, detail[:3000])
            sys.stdout.flush()
        elif VERBOSE:
            print("ok  ", label)

    def known_diff(self, label, why):
        self.known.append((label, why))

    # One request on each side, compared.
    def same(self, label, method, path, pair="m", *, store=None, expect=None, ignore=(), hdrs=HDRS, **kw):
        py, rs = self.pairs[pair]
        out = []
        for s in (py, rs):
            st, hd, text = s.req(method, path, **kw)
            out.append((st, hd, text))
        (s1, h1, t1), (s2, h2, t2) = out
        self.routes.add((method, re.sub(r"@\w+", "{}", path)))
        if method == "GET" and path.split("?")[0] in UNORDERED:
            # list_hosts has no ORDER BY: rows come back in heap order, which vacuum timing can change
            t1, t2 = (by_name(t) for t in (t1, t2))
        n1, n2 = py.norm(t1), rs.norm(t2)
        for k in ignore:  # numeric fields that legitimately vary (latency, counters)
            pat = re.compile(r'("%s":\s*)-?[0-9.]+' % re.escape(k))
            n1, n2 = pat.sub(r"\1<n>", n1), pat.sub(r"\1<n>", n2)
        hh1 = {k: py.norm(h1[k]) for k in hdrs if k in h1}
        hh2 = {k: rs.norm(h2[k]) for k in hdrs if k in h2}
        good = s1 == s2 and n1 == n2 and hh1 == hh2 and s1 != 0
        detail = ""
        if not good:
            at = next((i for i, (a, b) in enumerate(zip(n1, n2)) if a != b), min(len(n1), len(n2)))
            at = max(0, at - 300) if at > 1400 else 0
            detail = f"\n   py {s1} {hh1} {'…' if at else ''}{n1[at:at + 1400]}\n   rs {s2} {hh2} {'…' if at else ''}{n2[at:at + 1400]}"
        if expect is not None and s1 != expect:
            good = False
            detail += f"\n   expected status {expect}, python gave {s1}: {t1[:300]}"
        self.ok(f"{label} [{method} {path}]", good, detail)
        cov_note(py, method, path, kw, s1)
        if store:
            for s, (st, _, text) in zip((py, rs), out):
                try:
                    s.v[store] = json.loads(text)["id"]
                except Exception:  # noqa: BLE001
                    s.v[store] = "missing"
                    self.ok(f"{label}: stored id {store} on {s.tag}", False, text[:300])
        return out

    def stubs_same(self, label, pair="m", keep=None, distinct=False):
        """Compare what each side sent to its stub since the last reset, then reset.
        distinct: compare the set of distinct calls (the log shipper's own 15 s tick may repeat one)."""
        py, rs = self.pairs[pair]
        logs = []
        for s in (py, rs):
            entries = []
            for e in s.stub_log():
                i = 0 if s is py else 1
                if e["path"].startswith("/bkt/"):
                    bad = sigv4_problem(e)
                    SIGS[i] += 0 if bad else 1
                    self.ok(f"{label} S3 SigV4 {s.tag} {e['method']} {e['path'][:40]}", not bad, bad)
                if e["path"] == "/api/v1/internal/settings/integration":  # identity refuses it unsigned
                    want = {"iss": "inventory-service", "aud": "identity-service/read"}
                    SIGNED[i] += e["caller_claims"] == want
                    self.ok(f"{label} zabbix settings call is signed {s.tag}", e["caller_claims"] == want, str(e["caller_claims"]))
                if not_shipper(e) is False or (keep and not keep(e)):
                    continue
                body = e["body"]
                try:
                    body = json.dumps(json.loads(body), sort_keys=True) if body else ""
                except Exception:  # noqa: BLE001
                    pass
                q = json.dumps(e["query"], sort_keys=True)
                entries.append(s.norm(json.dumps([e["method"], e["path"], q, body, e["svc_claims"], e["caller_claims"],
                                                   e["has_authorization"], e["auth"], e["ctype"].split(";")[0],
                                                   e["vault_token"], e.get("ns", "")])))
            logs.append(sorted(set(entries)) if distinct else entries)
            s.stub_reset()
        good = logs[0] == logs[1]
        detail = ""
        if not good:
            import difflib
            detail = "\n" + "\n".join(list(difflib.unified_diff(logs[0], logs[1], "py", "rs", lineterm="", n=0))[:40])
        self.ok(f"{label} (outbound calls)", good, detail)

    def stub_reset(self, pair="m"):
        for s in self.pairs[pair]:
            s.stub_reset()

    def stub_ctl(self, pair="m", **kw):
        for s in self.pairs[pair]:
            s.stub_ctl(**kw)


# ---------------------------------------------------------------- database helpers
DB = dict(host=os.environ["DB_HOST"], port=int(os.environ.get("DB_PORT", "5432")), user=os.environ["DB_USER"],
          password=os.environ["DB_PASSWORD"])
TABLES = ["za_zones", "za_gateways", "za_host_groups", "za_hosts", "za_host_group_members", "za_host_tags",
          "za_host_group_tags", "za_credential_templates", "za_credentials", "za_rotation_policies",
          "za_credential_history", "za_log_backend_config", "za_credential_host_links", "za_vault_meta"]


def sql(db, q, *args):
    async def go():
        c = await asyncpg.connect(database=db, ssl=False, **DB)
        try:
            if q.lstrip().upper().startswith("SELECT"):
                return [dict(r) for r in await c.fetch(q, *args)]
            return await c.execute(q, *args)
        finally:
            await c.close()
    return asyncio.run(go())


def db_same(h, label, pair="m"):
    py, rs = h.pairs[pair]
    for t in TABLES:
        rows = []
        for s in (py, rs):
            rr = sql(s.db, f"SELECT row_to_json(x)::text AS j FROM {t} x")
            rows.append(sorted(FRAC.sub(".<f>", s.norm(r["j"], new=False)) for r in rr))
        good = rows[0] == rows[1]
        detail = ""
        if not good:
            a, b = set(rows[0]), set(rows[1])
            detail = (f" ({len(rows[0])} vs {len(rows[1])} rows)\n   only py: " + "\n            ".join(sorted(a - b))[:2000]
                      + "\n   only rs: " + "\n            ".join(sorted(b - a))[:2000])
        h.ok(f"{label}: table {t}", good, detail)


# ---------------------------------------------------------------- identities
ADMIN = {"X-User-Id": "u-admin", "X-User-Role": "admin", "X-User-Name": "Ada"}
ADMIN_REAL_USER = {"X-User-Id": "u-sup", "X-User-Role": "admin", "X-User-Real-Role": "support", "X-User-Name": "Sam"}
USER = {"X-User-Id": "u-plain", "X-User-Role": "user", "X-User-Name": "Pat"}


def elevated(secs=600):
    return {**ADMIN, "X-Elevated-Until": str(int(time.time()) + secs)}


def reveal_token(cid, sub="u-admin", purpose="credential_reveal", secret=None, exp=300, **extra):
    claims = {"sub": sub, "cid": cid, "purpose": purpose, "exp": int(time.time()) + exp, **extra}
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, secret or JWT_SECRET, algorithm="HS256")


def field_token(iss="identity-service", secret=None, aud="inventory-service/vault-field"):
    return mint(iss, aud, secret or FIELD_SECRET)


# ---------------------------------------------------------------- sections
SECTIONS = []


def section(fn):
    SECTIONS.append(fn)
    return fn


# ---------------------------------------------------------------- route coverage
# Every route the Python service registers (FastAPI's docs routes first, then main.py's routers in
# include order, then main.py's own). Each must see at least one request Python answered below 400.
ROUTES = [
    ("GET", "/openapi.json"), ("GET", "/docs"), ("GET", "/docs/oauth2-redirect"), ("GET", "/redoc"),
    ("GET", "/api/v1/hosts"), ("POST", "/api/v1/hosts"), ("GET", "/api/v1/hosts/{}"),
    ("GET", "/api/v1/internal/host-group-members"), ("GET", "/api/v1/internal/host-tag-members"),
    ("GET", "/api/v1/internal/hosts/{}/accounts"), ("GET", "/api/v1/internal/hosts/{}"),
    ("POST", "/api/v1/internal/hosts/check-production"), ("POST", "/api/v1/hosts/{}/test"),
    ("PUT", "/api/v1/hosts/{}"), ("DELETE", "/api/v1/hosts/{}"), ("GET", "/api/v1/host-groups"),
    ("GET", "/api/v1/host-groups/{}"), ("POST", "/api/v1/host-groups"), ("PUT", "/api/v1/host-groups/{}"),
    ("DELETE", "/api/v1/host-groups/{}"), ("POST", "/api/v1/hosts/sync-from-zabbix"),
    ("GET", "/api/v1/credential-templates"), ("POST", "/api/v1/credential-templates"),
    ("PUT", "/api/v1/credential-templates/{}"), ("GET", "/api/v1/credential-templates/{}/reveal"),
    ("DELETE", "/api/v1/credential-templates/{}"), ("GET", "/api/v1/credentials"), ("POST", "/api/v1/credentials"),
    ("PUT", "/api/v1/credentials/{}"), ("DELETE", "/api/v1/credentials/{}"), ("GET", "/api/v1/credentials/weak"),
    ("GET", "/api/v1/internal/credentials/weak-count"), ("GET", "/api/v1/credentials/{}/reveal"),
    ("GET", "/api/v1/internal/credentials/{}"), ("GET", "/api/v1/internal/credentials/{}/reveal-authorized"),
    ("GET", "/api/v1/internal/credentials/{}/secret"), ("PUT", "/api/v1/internal/credentials/{}/secret"),
    ("GET", "/api/v1/credentials/{}/rotation-policy"), ("PUT", "/api/v1/credentials/{}/rotation-policy"),
    ("GET", "/api/v1/credentials/{}/history"), ("POST", "/api/v1/credentials/{}/rotate"),
    ("POST", "/api/v1/internal/credentials/rotate-due"), ("GET", "/api/v1/log-backend"), ("PUT", "/api/v1/log-backend"),
    ("GET", "/api/v1/log-backend/internal/shipping"), ("POST", "/api/v1/log-backend/test"), ("GET", "/api/v1/zones"),
    ("POST", "/api/v1/zones"), ("PUT", "/api/v1/zones/{}"), ("GET", "/api/v1/internal/zones/{}/gateway-chain"),
    ("DELETE", "/api/v1/zones/{}"), ("GET", "/api/v1/internal/gateways/{}"), ("GET", "/api/v1/zones/{}/gateways"),
    ("POST", "/api/v1/zones/{}/gateways"), ("PUT", "/api/v1/zones/{}/gateways/{}"),
    ("DELETE", "/api/v1/zones/{}/gateways/{}"), ("POST", "/api/v1/zones/{}/gateways/{}/test"),
    ("GET", "/api/v1/internal/vault/status"), ("POST", "/api/v1/internal/vault/seal-field"),
    ("POST", "/api/v1/internal/vault/open-field"), ("GET", "/internal/vault/status"), ("POST", "/internal/vault/init"),
    ("POST", "/internal/vault/unseal"), ("POST", "/internal/vault/seal"), ("POST", "/internal/vault/rewrap"),
    ("POST", "/internal/vault/check"), ("GET", "/health"), ("GET", "/metrics"), ("GET", "/api/v1/internal/plugins"),
]
COVERED = {}


def _match(pat, path):
    a, b = pat.split("/"), path.split("/")
    return len(a) == len(b) and all(x == y or (x == "{}" and y) for x, y in zip(a, b))


def cov_note(side, method, path, kw, status):
    p = side.sub(path).split("?")[0]
    for m, pat in ROUTES:
        if m == method and _match(pat, p):
            COVERED.setdefault((m, pat), set()).add(status)
            return


def coverage(h):
    h.ok("S3 signatures verified on both sides", SIGS[0] > 0 and SIGS[1] > 0, f"python {SIGS[0]}, rust {SIGS[1]}")
    h.ok("signed Zabbix settings calls on both sides", min(SIGNED) > 0, str(SIGNED))
    print(f"signed Zabbix settings calls: python {SIGNED[0]}, rust {SIGNED[1]}")
    print(f"S3 signatures verified: python {SIGS[0]}, rust {SIGS[1]}")
    for r in ROUTES:
        seen = COVERED.get(r, set())
        h.ok(f"coverage {r[0]} {r[1]}", any(0 < s < 400 for s in seen), f"python statuses seen: {sorted(seen)}")


# ---------------------------------------------------------------- fixtures
FIX = {  # fixed ids, identical in both databases, for anything that comes back sorted by id
    "ga": "00000000-0000-4000-8000-0000000000a1", "gb": "00000000-0000-4000-8000-0000000000a2",
    "gc": "00000000-0000-4000-8000-0000000000a3",
    "ha": "00000000-0000-4000-8000-0000000000b1", "hb": "00000000-0000-4000-8000-0000000000b2",
    "hc": "00000000-0000-4000-8000-0000000000b3", "hd": "00000000-0000-4000-8000-0000000000b4",
}


def seed_fixtures(h, pair="m"):
    for s in h.pairs[pair]:
        q = [
            "INSERT INTO za_host_groups (id, name, description, parent_id, created_at) VALUES "
            f"('{FIX['ga']}', 'fx-a', 'A', NULL, now()), ('{FIX['gb']}', 'fx-b', '', '{FIX['ga']}', now()), "
            f"('{FIX['gc']}', 'fx-c', '', '{FIX['gb']}', now())",
            "INSERT INTO za_host_group_tags (group_id, tag_key, tag_value) VALUES "
            f"('{FIX['ga']}', 'env', 'prod'), ('{FIX['ga']}', 'team', 'core'), ('{FIX['gb']}', 'env', 'stage'), "
            f"('{FIX['gc']}', 'app', 'pay')",
            "INSERT INTO za_hosts (id, name, ip, port, os_type, host_type, gateway_order, enabled, is_production, created_at) VALUES "
            f"('{FIX['ha']}', 'fx-ha', '10.0.0.1', 22, 'linux', 'server', 0, true, true, now()), "
            f"('{FIX['hb']}', 'fx-hb', '10.0.0.2', 2022, 'linux', 'server', 0, true, false, now()), "
            f"('{FIX['hc']}', 'fx-hc', '10.0.0.3', 22, 'windows', 'server', 0, false, true, now()), "
            f"('{FIX['hd']}', 'fx-hd', '10.0.0.4', 22, 'linux', 'server', 0, true, false, now())",
            "INSERT INTO za_host_group_members (host_id, group_id) VALUES "
            f"('{FIX['ha']}', '{FIX['ga']}'), ('{FIX['hb']}', '{FIX['gb']}'), ('{FIX['hc']}', '{FIX['gc']}'), "
            f"('{FIX['hc']}', '{FIX['ga']}')",
            "INSERT INTO za_host_tags (host_id, tag_key, tag_value) VALUES "
            f"('{FIX['ha']}', 'env', 'dev'), ('{FIX['hb']}', 'role', 'db'), ('{FIX['hd']}', 'env', 'prod')",
        ]
        for x in q:
            sql(s.db, x)
        s.v.update(FIX)


# ---------------------------------------------------------------- sections
@section
def infra(h):
    h.same("health", "GET", "/health", svc=False)
    h.same("metrics", "GET", "/metrics", svc=False, ignore=("requests_total", "errors_total", "uptime_seconds"))
    h.same("plugins", "GET", "/api/v1/internal/plugins")
    h.same("plugins without token", "GET", "/api/v1/internal/plugins", svc=False)
    for p in ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"):
        h.same(f"fastapi default {p}", "GET", p, svc=False)
    h.same("unknown path", "GET", "/nope", svc=False)
    h.same("unknown api path", "GET", "/api/v1/nothing/here")
    h.same("405 PATCH hosts", "PATCH", "/api/v1/hosts", svc=False)
    h.same("405 HEAD health", "HEAD", "/health", svc=False)
    h.same("405 DELETE reveal", "DELETE", "/api/v1/credentials/x/reveal")
    h.same("405 POST host", "POST", "/api/v1/hosts/abc")
    h.same("405 GET rotate", "GET", "/api/v1/credentials/x/rotate")
    h.same("307 trailing slash", "GET", "/api/v1/hosts/", svc=False)
    h.same("307 trailing slash + query", "GET", "/api/v1/zones/?a=1&b=2", svc=False)
    h.same("404 double slash", "GET", "/api/v1//hosts", svc=False)
    h.same("percent-encoded path", "GET", "/api/v1/hosts/a%20b", user=ADMIN)
    h.same("percent-encoded slash", "GET", "/api/v1/hosts/a%2Fb", user=ADMIN)
    h.same("no service token", "GET", "/api/v1/hosts", svc=False, user=ADMIN)
    h.same("empty service token", "GET", "/api/v1/hosts", svc="", user=ADMIN)
    h.same("garbage service token", "GET", "/api/v1/hosts", svc="garbage", user=ADMIN)
    h.same("two-part token", "GET", "/api/v1/hosts", svc="a.b", user=ADMIN)
    h.same("service token wrong audience", "GET", "/api/v1/hosts", svc=("api-gateway", "identity-service"), user=ADMIN)
    h.same("service token wrong secret", "GET", "/api/v1/hosts", user=ADMIN,
           svc=jwt.encode({"iss": "x", "aud": "inventory-service", "exp": int(time.time()) + 60}, "nope", algorithm="HS256"))
    h.same("service token expired", "GET", "/api/v1/hosts", user=ADMIN,
           svc=jwt.encode({"iss": "x", "aud": "inventory-service", "exp": int(time.time()) - 100}, SVC_SECRET, algorithm="HS256"))
    h.same("service token no aud", "GET", "/api/v1/hosts", user=ADMIN,
           svc=jwt.encode({"iss": "x", "exp": int(time.time()) + 60}, SVC_SECRET, algorithm="HS256"))
    h.same("service token iat in future", "GET", "/api/v1/hosts", user=ADMIN,
           svc=jwt.encode({"iss": "x", "aud": "inventory-service", "iat": int(time.time()) + 3600}, SVC_SECRET, algorithm="HS256"))
    h.same("service token HS512", "GET", "/api/v1/hosts", user=ADMIN,
           svc=jwt.encode({"iss": "x", "aud": "inventory-service"}, SVC_SECRET, algorithm="HS512"))
    h.same("service token aud list", "GET", "/api/v1/zones", user=ADMIN,
           svc=jwt.encode({"iss": "x", "aud": ["a", "inventory-service"]}, SVC_SECRET, algorithm="HS256"))
    h.same("service token exp string", "GET", "/api/v1/zones", user=ADMIN,
           svc=jwt.encode({"iss": "x", "aud": "inventory-service", "exp": "soon"}, SVC_SECRET, algorithm="HS256"))
    h.same("forged gateway identity", "GET", "/api/v1/zones", headers={"X-Gateway-Identity": "abc.def.ghi"})
    h.same("raw X-User-Id is dropped", "GET", "/api/v1/zones", headers={"X-User-Id": "u1", "X-User-Role": "admin"})
    h.same("gateway identity for another service", "GET", "/api/v1/zones",
           headers=gateway_identity_header("identity-service", {"X-User-Id": "u1"}, KEYS["GATEWAY"]["priv"]))
    h.same("gateway identity signed by another key", "GET", "/api/v1/zones",
           headers=gateway_identity_header("inventory-service", {"X-User-Id": "u1"}, KEYS["POSTURE"]["priv"]))


@section
def groups(h):
    h.stub_reset()
    seed_fixtures(h)
    U = ADMIN
    h.same("group list (fixtures)", "GET", "/api/v1/host-groups", user=U)
    h.same("group create root", "POST", "/api/v1/host-groups", user=U, expect=201, store="g1",
           body={"name": "g-root", "description": "root", "tags": {"env": "prod", "app": "pay"}})
    h.same("group create child", "POST", "/api/v1/host-groups", user=U, expect=201, store="g2",
           body={"name": "g-child", "parent_id": "@g1", "tags": {"env": "dev"}})
    h.same("group create grandchild", "POST", "/api/v1/host-groups", user=U, expect=201, store="g3",
           body={"name": "g-gc", "parent_id": "@g2"})
    h.same("group create empty parent", "POST", "/api/v1/host-groups", user=U, expect=201, store="g4",
           body={"name": "g-ep", "parent_id": "", "description": "x"})
    h.same("group dup name", "POST", "/api/v1/host-groups", user=U, body={"name": "g-root"}, expect=409)
    h.same("group unknown parent", "POST", "/api/v1/host-groups", user=U, body={"name": "g-x", "parent_id": "nope"})
    h.same("group tags as support", "POST", "/api/v1/host-groups", user=ADMIN_REAL_USER, body={"name": "g-t", "tags": {"a": "b"}})
    h.same("group empty tags as support", "POST", "/api/v1/host-groups", user=ADMIN_REAL_USER, body={"name": "g-t0", "tags": {}}, store="g5")
    for i, tags in enumerate([{"Bad Key": "v"}, {"k": "bad value!"}, ["a"], "x", {"k": 1}, {"": "v"},
                              {f"k{i}": "v" for i in range(51)}, {"k": "v" * 300}, {"k" * 100: "v"}, {"k": ""}, None]):
        h.same(f"group tags {i}", "POST", "/api/v1/host-groups", user=U, body={"name": f"g-bt{i}", "tags": tags})
    for i, body in enumerate([{"name": ""}, {"name": "x" * 201}, {"name": "x" * 200}, {}, {"name": 5}, {"name": None},
                              {"name": "ok", "description": None}, {"name": "ok2", "parent_id": 5},
                              {"name": "ok3", "extra": 1}, [], "str", 5, None, {"name": "é ü"}]):
        h.same(f"group body {i}", "POST", "/api/v1/host-groups", user=U, body=body)
    h.same("group invalid json", "POST", "/api/v1/host-groups", user=U, raw="{bad")
    h.same("group empty body", "POST", "/api/v1/host-groups", user=U, raw="")
    h.same("group body no content-type", "POST", "/api/v1/host-groups", user=U, raw='{"name":"g-noct"}', ctype="text/plain")
    h.same("group body form ctype", "POST", "/api/v1/host-groups", user=U, raw='{"name":"g-form"}', ctype="application/x-www-form-urlencoded")
    h.same("group body json+charset", "POST", "/api/v1/host-groups", user=U, raw='{"name":"g-cs"}', ctype="application/json; charset=utf-8")
    h.same("group body vendor json", "POST", "/api/v1/host-groups", user=U, raw='{"name":"g-vj"}', ctype="application/vnd.api+json")
    h.same("group body latin1", "POST", "/api/v1/host-groups", user=U, raw=b'{"name":"g-\xe9"}')
    h.same("group not admin", "POST", "/api/v1/host-groups", user=USER, body={"name": "g-u"})
    h.same("group no user", "POST", "/api/v1/host-groups", body={"name": "g-nu"})
    h.same("group superadmin", "POST", "/api/v1/host-groups", user={**ADMIN, "X-User-Role": "superadmin"},
           body={"name": "g-sa"}, store="g6")
    # depth: fixtures are 3 deep (a > b > c); build below c until refused
    prev = "@gc"
    for i in range(7):
        h.same(f"group depth {i}", "POST", "/api/v1/host-groups", user=U, store=f"gd{i}" if i < 5 else None,
               body={"name": f"g-d{i}", "parent_id": prev})
        prev = f"@gd{i}" if i < 5 else prev
    # reads
    h.same("group list", "GET", "/api/v1/host-groups", user=USER)
    h.same("group get", "GET", "/api/v1/host-groups/@g1", user=USER)
    h.same("group get 404", "GET", "/api/v1/host-groups/nope", user=USER)
    h.same("group list no user", "GET", "/api/v1/host-groups")
    h.same("group list posture caller", "GET", "/api/v1/host-groups", caller=("posture-service", "inventory-service/read"))
    h.same("group list identity caller", "GET", "/api/v1/host-groups", caller=("identity-service", "inventory-service/read"))
    h.same("group list terminal caller", "GET", "/api/v1/host-groups", caller=("terminal-service", "inventory-service/read"))
    h.same("group list caller wrong aud", "GET", "/api/v1/host-groups", caller=("posture-service", "inventory-service/x"))
    h.same("group list caller garbage", "GET", "/api/v1/host-groups", headers={"X-Caller-Token": "x.y.z"})
    h.same("group list caller expired", "GET", "/api/v1/host-groups",
           headers={"X-Caller-Token": jwt.encode({"iss": "posture-service", "aud": "inventory-service/read", "exp": 1}, "k")})
    # updates
    h.same("group rename", "PUT", "/api/v1/host-groups/@g4", user=U, body={"name": "g-ep2"})
    h.same("group rename dup", "PUT", "/api/v1/host-groups/@g4", user=U, body={"name": "g-root"})
    h.same("group rename same", "PUT", "/api/v1/host-groups/@g4", user=U, body={"name": "g-ep2", "description": None})
    h.same("group describe", "PUT", "/api/v1/host-groups/@g4", user=U, body={"description": "new"})
    h.same("group move under self", "PUT", "/api/v1/host-groups/@g1", user=U, body={"parent_id": "@g1"})
    h.same("group move under descendant", "PUT", "/api/v1/host-groups/@g1", user=U, body={"parent_id": "@g3"})
    h.same("group move too deep", "PUT", "/api/v1/host-groups/@g1", user=U, body={"parent_id": "@gd4"})
    h.same("group move unknown", "PUT", "/api/v1/host-groups/@g4", user=U, body={"parent_id": "nope"})
    h.same("group move", "PUT", "/api/v1/host-groups/@g4", user=U, body={"parent_id": "@g1"})
    h.same("group move as support", "PUT", "/api/v1/host-groups/@g4", user=ADMIN_REAL_USER, body={"parent_id": None})
    h.same("group same parent as support", "PUT", "/api/v1/host-groups/@g4", user=ADMIN_REAL_USER, body={"parent_id": "@g1"})
    h.same("group to root", "PUT", "/api/v1/host-groups/@g4", user=U, body={"parent_id": None})
    h.same("group to root via empty", "PUT", "/api/v1/host-groups/@g4", user=U, body={"parent_id": ""})
    h.same("group tags replace", "PUT", "/api/v1/host-groups/@g1", user=U, body={"tags": {"env": "prod", "tier": "1"}})
    h.same("group tags same as support", "PUT", "/api/v1/host-groups/@g1", user=ADMIN_REAL_USER, body={"tags": {"tier": "1", "env": "prod"}})
    h.same("group tags change as support", "PUT", "/api/v1/host-groups/@g1", user=ADMIN_REAL_USER, body={"tags": {"env": "x"}})
    h.same("group tags clear", "PUT", "/api/v1/host-groups/@g2", user=U, body={"tags": {}})
    h.same("group tags null", "PUT", "/api/v1/host-groups/@g2", user=U, body={"tags": None})
    h.same("group tags bad", "PUT", "/api/v1/host-groups/@g2", user=U, body={"tags": {"A": "b"}})
    h.same("group update name empty", "PUT", "/api/v1/host-groups/@g2", user=U, body={"name": ""})
    h.same("group update 404", "PUT", "/api/v1/host-groups/nope", user=U, body={})
    h.same("group update not admin", "PUT", "/api/v1/host-groups/@g2", user=USER, body={})
    h.same("group update bad json", "PUT", "/api/v1/host-groups/@g2", user=U, raw="[1")
    h.stubs_same("groups audit")
    h.stub_ctl(audit_status=500)
    h.same("group tags audit down", "PUT", "/api/v1/host-groups/@g2", user=U, body={"tags": {"x": "y"}})
    h.same("group create tags audit down", "POST", "/api/v1/host-groups", user=U, body={"name": "g-ad", "tags": {"x": "y"}})
    h.same("group create audit down", "POST", "/api/v1/host-groups", user=U, body={"name": "g-ad2"}, store="g7")
    h.stub_ctl(audit_status=200)
    h.stubs_same("groups audit down")
    # deletes
    h.same("group delete with child", "DELETE", "/api/v1/host-groups/@g1", user=U)
    h.same("group delete leaf", "DELETE", "/api/v1/host-groups/@g3", user=U, expect=204)
    h.same("group delete again", "DELETE", "/api/v1/host-groups/@g3", user=U)
    h.same("group delete not admin", "DELETE", "/api/v1/host-groups/@g2", user=USER)
    h.same("group delete with members", "DELETE", "/api/v1/host-groups/@g7", user=U)
    h.stubs_same("groups delete")
    db_same(h, "after groups")


@section
def hosts(h):
    U = ADMIN
    h.stub_reset()
    base = {"name": "h1", "ip": "10.1.0.1", "group_ids": ["@ga"]}
    h.same("host create no groups", "POST", "/api/v1/hosts", user=U, body={"name": "h0", "ip": "1.2.3.4"})
    h.same("host create unknown groups", "POST", "/api/v1/hosts", user=U,
           body={"name": "h0", "ip": "1.2.3.4", "group_ids": ["zz", "@ga", "aa", "zz"]})
    h.same("host create", "POST", "/api/v1/hosts", user=U, expect=201, store="h1",
           body={**base, "tags": {"env": "prod", "owner": "ops"}, "is_production": True, "port": 2222})
    h.same("host create two groups", "POST", "/api/v1/hosts", user=U, expect=201, store="h2",
           body={"name": "h2", "ip": "10.1.0.2", "group_ids": ["@gc", "@g1"], "os_type": "windows", "enabled": False,
                 "zabbix_hostid": "10084"})
    h.same("host create tags as support", "POST", "/api/v1/hosts", user=ADMIN_REAL_USER, body={**base, "tags": {"a": "b"}})
    h.same("host create empty tags as support", "POST", "/api/v1/hosts", user=ADMIN_REAL_USER, body={**base, "name": "h3", "tags": {}}, store="h3")
    for i, extra in enumerate([{"port": 0}, {"port": 65536}, {"port": "22"}, {"port": 22.0}, {"port": 22.5}, {"port": True},
                               {"port": "x"}, {"port": None}, {"os_type": "mac"}, {"host_type": "router"}, {"gateway_order": 100},
                               {"gateway_order": -1}, {"name": ""}, {"ip": ""}, {"ip": "x" * 101}, {"enabled": "yes"},
                               {"enabled": "maybe"}, {"enabled": 2}, {"is_production": None}, {"group_ids": "ga"},
                               {"group_ids": [1]}, {"zone_id": 5}, {"tags": {"A": "b"}}, {"name": None, "ip": None},
                               {"port": 10 ** 30}, {"port": "0x10"}, {"port": " 22 "}, {"enabled": "off"}, {"enabled": "1"}]):
        h.same(f"host validation {i}", "POST", "/api/v1/hosts", user=U, body={**base, "name": f"hv{i}", **extra},
               store=f"hv{i}" if False else None)
    h.same("host missing fields", "POST", "/api/v1/hosts", user=U, body={})
    h.same("host not admin", "POST", "/api/v1/hosts", user=USER, body=base)
    h.same("host gateway", "POST", "/api/v1/hosts", user=U, expect=201, store="hgw",
           body={"name": "gw1", "ip": TCP_OPEN.split(":")[0], "port": 2222, "host_type": "gateway", "gateway_order": 3, "group_ids": ["@ga"]})
    # reads
    h.same("host list", "GET", "/api/v1/hosts", user=USER)
    h.same("host list ids", "GET", "/api/v1/hosts?ids=@ha,@hc,nope", user=USER)
    h.same("host list ids empty", "GET", "/api/v1/hosts?ids=", user=USER)
    h.same("host list ids commas", "GET", "/api/v1/hosts?ids=,,", user=USER)
    h.same("host list ids repeated", "GET", "/api/v1/hosts?ids=@ha&ids=@hb", user=USER)
    h.same("host get", "GET", "/api/v1/hosts/@h1", user=USER)
    h.same("host get fixture", "GET", "/api/v1/hosts/@hc", user=USER)
    h.same("host get 404", "GET", "/api/v1/hosts/nope", user=USER)
    h.same("host list no user", "GET", "/api/v1/hosts")
    for svc in ("posture-service", "terminal-service", "zabbix-integration-service", "identity-service", "automation-service"):
        h.same(f"host list caller {svc}", "GET", "/api/v1/hosts?ids=@ha", caller=(svc, "inventory-service/read"))
    h.same("host get caller credential audience", "GET", "/api/v1/hosts/@ha", caller=("terminal-service", CREDENTIAL_AUDIENCE))
    # internal
    h.same("group members", "GET", "/api/v1/internal/host-group-members?group_ids=@ga")
    h.same("group members two", "GET", "/api/v1/internal/host-group-members?group_ids=@gb,%20@g1,,nope")
    h.same("group members empty", "GET", "/api/v1/internal/host-group-members?group_ids=")
    h.same("group members none", "GET", "/api/v1/internal/host-group-members")
    h.same("group members no token", "GET", "/api/v1/internal/host-group-members", svc=False)
    for i, sels in enumerate([["env=prod"], ["env=prod", "app=pay"], ["env=stage,role=db"], ["=x", "env=dev"], ["env"],
                              ["env=prod,env=dev"], [""], ["ENV=prod"], ["env = prod"], [",".join(f"k{j}=v" for j in range(11))],
                              ["team=core"], ["app=pay,team=core"], ["env=prod", "env=prod"]]):
        h.same(f"tag members {i}", "GET", "/api/v1/internal/host-tag-members", params=[("selectors", s_) for s_ in sels])
    h.same("tag members host_id", "GET", "/api/v1/internal/host-tag-members", params=[("selectors", "env=prod"), ("host_id", "@hc")])
    h.same("tag members host_id miss", "GET", "/api/v1/internal/host-tag-members", params=[("selectors", "env=prod"), ("host_id", "@hb")])
    h.same("tag members host_id empty", "GET", "/api/v1/internal/host-tag-members", params=[("selectors", "env=prod"), ("host_id", "")])
    h.same("tag members none", "GET", "/api/v1/internal/host-tag-members")
    h.same("host internal", "GET", "/api/v1/internal/hosts/@h2")
    h.same("host internal 404", "GET", "/api/v1/internal/hosts/nope")
    h.same("host accounts", "GET", "/api/v1/internal/hosts/@ha/accounts")
    h.same("host accounts 404", "GET", "/api/v1/internal/hosts/nope/accounts")
    h.same("check production", "POST", "/api/v1/internal/hosts/check-production", body=["@ha", "@hb", "@hc", "@h1", "nope"])
    h.same("check production empty", "POST", "/api/v1/internal/hosts/check-production", body=[])
    for i, b in enumerate([{}, [1], "x", None, {"host_ids": ["@ha"]}, [None]]):
        h.same(f"check production bad {i}", "POST", "/api/v1/internal/hosts/check-production", body=b)
    h.same("check production no body", "POST", "/api/v1/internal/hosts/check-production", raw="")
    # reachability
    h.same("host test open", "POST", "/api/v1/hosts/@hgw/test", user=USER, ignore=())
    h.same("host test refused", "POST", "/api/v1/hosts/@ha/test", user=USER)  # 10.0.0.1:22 - nothing there
    h.same("host test 404", "POST", "/api/v1/hosts/nope/test", user=USER)
    h.same("host test no user", "POST", "/api/v1/hosts/@ha/test")
    for s in h.pairs["m"]:
        sql(s.db, f"UPDATE za_hosts SET ip='no-such-host.invalid' WHERE id='{FIX['hd']}'")
        sql(s.db, f"UPDATE za_hosts SET ip='{TCP_OPEN.split(':')[0]}', port=1 WHERE id='{FIX['hb']}'")
    h.same("host test dns", "POST", "/api/v1/hosts/@hd/test", user=USER)
    h.same("host test closed port", "POST", "/api/v1/hosts/@hb/test", user=USER)
    h.same("host get after test", "GET", "/api/v1/hosts/@hb", user=USER)
    # updates
    full = {"name": "h1b", "ip": "10.1.0.9", "port": 22, "group_ids": ["@ga"], "tags": {"env": "prod", "owner": "ops"}}
    h.same("host update", "PUT", "/api/v1/hosts/@h1", user=U, body={**full, "is_production": False, "host_type": "gateway"})
    h.same("host update same groups+tags as support", "PUT", "/api/v1/hosts/@h1", user=ADMIN_REAL_USER, body=full)
    h.same("host update groups as support", "PUT", "/api/v1/hosts/@h1", user=ADMIN_REAL_USER, body={**full, "group_ids": ["@gb"]})
    h.same("host update tags as support", "PUT", "/api/v1/hosts/@h1", user=ADMIN_REAL_USER, body={**full, "tags": {}})
    h.same("host update tags omitted as support", "PUT", "/api/v1/hosts/@h1", user=ADMIN_REAL_USER,
           body={k: v for k, v in full.items() if k != "tags"})
    h.same("host update groups+tags", "PUT", "/api/v1/hosts/@h1", user=U, body={**full, "group_ids": ["@gb", "@gc"], "tags": {"a": "1"}})
    h.same("host update keeps zabbix id", "PUT", "/api/v1/hosts/@h2", user=U, body={"name": "h2", "ip": "10.1.0.2", "group_ids": ["@gc", "@g1"]})
    h.same("host update sets zabbix id", "PUT", "/api/v1/hosts/@h3", user=U, body={"name": "h3", "ip": "1.1.1.1", "group_ids": ["@ga"], "zabbix_hostid": "777"})
    h.same("host update no groups", "PUT", "/api/v1/hosts/@h3", user=U, body={"name": "h3", "ip": "1.1.1.1", "group_ids": []})
    h.same("host update 404", "PUT", "/api/v1/hosts/nope", user=U, body=full)
    h.same("host update invalid", "PUT", "/api/v1/hosts/@h1", user=U, body={**full, "port": -1})
    h.same("host update not admin", "PUT", "/api/v1/hosts/@h1", user=USER, body=full)
    h.same("host get after updates", "GET", "/api/v1/hosts/@h1", user=USER)
    h.stub_ctl(audit_status=503)
    h.same("host update tags audit down", "PUT", "/api/v1/hosts/@h1", user=U, body={**full, "tags": {"z": "1"}})
    h.same("host create tags audit down", "POST", "/api/v1/hosts", user=U, body={**base, "name": "h-ad", "tags": {"z": "1"}})
    h.same("host create audit down", "POST", "/api/v1/hosts", user=U, body={**base, "name": "h-ad2"}, store="had2")
    h.stub_ctl(audit_status=200)
    h.stubs_same("hosts")
    # deletes
    h.same("host delete zabbix-synced", "DELETE", "/api/v1/hosts/@h2", user=U)
    h.same("host delete", "DELETE", "/api/v1/hosts/@had2", user=U, expect=204)
    h.same("host delete 404", "DELETE", "/api/v1/hosts/@had2", user=U)
    h.same("host delete not admin", "DELETE", "/api/v1/hosts/@h1", user=USER)
    h.same("host list after", "GET", "/api/v1/hosts", user=USER)
    h.stubs_same("hosts delete")
    db_same(h, "after hosts")


@section
def zabbix(h):
    U = ADMIN
    h.stub_reset()
    h.same("sync not configured", "POST", "/api/v1/hosts/sync-from-zabbix", user=U)
    h.same("sync not admin", "POST", "/api/v1/hosts/sync-from-zabbix", user=USER)
    h.stub_ctl(integration_status=500)
    h.same("sync identity 500", "POST", "/api/v1/hosts/sync-from-zabbix", user=U)
    h.stub_ctl(integration_status=200, integration={"zabbix_api_url": " http://@stubhost/ ", "zabbix_api_token": " tok "})
    for s in h.pairs["m"]:
        s.v["stubhost"] = s.stubhost
    h.stub_ctl(integration={"zabbix_api_url": " http://@stubhost/ ", "zabbix_api_token": " tok "},
               zabbix_result=[
                   {"hostid": "10084", "host": "zbx-a", "name": "Zabbix A", "status": "0",
                    "interfaces": [{"ip": "10.9.0.2", "main": "0", "type": "1"}, {"ip": "10.9.0.1", "main": "1", "type": "1"}],
                    "hostgroups": [{"groupid": "2", "name": "Linux servers"}, {"groupid": "4", "name": "g-root"}]},
                   {"hostid": "10085", "host": "zbx-b", "name": "", "status": "0",
                    "interfaces": [{"ip": "10.9.0.3", "main": "1", "type": "2"}], "groups": [{"name": "Linux servers"}]},
                   {"hostid": "10086", "host": "zbx-c", "status": "1", "interfaces": [{"ip": "1.1.1.1", "main": "1", "type": "1"}]},
                   {"hostid": "10087", "host": "zbx-d", "status": "0", "interfaces": []},
                   {"hostid": "10088", "host": "zbx-e", "status": "0", "interfaces": [{"ip": "", "main": "1", "type": "1"}]},
                   {"hostid": "10089", "host": "zbx-f", "status": "0", "interfaces": [{"ip": "10.9.0.9", "main": "0", "type": "3"}]},
               ])
    h.same("sync", "POST", "/api/v1/hosts/sync-from-zabbix", user=U)
    h.same("sync again", "POST", "/api/v1/hosts/sync-from-zabbix", user=U)
    h.same("hosts after sync", "GET", "/api/v1/hosts", user=USER)
    h.stub_ctl(zabbix_error={"code": -32602, "message": "Invalid params.", "data": "No permissions."})
    h.same("sync zabbix error", "POST", "/api/v1/hosts/sync-from-zabbix", user=U)
    h.stub_ctl(zabbix_error={"code": -1, "message": "x"})
    h.same("sync zabbix error no data", "POST", "/api/v1/hosts/sync-from-zabbix", user=U)
    h.stub_ctl(zabbix_error=None, zabbix_result=[])
    h.same("sync empty", "POST", "/api/v1/hosts/sync-from-zabbix", user=U)
    h.stubs_same("zabbix sync")
    h.stub_ctl(integration={"zabbix_api_url": "", "zabbix_api_token": ""})
    db_same(h, "after zabbix")


AUTO = ("automation-service", CREDENTIAL_AUDIENCE)
TERM = ("terminal-service", CREDENTIAL_AUDIENCE)


@section
def templates(h):
    U = ADMIN
    h.stub_reset()
    h.same("tmpl list", "GET", "/api/v1/credential-templates", user=USER)
    h.same("tmpl list no user", "GET", "/api/v1/credential-templates")
    h.same("tmpl create", "POST", "/api/v1/credential-templates", user=U, expect=201, store="t1",
           body={"name": "t-pw", "secret": {"password": "Seed-Pass-123!"}, "default_username": "root",
                 "default_params": {"a": [1, 2]}, "push_enabled": True, "rotation_days": 30})
    h.same("tmpl create ssh", "POST", "/api/v1/credential-templates", user=U, expect=201, store="t2",
           body={"name": "t-ssh", "secret_type": "ssh_key", "secret": {"private_key": "-----BEGIN KEY-----\nabc\n", "passphrase": "pp"}})
    h.same("tmpl create no secret", "POST", "/api/v1/credential-templates", user=U, expect=201, store="t3",
           body={"name": "t-empty", "secret_type": "vault_path"})
    h.same("tmpl create unknown type no secret", "POST", "/api/v1/credential-templates", user=U, store="t4",
           body={"name": "t-weird", "secret_type": "weird"})
    h.same("tmpl create unknown type", "POST", "/api/v1/credential-templates", user=U,
           body={"name": "t-weird2", "secret_type": "weird", "secret": {"x": 1}})
    h.same("tmpl create invalid secret", "POST", "/api/v1/credential-templates", user=U,
           body={"name": "t-bad", "secret": {"pass": "x"}})
    h.same("tmpl create dup", "POST", "/api/v1/credential-templates", user=U, body={"name": "t-pw"})
    for i, b in enumerate([{}, {"name": 1}, {"name": "x", "secret": []}, {"name": "x", "default_params": "a"},
                           {"name": "x", "rotation_days": "z"}, {"name": "x", "push_enabled": "no", "rotation_days": None}]):
        h.same(f"tmpl validation {i}", "POST", "/api/v1/credential-templates", user=U, body=b)
    h.same("tmpl create not admin", "POST", "/api/v1/credential-templates", user=USER, body={"name": "t-u"})
    h.same("tmpl list after", "GET", "/api/v1/credential-templates", user=USER)
    h.same("tmpl update", "PUT", "/api/v1/credential-templates/@t1", user=U,
           body={"name": "t-pw", "description": "d", "default_username": "admin"})
    h.same("tmpl update secret", "PUT", "/api/v1/credential-templates/@t3", user=U,
           body={"name": "t-empty", "secret_type": "vault_path", "secret": {"path": "kv/x"}})
    h.same("tmpl update invalid secret", "PUT", "/api/v1/credential-templates/@t3", user=U,
           body={"name": "t-empty", "secret_type": "vault_path", "secret": {"x": "kv/x"}})
    h.same("tmpl update rename to dup", "PUT", "/api/v1/credential-templates/@t3", user=U, body={"name": "t-pw"})
    h.same("tmpl update 404", "PUT", "/api/v1/credential-templates/nope", user=U, body={"name": "x"})
    # reveal
    R = "/api/v1/credential-templates/@t1/reveal"
    h.same("tmpl reveal no token", "GET", R, user=elevated())
    h.same("tmpl reveal bad token", "GET", R, user=elevated(), headers={"X-Reveal-Token": "abc"})
    h.same("tmpl reveal wrong secret", "GET", R, user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"], secret="other")})
    h.same("tmpl reveal expired", "GET", R, user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"], exp=-30)})
    h.same("tmpl reveal purpose", "GET", R, user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"], purpose="x")})
    h.same("tmpl reveal cid", "GET", R, user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token("other")})
    h.same("tmpl reveal sub", "GET", R, user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"], sub="u-x")})
    h.same("tmpl reveal no actor", "GET", R, user={"X-User-Role": "admin"}, headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"])})
    h.same("tmpl reveal no elevation", "GET", R, user=ADMIN, headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"])})
    h.same("tmpl reveal past elevation", "GET", R, user=elevated(-10), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"])})
    h.same("tmpl reveal bad elevation", "GET", R, user={**ADMIN, "X-Elevated-Until": "soon"}, headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"])})
    h.same("tmpl reveal superscript elevation", "GET", R, user={**ADMIN, "X-Elevated-Until": "²"}, headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"])})
    h.same("tmpl reveal", "GET", R, user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"])})
    h.same("tmpl reveal no sub claim", "GET", R, user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"], sub=None)})
    h.same("tmpl reveal ssh", "GET", "/api/v1/credential-templates/@t2/reveal", user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t2"])})
    h.same("tmpl reveal no secret", "GET", "/api/v1/credential-templates/@t4/reveal", user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t4"])})
    h.same("tmpl reveal 404", "GET", "/api/v1/credential-templates/nope/reveal", user=elevated(), headers={"X-Reveal-Token": reveal_token("nope")})
    h.same("tmpl reveal not admin", "GET", R, user=USER, headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"])})
    h.stub_ctl(audit_status=500)
    h.same("tmpl reveal audit down", "GET", R, user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t1"])})
    h.stub_ctl(audit_status=200)
    h.stubs_same("templates")
    db_same(h, "after templates")


@section
def credentials(h):
    U = ADMIN
    h.stub_reset()
    C = "/api/v1/credentials"
    h.same("cred create", "POST", C, user=U, expect=201, store="c1",
           body={"name": "root@a", "username": "root", "secret": {"password": "Tr0ub4dor&3"}, "host_ids": ["@ha", "@hb"],
                 "is_default": True, "is_sudo": True})
    h.same("cred create ssh", "POST", C, user=U, expect=201, store="c2",
           body={"username": "deploy", "secret_type": "ssh_key", "secret": {"private_key": "KEY\nLINE", "x": "dropped"},
                 "host_ids": ["@ha"], "is_push_account": True})
    h.same("cred create vault path", "POST", C, user=U, expect=201, store="c3",
           body={"name": "vp", "username": "svc", "secret_type": "vault_path", "secret": {"path": "kv/data/x"}, "credential_scope": "global"})
    h.same("cred from template", "POST", C, user=U, expect=201, store="c4",
           body={"username": "alice", "template_id": "@t1", "host_ids": ["@hc"]})
    h.same("cred from template type mismatch", "POST", C, user=U, body={"username": "bob", "template_id": "@t1", "secret_type": "ssh_key"})
    h.same("cred from empty template", "POST", C, user=U, body={"username": "bob", "template_id": "@t4"})
    h.same("cred from unknown template", "POST", C, user=U, body={"username": "bob", "template_id": "nope"})
    h.same("cred template + explicit secret", "POST", C, user=U, expect=201, store="c5",
           body={"username": "carol", "template_id": "@t1", "secret": {"password": "password"}})
    for i, pw in enumerate(["aaaaaa", "correct horse battery staple", "Xk#9vL!2qz@8", "pässwörd", "qwerty123", "a", "1234567890",
                            "P@ssw0rd2024!", "zxcvbn", "Ünïcödé-Pässwörd-✓", "abcABC123!@#" * 5]):
        h.same(f"cred strength {i}", "POST", C, user=U, expect=201, store=f"cs{i}", body={"username": f"s{i}", "secret": {"password": pw}})
    h.same("cred unknown type", "POST", C, user=U, body={"username": "x", "secret_type": "weird", "secret": {"a": 1}})
    h.same("cred invalid secret", "POST", C, user=U, body={"username": "x", "secret": {}})
    h.same("cred invalid ssh", "POST", C, user=U, body={"username": "x", "secret_type": "ssh_key", "secret": {"private_key": ""}})
    h.same("cred password not str", "POST", C, user=U, body={"username": "x", "secret": {"password": 12345}})
    h.same("cred password list", "POST", C, user=U, body={"username": "x", "secret": {"password": ["a"]}})
    for i, b in enumerate([{}, {"username": None}, {"username": "x", "host_ids": "a"}, {"username": "x", "is_default": "maybe"},
                           {"username": "x", "secret": "pw"}, {"username": "x", "name": None}]):
        h.same(f"cred validation {i}", "POST", C, user=U, body=b)
    h.same("cred create not admin", "POST", C, user=USER, body={"username": "x", "secret": {"password": "x"}})
    h.stub_ctl(audit_status=500)
    h.same("cred from template audit down", "POST", C, user=U, body={"username": "dave", "template_id": "@t1"})
    h.stub_ctl(audit_status=200)
    # list
    h.same("cred list", "GET", C, user=USER)
    h.same("cred list host", "GET", C + "?host_id=@ha", user=USER)
    h.same("cred list host empty", "GET", C + "?host_id=", user=USER)
    h.same("cred list automation caller", "GET", C + "?host_id=@hc", caller=AUTO)
    h.same("cred list automation read audience", "GET", C, caller=("automation-service", "inventory-service/read"))
    h.same("cred list terminal caller", "GET", C, caller=TERM)
    h.same("cred list no user", "GET", C)
    h.same("cred weak", "GET", C + "/weak", user=U)
    h.same("cred weak not admin", "GET", C + "/weak", user=USER)
    h.same("cred weak-count", "GET", "/api/v1/internal/credentials/weak-count", caller=AUTO)
    h.same("cred weak-count terminal", "GET", "/api/v1/internal/credentials/weak-count", caller=TERM)
    h.same("cred weak-count no caller", "GET", "/api/v1/internal/credentials/weak-count")
    h.same("cred weak-count bad caller", "GET", "/api/v1/internal/credentials/weak-count", headers={"X-Caller-Token": "a.b.c"})
    h.same("cred meta", "GET", "/api/v1/internal/credentials/@c1")
    h.same("cred meta 404", "GET", "/api/v1/internal/credentials/nope")
    h.same("host accounts", "GET", "/api/v1/internal/hosts/@ha/accounts")
    # update
    h.same("cred update keep secret", "PUT", C + "/@c1", user=U,
           body={"name": "root@a2", "username": "root", "host_ids": ["@hb"], "is_default": False})
    h.same("cred update secret", "PUT", C + "/@c3", user=U,
           body={"name": "vp", "username": "svc", "secret_type": "vault_path", "secret": {"path": "kv/data/y"}})
    h.same("cred update invalid secret", "PUT", C + "/@c3", user=U, body={"username": "svc", "secret_type": "vault_path", "secret": {"p": 1}})
    h.same("cred update unknown type", "PUT", C + "/@c3", user=U, body={"username": "svc", "secret_type": "nope", "secret": {"p": 1}})
    h.same("cred update type no secret", "PUT", C + "/@c5", user=U, body={"username": "carol", "secret_type": "nope"})
    h.same("cred update 404", "PUT", C + "/nope", user=U, body={"username": "x"})
    h.same("cred get after update", "GET", "/api/v1/internal/credentials/@c1")
    # reveal
    R = C + "/@c1/reveal"
    tok = {"X-Reveal-Token": lambda s: reveal_token(s.v["c1"])}
    h.same("cred reveal no token", "GET", R, user=U)
    h.same("cred reveal bad token", "GET", R, user=U, headers={"X-Reveal-Token": "x"})
    h.same("cred reveal wrong cid", "GET", R, user=U, headers={"X-Reveal-Token": reveal_token("other")})
    h.same("cred reveal wrong sub", "GET", R, user=U, headers={"X-Reveal-Token": lambda s: reveal_token(s.v["c1"], sub="zz")})
    h.same("cred reveal purpose", "GET", R, user=U, headers={"X-Reveal-Token": lambda s: reveal_token(s.v["c1"], purpose=None)})
    h.same("cred reveal 404", "GET", C + "/nope/reveal", user=U, headers={"X-Reveal-Token": reveal_token("nope")})
    h.same("cred reveal no actor", "GET", R, user={"X-User-Role": "admin"}, headers=tok)
    h.same("cred reveal not authorized", "GET", R, user=U, headers=tok)
    h.same("cred reveal elevated", "GET", R, user=elevated(), headers=tok)
    h.stub_ctl(authz=lambda s: {s.v["hb"]: {"credential_ids": [s.v["c1"]], "actions": ["connect", "reveal"]}})
    h.same("cred reveal authorized", "GET", R, user=U, headers=tok)
    h.stub_ctl(authz=lambda s: {s.v["hb"]: {"credential_ids": [s.v["c1"]], "actions": ["connect"]}})
    h.same("cred reveal action missing", "GET", R, user=U, headers=tok)
    h.stub_ctl(authz=lambda s: {s.v["hb"]: {"credential_id": s.v["c1"], "actions": []}})
    h.same("cred reveal legacy credential_id", "GET", R, user=U, headers=tok)
    h.stub_ctl(authz_status=500)
    h.same("cred reveal authz down", "GET", R, user=U, headers=tok)
    h.same("cred reveal authz down elevated", "GET", R, user=elevated(), headers=tok)
    h.stub_ctl(authz_status=200, authz={})
    h.same("cred reveal ssh elevated", "GET", C + "/@c2/reveal", user=elevated(), headers={"X-Reveal-Token": lambda s: reveal_token(s.v["c2"])})
    h.same("cred reveal unlinked", "GET", C + "/@c5/reveal", user=U, headers={"X-Reveal-Token": lambda s: reveal_token(s.v["c5"])})
    h.same("cred reveal-authorized", "GET", "/api/v1/internal/credentials/@c1/reveal-authorized?user_id=u-admin")
    h.stub_ctl(authz=lambda s: {s.v["hb"]: {"credential_ids": [s.v["c1"]], "actions": []}})
    h.same("cred reveal-authorized yes", "GET", "/api/v1/internal/credentials/@c1/reveal-authorized?user_id=u-admin")
    h.stub_ctl(authz={})
    h.same("cred reveal-authorized no user", "GET", "/api/v1/internal/credentials/@c1/reveal-authorized")
    h.same("cred reveal-authorized empty user", "GET", "/api/v1/internal/credentials/@c1/reveal-authorized?user_id=")
    h.same("cred reveal-authorized long user", "GET", "/api/v1/internal/credentials/@c1/reveal-authorized?user_id=" + "x" * 37)
    h.same("cred reveal-authorized 404", "GET", "/api/v1/internal/credentials/nope/reveal-authorized?user_id=a")
    # machine secret
    S = "/api/v1/internal/credentials/@c1/secret"
    h.same("secret automation", "GET", S, caller=AUTO, headers={"X-Session-Id": "sess-1"})
    h.same("secret terminal with subject", "GET", S, caller=("terminal-service", CREDENTIAL_AUDIENCE, "u-42"))
    h.same("secret x-user-id fallback", "GET", S, caller=AUTO, user={"X-User-Id": "u-77"})
    h.same("secret ssh", "GET", "/api/v1/internal/credentials/@c2/secret", caller=AUTO)
    h.same("secret from template", "GET", "/api/v1/internal/credentials/@c4/secret", caller=AUTO)
    h.same("secret posture refused", "GET", S, caller=("posture-service", CREDENTIAL_AUDIENCE))
    h.same("secret wrong audience", "GET", S, caller=("automation-service", "inventory-service/read"))
    h.same("secret no caller", "GET", S)
    h.same("secret no service token", "GET", S, svc=False, caller=AUTO)
    h.same("secret 404", "GET", "/api/v1/internal/credentials/nope/secret", caller=AUTO)
    h.stub_ctl(audit_status=500)
    h.same("secret audit down", "GET", S, caller=AUTO)
    h.stub_ctl(audit_status=200)
    # rotation callback
    P = "/api/v1/internal/credentials/@c1/secret"
    for i, pw in enumerate(["Rot-1-Pass!", "Rot-2-Pass!", "Rot-3-Pass!"]):
        h.same(f"secret put {i}", "PUT", P, caller=AUTO, user={"X-User-Id": "u-rot"} if i else None, body={"secret": {"password": pw}}, expect=204)
        time.sleep(0.05)
    h.same("history", "GET", C + "/@c1/history", user=U)
    h.same("secret after rotation", "GET", S, caller=AUTO)
    h.same("secret put invalid", "PUT", P, caller=AUTO, body={"secret": {"password": ""}})
    h.same("secret put not dict", "PUT", P, caller=AUTO, body={"secret": "x"})
    h.same("secret put missing", "PUT", P, caller=AUTO, body={})
    h.same("secret put terminal", "PUT", P, caller=TERM, body={"secret": {"password": "x"}})
    h.same("secret put 404", "PUT", "/api/v1/internal/credentials/nope/secret", caller=AUTO, body={"secret": {"password": "x"}})
    h.same("secret put unknown kind", "PUT", "/api/v1/internal/credentials/@c5/secret", caller=AUTO, body={"secret": {"password": "x"}})
    h.same("cred list after rotation", "GET", C, user=USER)
    h.same("cred create to delete", "POST", C, user=U, expect=201, store="cdel",
           body={"username": "gone", "secret": {"password": "Gone-Pass-123!"}, "host_ids": ["@hc"]})
    h.same("cred delete not admin", "DELETE", C + "/@cdel", user=USER)
    h.same("cred delete", "DELETE", C + "/@cdel", user=U, expect=204)
    h.same("cred delete again", "DELETE", C + "/@cdel", user=U)
    T = "/api/v1/credential-templates"
    h.same("tmpl delete not admin", "DELETE", T + "/@t3", user=USER)
    h.same("tmpl delete", "DELETE", T + "/@t3", user=U, expect=204)
    h.same("tmpl delete again", "DELETE", T + "/@t3", user=U)
    h.same("tmpl delete in use", "DELETE", T + "/@t1", user=U, expect=204)
    h.same("cred list after tmpl delete", "GET", C, user=USER)
    h.stubs_same("credentials")
    db_same(h, "after credentials")


@section
def rotation(h):
    U = ADMIN
    h.stub_reset()
    C = "/api/v1/credentials"
    h.same("policy default", "GET", C + "/@c1/rotation-policy", user=U)
    h.same("policy default unknown cred", "GET", C + "/nope/rotation-policy", user=U)
    h.same("policy not admin", "GET", C + "/@c1/rotation-policy", user=USER)
    h.same("policy put", "PUT", C + "/@c1/rotation-policy", user=U, body={"rotation_days": 30, "rotation_mode": "auto"})
    h.same("policy put manual", "PUT", C + "/@c2/rotation-policy", user=U, body={"rotation_days": 7, "rotation_mode": "manual", "enabled": True})
    h.same("policy put defaults", "PUT", C + "/@c3/rotation-policy", user=U, body={})
    h.same("policy put disabled", "PUT", C + "/@c4/rotation-policy", user=U, body={"enabled": False})
    h.same("policy put again", "PUT", C + "/@c1/rotation-policy", user=U, body={"rotation_days": 45, "rotation_mode": "weird"})
    h.same("policy get", "GET", C + "/@c1/rotation-policy", user=U)
    h.same("policy put 404", "PUT", C + "/nope/rotation-policy", user=U, body={})
    for i, b in enumerate([{"rotation_days": "x"}, {"rotation_days": None}, {"enabled": "x"}, [], {"rotation_days": 10 ** 6}]):
        h.same(f"policy put invalid {i}", "PUT", C + "/@c3/rotation-policy", user=U, body=b)
    h.same("history empty", "GET", C + "/@c2/history", user=U)
    h.same("history unknown", "GET", C + "/nope/history", user=U)
    # manual rotate
    h.same("rotate 404", "POST", C + "/nope/rotate", user=U, body={})
    h.same("rotate no template", "POST", C + "/@c1/rotate", user=U, body={})
    h.same("rotate bad body", "POST", C + "/@c1/rotate", user=U, body={"template_id": 5})
    h.same("rotate no body", "POST", C + "/@c1/rotate", user=U, raw="")
    h.stub_ctl(job_templates=[{"id": "jt-off", "action_type": "rotate_secret", "enabled": False},
                              {"id": "jt-other", "action_type": "run_script"},
                              {"id": "jt-1", "action_type": "rotate_secret"}, {"id": "jt-2", "action_type": "rotate_secret"}])
    h.same("rotate picks template", "POST", C + "/@c1/rotate", user=U, body={})
    h.same("rotate explicit template", "POST", C + "/@c2/rotate", user={"X-User-Role": "admin"}, body={"template_id": "jt-x"})
    h.stub_ctl(job_run_status=422, job_run_body={"detail": "param not allowed"})
    h.same("rotate 4xx passthrough", "POST", C + "/@c1/rotate", user=U, body={})
    h.stub_ctl(job_run_status=409, job_run_body={"other": 1})
    h.same("rotate 4xx no detail", "POST", C + "/@c1/rotate", user=U, body={})
    h.stub_ctl(job_run_status=500, job_run_body={"detail": "boom"})
    h.same("rotate 5xx", "POST", C + "/@c1/rotate", user=U, body={})
    h.stub_ctl(job_run_status=200, job_run_body={"no_run_id": 1})
    h.same("rotate 200 no run id", "POST", C + "/@c1/rotate", user=U, body={})
    h.stub_ctl(job_templates_status=500, job_run_status=202, job_run_body={"run_id": "r-9"})
    h.same("rotate template list down", "POST", C + "/@c1/rotate", user=U, body={})
    h.stub_ctl(job_templates_status=200)
    h.same("policy after rotate", "GET", C + "/@c1/rotation-policy", user=U)
    # sweep: make every policy due
    for s in h.pairs["m"]:
        sql(s.db, "UPDATE za_rotation_policies SET next_rotation_due = now() - interval '1 day'")
    h.same("rotate-due", "POST", "/api/v1/internal/credentials/rotate-due")
    h.same("rotate-due nothing due", "POST", "/api/v1/internal/credentials/rotate-due")
    for s in h.pairs["m"]:
        sql(s.db, "UPDATE za_rotation_policies SET next_rotation_due = now() - interval '1 day'")
    h.stub_ctl(job_templates=[])
    h.same("rotate-due no template", "POST", "/api/v1/internal/credentials/rotate-due")
    h.same("rotate-due no token", "POST", "/api/v1/internal/credentials/rotate-due", svc=False)
    h.stubs_same("rotation")
    db_same(h, "after rotation")


@section
def log_backend(h):
    U = ADMIN
    h.stub_reset()
    L = "/api/v1/log-backend"
    h.same("log get creates", "GET", L, user=U)
    h.same("log get not admin", "GET", L, user=USER)
    h.same("log shipping", "GET", L + "/internal/shipping")
    h.same("log test local", "POST", L + "/test", user=U)
    for s in h.pairs["m"]:
        s.v["es"] = f"http://{s.stubhost}/es/"
        s.v["s3"] = f"http://{s.stubhost}"
    h.same("log put es", "PUT", L, user=U, body={"backend": "elasticsearch", "es_url": "@es", "es_api_key": "key-123",
                                                  "routing": {"audit": ["elasticsearch"]}, "retention": {"days": 30}})
    h.same("log get masked", "GET", L, user=U)
    h.same("log shipping decrypted", "GET", L + "/internal/shipping")
    h.same("log put keep masked", "PUT", L, user=U, body={"backend": "elasticsearch", "es_url": "@es", "es_api_key": "••••••••"})
    h.same("log put keep none", "PUT", L, user=U, body={"backend": "elasticsearch", "es_url": "@es", "es_index_prefix": "sr"})
    h.same("log shipping kept", "GET", L + "/internal/shipping")
    h.same("log test es", "POST", L + "/test", user=U, ignore=("latency_ms",))
    h.stub_ctl(es_status=401)
    h.same("log test es 401", "POST", L + "/test", user=U, ignore=("latency_ms",))
    h.stub_ctl(es_status=200)
    h.same("log put s3", "PUT", L, user=U, body={"backend": "es+s3", "es_url": "@es", "es_verify_ssl": False,
                                                  "s3_bucket": "bkt", "s3_region": "us-east-1", "s3_access_key_id": "AKIA1",
                                                  "s3_secret_access_key": "s3-secret", "s3_endpoint_url": "@s3",
                                                  "routing": {"audit": ["s3", "elasticsearch"], "app": None}})
    h.same("log test es+s3", "POST", L + "/test", user=U, ignore=("latency_ms",))
    h.stub_ctl(s3_status=403)
    h.same("log test s3 403", "POST", L + "/test", user=U, ignore=("latency_ms",))
    h.stub_ctl(s3_status=200)
    h.same("log put clear secret", "PUT", L, user=U, body={"backend": "local", "es_api_key": "", "s3_secret_access_key": "",
                                                            "routing": {"x": ["s3"]}, "s3_bucket": ""})
    h.same("log test s3 no bucket", "POST", L + "/test", user=U, ignore=("latency_ms",))
    h.same("log shipping cleared", "GET", L + "/internal/shipping")
    h.same("log put es empty url", "PUT", L, user=U, body={"backend": "elasticsearch", "es_url": ""})
    h.same("log test es empty url", "POST", L + "/test", user=U, ignore=("latency_ms",))
    for i, b in enumerate([{"routing": []}, {"es_verify_ssl": "x"}, {"backend": None}, [], {"es_api_key": 5}]):
        h.same(f"log put invalid {i}", "PUT", L, user=U, body=b)
    h.same("log put back to local", "PUT", L, user=U, body={})
    h.stubs_same("log backend")
    db_same(h, "after log backend")


@section
def zones(h):
    U = ADMIN
    h.stub_reset()
    Z = "/api/v1/zones"
    h.same("zone list empty", "GET", Z, user=USER)
    h.same("zone list no user", "GET", Z)
    h.same("zone create", "POST", Z, user=U, expect=201, store="z1", body={"name": "z-root", "description": "r"})
    h.same("zone create child", "POST", Z, user=U, expect=201, store="z2", body={"name": "z-child", "parent_zone_id": "@z1"})
    h.same("zone create grandchild", "POST", Z, user=U, expect=201, store="z3", body={"name": "z-gc", "parent_zone_id": "@z2"})
    h.same("zone create dup", "POST", Z, user=U, body={"name": "z-root"})
    h.same("zone create unknown parent", "POST", Z, user=U, body={"name": "z-x", "parent_zone_id": "nope"})
    h.same("zone create empty parent", "POST", Z, user=U, body={"name": "z-ep0", "parent_zone_id": ""})
    h.same("zone create leaf", "POST", Z, user=U, expect=201, store="z4", body={"name": "z-ep"})
    for i, b in enumerate([{}, {"name": None}, {"name": "z", "description": 1}, []]):
        h.same(f"zone create invalid {i}", "POST", Z, user=U, body=b)
    h.same("zone create not admin", "POST", Z, user=USER, body={"name": "z-u"})
    h.same("zone update", "PUT", Z + "/@z4", user=U, body={"name": "z-ep2", "description": "d"})
    h.same("zone update own parent", "PUT", Z + "/@z1", user=U, body={"name": "z-root", "parent_zone_id": "@z1"})
    h.same("zone update cycle", "PUT", Z + "/@z1", user=U, body={"name": "z-root", "parent_zone_id": "@z3"})
    h.same("zone update dup name", "PUT", Z + "/@z4", user=U, body={"name": "z-root"})
    h.same("zone update 404", "PUT", Z + "/nope", user=U, body={"name": "x"})
    h.same("zone list", "GET", Z, user=USER)
    # gateways (legacy table)
    h.same("gw create", "POST", Z + "/@z1/gateways", user=U, expect=201, store="w1",
           body={"name": "jump1", "host": TCP_OPEN.split(":")[0], "port": 2222, "username": "jump", "zone_id": "ignored"})
    h.same("gw create 2", "POST", Z + "/@z1/gateways", user=U, expect=201, store="w2", body={"name": "jump2", "host": "10.0.0.1"})
    h.same("gw create dup endpoint", "POST", Z + "/@z2/gateways", user=U, expect=201, store="w3",
           body={"name": "jump1b", "host": " " + TCP_OPEN.split(":")[0].upper() + " ", "port": 2222})
    h.same("gw create zone 404", "POST", Z + "/nope/gateways", user=U, body={"name": "x", "host": "y"})
    for i, b in enumerate([{}, {"name": "x"}, {"name": "x", "host": "y", "port": "p"}, {"name": "x", "host": "y", "port": None}]):
        h.same(f"gw create invalid {i}", "POST", Z + "/@z1/gateways", user=U, body=b)
    h.same("gw list", "GET", Z + "/@z1/gateways", user=USER)
    h.same("gw list unknown zone", "GET", Z + "/nope/gateways", user=USER)
    h.same("gw internal", "GET", "/api/v1/internal/gateways/@w1")
    h.same("gw internal 404", "GET", "/api/v1/internal/gateways/nope")
    h.same("gw update", "PUT", Z + "/@z1/gateways/@w2", user=U, body={"name": "jump2b", "host": "10.0.0.2", "port": 0, "credential_id": "@c1"})
    h.same("gw update wrong zone", "PUT", Z + "/@z2/gateways/@w2", user=U, body={"name": "x", "host": "y"})
    h.same("gw test open", "POST", Z + "/@z1/gateways/@w1/test", user=U, ignore=("latency_ms",))
    h.same("gw test port 0", "POST", Z + "/@z1/gateways/@w2/test", user=U, ignore=("latency_ms",))
    h.same("gw test 404", "POST", Z + "/@z2/gateways/@w1/test", user=U)
    h.same("gw test not admin", "POST", Z + "/@z1/gateways/@w1/test", user=USER)
    # gateway chain: z1 legacy gws, z2 legacy dup + gateway host, z3 nothing
    for s in h.pairs["m"]:
        sql(s.db, f"UPDATE za_hosts SET zone_id='{s.v['z2']}', host_type='gateway', gateway_order=1 WHERE id='{FIX['hb']}'")
        sql(s.db, f"UPDATE za_hosts SET zone_id='{s.v['z2']}', host_type='gateway', gateway_order=0, enabled=false WHERE id='{FIX['hc']}'")
        sql(s.db, f"UPDATE za_hosts SET zone_id='{s.v['z3']}', host_type='gateway', gateway_order=5, ip='10.0.0.1', port=22 WHERE id='{FIX['ha']}'")
    h.same("chain z3", "GET", "/api/v1/internal/zones/@z3/gateway-chain")
    h.same("chain z2", "GET", "/api/v1/internal/zones/@z2/gateway-chain")
    h.same("chain z1", "GET", "/api/v1/internal/zones/@z1/gateway-chain")
    h.same("chain unknown", "GET", "/api/v1/internal/zones/nope/gateway-chain")
    h.same("gw delete wrong zone", "DELETE", Z + "/@z2/gateways/@w1", user=U)
    h.same("gw delete", "DELETE", Z + "/@z2/gateways/@w3", user=U, expect=204)
    h.same("zone delete with children", "DELETE", Z + "/@z1", user=U)
    h.same("zone delete leaf", "DELETE", Z + "/@z4", user=U)
    h.same("zone delete 404", "DELETE", Z + "/@z4", user=U)
    h.same("zone delete not admin", "DELETE", Z + "/@z3", user=USER)
    h.stubs_same("zones")
    db_same(h, "after zones")


def swap_rows(h, pair, table, where_var, cols):
    """Exchange the secret columns of one row between the two databases: each side must then open
    what the other wrote."""
    py, rs = h.pairs[pair]
    sel = ", ".join(cols)
    w = "id = $1" if where_var else "true"
    a = sql(py.db, f"SELECT {sel} FROM {table} WHERE {w}", *([py.v[where_var]] if where_var else []))
    b = sql(rs.db, f"SELECT {sel} FROM {table} WHERE {w}", *([rs.v[where_var]] if where_var else []))
    h.ok(f"swap {table} {where_var}: rows present", len(a) == 1 and len(b) == 1, f"{len(a)} {len(b)}")
    if not (a and b):
        return
    sets = ", ".join(f"{c} = ${i + 1}" for i, c in enumerate(cols))
    n = len(cols) + 1
    w2 = f"id = ${n}" if where_var else "true"
    sql(py.db, f"UPDATE {table} SET {sets} WHERE {w2}", *[b[0][c] for c in cols], *([py.v[where_var]] if where_var else []))
    sql(rs.db, f"UPDATE {table} SET {sets} WHERE {w2}", *[a[0][c] for c in cols], *([rs.v[where_var]] if where_var else []))


def other(h, pair):
    py, rs = h.pairs[pair]
    return lambda s: rs if s is py else py


@section
def env_crypto(h):
    """Byte compatibility of what each side writes under KMS_PROVIDER=env, both directions, and the
    pre-envelope (NULL wrapped_dek) rows written by 2.x/3.0."""
    from libs.dbcore import derive_key, encrypt_secret
    h.stub_reset()
    key = derive_key(os.environ["ZA_VAULT_PASSWORD"], os.environ["ZA_VAULT_SALT"])
    S = "/api/v1/internal/credentials/@{}/secret"
    for var in ("c2", "c3", "c4", "cs3"):
        swap_rows(h, "m", "za_credentials", var, ["secret_ciphertext", "wrapped_dek"])
        h.same(f"cross-read credential {var}", "GET", S.format(var), caller=AUTO, expect=200)
    swap_rows(h, "m", "za_credential_templates", "t2", ["secret_ciphertext", "wrapped_dek"])
    h.same("cross-read template", "GET", "/api/v1/credential-templates/@t2/reveal", user=elevated(),
           headers={"X-Reveal-Token": lambda s: reveal_token(s.v["t2"])}, expect=200)
    h.same("cross-copy from template", "POST", "/api/v1/credentials", user=ADMIN, expect=201, store="cx1",
           body={"username": "eve", "template_id": "@t2", "secret_type": "ssh_key"})
    # legacy rows: secret under the .env key directly, no wrapped DEK
    legacy = encrypt_secret(json.dumps({"password": "legacy-pw"}), key)
    for s in h.pairs["m"]:
        s.v["lg"] = "00000000-0000-4000-8000-0000000000c1"
        s.v["bad"] = "00000000-0000-4000-8000-0000000000c2"
        s.v["badp"] = "00000000-0000-4000-8000-0000000000c3"
        s.v["lt"] = "00000000-0000-4000-8000-0000000000c4"
        sql(s.db, "INSERT INTO za_credentials (id, name, username, secret_type, secret_ciphertext, wrapped_dek, credential_scope,"
                  " is_default, is_sudo, is_push_account, created_at, updated_at) VALUES ($1, 'legacy', 'old', 'password', $2, NULL,"
                  " 'host', false, false, false, now(), now()), ($3, 'bad', 'x', 'password', 'AAAA', 'kp1:env:AAAA', 'host', false,"
                  " false, false, now(), now()), ($4, 'badp', 'x', 'password', $2, 'kp1:hsm:abc', 'host', false, false, false, now(), now())",
            s.v["lg"], legacy, s.v["bad"], s.v["badp"])
        sql(s.db, "INSERT INTO za_credential_templates (id, name, secret_type, description, default_username, default_params,"
                  " push_enabled, secret_ciphertext, wrapped_dek, created_at) VALUES ($1, 'legacy-t', 'password', '', 'lu', '{}', false,"
                  " $2, NULL, now())", s.v["lt"], legacy)
    h.same("legacy credential", "GET", "/api/v1/internal/credentials/@lg/secret", caller=AUTO, expect=200)
    h.same("undecryptable credential", "GET", "/api/v1/internal/credentials/@bad/secret", caller=AUTO)
    h.same("unknown provider credential", "GET", "/api/v1/internal/credentials/@badp/secret", caller=AUTO)
    h.same("undecryptable reveal", "GET", "/api/v1/credentials/@bad/reveal", user=elevated(),
           headers={"X-Reveal-Token": lambda s: reveal_token(s.v["bad"])})
    h.same("legacy template reveal", "GET", "/api/v1/credential-templates/@lt/reveal", user=elevated(),
           headers={"X-Reveal-Token": lambda s: reveal_token(s.v["lt"])}, expect=200)
    h.same("copy from legacy template", "POST", "/api/v1/credentials", user=ADMIN, expect=201, store="cx2",
           body={"username": "frank", "template_id": "@lt"})
    for s in h.pairs["m"]:
        sql(s.db, "UPDATE za_credential_templates SET secret_ciphertext='AAAA', wrapped_dek='kp1:env:AAAA' WHERE id=$1", s.v["lt"])
    h.same("copy from broken template", "POST", "/api/v1/credentials", user=ADMIN, body={"username": "g", "template_id": "@lt"})
    h.same("rotate archives legacy", "PUT", "/api/v1/internal/credentials/@lg/secret", caller=AUTO,
           body={"secret": {"password": "new-pw-1"}}, expect=204)
    h.same("legacy history", "GET", "/api/v1/credentials/@lg/history", user=ADMIN)
    # log backend secrets: env writes them without a wrapped DEK (3.0 format)
    h.same("log put secrets", "PUT", "/api/v1/log-backend", user=ADMIN, body={"es_api_key": "es-k", "s3_secret_access_key": "s3-k"})
    swap_rows(h, "m", "za_log_backend_config", None, ["es_api_key", "es_api_key_dek", "s3_secret_access_key", "s3_secret_access_key_dek"])
    h.same("cross-read log secrets", "GET", "/api/v1/log-backend/internal/shipping")
    for s in h.pairs["m"]:
        sql(s.db, "UPDATE za_log_backend_config SET es_api_key='garbage'")
    h.same("log secret unreadable", "GET", "/api/v1/log-backend/internal/shipping")
    h.same("log test unreadable", "POST", "/api/v1/log-backend/test", user=ADMIN)
    h.same("log put back", "PUT", "/api/v1/log-backend", user=ADMIN, body={"es_api_key": ""})
    h.stubs_same("env crypto")
    db_same(h, "after env crypto")


FIELD = "/api/v1/internal/vault"


def field_hdr(**kw):
    return {"X-Vault-Field-Token": field_token(**kw)}


def vault_field(h, pair):
    ID = ("identity-service", "inventory-service")
    h.same("field seal", "POST", FIELD + "/seal-field", pair, svc=ID, headers=field_hdr(), body={"plaintext": "totp-seed-ÄÖ"})
    out = []
    for s in h.pairs[pair]:
        st, _, t = s.req("POST", FIELD + "/seal-field", svc=ID, headers=field_hdr(), body={"plaintext": "mail-pw"})
        s.v["fct"] = json.loads(t) if st == 200 else {}
        out.append(st)
    h.ok(f"{pair}: field seal for cross-check", out == [200, 200], str(out))
    o = other(h, pair)
    h.same("field open own", "POST", FIELD + "/open-field", pair, svc=ID, headers=field_hdr(), body=lambda s: s.v["fct"])
    h.same("field open other side's", "POST", FIELD + "/open-field", pair, svc=ID, headers=field_hdr(), body=lambda s: o(s).v["fct"])
    h.same("field open garbage", "POST", FIELD + "/open-field", pair, svc=ID, headers=field_hdr(),
           body={"ciphertext": "AAAA", "wrapped_dek": "kp1:env:AAAA"})
    h.same("field open credential domain", "POST", FIELD + "/open-field", pair, svc=ID, headers=field_hdr(),
           body=lambda s: {"ciphertext": sql(s.db, "SELECT secret_ciphertext FROM za_credentials WHERE wrapped_dek IS NOT NULL LIMIT 1")[0]["secret_ciphertext"]
                           if sql(s.db, "SELECT 1 FROM za_credentials WHERE wrapped_dek IS NOT NULL LIMIT 1") else "AAAA",
                           "wrapped_dek": (sql(s.db, "SELECT wrapped_dek FROM za_credentials WHERE wrapped_dek IS NOT NULL LIMIT 1") or [{"wrapped_dek": "x"}])[0]["wrapped_dek"]})
    for i, b in enumerate([{"plaintext": ""}, {"plaintext": "x" * 8193}, {}, {"plaintext": 1}, {"plaintext": "x" * 8192}]):
        h.same(f"field seal invalid {i}", "POST", FIELD + "/seal-field", pair, svc=ID, headers=field_hdr(), body=b)
    for i, b in enumerate([{"ciphertext": "", "wrapped_dek": "x"}, {"ciphertext": "x"}, {"ciphertext": "x", "wrapped_dek": "y" * 8193}]):
        h.same(f"field open invalid {i}", "POST", FIELD + "/open-field", pair, svc=ID, headers=field_hdr(), body=b)
    h.same("field no field token", "POST", FIELD + "/seal-field", pair, svc=ID, body={"plaintext": "x"})
    h.same("field wrong field secret", "POST", FIELD + "/seal-field", pair, svc=ID, headers=field_hdr(secret="nope"), body={"plaintext": "x"})
    h.same("field token wrong aud", "POST", FIELD + "/seal-field", pair, svc=ID, headers=field_hdr(aud="x"), body={"plaintext": "x"})
    h.same("field caller not identity", "POST", FIELD + "/seal-field", pair, svc=("terminal-service", "inventory-service"),
           headers=field_hdr(iss="terminal-service"), body={"plaintext": "x"})
    h.same("field issuers differ", "POST", FIELD + "/seal-field", pair, svc=ID, headers=field_hdr(iss="posture-service"), body={"plaintext": "x"})
    h.same("field no service token", "POST", FIELD + "/seal-field", pair, svc=False, headers=field_hdr(), body={"plaintext": "x"})
    h.same("field token no iss", "POST", FIELD + "/seal-field", pair, svc=jwt.encode({"aud": "inventory-service"}, SVC_SECRET),
           headers=field_hdr(), body={"plaintext": "x"})


def local_routes_basics(h, pair):
    h.same("local status direct (not loopback)", "GET", "/internal/vault/status", pair, svc=False)
    h.same("local status no token", "GET", "/internal/vault/status", pair, svc=False, relay=True, headers={"X-Relay-Token": "omit"})
    h.same("local status wrong token", "GET", "/internal/vault/status", pair, svc=False, relay=True, headers={"X-Relay-Token": "nope"})
    h.same("local status non-ascii token", "GET", "/internal/vault/status", pair, svc=False, relay=True, headers={"X-Relay-Token": "né".encode()})
    h.same("local status forwarded-for", "GET", "/internal/vault/status", pair, svc=False, relay=True, headers={"X-Forwarded-For": "10.1.2.3"})
    h.same("local status forwarded-for loopback", "GET", "/internal/vault/status", pair, svc=False, relay=True, headers={"X-Forwarded-For": "127.0.0.1"})
    h.same("local status forwarded chain", "GET", "/internal/vault/status", pair, svc=False, relay=True, headers={"X-Forwarded-For": "10.1.2.3, 127.0.0.1"})
    h.same("local status", "GET", "/internal/vault/status", pair, svc=False, relay=True, expect=200)
    h.same("service status", "GET", FIELD + "/status", pair, expect=200)
    h.same("service status no token", "GET", FIELD + "/status", pair, svc=False)
    h.same("health", "GET", "/health", pair, svc=False)


@section
def vault_env(h):
    h.stub_reset()
    local_routes_basics(h, "m")
    vault_field(h, "m")
    # rewrap / check on env
    for s in h.pairs["m"]:
        r = sql(s.db, "SELECT secret_ciphertext, wrapped_dek FROM za_credentials WHERE id=$1", s.v["c1"])[0]
        s.v["ct"], s.v["wd"] = r["secret_ciphertext"], r["wrapped_dek"]
    h.same("rewrap env->env", "POST", "/internal/vault/rewrap", relay=True, svc=False, body={"wrapped_dek": "@wd", "to": "env"})
    h.same("rewrap unknown provider", "POST", "/internal/vault/rewrap", relay=True, svc=False, body={"wrapped_dek": "@wd", "to": "hsm"})
    h.same("rewrap garbage", "POST", "/internal/vault/rewrap", relay=True, svc=False, body={"wrapped_dek": "kp1:env:AAAA", "to": "env"})
    h.same("rewrap not kp1", "POST", "/internal/vault/rewrap", relay=True, svc=False, body={"wrapped_dek": "AAAA", "to": "env"})
    h.same("rewrap to sealed (uninitialised)", "POST", "/internal/vault/rewrap", relay=True, svc=False, body={"wrapped_dek": "@wd", "to": "sealed"})
    h.same("rewrap to transit (unconfigured)", "POST", "/internal/vault/rewrap", relay=True, svc=False, body={"wrapped_dek": "@wd", "to": "vault_transit"})
    for i, b in enumerate([{}, {"wrapped_dek": "", "to": "env"}, {"wrapped_dek": "x", "to": ""}, {"wrapped_dek": "x", "to": "e" * 41}]):
        h.same(f"rewrap invalid {i}", "POST", "/internal/vault/rewrap", relay=True, svc=False, body=b)
    # a DEK wrapped by vault_transit on a service where Vault is not configured
    h.same("transit-dek cred", "POST", "/api/v1/credentials", user=ADMIN, expect=201, store="ctr",
           body={"username": "tr", "secret": {"password": "Tr-Pass-123!"}})
    for s in h.pairs["m"]:
        sql(s.db, "UPDATE za_credentials SET wrapped_dek = 'kp1:vault_transit:vault:v1:' || wrapped_dek WHERE id=$1", s.v["ctr"])
        r = sql(s.db, "SELECT secret_ciphertext, wrapped_dek FROM za_credentials WHERE id=$1", s.v["ctr"])[0]
        s.v["trct"], s.v["trwd"] = r["secret_ciphertext"], r["wrapped_dek"]
    h.same("transit-dek secret read (unconfigured)", "GET", "/api/v1/internal/credentials/@ctr/secret", caller=AUTO)
    h.same("transit-dek check (unconfigured)", "POST", "/internal/vault/check", relay=True, svc=False, body={"ciphertext": "@trct", "wrapped_dek": "@trwd"})
    h.same("transit-dek rewrap (unconfigured)", "POST", "/internal/vault/rewrap", relay=True, svc=False, body={"wrapped_dek": "@trwd", "to": "env"})
    h.same("transit-dek cred delete", "DELETE", "/api/v1/credentials/@ctr", user=ADMIN, expect=204)
    h.same("check ok", "POST", "/internal/vault/check", relay=True, svc=False, body={"ciphertext": "@ct", "wrapped_dek": "@wd"})
    h.same("check wrong purpose", "POST", "/internal/vault/check", relay=True, svc=False,
           body={"ciphertext": "@ct", "wrapped_dek": "@wd", "purpose": "identity-field"})
    h.same("check garbage", "POST", "/internal/vault/check", relay=True, svc=False, body={"ciphertext": "AAAA", "wrapped_dek": "@wd"})
    h.same("check unknown provider", "POST", "/internal/vault/check", relay=True, svc=False, body={"ciphertext": "AAAA", "wrapped_dek": "kp1:zz:x"})
    h.same("check sealed provider", "POST", "/internal/vault/check", relay=True, svc=False, body={"ciphertext": "AAAA", "wrapped_dek": "kp1:sealed:AAAA"})
    for i, b in enumerate([{}, {"ciphertext": "", "wrapped_dek": "x"}, {"ciphertext": "x", "wrapped_dek": "x", "purpose": "p" * 41}]):
        h.same(f"check invalid {i}", "POST", "/internal/vault/check", relay=True, svc=False, body=b)
    h.same("seal on env (uninitialised)", "POST", "/internal/vault/seal", relay=True, svc=False)
    h.same("unseal on env (uninitialised)", "POST", "/internal/vault/unseal", relay=True, svc=False, body={"share": "x"})
    h.stubs_same("vault env")
    db_same(h, "after vault env")


def share_shape(text):
    try:
        d = json.loads(text)
    except Exception:  # noqa: BLE001
        return text
    if isinstance(d, dict) and isinstance(d.get("shares"), list):
        # srk1-<k>-<x>-<base32 body>-<check>: the random parts by length and alphabet
        d["shares"] = ["-".join(p if i < 3 else f"<{len(p)}:{bool(re.fullmatch(r'[a-z2-7]+|[0-9a-f]+', p))}>"
                                for i, p in enumerate(x.split("-"))) for x in d["shares"]]
    return json.dumps(d)


@section
def vault_sealed(h):
    P = "s"
    h.stub_reset(P)
    local_routes_basics(h, P)
    h.same("sealed: cred create uninitialised", "POST", "/api/v1/credentials", P, user=ADMIN,
           body={"username": "x", "secret": {"password": "pw"}})
    h.same("sealed: unseal uninitialised", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "x"})
    for i, b in enumerate([{"shares": 1}, {"shares": 17}, {"threshold": 1}, {"shares": 3, "threshold": 5}, {"shares": "x"},
                           {"shares": 2.5}, [], {"threshold": 17, "shares": 16}]):
        h.same(f"sealed: init invalid {i}", "POST", "/internal/vault/init", P, relay=True, svc=False, body=b)
    outs = []
    for s in h.pairs[P]:
        st, hd, t = s.req("POST", "/internal/vault/init", relay=True, svc=False, body={"shares": 3, "threshold": 2})
        outs.append((st, share_shape(t)))
        s.v["shares"] = json.loads(t).get("shares", []) if st == 200 else []
    h.ok("sealed: init", outs[0] == outs[1] and outs[0][0] == 200, str(outs))
    cov_note(h.pairs[P][0], "POST", "/internal/vault/init", {}, outs[0][0])
    h.same("sealed: init again", "POST", "/internal/vault/init", P, relay=True, svc=False, body={})
    py, rs = h.pairs[P]
    rs.v["own_shares"] = rs.v["shares"]
    # one master key for both sides: the Python side's
    meta = sql(py.db, "SELECT key_check, threshold, shares FROM za_vault_meta")[0]
    sql(rs.db, "UPDATE za_vault_meta SET key_check=$1, threshold=$2, shares=$3", meta["key_check"], meta["threshold"], meta["shares"])
    rs.v["shares"] = py.v["shares"]
    h.same("sealed: local status", "GET", "/internal/vault/status", P, svc=False, relay=True)
    h.same("sealed: service status", "GET", FIELD + "/status", P)
    for s in h.pairs[P]:
        s.v["s0"], s.v["s1"], s.v["s2"] = s.v["shares"][:3]
        s.v["o0"], s.v["o1"] = rs.v["own_shares"][:2]
        s.v["s0sp"] = " " + s.v["shares"][0].upper().replace("-", " - ") + "\n"
    for i, sh in enumerate(["garbage", "srs1-2-1-aaaa-bbbb", "", "x" * 401, "@s0x"]):
        h.same(f"sealed: unseal bad share {i}", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": sh})
    h.same("sealed: unseal 1", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "@s0sp"})
    h.same("sealed: unseal repeat", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "@s0"})
    h.same("sealed: still sealed read", "GET", FIELD + "/status", P)
    h.same("sealed: unseal 2", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "@s2"})
    h.same("sealed: unseal when open", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "@s1"})
    h.same("sealed: health open", "GET", "/health", P, svc=False)
    h.same("sealed: cred create", "POST", "/api/v1/credentials", P, user=ADMIN, expect=201, store="k1",
           body={"username": "root", "secret": {"password": "sealed-pw"}})
    h.same("sealed: tmpl create", "POST", "/api/v1/credential-templates", P, user=ADMIN, expect=201, store="kt",
           body={"name": "kt", "secret_type": "ssh_key", "secret": {"private_key": "K"}})
    h.same("sealed: log put", "PUT", "/api/v1/log-backend", P, user=ADMIN, body={"es_api_key": "es-sealed", "s3_secret_access_key": "s3-s"})
    swap_rows(h, P, "za_credentials", "k1", ["secret_ciphertext", "wrapped_dek"])
    swap_rows(h, P, "za_credential_templates", "kt", ["secret_ciphertext", "wrapped_dek"])
    swap_rows(h, P, "za_log_backend_config", None, ["es_api_key", "es_api_key_dek", "s3_secret_access_key", "s3_secret_access_key_dek"])
    h.same("sealed: cross-read credential", "GET", "/api/v1/internal/credentials/@k1/secret", P, caller=AUTO, expect=200)
    h.same("sealed: cross-read template", "GET", "/api/v1/credential-templates/@kt/reveal", P, user=elevated(),
           headers={"X-Reveal-Token": lambda s: reveal_token(s.v["kt"])}, expect=200)
    h.same("sealed: cross-read log secrets", "GET", "/api/v1/log-backend/internal/shipping", P, expect=200)
    vault_field(h, P)
    for s in h.pairs[P]:
        r = sql(s.db, "SELECT secret_ciphertext, wrapped_dek FROM za_credentials WHERE id=$1", s.v["k1"])[0]
        s.v["ct"], s.v["wd"] = r["secret_ciphertext"], r["wrapped_dek"]
    h.same("sealed: rewrap to env", "POST", "/internal/vault/rewrap", P, relay=True, svc=False, body={"wrapped_dek": "@wd", "to": "env"})
    outs = []
    for s in h.pairs[P]:
        st, _, t = s.req("POST", "/internal/vault/rewrap", relay=True, svc=False, body={"wrapped_dek": s.v["wd"], "to": "env"})
        s.v["wd_env"] = json.loads(t).get("wrapped_dek", "") if st == 200 else ""
    o = other(h, P)
    h.same("sealed: check rewrapped (other side's)", "POST", "/internal/vault/check", P, relay=True, svc=False,
           body=lambda s: {"ciphertext": o(s).v["ct"], "wrapped_dek": o(s).v["wd_env"]})
    h.same("sealed: check", "POST", "/internal/vault/check", P, relay=True, svc=False, body={"ciphertext": "@ct", "wrapped_dek": "@wd"})
    h.same("sealed: seal", "POST", "/internal/vault/seal", P, relay=True, svc=False)
    h.same("sealed: seal again", "POST", "/internal/vault/seal", P, relay=True, svc=False)
    h.same("sealed: read while sealed", "GET", "/api/v1/internal/credentials/@k1/secret", P, caller=AUTO)
    h.same("sealed: reveal while sealed", "GET", "/api/v1/credentials/@k1/reveal", P, user=elevated(),
           headers={"X-Reveal-Token": lambda s: reveal_token(s.v["k1"])})
    h.same("sealed: create while sealed", "POST", "/api/v1/credentials", P, user=ADMIN, body={"username": "x", "secret": {"password": "pw"}})
    h.same("sealed: log shipping while sealed", "GET", "/api/v1/log-backend/internal/shipping", P)
    h.same("sealed: log put while sealed", "PUT", "/api/v1/log-backend", P, user=ADMIN, body={"es_api_key": "x"})
    h.same("sealed: field seal while sealed", "POST", FIELD + "/seal-field", P, svc=("identity-service", "inventory-service"),
           headers=field_hdr(), body={"plaintext": "x"})
    h.same("sealed: rewrap while sealed", "POST", "/internal/vault/rewrap", P, relay=True, svc=False, body={"wrapped_dek": "@wd", "to": "env"})
    h.same("sealed: check while sealed", "POST", "/internal/vault/check", P, relay=True, svc=False, body={"ciphertext": "@ct", "wrapped_dek": "@wd"})
    h.same("sealed: health sealed", "GET", "/health", P, svc=False)
    h.same("sealed: wrong vault share 1", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "@o0"})
    h.same("sealed: wrong vault share 2", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "@o1"})
    h.same("sealed: status after wrong", "GET", "/internal/vault/status", P, svc=False, relay=True)
    h.same("sealed: unseal again 1", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "@s1"})
    h.same("sealed: unseal again 2", "POST", "/internal/vault/unseal", P, relay=True, svc=False, body={"share": "@s2"})
    h.same("sealed: read after unseal", "GET", "/api/v1/internal/credentials/@k1/secret", P, caller=AUTO, expect=200)
    with open(os.path.expanduser("~/inv-shares.txt"), "w") as f:  # for the console-tool phase of the run script
        f.write("\n".join(py.v["shares"]) + "\n")
    h.stubs_same("sealed", P)
    db_same(h, "after sealed", P)


@section
def vault_transit(h):
    P = "t"
    h.stub_reset(P)
    h.same("transit: service status", "GET", FIELD + "/status", P)
    h.same("transit: health", "GET", "/health", P, svc=False)
    h.stubs_same("transit: status probe", P)
    h.same("transit: cred create", "POST", "/api/v1/credentials", P, user=ADMIN, expect=201, store="v1",
           body={"username": "root", "secret": {"password": "transit-pw"}})
    h.same("transit: read", "GET", "/api/v1/internal/credentials/@v1/secret", P, caller=AUTO, expect=200)
    h.stubs_same("transit: wrap/unwrap", P)
    swap_rows(h, P, "za_credentials", "v1", ["secret_ciphertext", "wrapped_dek"])
    h.same("transit: cross-read", "GET", "/api/v1/internal/credentials/@v1/secret", P, caller=AUTO, expect=200)
    vault_field(h, P)
    h.stubs_same("transit: field", P)
    h.same("transit: log put", "PUT", "/api/v1/log-backend", P, user=ADMIN, body={"es_api_key": "es-t"})
    h.same("transit: log shipping", "GET", "/api/v1/log-backend/internal/shipping", P)
    h.stubs_same("transit: log", P, distinct=True)
    for s in h.pairs[P]:  # from here on the shipper's tick must not decrypt through the stub
        sql(s.db, "DELETE FROM za_log_backend_config")
    h.stub_ctl(P, transit_403_first=1)
    h.same("transit: 403 then AppRole login", "GET", "/api/v1/internal/credentials/@v1/secret", P, caller=AUTO)
    h.stubs_same("transit: relogin", P)
    h.stub_ctl(P, transit_403_first=2)
    h.same("transit: 403 twice", "GET", "/api/v1/internal/credentials/@v1/secret", P, caller=AUTO)
    h.stubs_same("transit: denied", P)
    h.stub_ctl(P, transit_403_first=1, approle_status=400)
    h.same("transit: AppRole refused", "GET", "/api/v1/internal/credentials/@v1/secret", P, caller=AUTO)
    h.stubs_same("transit: approle refused", P)
    h.stub_ctl(P, transit_fail_first=2)
    h.same("transit: two 503s then ok", "GET", "/api/v1/internal/credentials/@v1/secret", P, caller=AUTO)
    h.stubs_same("transit: retries", P)
    for s in h.pairs[P]:
        r = sql(s.db, "SELECT wrapped_dek FROM za_credentials WHERE id=$1", s.v["v1"])[0]
        s.v["wd"] = r["wrapped_dek"]
    h.same("transit: rewrap to env", "POST", "/internal/vault/rewrap", P, relay=True, svc=False, body={"wrapped_dek": "@wd", "to": "env"})
    h.same("transit: rewrap env->transit", "POST", "/internal/vault/rewrap", P, relay=True, svc=False, body={"wrapped_dek": "@wd", "to": "vault_transit"})
    for s in h.pairs[P]:
        sql(s.db, "UPDATE za_credentials SET wrapped_dek='kp1:vault_transit:bogus' WHERE id=$1", s.v["v1"])
    h.same("transit: vault rejects ciphertext", "GET", "/api/v1/internal/credentials/@v1/secret", P, caller=AUTO)
    h.stubs_same("transit: rejected", P)
    h.stub_ctl(P, transit_status=503)
    h.same("transit: vault down (create)", "POST", "/api/v1/credentials", P, user=ADMIN, body={"username": "x", "secret": {"password": "y"}})
    h.same("transit: breaker open", "POST", "/api/v1/credentials", P, user=ADMIN, body={"username": "x", "secret": {"password": "y"}})
    h.stubs_same("transit: down", P)
    time.sleep(5.5)
    h.stub_ctl(P, transit_status=200)
    h.same("transit: after breaker", "POST", "/api/v1/credentials", P, user=ADMIN, expect=201, store="v2",
           body={"username": "z", "secret": {"password": "y"}})
    h.stubs_same("transit: recovered", P)
    db_same(h, "after transit", P)


@section
def nokeys(h):
    P = "n"
    h.stub_reset(P)
    h.same("nokeys: user request refused", "GET", "/api/v1/hosts", P, user=ADMIN)
    h.same("nokeys: no user", "GET", "/api/v1/hosts", P)
    h.same("nokeys: reader caller", "GET", "/api/v1/hosts", P, caller=("posture-service", "inventory-service/read"))
    h.same("nokeys: credential caller", "GET", "/api/v1/internal/credentials/x/secret", P, caller=AUTO)
    h.same("nokeys: weak-count", "GET", "/api/v1/internal/credentials/weak-count", P, caller=AUTO)
    h.same("nokeys: secret put", "PUT", "/api/v1/internal/credentials/x/secret", P, caller=AUTO, body={"secret": {}})
    h.same("nokeys: cred list caller", "GET", "/api/v1/credentials", P, caller=AUTO)
    h.same("nokeys: field api", "POST", FIELD + "/seal-field", P, svc=("identity-service", "inventory-service"),
           headers=field_hdr(), body={"plaintext": "x"})
    h.same("nokeys: field api bad body", "POST", FIELD + "/seal-field", P, svc=("identity-service", "inventory-service"),
           headers=field_hdr(), body={})
    h.same("nokeys: health", "GET", "/health", P, svc=False)
    h.same("nokeys: zones without user", "GET", "/api/v1/zones", P)
    h.stub_ctl(P, job_templates=[{"id": "jt-1", "action_type": "rotate_secret"}])
    h.same("nokeys: rotate without signing key", "POST", "/api/v1/credentials/@c1/rotate", P, body={},
           headers={"X-Gateway-Identity": "x"})
    h.stubs_same("nokeys", P)


# ---------------------------------------------------------------- main
def main():
    h = H()
    env = os.environ
    mk = lambda tag, url, stub, relay, db: Side(tag, url, stub, relay, db, stub.split("//")[1])
    pairs = {
        "m": ("sr-inv-py", "sr-inv-rs", "sr_inv_py", "sr_inv_rs"),
        "s": ("sr-inv-py-s", "sr-inv-rs-s", "sr_inv_py_s", "sr_inv_rs_s"),
        "t": ("sr-inv-py-t", "sr-inv-rs-t", "sr_inv_py_t", "sr_inv_rs_t"),
        "n": ("sr-inv-py-n", "sr-inv-rs-n", "sr_inv_py", "sr_inv_rs"),
    }
    for k, (a, b, da, db) in pairs.items():
        h.pairs[k] = (mk("py", f"http://{a}:8102", "http://sr-inv-stub-py:8000", f"http://{a}:9102", da),
                      mk("rs", f"http://{b}:8102", "http://sr-inv-stub-rs:8000", f"http://{b}:9102", db))
    # the "n" pair shares the main databases and their ids
    h.pairs["n"][0].v = h.pairs["m"][0].v
    h.pairs["n"][1].v = h.pairs["m"][1].v
    h.pairs["n"][0].ids = h.pairs["m"][0].ids
    h.pairs["n"][1].ids = h.pairs["m"][1].ids
    for fn in SECTIONS:
        if ONLY and fn.__name__ not in ONLY.split(","):
            continue
        t0 = time.time()
        f0 = h.fails
        try:
            fn(h)
        except Exception:  # noqa: BLE001
            h.ok(f"section {fn.__name__} crashed", False, traceback.format_exc())
        print(f"-- {fn.__name__}: {h.checks} checks so far, {h.fails - f0} new fails, {time.time() - t0:.1f}s")
        sys.stdout.flush()
    if not ONLY:
        coverage(h)
    for label, why in h.known:
        print("KNOWN-DIFF", label, "-", why)
    print(f"checks: {h.checks}  routes exercised: {len(COVERED)}/{len(ROUTES)}  known differences: {len(h.known)}")
    print(f"FAILS: {h.fails}")


if __name__ == "__main__":
    main()
