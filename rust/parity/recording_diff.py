import jwt, time, json, httpx, uuid, os, asyncio
# Docker run (rust/parity/run_recording_parity.sh): executed inside the Python recording-service
# container, so DB_* / SERVICE_JWT_SECRET come from its environment.
SECRET=os.environ.get("SERVICE_JWT_SECRET","interop-secret-interop-secret-1234")
tok=jwt.encode({"iss":"api-gateway","aud":"recording-service","iat":int(time.time()),"exp":int(time.time())+60},SECRET,algorithm="HS256")
H={"X-Service-Token":tok}
PY,RS=os.environ.get("PY_URL","http://127.0.0.1:8104"),os.environ.get("RS_URL","http://127.0.0.1:8204")
# A user request must carry a gateway-signed identity (4.1). GATEWAY_TEST_PRIV is the private half of the
# key both services under test were started with as GATEWAY_SIGNING_PUB.
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)
ADMIN=gateway_identity_header("recording-service",{"X-User-Id":"u1","X-User-Role":"admin"},os.environ["GATEWAY_TEST_PRIV"])
frames=[{"t":0.1,"d":"héllo 😀 \"q\"\n","k":"o"},{"t":1e-5,"d":"x","k":"o","n":{"b":2,"a":[1.0,100.0,1e16,-0.0,None,True]}},{"t":2,"d":"","k":"i"}]
fails=0
def check(name, ok, extra=""):
    global fails; fails+= (not ok); print(("PASS " if ok else "FAIL ")+name, extra if not ok else "")
# Writes come from terminal-service, housekeeping from automation-service, each signed. Both services under
# test hold the public half of CALLER_TEST_PRIV as TERMINAL_SIGNING_PUB and AUTOMATION_SIGNING_PUB.
def caller(path):
    from libs.servicetoken.reader import read_header
    return read_header("automation-service" if "/housekeeping/" in path else "terminal-service","recording-service",os.environ["CALLER_TEST_PRIV"])
def call(m,u,path,**kw): return httpx.request(m,u+path,headers={**H,**caller(path)},timeout=10,**kw)
# 1. same payload through both writers -> same digest/size
sids={}
for name,u in (("py",PY),("rs",RS)):
    sid=str(uuid.uuid4()); sids[name]=sid
    r=call("POST",u,"/api/v1/internal/recordings",json={"session_id":sid,"frames":frames,"duration_seconds":12.34})
    check(f"{name} write 201", r.status_code==201 and r.json()["created"] is True, r.text)
import subprocess
def psql(sql, write=False):
    """One-column-per-field '|' joined rows, like psql -At; via asyncpg so no client binary is needed."""
    import asyncpg
    async def run():
        c=await asyncpg.connect(host=os.environ.get("DB_HOST","127.0.0.1"),port=int(os.environ.get("DB_PORT","5432")),user=os.environ.get("DB_USER","seyalrun"),password=os.environ.get("DB_PASSWORD",""),database=os.environ.get("TERMINAL_DB_NAME","seyalrun_terminal"),ssl=False)
        try:
            if write: await c.execute(sql); return ""
            rows=await c.fetch(sql)
            return "\n".join("|".join("" if v is None else ("t" if v is True else "f" if v is False else str(v)) for v in r.values()) for r in rows)
        finally: await c.close()
    return asyncio.run(run())
def row(sid):
    o=psql(f"select frames_sha256,size_bytes,duration_seconds,format from za_recordings where session_id='{sid}'")
    return o.split("|")
a,b=row(sids["py"]),row(sids["rs"])
check("digest+size+duration identical across writers", a==b, f"{a} vs {b}")
# 2. cross verify: each service verifies the other's row
for sid in sids.values():
    for name,u in (("py",PY),("rs",RS)):
        r=call("GET",u,f"/api/v1/internal/recordings/{sid}/verify"); j=r.json()
        check(f"{name} verifies {sid[:6]}", r.status_code==200 and j["ok"] is True, r.text)
# 3. upsert returns created False
for name,u in (("py",PY),("rs",RS)):
    r=call("POST",u,"/api/v1/internal/recordings",json={"session_id":sids[name],"frames":frames,"duration_seconds":1})
    check(f"{name} upsert created=false", r.status_code==201 and r.json()["created"] is False, r.text)
# 4. tamper detection
psql(f"update za_recordings set frames='[]'::json where session_id='{sids['py']}'", write=True)
for name,u in (("py",PY),("rs",RS)):
    j=call("GET",u,f"/api/v1/internal/recordings/{sids['py']}/verify").json()
    check(f"{name} detects tamper", j["ok"] is False and j["expected"]!=j["actual"], str(j))
# 5. error shapes
for name,u in (("py",PY),("rs",RS)):
    r=httpx.get(u+"/api/v1/internal/recordings/nope/verify")
    check(f"{name} no token 401", r.status_code==401 and r.json()=={"detail":"invalid service token"}, r.text)
    r=call("GET",u,"/api/v1/internal/recordings/nope/verify")
    check(f"{name} unknown 404", r.status_code==404 and r.json()=={"detail":"recording not found"}, r.text)
    r=call("GET",u,"/api/v1/recordings")
    check(f"{name} list needs user 401", r.status_code==401 and r.json()=={"detail":"missing user id"}, r.text)
    r=httpx.get(u+"/api/v1/recordings",headers={"X-Service-Token":jwt.encode({"iss":"x","aud":"other","exp":int(time.time())+60},SECRET,algorithm="HS256")})
    check(f"{name} wrong audience 401", r.status_code==401, r.text)
# 6. list/get/frames as admin (session-info upstream down -> None in both)
outs={}
for name,u in (("py",PY),("rs",RS)):
    hh={**H,**ADMIN}
    lst=httpx.get(u+"/api/v1/recordings",headers=hh,params={"session_id":sids["rs"]}).json()
    rid=lst[0]["id"]
    g=httpx.get(u+f"/api/v1/recordings/{rid}",headers=hh).json()
    f=httpx.get(u+f"/api/v1/recordings/{rid}/frames",headers=hh).json()
    outs[name]=(sorted(lst[0].keys()),sorted(g.keys()),f)
    check(f"{name} frames roundtrip", f["frames"]==frames and f["duration_seconds"]==1.0, str(f)[:200])
check("list/get key sets identical", outs["py"][:2]==outs["rs"][:2], str(outs))
# 7. purge + metrics + health shape
for name,u in (("py",PY),("rs",RS)):
    r=call("POST",u,"/api/v1/internal/housekeeping/purge"); check(f"{name} purge shape", set(r.json())=={"purged"}, r.text)
    m=httpx.get(u+"/metrics").json(); check(f"{name} metrics keys", set(m)=={"requests_total","errors_total","uptime_seconds"}, str(m))
    for path in ("/api/v1/internal/recordings","/api/v1/internal/housekeeping/purge","/api/v1/internal/housekeeping/tier"):
        r=httpx.post(u+path,headers=H,json={}); check(f"{name} {path} needs a signed caller", (r.status_code,r.json())==(403,{"detail":"missing X-Caller-Token"}), r.text)
        r=httpx.post(u+path,headers={**H,"X-Caller-Token":"x.y.z"},json={}); check(f"{name} {path} bad signature", (r.status_code,r.json())==(403,{"detail":"caller not accepted"}), r.text)
# 8. owner on the row (4.1): the session block is stored, served without asking
# terminal-service (down here), and identical across writers; a block for another
# session is ignored; an update without one keeps the owner.
def meta(sid): return {"id":sid,"user_id":"u-own","username":"alice","host_id":"h-1","host_name":"web1",
                       "status":"closed","started_at":"2026-12-07T10:00:00+00:00","ended_at":None}
own={}
for name,u in (("py",PY),("rs",RS)):
    sid=str(uuid.uuid4()); own[name]=sid
    r=call("POST",u,"/api/v1/internal/recordings",json={"session_id":sid,"frames":frames,"duration_seconds":2,"session":meta(sid)})
    check(f"{name} write with session 201", r.status_code==201, r.text)
    r=call("POST",u,"/api/v1/internal/recordings",json={"session_id":sid,"frames":frames,"duration_seconds":2})
    check(f"{name} update without session 201", r.status_code==201, r.text)
    bad=str(uuid.uuid4())
    call("POST",u,"/api/v1/internal/recordings",json={"session_id":bad,"frames":frames,"duration_seconds":2,"session":meta("other")})
    o=psql(f"select coalesce(owner_user_id,'-') from za_recordings where session_id='{bad}'")
    check(f"{name} ignores a session block for another session", o=="-", o)
    mal=str(uuid.uuid4())
    r=call("POST",u,"/api/v1/internal/recordings",json={"session_id":mal,"frames":frames,"duration_seconds":2,"session":{**meta(mal),"host_id":None}})
    o=psql(f"select coalesce(owner_user_id,'-'),size_bytes>0 from za_recordings where session_id='{mal}'")
    check(f"{name} malformed session block: recording kept, owner not set", r.status_code==201 and o=="-|t", r.text[:120]+" "+o)
def orow(sid): return psql(f"select owner_user_id,host_id,session_meta::jsonb::text from za_recordings where session_id='{sid}'")
a,b=orow(own["py"]).replace(own["py"],"SID"),orow(own["rs"]).replace(own["rs"],"SID")
check("owner/host/session_meta identical across writers", a==b and a.startswith("u-own|h-1|"), f"{a} vs {b}")
for name,u in (("py",PY),("rs",RS)):
    for sid in own.values():
        hh={**H,**ADMIN}
        lst=httpx.get(u+"/api/v1/recordings",headers=hh,params={"session_id":sid}).json()
        check(f"{name} serves stored session_info {sid[:6]}", lst and lst[0]["session_info"]==meta(sid), str(lst)[:200])
# 9. identity forgery (4.1): unsigned X-User-* headers are dropped, a token signed by another key is refused
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as _s
import base64 as _b64
_other=_b64.b64encode(Ed25519PrivateKey.generate().private_bytes(_s.Encoding.DER,_s.PrivateFormat.PKCS8,_s.NoEncryption())).decode()
FORGED=gateway_identity_header("recording-service",{"X-User-Id":"u1","X-User-Role":"admin"},_other)
for name,u in (("py",PY),("rs",RS)):
    r=httpx.get(u+"/api/v1/recordings",headers={**H,"X-User-Id":"u1","X-User-Role":"admin"})
    check(f"{name} unsigned X-User-* headers dropped (401)", r.status_code==401 and r.json()=={"detail":"missing user id"}, r.text)
    r=httpx.get(u+"/api/v1/recordings",headers={**H,**FORGED})
    check(f"{name} forged gateway identity refused (403)", r.status_code==403, f"{r.status_code} {r.text}")
    r=httpx.get(u+"/api/v1/recordings",headers=ADMIN)
    check(f"{name} signed identity without service token refused (401)", r.status_code==401, f"{r.status_code} {r.text}")
print("FAILS:",fails)
