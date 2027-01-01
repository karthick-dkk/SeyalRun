import jwt,time,httpx,uuid,subprocess,json,gzip,boto3
SECRET="interop-secret-interop-secret-1234"
tok=jwt.encode({"iss":"x","aud":"recording-service","exp":int(time.time())+600},SECRET,algorithm="HS256")
H={"X-Service-Token":tok}; AH={**H,"X-User-Id":"u","X-User-Role":"admin"}
PY,RS="http://127.0.0.1:8104","http://127.0.0.1:8204"
PSQL=["/opt/homebrew/opt/postgresql@18/bin/psql","-h","127.0.0.1","-p","55432","-U","seyalrun","seyalrun_terminal","-Atc"]
s3=boto3.client("s3",endpoint_url="http://127.0.0.1:59000",aws_access_key_id="k",aws_secret_access_key="s",region_name="us-east-1")
frames=[{"t":0.1,"d":"héllo 😀\n","k":"o"},{"t":2,"d":"x","k":"i"}]
# Needs core/ on PYTHONPATH; the services hold CALLER_TEST_PRIV's public half as TERMINAL_/AUTOMATION_SIGNING_PUB.
def sig(svc):
    import os; from libs.servicetoken.reader import read_header  # noqa: E401,E702
    return {**H,**read_header(svc,"recording-service",os.environ["CALLER_TEST_PRIV"])}
fails=0
def check(n,ok,x=""):
    global fails; fails+=(not ok); print(("PASS " if ok else "FAIL ")+n, "" if ok else x)
def row(sid): return subprocess.check_output(PSQL+[f"select id,storage_location,storage_key,frames::text,tiered_at is not null,format from za_recordings where session_id='{sid}'"]).decode().strip().split("|")
for tierer,tn in ((RS,"rust"),(PY,"python")):
    sids=[]
    for u in (PY,RS):
        sid=str(uuid.uuid4()); sids.append(sid)
        httpx.post(u+"/api/v1/internal/recordings",headers=sig("terminal-service"),json={"session_id":sid,"frames":frames,"duration_seconds":3.5}).raise_for_status()
        subprocess.check_call(PSQL+[f"update za_recordings set created_at=now()-interval '30 days' where session_id='{sid}'"])
    r=httpx.post(tierer+"/api/v1/internal/housekeeping/tier",headers=sig("automation-service"),timeout=30); check(f"{tn} tier call ok", r.status_code==200 and r.json().get("tiered",0)>=2, r.text)
    for sid in sids:
        rid,loc,key,fr,tiered,fmt=row(sid)
        check(f"{tn}-tiered row state {sid[:6]}", loc=="s3" and key==f"recordings/{rid}.json.gz" and fr.strip()=="[]" and tiered=="t" and fmt=="frames_v1", str((loc,key,fr,tiered,fmt)))
        obj=json.loads(gzip.decompress(s3.get_object(Bucket="recs",Key=key)["Body"].read()))
        check(f"{tn}-tiered object decodes {sid[:6]}", obj==frames, str(obj))
        for name,u in (("py",PY),("rs",RS)):
            r=httpx.get(u+f"/api/v1/recordings/{rid}/frames",headers=AH,timeout=30)
            check(f"{name} reads {tn}-tiered {sid[:6]}", r.status_code==200 and r.json()["frames"]==frames and r.json()["duration_seconds"]==3.5, r.text[:150])
# unreachable object -> 502 in both
sid=str(uuid.uuid4()); httpx.post(RS+"/api/v1/internal/recordings",headers=sig("terminal-service"),json={"session_id":sid,"frames":frames,"duration_seconds":1}).raise_for_status()
subprocess.check_call(PSQL+[f"update za_recordings set storage_location='s3',storage_key='recordings/missing.json.gz',frames='[]'::json where session_id='{sid}'"])
rid=row(sid)[0]
for name,u in (("py",PY),("rs",RS)):
    r=httpx.get(u+f"/api/v1/recordings/{rid}/frames",headers=AH,timeout=30)
    check(f"{name} missing object -> 502", r.status_code==502 and r.json()=={"detail":"tiered recording unavailable"}, r.text)
print("FAILS:",fails)
