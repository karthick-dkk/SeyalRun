import jwt,time,httpx,uuid,subprocess,boto3
S="interop-secret-interop-secret-1234"
H={"X-Service-Token":jwt.encode({"iss":"x","aud":"recording-service","exp":int(time.time())+600},S,algorithm="HS256")}
import os
AH={**H,"X-User-Id":"u","X-User-Role":"admin"}
RS=os.environ.get("TARGET","http://127.0.0.1:8204")  # TARGET=http://127.0.0.1:8104 runs it against Python
PSQL=["/opt/homebrew/opt/postgresql@18/bin/psql","-h","127.0.0.1","-p","55432","-U","seyalrun","seyalrun_terminal","-Atc"]
s3=boto3.client("s3",endpoint_url="http://127.0.0.1:59000",aws_access_key_id="k",aws_secret_access_key="s",region_name="us-east-1")
def sql(q): return subprocess.check_output(PSQL+[q]).decode().strip()
def ok(n,c,x=""): print(("PASS " if c else "FAIL ")+n,"" if c else x)
frames=[{"t":1,"d":"secret","k":"o"}]
# Needs core/ on PYTHONPATH; the services hold CALLER_TEST_PRIV's public half as TERMINAL_/AUTOMATION_SIGNING_PUB.
def sig(svc):
    import os; from libs.servicetoken.reader import read_header  # noqa: E401,E702
    return {**H,**read_header(svc,"recording-service",os.environ["CALLER_TEST_PRIV"])}
sid=str(uuid.uuid4()); httpx.post(RS+"/api/v1/internal/recordings",headers=sig("terminal-service"),json={"session_id":sid,"frames":frames,"duration_seconds":1}).raise_for_status()
sql(f"update za_recordings set created_at=now()-interval '30 days' where session_id='{sid}'")
httpx.post(RS+"/api/v1/internal/housekeeping/tier",headers=sig("automation-service"),timeout=30)
rid,key=sql(f"select id,storage_key from za_recordings where session_id='{sid}'").split("|")
s3.head_object(Bucket="recs",Key=key); ok("tiered object exists",True)
sql(f"update za_recordings set created_at=now()-interval '120 days' where session_id='{sid}'")
r=httpx.post(RS+"/api/v1/internal/housekeeping/purge",headers=sig("automation-service"),timeout=30); ok("purge ok",r.status_code==200 and r.json()["purged"]>=1,r.text)
try: s3.head_object(Bucket="recs",Key=key); gone=False
except Exception: gone=True
ok("S3 object deleted by retention",gone)
row=sql(f"select storage_location,storage_key,format from za_recordings where session_id='{sid}'")
ok("row pointer cleared",row=="local||purged",row)
f=httpx.get(RS+f"/api/v1/recordings/{rid}/frames",headers=AH).json(); ok("frames empty after purge",f["frames"]==[],str(f))
# purged row that still points at S3 (e.g. S3 was down at purge time): reads blocked anyway
sid2=str(uuid.uuid4()); httpx.post(RS+"/api/v1/internal/recordings",headers=sig("terminal-service"),json={"session_id":sid2,"frames":frames,"duration_seconds":1}).raise_for_status()
sql(f"update za_recordings set created_at=now()-interval '30 days' where session_id='{sid2}'")
httpx.post(RS+"/api/v1/internal/housekeeping/tier",headers=sig("automation-service"),timeout=30)
rid2,key2=sql(f"select id,storage_key from za_recordings where session_id='{sid2}'").split("|")
sql(f"update za_recordings set format='purged' where session_id='{sid2}'")
f=httpx.get(RS+f"/api/v1/recordings/{rid2}/frames",headers=AH).json(); ok("purged+still-in-S3 row serves nothing",f["frames"]==[],str(f))

# a purged row whose S3 delete never happened is retried by the next purge
sql(f"update za_recordings set created_at=now()-interval '120 days' where session_id='{sid2}'")
httpx.post(RS+"/api/v1/internal/housekeeping/purge",headers=sig("automation-service"),timeout=30)
try: s3.head_object(Bucket="recs",Key=key2); gone2=False
except Exception: gone2=True
ok("orphaned object of an already-purged row is deleted on retry",gone2)
ok("its pointer is cleared",sql(f"select storage_location||storage_key from za_recordings where session_id='{sid2}'")=="local")
