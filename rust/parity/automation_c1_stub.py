"""Stub inventory + identity for the automation-service /internal + /test-connection parity
run (rust/parity/run_automation_c1.sh). One instance per side; it records every request.

Behaviour is keyed on ids so the scenario needs no setup calls:
  check-production : an id starting "prod" is production; "invdown" -> 500; "invjunk" -> 200 non-JSON;
                     "invlist" -> 200 JSON list (not a dict)
  users/{id}/roles : "admin*" / "ed-*" (the seeded templates' author) -> active admin; "user*" -> active operator; "inactive*" -> is_active false;
                     "idjunk*" -> 200 non-JSON; anything else -> 404
  authz/host-ids?user_id= : "user-nohost*" -> no host; "user-authzdown*" -> 500; "user-authzjunk*" -> 200 non-JSON;
                     "user-authzlist*" -> 200 JSON list; anyone else -> every id the scenarios name except
                     those starting "deny"
  authz/resolve?user_id=&host_id= : credential_ids = every id the scenarios name except those starting "c-deny";
                     host "h-resolvedown*" -> 500
  audit            : user_id starting "noaudit" -> 500, else 200
  hosts/{id}       : "slow*" -> sleep 6 s then 404; "h-ok*" -> a host; "h-junk" -> 200 non-JSON;
                     "h-307" -> 307; else 404
  credentials?host_id= : "h-ok*" per host id (see CREDS), else 404; "h-linkdeny*" -> a credential nobody is granted;
                     "h-invdown*" -> 500; any other host -> [] (no credential of its own)
  credentials/{id}/secret : "c1" / "7" -> a password secret; "c-junk" -> 200 non-JSON; "c-null" -> null; else 404
GET /_log returns the recorded requests, DELETE /_log clears them.
"""
import asyncio
import glob
import json
import re

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route

LOG: list[dict] = []

HOST = {"id": "h-ok", "hostname": "h-ok", "ip_address": "192.0.2.10", "port": 22, "os_type": "linux"}
CREDS = {
    "h-ok": [{"id": "c1"}, {"id": "c2"}],
    "h-ok-none": [],
    "h-ok-dict": {"a": 1},
    "h-ok-intid": [{"id": 7}],
    "h-ok-noid": [{"name": "x"}],
    "h-ok-falsy": [{"id": ""}],
    "h-ok-str": "abc",
    "h-ok-404": None,
    "h-ok-c404": [{"id": "c-404"}],
    "h-ok-cjunk": [{"id": "c-junk"}],
    "h-ok-cnull": [{"id": "c-null"}],
}
SECRET = {"secret_type": "password", "username": "u", "password": "pw-xyz-123"}


async def record(request: Request) -> bytes:
    body = await request.body()
    LOG.append({
        "method": request.method,
        "path": request.url.path,
        "query": request.url.query,
        "svc_token": bool(request.headers.get("x-service-token")),
        "caller_token": bool(request.headers.get("x-caller-token")),
        "body": body.decode("utf-8", "replace"),
    })
    return body


async def check_production(request: Request):
    body = json.loads(await record(request))
    if any(str(h).startswith("invdown") for h in body):
        return PlainTextResponse("down", status_code=500)
    if any(str(h).startswith("invjunk") for h in body):
        return PlainTextResponse("not json")
    if any(str(h).startswith("invlist") for h in body):
        return JSONResponse([1])
    return JSONResponse({"production_host_ids": [h for h in body if str(h).startswith("prod")]})


def _named_ids() -> list[str]:
    """Every short quoted string in the parity scenarios: the stub grants "everything the scenarios use"
    without a list to keep in step. Ids starting deny / c-deny are what a scenario wants refused."""
    out: set[str] = set()
    for path in glob.glob("/parity/automation_*.py") + glob.glob("/parity/automation_*.json"):
        try:
            with open(path, encoding="utf-8") as f:
                out.update(re.findall(r"[\"']([A-Za-z0-9][A-Za-z0-9_.:-]{0,39})[\"']", f.read()))
        except OSError:
            pass
    return sorted(out)


NAMED = _named_ids()


async def authz_host_ids(request: Request):
    await record(request)
    uid = request.query_params.get("user_id", "")
    if uid.startswith("user-authzdown"):
        return PlainTextResponse("down", status_code=500)
    if uid.startswith("user-authzjunk"):
        return PlainTextResponse("not json")
    if uid.startswith("user-authzlist"):
        return JSONResponse(["h1"])
    if uid.startswith("user-nohost"):
        return JSONResponse({"host_ids": [], "mode": "explicit"})
    return JSONResponse({"host_ids": [i for i in NAMED if not i.startswith("deny")], "mode": "explicit"})


async def authz_resolve(request: Request):
    await record(request)
    if request.query_params.get("host_id", "").startswith("h-resolvedown"):
        return PlainTextResponse("down", status_code=500)
    ids = [i for i in NAMED if not i.startswith("c-deny")]
    return JSONResponse({"credential_id": ids[0] if ids else None, "credential_ids": ids, "actions": ["ssh"], "access_until": None})


async def roles(request: Request):
    await record(request)
    uid = request.path_params["uid"]
    if uid.startswith(("admin", "ed-")):
        return JSONResponse({"known": True, "is_active": True, "roles": ["admin"]})
    if uid.startswith("user"):
        return JSONResponse({"known": True, "is_active": True, "roles": ["operator"]})
    if uid.startswith("inactive"):
        return JSONResponse({"known": True, "is_active": False, "roles": ["admin"]})
    if uid.startswith("idjunk"):
        return PlainTextResponse("nope")
    return JSONResponse({"detail": "Not Found"}, status_code=404)


async def audit(request: Request):
    body = json.loads(await record(request))
    if str(body.get("user_id") or "").startswith("noaudit"):
        return JSONResponse({"detail": "chain write failed"}, status_code=500)
    return JSONResponse({"ok": True})


async def host(request: Request):
    await record(request)
    hid = request.path_params["hid"]
    if hid.startswith("slow"):
        await asyncio.sleep(6)
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    if hid.startswith("h-ok"):
        return JSONResponse({**HOST, "id": hid})
    if hid == "h-junk":
        return PlainTextResponse("junk")
    if hid == "h-307":
        return Response(status_code=307, headers={"location": "/elsewhere"})
    return JSONResponse({"detail": "Not Found"}, status_code=404)


async def creds(request: Request):
    await record(request)
    hid = request.query_params.get("host_id", "")
    if hid.startswith("h-linkdeny"):
        return JSONResponse([{"id": "c-deny-5"}])
    if hid.startswith("h-invdown"):
        return PlainTextResponse("down", status_code=500)
    if not hid.startswith("h-ok"):
        return JSONResponse([])
    v = CREDS.get(hid, None)
    if v is None:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return JSONResponse(v)


async def secret(request: Request):
    await record(request)
    cid = request.path_params["cid"]
    if cid in ("c1", "7"):
        return JSONResponse(SECRET)
    if cid == "c-junk":
        return PlainTextResponse("junk")
    if cid == "c-null":
        return JSONResponse(None)
    return JSONResponse({"detail": "Not Found"}, status_code=404)


async def other(request: Request):
    await record(request)
    return JSONResponse({"ok": True})


async def log(request: Request):
    if request.method == "DELETE":
        LOG.clear()
        return JSONResponse({"ok": True})
    return JSONResponse(LOG)


async def health(request: Request):
    return JSONResponse({"status": "ok"})


app = Starlette(routes=[
    Route("/health", health),
    Route("/_log", log, methods=["GET", "DELETE"]),
    Route("/api/v1/internal/hosts/check-production", check_production, methods=["POST"]),
    Route("/api/v1/internal/users/{uid:path}/roles", roles),
    Route("/api/v1/internal/authz/host-ids", authz_host_ids),
    Route("/api/v1/internal/authz/resolve", authz_resolve),
    Route("/api/v1/internal/audit", audit, methods=["POST"]),
    Route("/api/v1/internal/hosts/{hid:path}", host),
    Route("/api/v1/credentials", creds),
    Route("/api/v1/internal/credentials/{cid:path}/secret", secret),
    Route("/{rest:path}", other, methods=["GET", "POST", "PUT", "DELETE"]),
])

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")
