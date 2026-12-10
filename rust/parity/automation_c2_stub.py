"""Scriptable stand-in for identity/inventory/recording/elasticsearch, for the automation-service
c2 parity runs (housekeeping jobs, scheduler production gate / admin waiver).

Every request is recorded (method, path, query, the audience of X-Service-Token, whether an
X-Caller-Token came along, body). Responses are configured per path with POST /_cfg
{"<path>": {"status": int, "body": "<raw text>", "ctype": "..."}}; /_reset clears both.
Run: python -u automation_c2_stub.py (port 8000, any image with starlette + uvicorn).
"""
import base64
import json

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

CFG: dict = {}
CALLS: list = []


def _aud(tok: str | None):
    if not tok:
        return None
    try:
        p = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))).get("aud")
    except Exception:  # noqa: BLE001
        return "?"


async def control(request: Request):
    op = request.path_params["op"]
    if op == "cfg":
        CFG.update(await request.json())
        return JSONResponse({"ok": True})
    if op == "reset":
        CFG.clear()
        CALLS.clear()
        return JSONResponse({"ok": True})
    if op == "calls":
        return JSONResponse(CALLS)
    if op == "health":
        return JSONResponse({"ok": True})
    return JSONResponse({"detail": "?"}, status_code=404)


async def anything(request: Request):
    body = (await request.body()).decode("utf-8", "replace")
    CALLS.append({
        "method": request.method, "path": request.url.path, "query": request.url.query,
        "svc_aud": _aud(request.headers.get("x-service-token")),
        "caller_token": "x-caller-token" in request.headers, "body": body,
    })
    c = CFG.get(request.url.path)
    if c is None:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return Response(c.get("body", ""), status_code=c.get("status", 200),
                    media_type=c.get("ctype", "application/json"))


app = Starlette(routes=[
    Route("/_{op}", control, methods=["GET", "POST"]),
    Route("/{p:path}", anything, methods=["GET", "POST", "PUT", "DELETE"]),
])

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")
