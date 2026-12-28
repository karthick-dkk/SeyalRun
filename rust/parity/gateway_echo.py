"""Recording echo upstream for the gateway parity run: HTTP on :9000, WebSocket on :9001.
HTTP controls: x-echo-status/body/ctype/set-cookie/header/chunked. WS: first frame describes the
handshake; 'bin' answers bytes, 'close' closes with 4001, anything else is echoed."""
import asyncio, json, base64, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _do(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        hdrs = {}
        for k, v in self.headers.items():
            hdrs.setdefault(k.lower(), []).append(v)
        if self.path == "/health":
            out = json.dumps({"status": "ok", "db": True}).encode(); st = 200
            self.send_response(st); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(out))); self.end_headers(); self.wfile.write(out); return
        st = int(self.headers.get("x-echo-status") or 200)
        raw = self.headers.get("x-echo-body")
        out = raw.encode() if raw is not None else json.dumps({
            "method": self.command, "target": self.path, "headers": hdrs,
            "body_b64": base64.b64encode(body).decode()}).encode()
        self.send_response(st)
        ct = self.headers.get("x-echo-ctype", "application/json")
        if ct != "-": self.send_header("content-type", ct)
        for v in self.headers.get_all("x-echo-set-cookie") or []:
            self.send_header("set-cookie", v)
        for v in self.headers.get_all("x-echo-header") or []:
            k, _, val = v.partition(":"); self.send_header(k.strip(), val.strip())
        if self.headers.get("x-echo-chunked"):
            self.send_header("transfer-encoding", "chunked"); self.end_headers()
            self.wfile.write(("%x\r\n" % len(out)).encode() + out + b"\r\n0\r\n\r\n"); return
        if st not in (204, 304):
            self.send_header("content-length", str(len(out)))
        self.end_headers()
        if st not in (204, 304):
            self.wfile.write(out)
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _do

def http():
    ThreadingHTTPServer(("0.0.0.0", 9000), H).serve_forever()
threading.Thread(target=http, daemon=True).start()

import websockets
async def handler(ws):
    hd = {}
    for k, v in ws.request_headers.items(): hd.setdefault(k.lower(), []).append(v)
    await ws.send(json.dumps({"path": ws.path, "headers": hd}))
    async for m in ws:
        if m == "bin": await ws.send(b"\x00\x01bin")
        elif m == "close": await ws.close(code=4001, reason="bye"); return
        else: await ws.send("echo:" + m)
async def main():
    async with websockets.serve(handler, "0.0.0.0", 9001):
        await asyncio.Future()
asyncio.run(main())
