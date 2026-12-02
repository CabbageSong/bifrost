#!/usr/bin/env python3
"""dev_host.py - zero-dependency development Host for Bifrost frontends (Python 3.8+ stdlib only).

Serves ONE frontend directory in both modes at the same time:

  1. direct mode : http://127.0.0.1:<port>/            (static files + demo /api/* or proxied upstream)
  2. bifrost mode: registers as Host of <room> on a Bifrost gateway, answers static:req from the same
                   directory and relay:http:req by replaying the request against the local server above.

Limitations: WebSocket-relay only (answers webrtc:offer with webrtc:reject P2P_UNSUPPORTED, the
transport then stays on relay); connects as an *unauthenticated* host, which Bifrost only accepts while
no admin passkey / device is registered (use a throwaway -data-dir). Production Hosts (e.g.
@dsh-plugin/webrtc-p2p) do real P2P and device-JWT auth.

Examples:
  python3 dev_host.py --root ./web                                  # direct mode only
  python3 dev_host.py --root ./web --signal ws://localhost:10000/_signal --room demo --token 123ABC
  python3 dev_host.py --root ./dist --api-upstream http://127.0.0.1:3000   # proxy /api/* to real backend
"""

import argparse
import base64
import hmac
import json
import mimetypes
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Bundler content hash such as index-BzX3k9aQ.js / app.3f9a1c2e.css (must contain a digit, so that
# plain names like bifrost-transport.js are NOT mistaken for hashed files).
HASHED_NAME_RE = re.compile(r"[.-](?=[0-9a-zA-Z_]*[0-9])[0-9a-zA-Z_]{8,}\.(?:js|mjs|css|woff2?|png|jpe?g|svg|webp|wasm|map)$")
VERSION_QUERY_RE = re.compile(r"(?:^|&)v=[^&]+")
NO_STORE_FILES = {"/index.html", "/config.js"}
HOP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding", "upgrade", "keep-alive"}

ARGS = None


def log(*parts):
    print(time.strftime("%H:%M:%S"), *parts, flush=True)


# ----------------------------------------------------------------------------- local HTTP server


def cache_control_for(path, query):
    """Mirror the production rule: only content-addressed files may be immutable (Bifrost caches them
    forever, in RAM and on disk). Everything else must be revalidated or never stored."""
    if path in NO_STORE_FILES or path == "/":
        return "no-store"
    if HASHED_NAME_RE.search(path) or VERSION_QUERY_RE.search(query):
        return "public, max-age=31536000, immutable"
    return "no-cache"


class Handler(BaseHTTPRequestHandler):
    server_version = "bifrost-dev-host"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if ARGS.verbose:
            log("[http]", fmt % args)

    def _send(self, status, body, ctype, cache="no-store", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj):
        extra = {"Access-Control-Allow-Origin": "*"} if ARGS.cors else None
        self._send(status, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8", extra=extra)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def do_OPTIONS(self):
        self.send_response(204)
        if ARGS.cors:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._dispatch()

    do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

    def _dispatch(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path.startswith("/api/"):
            return self._api(url)
        if self.command not in ("GET", "HEAD"):
            return self._send(405, b"Method Not Allowed", "text/plain")
        return self._static(url)

    def _static(self, url):
        rel = "/index.html" if url.path in ("", "/") else urllib.parse.unquote(url.path)
        root = os.path.realpath(ARGS.root)
        full = os.path.realpath(os.path.join(root, rel.lstrip("/")))
        if not (full == root or full.startswith(root + os.sep)) or not os.path.isfile(full):
            # SPA fallback: unknown extension-less routes get index.html
            if "." not in os.path.basename(rel):
                full, rel = os.path.join(root, "index.html"), "/index.html"
            else:
                return self._send(404, b"Not Found", "text/plain")
        with open(full, "rb") as f:
            body = f.read()
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        self._send(200, body, ctype, cache_control_for(rel, url.query))

    def _api(self, url):
        via = self.headers.get("X-Bifrost-Via", "direct")
        if ARGS.api_upstream:
            return self._proxy(url)
        if url.path == "/api/hello" and self.command in ("GET", "HEAD"):
            return self._json(200, {"message": "hello from dev host", "via": via, "time": time.time()})
        if url.path == "/api/echo" and self.command == "POST":
            raw = self._body()
            ctype = self.headers.get("Content-Type", "")
            try:
                body = json.loads(raw) if "json" in ctype else raw.decode("utf-8", "replace")
            except ValueError:
                body = raw.decode("utf-8", "replace")
            return self._json(200, {"method": self.command, "contentType": ctype, "body": body, "via": via})
        return self._json(404, {"error": "not found", "path": url.path})

    def _proxy(self, url):
        target = ARGS.api_upstream.rstrip("/") + url.path + (("?" + url.query) if url.query else "")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_HEADERS}
        data = self._body() if self.command not in ("GET", "HEAD") else None
        status, rheaders, body = http_request(target, self.command, headers, data)
        ctype = rheaders.get("Content-Type", "application/octet-stream")
        self._send(status, body, ctype, rheaders.get("Cache-Control", "no-store"))


def http_request(url, method="GET", headers=None, data=None, timeout=60):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


# ----------------------------------------------------------------------------- minimal WS client


class WSClient:
    def __init__(self, url):
        u = urllib.parse.urlsplit(url)
        port = u.port or (443 if u.scheme == "wss" else 80)
        sock = socket.create_connection((u.hostname, port), timeout=15)
        if u.scheme == "wss":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname)
        key = base64.b64encode(os.urandom(16)).decode()
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        sock.sendall(
            (
                f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
        )
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("handshake: connection closed")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        status_line = head.split(b"\r\n", 1)[0].decode(errors="replace")
        if " 101 " not in status_line + " ":
            raise ConnectionError(f"handshake rejected: {status_line} {rest[:200].decode(errors='replace')}")
        sock.settimeout(None)
        self.sock = sock
        self.buf = bytearray(rest)
        self.lock = threading.Lock()

    def _recv_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self.buf)))
            if not chunk:
                raise ConnectionError("connection closed")
            self.buf += chunk
        data = bytes(self.buf[:n])
        del self.buf[:n]
        return data

    def send_frame(self, opcode, payload):
        n = len(payload)
        header = bytearray([0x80 | opcode])
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", n)
        mask = os.urandom(4)
        if n:
            k = (mask * (n // 4 + 1))[:n]
            masked = (int.from_bytes(payload, "big") ^ int.from_bytes(k, "big")).to_bytes(n, "big")
        else:
            masked = b""
        with self.lock:
            self.sock.sendall(bytes(header) + mask + masked)

    def send_json(self, obj):
        self.send_frame(0x1, json.dumps(obj, ensure_ascii=False).encode())

    def recv_text(self):
        parts, op0 = [], None
        while True:
            b0, b1 = self._recv_exact(2)
            fin, op, n = b0 & 0x80, b0 & 0x0F, b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if b1 & 0x80 else None
            data = self._recv_exact(n)
            if mask:
                data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
            if op == 0x9:
                self.send_frame(0xA, data)
                continue
            if op == 0xA:
                continue
            if op == 0x8:
                raise ConnectionError("server closed websocket")
            if op in (0x1, 0x2):
                op0, parts = op, [data]
            elif op == 0x0:
                parts.append(data)
            if fin:
                return b"".join(parts).decode("utf-8", "replace")

    def close(self):
        try:
            self.send_frame(0x8, b"")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# ----------------------------------------------------------------------------- bifrost bridge


def local_url(path):
    return f"http://127.0.0.1:{ARGS.port}{path if path.startswith('/') else '/' + path}"


def serve_static_req(path):
    """Answer the gateway's static:req. Never expose /api/* through the unauthenticated static channel."""
    if urllib.parse.urlsplit(path).path.startswith("/api/"):
        return {"status": 404, "contentType": "text/plain", "cache": "no-store", "bodyBase64": ""}
    status, headers, body = http_request(local_url(path))
    return {
        "status": status,
        "contentType": headers.get("Content-Type", "application/octet-stream"),
        "cache": headers.get("Cache-Control", "no-store"),
        "bodyBase64": base64.b64encode(body).decode(),
    }


def serve_http_req(req):
    headers = {k: v for k, v in (req.get("headers") or {}).items() if k.lower() not in HOP_HEADERS}
    headers["X-Bifrost-Via"] = "relay"
    method = str(req.get("method") or "GET").upper()
    data = base64.b64decode(req["bodyBase64"]) if req.get("bodyBase64") else None
    if method in ("GET", "HEAD"):
        data = None
    status, rheaders, body = http_request(local_url(str(req.get("path") or "/")), method, headers, data)
    res = {"t": "http:res", "id": req.get("id"), "status": status, "headers": {k.lower(): v for k, v in rheaders.items()}}
    try:
        res["body"] = body.decode("utf-8")
    except UnicodeDecodeError:
        res["bodyBase64"] = base64.b64encode(body).decode()
    return res


def bridge_loop():
    sig = urllib.parse.urlsplit(ARGS.signal)
    q = urllib.parse.urlencode({"role": "host", "room": ARGS.room})
    url = urllib.parse.urlunsplit((sig.scheme, sig.netloc, sig.path or "/_signal", q, ""))
    authed = set()
    delay = 1
    while True:
        ws = None
        try:
            ws = WSClient(url)
            log(f"[bifrost] connected {url}")
            while True:
                env = json.loads(ws.recv_text())
                t, cid = env.get("type"), env.get("fromClientId")
                if t == "registered":
                    delay = 1
                    room = env.get("roomId") or ARGS.room
                    _, _, html = http_request(local_url("/"))
                    ws.send_json({"type": "static:index", "payload": {"html": html.decode("utf-8", "replace")}})
                    host = sig.hostname if sig.hostname not in ("127.0.0.1", "::1") else "localhost"
                    port = f":{sig.port}" if sig.port else ""
                    scheme = "https" if sig.scheme == "wss" else "http"
                    log(f"[bifrost] registered room={room} -> open {scheme}://{room}.{host}{port}/#token={ARGS.token}")
                elif t == "static:req":
                    def reply(e=env):
                        path = (e.get("payload") or {}).get("path", "/")
                        payload = serve_static_req(path)
                        log(f"[bifrost] static {path} -> {payload['status']} ({payload['cache']})")
                        ws.send_json({"type": "static:res", "reqId": e.get("reqId"), "payload": payload})
                    threading.Thread(target=reply, daemon=True).start()
                elif t == "relay:auth" and cid:
                    tok = str((env.get("payload") or {}).get("token") or "")
                    if hmac.compare_digest(tok.encode(), ARGS.token.encode()):
                        authed.add(cid)
                        ws.send_json({"type": "relay:auth_ok", "targetClientId": cid, "payload": {"roomId": ARGS.room}})
                        log(f"[bifrost] client {cid} authenticated (relay)")
                    else:
                        ws.send_json({"type": "relay:auth_err", "targetClientId": cid, "payload": {"message": "Invalid Host token"}})
                        log(f"[bifrost] client {cid} rejected: bad token")
                elif t in ("relay:http:req", "relay:rpc:req") and cid:
                    payload = env.get("payload") or {}
                    if cid not in authed:
                        continue
                    if payload.get("t") != "http:req":
                        err = {"code": "gateway/not-found", "message": "dev host only implements http:req", "details": {}}
                        ws.send_json({"type": "relay:rpc:res", "targetClientId": cid, "payload": {"t": "rpc:res", "id": payload.get("id"), "ok": False, "e": err}})
                        continue
                    def answer(c=cid, p=payload):
                        res = serve_http_req(p)
                        log(f"[bifrost] {p.get('method')} {p.get('path')} -> {res['status']} (client {c})")
                        ws.send_json({"type": "relay:rpc:res", "targetClientId": c, "payload": res})
                    threading.Thread(target=answer, daemon=True).start()
                elif t == "webrtc:offer" and cid:
                    ws.send_json({"type": "webrtc:reject", "targetClientId": cid, "payload": {"code": "P2P_UNSUPPORTED", "message": "dev host is relay-only"}})
                elif t == "client_left" and cid:
                    authed.discard(cid)
                elif t == "error":
                    log(f"[bifrost] gateway error {env.get('code')}: {env.get('message')}")
        except (OSError, ConnectionError, ValueError) as e:
            log(f"[bifrost] disconnected: {e}; retry in {delay}s")
        finally:
            if ws:
                ws.close()
        authed.clear()
        time.sleep(delay)
        delay = min(delay * 2, 30)


def main():
    global ARGS
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", required=True, help="frontend directory (contains index.html)")
    p.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8080, help="local HTTP port (default 8080)")
    p.add_argument("--api-upstream", default="", help="proxy /api/* to this base URL instead of the demo API")
    p.add_argument("--cors", action="store_true", help="send Access-Control-Allow-Origin: * on /api/* (standalone direct mode)")
    p.add_argument("--signal", default="", help="Bifrost signal URL, e.g. ws://localhost:10000/_signal (enables bifrost mode)")
    p.add_argument("--room", default="demo", help="room id to register (default demo)")
    p.add_argument("--token", default="123ABC", help="room access token checked on relay:auth (default 123ABC)")
    p.add_argument("-v", "--verbose", action="store_true")
    ARGS = p.parse_args()
    if not os.path.isfile(os.path.join(ARGS.root, "index.html")):
        sys.exit(f"--root {ARGS.root} has no index.html")

    httpd = ThreadingHTTPServer((ARGS.host, ARGS.port), Handler)
    log(f"[direct] serving {os.path.abspath(ARGS.root)} at http://{ARGS.host}:{ARGS.port}/")
    if ARGS.signal:
        threading.Thread(target=bridge_loop, daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
