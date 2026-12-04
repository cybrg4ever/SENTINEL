"""Restricted, read-only assessment demo for local or Render hosting."""
import base64
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from auditor import audit

TARGET = "https://cybrg4ever.github.io/"
PUBLIC_URL = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
HOSTED = bool(PUBLIC_URL or os.environ.get("RENDER"))
PASSWORD = os.environ.get("SENTINEL_PASSWORD", "")
ORIGIN = PUBLIC_URL if HOSTED else "http://127.0.0.1:8765"
LOCK = threading.Lock()
LAST_SCAN = float("-inf")
INTERVAL = 60

def authorized(header):
    if not HOSTED:
        return True
    if not PASSWORD:
        return False
    expected = "Basic " + base64.b64encode(("sentinel:" + PASSWORD).encode()).decode()
    return hmac.compare_digest(header.encode(), expected.encode())

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def reply(self, status, body, kind="application/json", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def permitted(self):
        if authorized(self.headers.get("Authorization", "")):
            return True
        self.reply(401, b'{"error":"Authentication required"}', extra={"WWW-Authenticate": 'Basic realm="SENTINEL"'})
        return False

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, b'{"status":"ok"}')
            return
        if self.headers.get("Host") != urlsplit(ORIGIN).netloc:
            self.reply(403, b'{"error":"Unexpected host"}')
            return
        if not self.permitted():
            return
        if self.path == "/api/status":
            self.reply(200, b'{"enabled":true}')
        elif self.path == "/":
            self.reply(200, Path(__file__).with_name("index.html").read_bytes(), "text/html; charset=utf-8")
        else:
            self.reply(404, b'{"error":"Not found"}')

    def do_POST(self):
        global LAST_SCAN
        if self.path != "/api/scan" or self.headers.get("Origin") != ORIGIN or self.headers.get("Host") != urlsplit(ORIGIN).netloc:
            self.reply(403, b'{"error":"Forbidden"}')
            return
        if not self.permitted():
            return
        if self.headers.get("Content-Length", "0") != "0" or self.headers.get("Transfer-Encoding"):
            self.reply(400, b'{"error":"Unexpected request body"}')
            return
        with LOCK:
            now = time.monotonic()
            if now - LAST_SCAN < INTERVAL:
                self.reply(429, b'{"error":"One assessment per minute. Try again later."}', extra={"Retry-After": "60"})
                return
            LAST_SCAN = now
        try:
            result = audit(TARGET)
            self.reply(200, json.dumps(result).encode())
        except Exception:
            self.reply(502, b'{"error":"Assessment failed; check connectivity."}')

if __name__ == "__main__":
    if HOSTED and (not PUBLIC_URL.startswith("https://") or len(PASSWORD) < 24):
        raise SystemExit("Hosted mode requires HTTPS origin and a strong SENTINEL_PASSWORD.")
    port = int(os.environ.get("PORT", "10000")) if HOSTED else 8765
    print("Serving SENTINEL at " + ORIGIN, flush=True)
    ThreadingHTTPServer(("0.0.0.0" if HOSTED else "127.0.0.1", port), Handler).serve_forever()
