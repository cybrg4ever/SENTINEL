"""Restricted, read-only assessment demo for local or Render hosting."""
import secrets
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("sentinel.security")
from http.cookies import SimpleCookie
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from auditor import audit
import archive_store

CLOUD_READY = False

TARGET = "https://cybrg4ever.github.io/"
PUBLIC_URL = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
HOSTED = bool(PUBLIC_URL or os.environ.get("RENDER"))
PASSWORD = os.environ.get("SENTINEL_PASSWORD", "")
ORIGIN = PUBLIC_URL if HOSTED else "http://127.0.0.1:8765"
LOCK = threading.Lock()
LAST_SCAN = float("-inf")
INTERVAL = 60

SESSIONS = {}
LOGIN_ATTEMPTS = []
SESSION_TTL = 3600

def session_token(header):
    try:
        cookie = SimpleCookie(header)
        return cookie["sentinel_session"].value if "sentinel_session" in cookie else ""
    except Exception:
        return ""

def authorized(header):
    if not HOSTED:
        return True
    token = session_token(header)
    with LOCK:
        return bool(token and SESSIONS.get(token, 0) > time.monotonic())

def cookie_value(token, age):
    return f"sentinel_session={token}; Path=/; Max-Age={age}; HttpOnly; Secure; SameSite=Strict"

class Handler(BaseHTTPRequestHandler):
    server_version = "SENTINEL"
    sys_version = ""

    def log_request(self, code="-", size="-"):
        LOG.info("http method=%s status=%s", self.command, code)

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
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if HOSTED:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def permitted(self):
        if authorized(self.headers.get("Cookie", "")):
            return True
        self.reply(401, b'{"error":"Authentication required"}')
        return False

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, b'{"status":"ok"}')
            return
        if self.headers.get("Host") != urlsplit(ORIGIN).netloc:
            self.reply(403, b'{"error":"Unexpected host"}')
            return
        path = urlsplit(self.path).path
        if path == "/mark.svg":
            self.reply(200, Path(__file__).with_name("mark.svg").read_bytes(), "image/svg+xml")
            return
        if path == "/":
            self.reply(200, Path(__file__).with_name("home.html").read_bytes(), "text/html; charset=utf-8")
            return
        if path in {"/brand.webp", "/favicon.webp"}:
            self.reply(200, Path(__file__).with_name(path[1:]).read_bytes(), "image/webp")
            return
        if path == "/login":
            if authorized(self.headers.get("Cookie", "")):
                self.reply(303, b"", extra={"Location": "/workspace"})
                return
            self.reply(200, Path(__file__).with_name("login.html").read_bytes(), "text/html; charset=utf-8")
            return
        if path == "/workspace" and not authorized(self.headers.get("Cookie", "")):
            self.reply(303, b"", extra={"Location": "/login"})
            return
        if not self.permitted():
            return
        if path == "/api/archive":
            if not CLOUD_READY:
                self.reply(503, b'{"error":"Cloud storage unavailable"}')
                return
            try:
                revision, projects = archive_store.read_archive()
                self.reply(200, json.dumps({"revision": revision, "projects": projects}).encode())
            except Exception:
                LOG.warning("archive_read_failed")
                self.reply(503, b'{"error":"Cloud storage unavailable"}')
        elif path == "/api/status":
            self.reply(200, json.dumps({"enabled": True, "cloud_ready": CLOUD_READY}).encode())
        elif path == "/workspace":
            self.reply(200, Path(__file__).with_name("index.html").read_bytes(), "text/html; charset=utf-8")
        else:
            self.reply(404, b'{"error":"Not found"}')

    def do_POST(self):
        global LAST_SCAN
        if self.path not in {"/api/login", "/api/logout", "/api/scan", "/api/archive"} or self.headers.get("Origin") != ORIGIN or self.headers.get("Host") != urlsplit(ORIGIN).netloc:
            self.reply(403, b'{"error":"Forbidden"}')
            return
        if self.path == "/api/login":
            if not HOSTED or self.headers.get("Transfer-Encoding") or self.headers.get("Content-Type") != "application/json":
                self.reply(400, b'{"error":"Invalid login request"}')
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 4096:
                    raise ValueError()
                data = json.loads(self.rfile.read(size))
                username = data["username"]
                password = data["password"]
                if not isinstance(username, str) or not isinstance(password, str):
                    raise ValueError()
            except (ValueError, KeyError, TypeError, OSError):
                self.reply(400, b'{"error":"Invalid request"}')
                return
            with LOCK:
                now = time.monotonic()
                LOGIN_ATTEMPTS[:] = [t for t in LOGIN_ATTEMPTS if now - t < 60]
                if len(LOGIN_ATTEMPTS) >= 5:
                    self.reply(429, b'{"error":"Rate limit"}', extra={"Retry-After": "60"})
                    return
                LOGIN_ATTEMPTS.append(now)
                if not PASSWORD or username != "sentinel" or not hmac.compare_digest(password.encode(), PASSWORD.encode()):
                    LOG.warning("login_rejected")
                    self.reply(401, b'{"error":"Invalid credentials"}')
                    return
                for token in list(SESSIONS):
                    if SESSIONS[token] <= now:
                        del SESSIONS[token]
                if len(SESSIONS) >= 100:
                    SESSIONS.pop(next(iter(SESSIONS)))
                token = secrets.token_urlsafe(32)
                SESSIONS[token] = now + SESSION_TTL
                LOG.info("login_success")
            self.reply(200, b'{"ok":true}', extra={"Set-Cookie": cookie_value(token, SESSION_TTL)})
            return
        if not self.permitted():
            return
        if self.path == "/api/logout":
            with LOCK:
                SESSIONS.pop(session_token(self.headers.get("Cookie", "")), None)
            LOG.info("logout")
            self.reply(200, b'{"ok":true}', extra={"Set-Cookie": cookie_value("", 0)})
            return
        if self.path == "/api/archive":
            if not CLOUD_READY:
                self.reply(503, b'{"error":"Cloud storage unavailable"}')
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 2100000 or self.headers.get("Transfer-Encoding") or self.headers.get("Content-Type") != "application/json":
                    raise ValueError()
                data = json.loads(self.rfile.read(size))
                revision = archive_store.write_archive(data["revision"], data["projects"])
                if revision is None:
                    self.reply(409, b'{"error":"Revision conflict"}')
                else:
                    self.reply(200, json.dumps({"revision": revision}).encode())
            except (ValueError, KeyError, TypeError):
                self.reply(400, b'{"error":"Invalid archive"}')
            except Exception:
                LOG.warning("archive_write_failed")
                self.reply(503, b'{"error":"Cloud storage unavailable"}')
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
            LOG.info("assessment_started")
            result = audit(TARGET)
            LOG.info("assessment_completed")
            self.reply(200, json.dumps(result).encode())
        except Exception:
            LOG.warning("assessment_failed")
            self.reply(502, b'{"error":"Assessment failed; check connectivity."}')

if __name__ == "__main__":
    if HOSTED and (not PUBLIC_URL.startswith("https://") or len(PASSWORD) < 24):
        raise SystemExit("Hosted mode requires HTTPS origin and a strong SENTINEL_PASSWORD.")
    if HOSTED and os.environ.get("DATABASE_URL") and os.environ.get("SENTINEL_ARCHIVE_KEY"):
        try:
            archive_store.initialize()
            CLOUD_READY = True
            LOG.info("archive_storage_ready")
        except Exception:
            LOG.warning("archive_storage_initialization_failed")
    elif HOSTED:
        LOG.warning("archive_storage_configuration_missing")
    port = int(os.environ.get("PORT", "10000")) if HOSTED else 8765
    print("Serving SENTINEL at " + ORIGIN, flush=True)
    ThreadingHTTPServer(("0.0.0.0" if HOSTED else "127.0.0.1", port), Handler).serve_forever()
