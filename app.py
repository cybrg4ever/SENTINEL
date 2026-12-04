from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import json
from auditor import audit
TARGET = "https://cybrg4ever.github.io/"
class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, kind):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.reply(200, Path(__file__).with_name("index.html").read_bytes(), "text/html; charset=utf-8")
    def do_POST(self):
        if self.path != "/api/scan" or self.headers.get("Origin") != "http://127.0.0.1:8765" or self.headers.get("Host") != "127.0.0.1:8765":
            self.send_error(403)
            return
        try:
            result = audit(TARGET)
            self.reply(200, json.dumps(result).encode(), "application/json")
        except Exception:
            self.reply(502, b'{"error":"Assessment failed; check connectivity."}', "application/json")
if __name__ == "__main__":
    print("http://127.0.0.1:8765")
    HTTPServer(("127.0.0.1",8765),Handler).serve_forever()
