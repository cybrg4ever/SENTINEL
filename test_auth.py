import unittest
from unittest.mock import patch
import app

class AuthTests(unittest.TestCase):
    def test_cookie_parsing(self):
        self.assertEqual(app.session_token("sentinel_session=example"), "example")
        self.assertEqual(app.session_token("other=value"), "")
    def test_missing_session(self):
        with patch.object(app, "HOSTED", True):
            self.assertFalse(app.authorized(""))
    def test_expired_session(self):
        with patch.object(app, "HOSTED", True), patch.dict(app.SESSIONS, {"expired": 0}, clear=True):
            self.assertFalse(app.authorized("sentinel_session=expired"))
    def test_valid_session(self):
        with patch.object(app, "HOSTED", True), patch.dict(app.SESSIONS, {"valid": float("inf")}, clear=True):
            self.assertTrue(app.authorized("sentinel_session=valid"))
    def test_cookie_security(self):
        cookie = app.cookie_value("example", 3600)
        for attr in ("HttpOnly", "Secure", "SameSite=Strict", "Max-Age=3600"):
            self.assertIn(attr, cookie)

class HeaderTests(unittest.TestCase):
    def test_hosted_security_headers(self):
        handler = app.Handler.__new__(app.Handler)
        from unittest.mock import Mock
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.wfile = Mock()
        with patch.object(app, "HOSTED", True):
            handler.reply(200, b"ok")
        headers = dict(call.args for call in handler.send_header.call_args_list)
        self.assertEqual(headers["Strict-Transport-Security"], "max-age=31536000")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("camera=()", headers["Permissions-Policy"])

if __name__ == "__main__":
    unittest.main()
