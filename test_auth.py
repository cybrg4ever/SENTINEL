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

if __name__ == "__main__":
    unittest.main()
