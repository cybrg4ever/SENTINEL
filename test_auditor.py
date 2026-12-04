import unittest
from datetime import datetime, timezone
from auditor import assess, certificate_review

class AuditTests(unittest.TestCase):
    def titles(self, headers=(), html=""):
        return {f["title"] for f in assess(headers, "https", html)}
    def test_portfolio_meta(self):
        headers=[("Strict-Transport-Security","max-age=31536000")]
        html="<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'\"><meta name='referrer' content='no-referrer'>"
        self.assertEqual(self.titles(headers,html), {"MIME protection not observed","Framing policy not observed"})
    def test_meta_frame_does_not_protect(self):
        self.assertIn("Framing policy not observed", self.titles(html="<meta http-equiv='Content-Security-Policy' content='frame-ancestors none'>"))
    def test_frame_header(self):
        self.assertNotIn("Framing policy not observed", self.titles([("X-Frame-Options","DENY")]))
    def test_hsts_zero(self):
        self.assertIn("HSTS not observed", self.titles([("Strict-Transport-Security","max-age=0")]))
    def test_mixed_content(self):
        self.assertIn("HTTP resource references in HTTPS page", self.titles(html='<img src="http://example.invalid/logo.png">'))
    def test_secure_content(self):
        self.assertNotIn("HTTP resource references in HTTPS page", self.titles(html='<img src="https://example.invalid/logo.png">'))
    def test_insecure_form(self):
        self.assertIn("HTTP form destination observed", self.titles(html='<form action="http://example.invalid/">'))
    def test_cookie_value_omitted(self):
        self.assertNotIn("synthetic-secret", str(assess([("Set-Cookie","session=synthetic-secret")],"https","")))
    def test_certificate_expiry(self):
        info, findings=certificate_review({"notAfter":"Dec 20 00:00:00 2026 GMT"}, datetime(2026,12,5,tzinfo=timezone.utc))
        self.assertEqual(info["days_remaining"], 15)
        self.assertEqual(len(findings), 1)
    def test_no_certificate(self):
        self.assertEqual(certificate_review({}), (None, []))

    def test_observation_and_check_identifier(self):
        rows = assess([], "https", "")
        mime = next(f for f in rows if f["title"] == "MIME protection not observed")
        self.assertEqual(mime["check_id"], "browser.mime")
        self.assertIn("nosniff", mime["observation"])
        self.assertTrue(all(f["check_id"] and f["observation"] for f in rows))

    def test_cookie_observation_redacts_value(self):
        rows = assess([("Set-Cookie", "session=synthetic-private-value")], "https", "")
        cookies = [f for f in rows if f["check_id"].startswith("cookie.")]
        self.assertEqual(len(cookies), 3)
        self.assertNotIn("synthetic-private-value", str(cookies))
