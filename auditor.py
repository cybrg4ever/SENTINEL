"""Read-only HTTP response security configuration audit. Python 3.10+."""
import argparse
from datetime import datetime, timezone
import http.client
import json
import ssl
from html.parser import HTMLParser
import re
from pathlib import Path
from urllib.parse import urlsplit

CHECK_OBSERVATIONS = {
    "Unencrypted HTTP": ("transport.http", "Reviewed request used HTTP rather than HTTPS."),
    "HSTS not observed": ("transport.hsts", "No recognized positive HSTS max-age was found in the reviewed response."),
    "CSP not observed": ("browser.csp", "No nonempty CSP header or recognized HTML meta CSP was found."),
    "MIME protection not observed": ("browser.mime", "X-Content-Type-Options was absent or its value did not match nosniff."),
    "Framing policy not observed": ("browser.framing", "No recognized X-Frame-Options value or CSP frame-ancestors directive was found."),
    "Referrer policy not explicit": ("browser.referrer", "No nonempty Referrer-Policy header or recognized HTML meta referrer policy was found."),
    "Cookie without Secure attribute": ("cookie.secure", "A response cookie lacked an explicit Secure attribute; cookie values are not retained."),
    "Cookie without HttpOnly attribute": ("cookie.httponly", "A response cookie lacked an explicit HttpOnly attribute; cookie values are not retained."),
    "Cookie without explicit SameSite": ("cookie.samesite", "A response cookie lacked an explicit SameSite attribute; cookie values are not retained."),
    "HTTP resource references in HTTPS page": ("browser.http_resource", "The reviewed HTML contained one or more explicit HTTP resource references."),
    "HTTP form destination observed": ("browser.http_form", "The reviewed HTML contained one or more explicit HTTP form destinations. No form was submitted."),
}

class Policies(HTMLParser):
    def __init__(self):
        super().__init__()
        self.csp = False
        self.referrer = False
        self.insecure_resources = 0
        self.insecure_forms = 0
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in {"script", "img", "iframe", "audio", "video", "source", "embed", "link"}:
            key = "href" if tag == "link" else "src"
            if (a.get(key) or "").strip().lower().startswith("http://"):
                self.insecure_resources += 1
        if tag == "form" and (a.get("action") or "").strip().lower().startswith("http://"):
            self.insecure_forms += 1
        if tag != "meta":
            return
        content = (a.get("content") or "").strip().lower()
        if (a.get("http-equiv") or "").lower() == "content-security-policy":
            self.csp |= bool(re.search(r"(?:^|;)\s*(?:default-src|script-src)\s+\S", content))
        if (a.get("name") or "").lower() == "referrer":
            self.referrer |= content in {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "origin", "origin-when-cross-origin", "no-referrer-when-downgrade", "unsafe-url"}

def assess(headers, scheme, html=None):
    policies = Policies()
    if html is not None:
        policies.feed(html)
    headers = [(k.lower(), v) for k, v in headers]
    values = {k: v for k, v in headers}
    findings = []
    def check(condition, title, fix):
        if condition:
            check_id, observation = CHECK_OBSERVATIONS[title]
            findings.append({"severity": "Review", "title": title, "remediation": fix,
                             "check_id": check_id, "observation": observation})
    check(scheme != "https", "Unencrypted HTTP", "Serve the site over HTTPS and redirect HTTP to HTTPS.")
    check(scheme == "https" and not re.search(r"(?:^|;)\s*max-age\s*=\s*[1-9][0-9]*\s*(?:;|$)", values.get("strict-transport-security", ""), re.I), "HSTS not observed", "Configure Strict-Transport-Security after verifying HTTPS readiness.")
    check(html is not None and not values.get("content-security-policy", "").strip() and not policies.csp, "CSP not observed", "Design a restrictive Content-Security-Policy suited to the application.")
    check("x-content-type-options" not in values or values["x-content-type-options"].lower() != "nosniff", "MIME protection not observed", "Set X-Content-Type-Options: nosniff.")
    check(html is not None and values.get("x-frame-options", "").strip().lower() not in {"deny", "sameorigin"} and not re.search(r"(?:^|;)\s*frame-ancestors\s+\S", values.get("content-security-policy", ""), re.I), "Framing policy not observed", "Use CSP frame-ancestors to restrict framing.")
    check(html is not None and not values.get("referrer-policy", "").strip() and not policies.referrer, "Referrer policy not explicit", "Modern browsers default to strict-origin-when-cross-origin; consider an explicit stricter policy.")
    for key, value in headers:
        if key != "set-cookie":
            continue
        attrs = {part.strip().split("=", 1)[0].lower() for part in value.split(";")[1:]}
        check(scheme == "https" and "secure" not in attrs, "Cookie without Secure attribute", "Set Secure on sensitive cookies.")
        check("httponly" not in attrs, "Cookie without HttpOnly attribute", "Set HttpOnly on session cookies that do not need JavaScript access.")
        check("samesite" not in attrs, "Cookie without explicit SameSite", "Choose an explicit SameSite policy appropriate to the application.")
    check(scheme == "https" and policies.insecure_resources > 0, "HTTP resource references in HTTPS page", "Review the insecure resource references and serve resources over HTTPS. Browser enforcement may block or upgrade them.")
    check(scheme == "https" and policies.insecure_forms > 0, "HTTP form destination observed", "Ensure form destinations use HTTPS; review whether any sensitive values could be transmitted.")
    return findings

def certificate_review(cert, now=None):
    if not cert or not cert.get("notAfter"):
        return None, []
    now = now or datetime.now(timezone.utc)
    expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expiry - now).days
    findings = []
    if days <= 30:
        findings.append({"severity": "Review", "title": "TLS certificate expiration approaching",
                         "remediation": "Verify certificate renewal before expiration.",
                         "check_id": "transport.tls_expiry",
                         "observation": f"Verified peer certificate expiration: {expiry.isoformat()}; {days} whole days remaining."})
    return {"expires_at": expiry.isoformat(), "days_remaining": days, "verified": True}, findings

def audit(url):
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ValueError("Use an HTTP(S) URL without credentials, query or fragment.")
    conn = (http.client.HTTPSConnection(u.hostname, u.port, timeout=10, context=ssl.create_default_context())
            if u.scheme == "https" else http.client.HTTPConnection(u.hostname, u.port, timeout=10))
    try:
        conn.request("GET", u.path or "/", headers={"User-Agent": "WebsiteConfigurationAuditor/2.0"})
        tls = None
        tls_findings = []
        if u.scheme == "https" and conn.sock is not None:
            tls, tls_findings = certificate_review(conn.sock.getpeercert())
        response = conn.getresponse()
        html = None
        if response.status == 200 and response.getheader("Content-Type", "").split(";")[0].strip().lower() == "text/html":
            body = response.read(524289)
            if len(body) <= 524288:
                html = body.decode("utf-8", errors="replace")
        findings = assess(response.getheaders(), u.scheme, html) + tls_findings
        return {"schema": 1, "status": response.status, "scope": "Single GET response; HTML analysis limited to 512 KiB; no redirects or exploit tests.", "html_reviewed": html is not None, "tls": tls, "assessed_at": datetime.now(timezone.utc).isoformat(), "findings": findings}
    finally:
        conn.close()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("url")
    p.add_argument("--authorized", action="store_true", help="Confirm permission to assess the URL.")
    p.add_argument("--output", default="audit-report.json")
    a = p.parse_args()
    if not a.authorized:
        p.error("Confirm permission with --authorized.")
    try:
        result = audit(a.url)
        Path(a.output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    except (OSError, ValueError, http.client.HTTPException) as e:
        p.exit(1, "Audit failed: " + type(e).__name__ + "\n")
    print(f"HTTP {result['status']}; {len(result['findings'])} review items. Report: {a.output}")

if __name__ == "__main__":
    main()
