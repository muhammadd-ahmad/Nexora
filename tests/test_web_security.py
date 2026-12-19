"""Offline Web Application Scanner tests. No external DNS, HTTP or TLS traffic."""
import importlib.util
import json
import os
from pathlib import Path
import ssl
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("nexora_web_scanner", ROOT / "backend" / "heuristics.py")
web = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web)


class HeaderInspectionTests(unittest.TestCase):
    def test_missing_html_security_headers_on_200(self):
        findings, count = web.inspect_web_headers(443, 200, [
            ("Content-Type", "text/html"), ("Server", "lab")
        ])
        titles = [x["title"] for x in findings]
        self.assertEqual(count, 0)
        for expected in ("Content-Security-Policy", "X-Content-Type-Options",
                         "HSTS", "framing", "Referrer-Policy"):
            self.assertTrue(any(expected in title for title in titles), expected)

    def test_good_headers_and_protected_cookie(self):
        headers = [
            ("Content-Type", "text/html"),
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Set-Cookie", "SESSION_ID=DO_NOT_DISCLOSE; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ]
        findings, count = web.inspect_web_headers(443, 200, headers)
        self.assertEqual(count, 1)
        self.assertEqual(findings, [])

    def test_cookie_security_findings_without_secret_values(self):
        headers = [
            ("Content-Type", "text/plain"),
            ("X-Content-Type-Options", "nosniff"),
            ("Strict-Transport-Security", "max-age=100000"),
            ("Set-Cookie", "SESSIONID=SENSITIVE_COOKIE_123; Path=/"),
            ("Set-Cookie", "analytics=ANOTHER_SECRET; Path=/"),
        ]
        findings, count = web.inspect_web_headers(443, 200, headers)
        self.assertEqual(count, 2)
        titles = [f["title"] for f in findings]
        self.assertTrue(any("SESSIONID: Secure" in t for t in titles))
        self.assertTrue(any("SESSIONID: HttpOnly" in t for t in titles))
        self.assertTrue(any("SESSIONID: SameSite" in t for t in titles))
        self.assertFalse(any("analytics: HttpOnly" in t for t in titles))
        self.assertNotIn("SENSITIVE_COOKIE_123", json.dumps(findings))
        self.assertNotIn("ANOTHER_SECRET", json.dumps(findings))

    def test_redirect_not_marked_missing_security_headers(self):
        findings, count = web.inspect_web_headers(80, 301, [("Location", "https://lab.example.com/")])
        self.assertEqual(findings, [])
        self.assertEqual(count, 0)

    def test_api_json_does_not_require_html_policy(self):
        findings, _ = web.inspect_web_headers(443, 200, [
            ("Content-Type", "application/json"),
            ("X-Content-Type-Options", "nosniff"),
            ("Strict-Transport-Security", "max-age=31536000"),
        ])
        self.assertFalse(any("Content-Security-Policy" in f["title"] for f in findings))
        self.assertFalse(any("framing" in f["title"] for f in findings))

    def test_hsts_max_age_zero_not_active(self):
        findings, _ = web.inspect_web_headers(443, 200, [
            ("Content-Type", "application/json"),
            ("X-Content-Type-Options", "nosniff"),
            ("Strict-Transport-Security", "max-age=0"),
        ])
        self.assertTrue(any("HSTS not enabled" in f["title"] for f in findings))

    def test_same_site_none_requires_secure(self):
        findings, _ = web.inspect_web_headers(80, 200, [
            ("X-Content-Type-Options", "nosniff"),
            ("Set-Cookie", "sid=fake; SameSite=None; Path=/"),
        ])
        self.assertTrue(any("SameSite=None without Secure" in f["title"] for f in findings))


class TLSInspectionTests(unittest.TestCase):
    class Sock:
        def __init__(self, protocol="TLSv1.3", days=85):
            self.protocol = protocol
            self.expiry = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%b %d %H:%M:%S %Y GMT")
        def version(self):
            return self.protocol
        def cipher(self):
            return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
        def getpeercert(self):
            return {"notAfter": self.expiry}

    def test_tls_13_and_verified_certificate(self):
        details, findings = web.inspect_tls_socket(self.Sock())
        self.assertEqual(details["protocol"], "TLSv1.3")
        self.assertIn("GCM_SHA256", details["cipher"])
        self.assertIsNotNone(details["certificate_expires_at"])
        self.assertFalse(findings)

    def test_certificate_expiring_soon(self):
        details, findings = web.inspect_tls_socket(self.Sock(days=5))
        self.assertLess(details["certificate_days_remaining"], 30)
        self.assertTrue(any("approaching expiration" in f["title"] for f in findings))

    def test_legacy_negotiation_only(self):
        details, findings = web.inspect_tls_socket(self.Sock(protocol="TLSv1.1"))
        self.assertEqual(details["protocol"], "TLSv1.1")
        self.assertTrue(any("Legacy" in f["title"] for f in findings))


class WebRequestTests(unittest.TestCase):
    def test_bounded_head_only_and_no_cookie_values_in_report(self):
        requests = []
        class Resp:
            status = 200
            def getheaders(self):
                return [
                    ("Content-Type", "application/json"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("Set-Cookie", "sessionid=VERY_SECRET_TOKEN; Secure; HttpOnly; SameSite=Lax"),
                ]
        class Conn:
            def __init__(self, host, address, port):
                self.host, self.address, self.port = host, address, port
                self.sock = TLSInspectionTests.Sock()
            def connect(self): pass
            def request(self, method, path, headers=None):
                requests.append((self.host, self.address, self.port, method, path))
            def getresponse(self): return Resp()
            def close(self): pass

        with patch.object(web, "PinnedHTTPConnection", Conn):
            with patch.object(web, "PinnedHTTPSConnection", Conn):
                services, findings, checks = web.web_headers("lab.example.com", ["8.8.8.8"])
        self.assertEqual(len(requests), 2)
        self.assertEqual([r[2] for r in requests], [80, 443])
        self.assertTrue(all(r[1] == "8.8.8.8" and r[3:] == ("HEAD", "/") for r in requests))
        self.assertEqual(len(services), 2)
        self.assertEqual(len(checks), 2)
        self.assertTrue(all(c["redirect_followed"] is False for c in checks))
        self.assertNotIn("VERY_SECRET_TOKEN", json.dumps({"findings": findings, "checks": checks}))

    def test_unsupported_head_does_not_create_missing_header_findings(self):
        class Resp:
            status = 405
            def getheaders(self): return []
        class Conn:
            def __init__(self, *_): self.sock = TLSInspectionTests.Sock()
            def connect(self): pass
            def request(self, *_args, **_kwargs): pass
            def getresponse(self): return Resp()
            def close(self): pass

        with patch.object(web, "PinnedHTTPConnection", Conn), patch.object(web, "PinnedHTTPSConnection", Conn):
            _services, findings, checks = web.web_headers("lab.example.com", ["8.8.8.8"])
        self.assertEqual(findings, [])
        self.assertTrue(all(c["status"] == "head_unsupported" for c in checks))

    def test_unapproved_web_host_never_contacts_network(self):
        with patch.dict(os.environ, {"ALLOWED_TARGETS": "another.example.com"}):
            with patch.object(web.socket, "getaddrinfo") as dns, patch.object(web, "web_headers") as requests:
                with self.assertRaises(PermissionError):
                    web.analyze({"module": "web", "target": "lab.example.com"})
                dns.assert_not_called()
                requests.assert_not_called()

    def test_analyze_returns_web_metadata(self):
        checks = [{"port": 80, "scheme": "http", "status": "completed", "http_status": 301,
                   "method": "HEAD", "path": "/", "tls": None, "cookies_observed": 0,
                   "redirect_followed": False}]
        with patch.object(web, "scoped_web_target", return_value=("lab.example.com", ["8.8.8.8"])):
            with patch.object(web, "web_headers", return_value=([], [], checks)):
                result = web.analyze({"module": "web", "target": "lab.example.com"})
        self.assertEqual(result[0], "web")
        self.assertEqual(result[-1]["web_checks"], checks)
        self.assertEqual(result[-1]["engine"], "pinned-http-head")


if __name__ == "__main__":
    unittest.main()
