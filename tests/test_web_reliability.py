import http.client
import ssl
import unittest
from unittest.mock import Mock, patch
from backend import heuristics


class WebReliabilityTests(unittest.TestCase):
    def conn(self, status=200, headers=None, error=None):
        conn = Mock()
        response = Mock(status=status)
        response.getheaders.return_value = headers or []
        conn.getresponse.return_value = response
        if error:
            conn.getresponse.side_effect = error
        return conn

    def test_retry_same_pinned_target_and_no_redirect(self):
        http = self.conn(status=301, headers=[("Location", "https://other.example/")])
        first = self.conn(error=TimeoutError())
        second = self.conn(headers=[("Content-Type", "text/html"),
                                    ("Set-Cookie", "session=secret; Secure; HttpOnly; SameSite=Lax")])
        with patch.object(heuristics, "PinnedHTTPConnection", return_value=http), \
             patch.object(heuristics, "PinnedHTTPSConnection", side_effect=[first, second]) as https, \
             patch.object(heuristics, "inspect_tls_socket", return_value=({"protocol": "TLSv1.3"}, [])):
            services, findings, checks = heuristics.web_headers("owned.example.com", ["93.184.216.34"])
        self.assertEqual(checks[1]["status"], "completed")
        self.assertEqual(checks[1]["attempts"], 2)
        self.assertEqual(checks[1]["cookies_observed"], 1)
        self.assertNotIn("secret", repr((services, findings, checks)))
        self.assertEqual(https.call_args_list[0], https.call_args_list[1])
        for conn in (http, first, second):
            conn.request.assert_called_once()
            self.assertEqual(conn.request.call_args.args, ("HEAD", "/"))
            conn.close.assert_called_once()
        self.assertFalse(checks[0]["redirect_followed"])

    def test_incomplete_https_distinguished_from_clean_response(self):
        http = self.conn(301)
        timed_out = [self.conn(error=TimeoutError()), self.conn(error=TimeoutError())]
        with patch.object(heuristics, "PinnedHTTPConnection", return_value=http), \
             patch.object(heuristics, "PinnedHTTPSConnection", side_effect=timed_out), \
             patch.object(heuristics, "inspect_tls_socket", return_value=({"protocol": "TLSv1.3"}, [])):
            _, findings, checks = heuristics.web_headers("owned.example.com", ["93.184.216.34"])
        self.assertEqual(checks[1]["status"], "incomplete")
        self.assertEqual(checks[1]["error"], "HTTP response timed out.")
        self.assertEqual(checks[1]["header_assessment"], "not_run")
        self.assertEqual(checks[1]["tls"]["protocol"], "TLSv1.3")
        self.assertEqual(findings, [])

    def test_certificate_failure_never_retried_or_bypassed(self):
        https = self.conn()
        https.connect.side_effect = ssl.SSLCertVerificationError()
        with patch.object(heuristics, "PinnedHTTPConnection", return_value=self.conn(301)), \
             patch.object(heuristics, "PinnedHTTPSConnection", return_value=https) as factory:
            _, findings, checks = heuristics.web_headers("owned.example.com", ["93.184.216.34"])
        self.assertEqual(checks[1]["status"], "tls_verification_failed")
        factory.assert_called_once()
        https.request.assert_not_called()
        self.assertTrue(any("certificate verification failed" in f["title"] for f in findings))

    def test_head_unsupported_does_not_try_get(self):
        http = self.conn(405)
        https = self.conn(405)
        with patch.object(heuristics, "PinnedHTTPConnection", return_value=http), \
             patch.object(heuristics, "PinnedHTTPSConnection", return_value=https), \
             patch.object(heuristics, "inspect_tls_socket", return_value=({}, [])):
            _, _, checks = heuristics.web_headers("owned.example.com", ["93.184.216.34"])
        self.assertTrue(all(c["status"] == "head_unsupported" for c in checks))
        self.assertEqual(https.request.call_args.args, ("HEAD", "/"))

    def test_hsts_on_https_redirect(self):
        findings, _ = heuristics.inspect_web_headers(443, 301, [])
        self.assertTrue(any("HSTS" in f["title"] for f in findings))
        findings, _ = heuristics.inspect_web_headers(443, 301, [("Strict-Transport-Security", "max-age=31536000")])
        self.assertFalse(any("HSTS" in f["title"] for f in findings))
