"""Offline integration-contract tests for localhost-only Nexora secret proxy."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from local_dashboard import LocalDashboardHandler


class LocalProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LocalDashboardHandler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def request(self, method, path, body=None, origin=None, content_type=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        headers = {"Host": "127.0.0.1:5500", "Sec-Fetch-Site": "same-origin"}
        if origin is not None:
            headers["Origin"] = origin
        if content_type is not None:
            headers["Content-Type"] = content_type
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
        status = resp.status
        conn.close()
        return status, payload

    @patch("local_dashboard.upstream")
    @patch("local_dashboard.read_api_key", return_value="a" * 64)
    def test_health_authenticates_using_server_side_key(self, key, upstream):
        upstream.side_effect = [
            (200, b'{"api_ready":true,"status":"ok"}'),
            (200, b'[]'),
        ]
        status, data = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        health = json.loads(data)
        self.assertTrue(health["local_proxy"])
        self.assertTrue(health["local_proxy_authenticated"])
        self.assertTrue(health["api_ready"])
        upstream.assert_any_call("GET", "/scans", "a" * 64)

    @patch("local_dashboard.upstream")
    @patch("local_dashboard.read_api_key", return_value="a" * 64)
    def test_missing_auth_is_reported_without_leaking_key(self, key, upstream):
        upstream.side_effect = [(200, b'{"api_ready":true}'), (401, b'{"detail":"Invalid API key"}')]
        status, data = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        response = json.loads(data)
        self.assertFalse(response["local_proxy_authenticated"])
        self.assertFalse(response["api_ready"])
        self.assertNotIn(("a" * 64).encode(), data)

    @patch("local_dashboard.upstream", return_value=(200, b'[]'))
    @patch("local_dashboard.read_api_key", return_value="a" * 64)
    def test_scan_history_proxied_with_server_side_key(self, key, upstream):
        status, data = self.request("GET", "/api/scans")
        self.assertEqual(status, 200)
        self.assertEqual(data, b"[]")
        upstream.assert_called_once_with("GET", "/scans", "a" * 64, None)

    @patch("local_dashboard.upstream")
    @patch("local_dashboard.read_api_key", return_value="a" * 64)
    def test_cross_origin_post_is_rejected_before_proxy(self, key, upstream):
        status, data = self.request("POST", "/api/scans", body=b'{"module":"code"}',
                                     origin="https://evil.example",
                                     content_type="application/json")
        self.assertEqual(status, 403)
        upstream.assert_not_called()

    @patch("local_dashboard.upstream", return_value=(200, b'{"status":"completed"}'))
    @patch("local_dashboard.read_api_key", return_value="a" * 64)
    def test_same_origin_post_proxies_only_json(self, key, upstream):
        body = b'{"module":"code","content":"print(1)","consent":true}'
        status, data = self.request("POST", "/api/scans", body=body,
                                     origin="http://127.0.0.1:5500",
                                     content_type="application/json")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["status"], "completed")
        upstream.assert_called_once_with("POST", "/scans", "a" * 64, body)

    def test_cannot_download_dot_env_or_project_source(self):
        for path in ["/.env", "/backend/main.py", "/.git/config", "/local_dashboard.py"]:
            status, _ = self.request("GET", path)
            self.assertEqual(status, 404, path)

    def test_cross_site_navigation_can_load_public_dashboard(self):
        """Chrome clicking a dashboard link from ChatGPT must load the public HTML."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request("GET", "/dashboard.html", headers={
            "Host": "localhost:5500",
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
        })
        resp = conn.getresponse()
        body = resp.read()
        self.assertEqual(resp.status, 200)
        self.assertIn(b"Nexora VulnScan", body)
        conn.close()

    @patch("local_dashboard.upstream")
    def test_cross_site_browser_cannot_read_private_api(self, upstream):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request("GET", "/api/scans", headers={
            "Host": "localhost:5500",
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-Mode": "navigate",
        })
        resp = conn.getresponse()
        self.assertEqual(resp.status, 403)
        resp.read()
        conn.close()
        upstream.assert_not_called()

    @patch("local_dashboard.upstream")
    def test_untrusted_host_rejected(self, upstream):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request("GET", "/api/scans", headers={"Host": "attacker.example:5500"})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 403)
        resp.read()
        conn.close()
        upstream.assert_not_called()


if __name__ == "__main__":
    unittest.main()
