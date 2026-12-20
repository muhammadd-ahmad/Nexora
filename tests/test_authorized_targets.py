"""Authenticated DNS ownership validation; no live DNS or scans in this test module."""
import datetime
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient


class TargetManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {
            "DATA_DIR": self.tmp.name,
            "SCAN_API_KEY": "temporary-test-secret-not-production",
            "ALLOWED_TARGETS": "",
            "ENABLE_REAL_ENGINES": "0",
        })
        self.env.start()
        from backend.main import app
        self.api = TestClient(app)
        self.auth = {"Authorization": "Bearer temporary-test-secret-not-production"}

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    @patch("backend.target_manager._public_ips", return_value=["93.184.216.34"])
    def test_register_prove_and_revoke_without_enabling_nmap(self, resolver):
        from backend import target_manager
        r = self.api.post("/targets", headers=self.auth, json={"hostname": "training-site.example.org"})
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["status"], "pending")
        self.assertEqual(data["verification_name"], "_nexora-verify.training-site.example.org")
        self.assertTrue(data["txt_value"].startswith("nexora-verify="))
        repeated = self.api.post("/targets", headers=self.auth, json={"hostname": "training-site.example.org"})
        self.assertEqual(repeated.json()["txt_value"], data["txt_value"])
        self.assertEqual(len(self.api.get("/targets", headers=self.auth).json()["targets"]), 1)
        with patch("backend.target_manager._txt_records", return_value=[]):
            self.assertEqual(self.api.post("/targets/verify", headers=self.auth, json={"hostname": "training-site.example.org"}).status_code, 409)
        with patch("backend.target_manager._txt_records", return_value=[data["txt_value"]]):
            verified = self.api.post("/targets/verify", headers=self.auth, json={"hostname": "training-site.example.org"})
        self.assertEqual(verified.status_code, 200)
        self.assertEqual(verified.json()["status"], "verified")
        self.assertTrue(target_manager.verified_host("training-site.example.org"))
        self.assertFalse(target_manager.verified_host("www.training-site.example.org"))
        with patch("backend.main.socket.getaddrinfo", return_value=[(None,None,None,None,("93.184.216.34",80))]):
            from backend.main import resolve_network_target
            self.assertTrue(resolve_network_target("training-site.example.org", require_ip_scope=True, allow_verified_web=True)["managed_web"])
            with self.assertRaises(Exception) as e:
                resolve_network_target("training-site.example.org", require_ip_scope=True)
            self.assertEqual(e.exception.status_code, 503)
        self.assertEqual(self.api.delete("/targets/training-site.example.org", headers=self.auth).status_code, 200)
        self.assertFalse(target_manager.verified_host("training-site.example.org"))

    @patch("backend.target_manager._public_ips", return_value=["93.184.216.34"])
    def test_fail_closed_on_expiry_or_missing_dns(self, resolver):
        from backend import target_manager
        created = target_manager.create("academy.example.org")
        with patch("backend.target_manager._txt_records", return_value=["incorrect"]):
            with self.assertRaises(Exception) as e:
                target_manager.verify("academy.example.org")
            self.assertEqual(e.exception.status_code, 409)
        with patch("backend.target_manager._txt_records", return_value=[created["txt_value"]]):
            target_manager.verify("academy.example.org")
        self.assertTrue(target_manager.verified_host("academy.example.org"))
        with target_manager._LOCK:
            db = target_manager._load()
            db["academy.example.org"]["verified_until"] = (
                datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=1)).isoformat()
            target_manager._save(db)
        self.assertFalse(target_manager.verified_host("academy.example.org"))

    def test_private_targets_rejected_and_auth_required(self):
        for host in ("127.0.0.1", "localhost", "router.local", "192.168.1.1", "https://sample.org", "*.sample.org"):
            r = self.api.post("/targets", headers=self.auth, json={"hostname": host})
            self.assertEqual(r.status_code, 400, host)
        self.assertEqual(self.api.get("/targets").status_code, 401)
        self.assertEqual(self.api.post("/targets", json={"hostname":"example.org"}).status_code, 401)
        self.assertEqual(self.api.post("/targets/verify", json={"hostname":"example.org"}).status_code, 401)
        self.assertEqual(self.api.delete("/targets/example.org").status_code, 401)

    @patch("backend.target_manager._public_ips", return_value=["93.184.216.34"])
    def test_verified_web_request_only_with_managed_host(self, resolver):
        from backend import target_manager
        created = target_manager.create("host.example.org")
        with patch("backend.target_manager._txt_records", return_value=[created["txt_value"]]):
            target_manager.verify("host.example.org")
        response = [
            {"port":80,"scheme":"http","method":"HEAD","path":"/","status":"completed",
             "http_status":200,"cookies_observed":0,"tls":None,"redirect_followed":False}
        ]
        with patch("backend.main.socket.getaddrinfo", return_value=[(None,None,None,None,("93.184.216.34",443))]), patch(
            "backend.main.heuristics.web_headers", return_value=([],[],response)
        ) as web:
            ok=self.api.post("/scans", headers=self.auth, json={"module":"web","target":"host.example.org","consent":True})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["status"], "completed")
        self.assertTrue(ok.json()["integrity_verified"])
        self.assertEqual(web.call_args.args[0], "host.example.org")
        self.assertEqual(web.call_args.args[1], ["93.184.216.34"])
        denied=self.api.post("/scans",headers=self.auth,json={"module":"nuclei","target":"host.example.org","consent":True})
        self.assertIn(denied.status_code,(403,503))


if __name__ == "__main__":
    unittest.main()
