"""Offline tests for unified FastAPI and real CLI adapter contracts."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from backend import main, engines


class UnifiedBackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.ctx = patch.object(main, "DATA", Path(self.temp.name))
        self.ctx.start()
        self.environ = patch.dict(os.environ, {
            "SCAN_API_KEY": "offline-unittest-secret",
            "ALLOWED_TARGETS": "lab.example.com,8.8.8.8",
            "ENABLE_REAL_ENGINES": "0",
        })
        self.environ.start()
        self.client = TestClient(main.app)
        self.headers = {"Authorization": "Bearer offline-unittest-secret"}

    def tearDown(self):
        self.client.close()
        self.environ.stop()
        self.ctx.stop()
        self.temp.cleanup()

    def test_health_and_authentication(self):
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["api_ready"])
        self.assertIn("semgrep", r.json()["engines"])
        self.assertEqual(self.client.get("/scans").status_code, 401)
        self.assertEqual(self.client.get("/scans", headers=self.headers).json(), [])

    def test_public_dns_preview_does_not_authorize_scanning(self):
        fake_answer = (2, 1, 6, "", ("8.8.8.8", 0))
        with patch.dict(os.environ, {"ALLOWED_TARGETS": ""}):
            with patch.object(main.socket, "getaddrinfo", return_value=[fake_answer]) as resolver:
                with patch.object(main, "run_nmap_scan") as nmap:
                    result = self.client.post("/scans", headers=self.headers,
                        json={"action": "dns_preview", "target": "https://classroom.example.com"})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["resolved_ips"], ["8.8.8.8"])
        self.assertFalse(result.json()["authorized"])
        self.assertIsNone(result.json()["scan_ip"])
        resolver.assert_called_once()
        nmap.assert_not_called()

    def test_unsupported_scan_requires_consent(self):
        req = {"module": "code", "filename": "sample.py", "content": "print('hi')"}
        self.assertEqual(self.client.post("/scans", json=req, headers=self.headers).status_code, 400)
        req["consent"] = True
        req["module"] = "invalid"
        self.assertEqual(self.client.post("/scans", json=req, headers=self.headers).status_code, 400)

    def test_code_module_heuristics_fallback_and_persistent_readback(self):
        req = {"module": "code", "filename": "sample.py", "content": "eval(user_input)",
               "consent": True}
        result = self.client.post("/scans", json=req, headers=self.headers)
        self.assertEqual(result.status_code, 200, result.text)
        body = result.json()
        self.assertEqual(body["module"], "code")
        self.assertEqual(body["engine_details"]["status"], "disabled")
        self.assertTrue(body["integrity_verified"])
        self.assertTrue(any(f["title"] == "Dynamic code execution" for f in body["findings"]))
        self.assertEqual(self.client.get("/scans", headers=self.headers).json()[0]["module"], "code")
        readback = self.client.get("/scans/" + body["id"], headers=self.headers)
        self.assertEqual(readback.status_code, 200)
        self.assertTrue(readback.json()["integrity_verified"])
        self.assertEqual(body["sha256"], readback.json()["sha256"])

    def test_network_runs_only_approved_pinned_ip(self):
        fake_scope = {"hostname": "lab.example.com", "resolved_ips": ["8.8.8.8"],
                      "scan_ip": "8.8.8.8", "authorized": True}
        services = [{"port": 21, "service": "ftp", "product": "", "version": "", "protocol": "tcp"}]
        with patch.object(main, "resolve_network_target", return_value=fake_scope) as auth:
            with patch.object(main, "run_nmap_scan", return_value=services) as nmap:
                result = self.client.post("/scans", headers=self.headers,
                    json={"module": "network", "consent": True, "target": "https://lab.example.com"})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["status"], "completed")
        self.assertEqual(result.json()["scan_ip"], "8.8.8.8")
        nmap.assert_called_once_with("8.8.8.8")
        auth.assert_called_once_with("https://lab.example.com", require_ip_scope=True)

    def test_web_uses_scoped_pinned_http(self):
        fake_scope = {"hostname": "lab.example.com", "resolved_ips": ["8.8.8.8"],
                      "scan_ip": "8.8.8.8", "authorized": True}
        checks = [{"port": 443, "scheme": "https", "status": "completed", "http_status": 200}]
        with patch.object(main, "resolve_network_target", return_value=fake_scope):
            with patch.object(main.heuristics, "web_headers", return_value=([], [], checks)) as web:
                result = self.client.post("/scans", headers=self.headers,
                    json={"module": "web", "target": "lab.example.com", "consent": True})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["module"], "web")
        self.assertEqual(result.json()["web_checks"], checks)
        web.assert_called_once_with("lab.example.com", ["8.8.8.8"])

    def test_image_not_allowlisted_never_invokes_registry(self):
        with patch.object(main.engines, "run_image_engine") as engine:
            response = self.client.post("/scans", headers=self.headers,
                json={"module": "container", "consent": True,
                      "image_ref": "docker.io/library/alpine:3.20"})
        self.assertEqual(response.status_code, 403)
        engine.assert_not_called()

    def test_allowlisted_image_uses_real_trivy_adapter(self):
        details = {"name": "trivy-image", "status": "completed",
                   "findings": [{"title": "CVE test", "severity": "low",
                                 "evidence": "synthetic test only", "recommendation": "update",
                                 "validation": "mock"}], "reason": "mock result"}
        with patch.dict(os.environ, {
            "ALLOWED_IMAGE_REFERENCES": "docker.io/library/alpine:3.20",
            "ENABLE_REAL_ENGINES": "1"}):
            with patch.object(main.engines, "run_image_engine", return_value=details) as engine:
                response = self.client.post("/scans", headers=self.headers,
                    json={"module": "container", "consent": True,
                          "image_ref": "docker.io/library/alpine:3.20"})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["engine_details"]["name"], "trivy-image")
        self.assertEqual(body["engine_details"]["status"], "completed")
        self.assertEqual(body["findings"][0]["title"], "CVE test")
        self.assertTrue(body["integrity_verified"])
        engine.assert_called_once_with("docker.io/library/alpine:3.20")

    def test_image_mode_requires_engine_enabled(self):
        with patch.dict(os.environ, {
            "ALLOWED_IMAGE_REFERENCES": "docker.io/library/alpine:3.20",
            "ENABLE_REAL_ENGINES": "0"}):
            response = self.client.post("/scans", headers=self.headers,
                json={"module": "container", "consent": True,
                      "image_ref": "docker.io/library/alpine:3.20"})
        self.assertEqual(response.status_code, 503)

    def test_unauthorized_hostname_rejected_before_http_request(self):
        with patch.object(main.heuristics, "web_headers") as external:
            result = self.client.post("/scans", headers=self.headers,
                json={"module": "web", "target": "notapproved.example.org", "consent": True})
        self.assertEqual(result.status_code, 403)
        external.assert_not_called()


class EngineAdapterTests(unittest.TestCase):
    def test_no_external_engine_without_opt_in(self):
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "0"}):
            with patch.object(engines, "run_cli") as invoked:
                result = engines.run_engine("code", "test.py", "eval('foo')")
        self.assertEqual(result["status"], "disabled")
        invoked.assert_not_called()

    def test_semgrep_output_normalized_without_source_content(self):
        fake = {"results": [{"check_id": "nexora.python.eval", "start": {"line": 2},
                             "extra": {"message": "Dynamic expression", "severity": "WARNING",
                                       "lines": "VERY_SECRET_VALUE"}}]}
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1"}):
            with patch.object(engines, "run_cli",
                              return_value={"status": "completed", "reason": "", "data": fake}) as invoked:
                result = engines.run_engine("code", "source.py", "a=1\neval(x)")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["name"], "semgrep")
        self.assertEqual(result["findings"][0]["line"], 2)
        self.assertEqual(result["findings"][0]["severity"], "medium")
        self.assertNotIn("VERY_SECRET_VALUE", json.dumps(result))
        argv = invoked.call_args.args[0]
        self.assertEqual(argv[0:2], ["semgrep", "scan"])
        self.assertNotIn("a=1\neval(x)", argv)

    def test_trivy_config_not_image_and_checkov(self):
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1"}):
            with patch.object(engines, "run_cli",
                              return_value={"status": "completed", "reason": "", "data": {"Results": [{
                                  "Misconfigurations": [{"ID": "DS001", "Title": "Root user",
                                                         "Severity": "MEDIUM",
                                                         "CauseMetadata": {"StartLine": 1}}]}]}}) as invoked:
                result = engines.run_engine("container", "Dockerfile", "FROM alpine:3.20")
            self.assertEqual(result["name"], "trivy-config")
            self.assertEqual(result["findings"][0]["rule_id"], "DS001")
            self.assertEqual(invoked.call_args.args[0][0:2], ["trivy", "config"])
            with patch.object(engines, "run_cli",
                              return_value={"status": "completed", "reason": "", "data": {
                                  "results": {"failed_checks": [{"check_id": "CKV_TEST_1",
                                      "check_name": "Open ingress", "file_line_range": [3, 5]}]}}}) as invoked:
                result = engines.run_engine("cloud", "main.tf", 'resource "x" "y" {}')
            self.assertEqual(result["name"], "checkov")
            self.assertEqual(result["findings"][0]["line"], 3)
            self.assertIn("--framework", invoked.call_args.args[0])

    def test_image_cve_severity_and_fixed_version_from_tool(self):
        data = {"Results": [{"Vulnerabilities": [{
            "VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl",
            "InstalledVersion": "1.0", "FixedVersion": "1.1",
            "Severity": "HIGH", "PrimaryURL": "https://example.invalid/advisory"}]}]}
        reports = engines.parse_trivy_image(data, "docker.io/library/alpine:3.20")
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0]["severity"], "high")
        self.assertIn("1.1", reports[0]["recommendation"])

    def test_image_engine_unapproved_prevents_any_tool_call(self):
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1", "ALLOWED_IMAGE_REFERENCES": ""}):
            with patch.object(engines, "run_cli") as invoked:
                result = engines.run_image_engine("docker.io/library/alpine:3.20")
        self.assertEqual(result["status"], "unauthorized")
        invoked.assert_not_called()

    def test_file_extension_restricted(self):
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1"}):
            result = engines.run_engine("code", "upload.exe", "not binary")
        self.assertEqual(result["status"], "unsupported")

    def test_engine_timeouts_are_not_pretended_to_be_success(self):
        import subprocess
        with patch.object(engines.subprocess, "run", side_effect=subprocess.TimeoutExpired("semgrep", 1)):
            result = engines.run_cli(["semgrep"], Path("/tmp"))
        self.assertEqual(result["status"], "failed")


if __name__ == "__main__":
    unittest.main()
