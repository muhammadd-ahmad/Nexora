"""Guardrails for optional card-free Railway Cloud Lite deployments."""
import os
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

class RailwayFreeContract(unittest.TestCase):
    def test_lean_dockerfile_avoids_unaffordable_cli_engines(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM python:3.12-slim", dockerfile)
        self.assertIn("ENABLE_REAL_ENGINES=0", dockerfile)
        self.assertIn("PUBLIC_SCANNER_MODE=1", dockerfile)
        self.assertIn("USER scanner", dockerfile)
        self.assertIn("nmap ca-certificates", dockerfile)
        self.assertIn("uvicorn backend.main:app --host 0.0.0.0 --port", dockerfile)
        self.assertNotIn("pip install semgrep", dockerfile)
        self.assertNotIn("pip install trivy", dockerfile)
        self.assertNotIn("pip install checkov", dockerfile)
        self.assertNotIn("SCAN_API_KEY=", dockerfile)

    def test_health_never_claims_uninstalled_engines(self):
        from backend.main import health
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES":"0","NUCLEI_ENABLED":"0",
                                     "SCAN_API_KEY":"fixture-test-only"}, clear=False):
            with patch("backend.main.shutil.which", return_value=None):
                info = health()
        self.assertTrue(info["api_ready"])
        self.assertTrue(info["engines"]["web_headers_tls"])
        for name in ("semgrep", "trivy", "checkov", "nuclei_safe"):
            self.assertFalse(info["engines"][name])

    def test_hosted_dashboard_explicitly_displays_real_engine_readiness(self):
        js = (ROOT / "site" / "app.js").read_text(encoding="utf-8")
        for marker in ("const actual=", "code:e.semgrep?'Available':'Rules only'",
                       "container:e.trivy?'Available':'Rules only'",
                       "cloud:e.checkov?'Available':'Rules only'",
                       "External CLI is not installed on this backend"):
            self.assertIn(marker,js,marker)

if __name__ == "__main__":
    unittest.main()
