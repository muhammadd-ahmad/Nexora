"""Offline network service detection tests; no DNS lookups or port scans."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
api_spec = importlib.util.spec_from_file_location("nexora_service_api", ROOT / "backend" / "heuristics.py")
api = importlib.util.module_from_spec(api_spec)
api_spec.loader.exec_module(api)

with tempfile.TemporaryDirectory() as start_dir:
    with patch.dict(os.environ, {"DATA_DIR": start_dir}):
        backend_spec = importlib.util.spec_from_file_location("nexora_service_backend", ROOT / "backend" / "main.py")
        backend = importlib.util.module_from_spec(backend_spec)
        backend_spec.loader.exec_module(backend)


XML = """<?xml version="1.0"?>
<nmaprun><host><ports>
  <port protocol="tcp" portid="21"><state state="open"/>
    <service name="ftp" product="vsftpd" version="3.0.5" extrainfo="secure demo"
             method="probed" conf="10"/>
  </port>
  <port protocol="tcp" portid="445"><state state="open"/>
    <service name="microsoft-ds" method="table" conf="3"/>
  </port>
  <port protocol="tcp" portid="443"><state state="open"/>
    <service name="https" method="probed" conf="9"/>
  </port>
  <port protocol="tcp" portid="3306"><state state="closed"/>
    <service name="mysql" product="MariaDB" version="10.0" method="probed" conf="10"/>
  </port>
</ports></host></nmaprun>
"""


class NmapFingerprintTests(unittest.TestCase):
    def test_probed_fingerprint_and_port_guess_are_distinct(self):
        services = backend.parse_nmap_services(XML)
        self.assertEqual(len(services), 3)
        ftp = next(s for s in services if s["port"] == 21)
        self.assertEqual(ftp["product"], "vsftpd")
        self.assertEqual(ftp["version"], "3.0.5")
        self.assertEqual(ftp["extra_info"], "secure demo")
        self.assertEqual(ftp["detection_method"], "probed")
        self.assertEqual(ftp["confidence"], 10)
        smb = next(s for s in services if s["port"] == 445)
        self.assertEqual(smb["detection_method"], "table")
        self.assertEqual(smb["confidence"], 3)
        self.assertFalse(smb["product"])
        self.assertNotIn(3306, [s["port"] for s in services])

    def test_exposure_is_not_a_verified_cve(self):
        findings = backend.service_exposure_findings(backend.parse_nmap_services(XML))
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["category"] == "exposure" for f in findings))
        self.assertTrue(all("CVE applicability" in f["validation"] for f in findings))
        self.assertTrue(all(f["severity"] == "medium" for f in findings))
        self.assertTrue(any("vsftpd 3.0.5" in f["evidence"] for f in findings))
        self.assertFalse(any("CVE-" in f["title"] for f in findings))

    def test_absent_or_invalid_confidence_is_unknown(self):
        xml = """<nmaprun><host><ports>
          <port protocol="tcp" portid="80"><state state="open"/><service name="http" conf="bogus"/></port>
        </ports></host></nmaprun>"""
        service = backend.parse_nmap_services(xml)[0]
        self.assertIsNone(service["confidence"])
        self.assertEqual(service["detection_method"], "unknown")

    def test_report_integrity_true_at_creation_and_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = {"id": str(uuid.uuid4()), "target": "approved.lab.example",
                      "services": backend.parse_nmap_services(XML),
                      "findings": [], "events": [], "status": "completed"}
            with patch.object(backend, "DATA", Path(tmp)):
                created = backend.save_report(report)
                read_back = backend.read_report(report["id"])
            self.assertTrue(created["integrity_verified"])
            self.assertTrue(read_back["integrity_verified"])
            self.assertEqual(created["sha256"], read_back["sha256"])

    def test_frontend_renders_fingerprints_and_confidence(self):
        javascript = (ROOT / "app.js").read_text(encoding="utf-8")
        for field in ("s.product", "s.version", "s.detection_method", "s.confidence", "r.engine"):
            with self.subTest(field=field):
                self.assertIn(field, javascript)


class LightweightServiceTests(unittest.TestCase):
    class Conn:
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return False

    def test_port_heuristic_never_invents_product_or_version(self):
        def connect(address, timeout):
            if address[1] == 21:
                return self.Conn()
            raise OSError("closed")
        with patch.object(api.socket, "create_connection", side_effect=connect):
            services, findings = api.port_scan("8.8.8.8")
        self.assertEqual(len(services), 1)
        service = services[0]
        self.assertEqual(service["port"], 21)
        self.assertEqual(service["detection_method"], "port_heuristic")
        self.assertIsNone(service["confidence"])
        self.assertEqual(service["product"], "")
        self.assertEqual(service["version"], "")
        self.assertEqual(len(findings), 1)
        self.assertIn("not established", findings[0]["validation"])


if __name__ == "__main__":
    unittest.main()
