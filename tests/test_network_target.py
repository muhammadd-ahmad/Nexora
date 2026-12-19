"""Unit tests for the authorized network target normalization.

Run from repository root:
    python -m unittest discover -s tests -v
No external DNS queries or TCP scans are made.
"""
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("nexora_scans", ROOT / "backend" / "heuristics.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


def answer(ip):
    return (2, 1, 6, "", (ip, 0))


class NetworkTargetTests(unittest.TestCase):
    def resolve(self, value, allowed, addresses=None, scan=False):
        with patch.dict(os.environ, {"ALLOWED_TARGETS": allowed}):
            with patch.object(scanner.socket, "getaddrinfo", return_value=[answer(ip) for ip in (addresses or [])]):
                return scanner.network_target_info(value, require_ip_scope=scan)

    def test_authorized_url_resolves_to_pinned_ip(self):
        result = self.resolve("https://Lab.EXAMPLE.com/path?a=1",
                              "lab.example.com,8.8.8.8", ["8.8.8.8"], scan=True)
        self.assertEqual(result["hostname"], "lab.example.com")
        self.assertEqual(result["scan_ip"], "8.8.8.8")
        self.assertTrue(result["authorized"])

    def test_preview_reports_unapproved_ip_without_scanning(self):
        result = self.resolve("https://lab.example.com", "lab.example.com",
                              ["8.8.8.8"])
        self.assertFalse(result["authorized"])
        self.assertIsNone(result["scan_ip"])
        with self.assertRaises(PermissionError):
            self.resolve("lab.example.com", "lab.example.com", ["8.8.8.8"], scan=True)

    def test_multiple_dns_addresses_must_all_be_approved(self):
        with self.assertRaises(PermissionError):
            self.resolve("lab.example.com", "lab.example.com,8.8.8.8",
                         ["8.8.8.8", "1.1.1.1"], scan=True)
        info = self.resolve("lab.example.com", "lab.example.com,8.8.8.8,1.1.1.1",
                            ["8.8.8.8", "1.1.1.1"], scan=True)
        self.assertEqual(info["scan_ip"], "1.1.1.1")

    def test_private_addresses_rejected(self):
        with self.assertRaises(PermissionError):
            self.resolve("lab.example.com", "lab.example.com,127.0.0.1",
                         ["127.0.0.1"])
        with self.assertRaises(PermissionError):
            self.resolve("192.168.1.1", "192.168.1.1")

    def test_no_network_scan_for_unapproved_hostname(self):
        with patch.dict(os.environ, {"ALLOWED_TARGETS": "8.8.8.8"}):
            with patch.object(scanner.socket, "getaddrinfo") as lookup:
                with self.assertRaises(PermissionError):
                    scanner.network_target_info("unapproved.example.com")
                lookup.assert_not_called()

    def test_invalid_urls_rejected(self):
        for value in ("ftp://lab.example.com", "https://user:pass@lab.example.com",
                      "https://lab.example.com:bad/", "https://", "localhost",
                      "https://lab.example.com:99999", "http://127.0.0.1"):
            with self.subTest(value=value):
                with self.assertRaises((ValueError, PermissionError)):
                    self.resolve(value, "lab.example.com,8.8.8.8", ["8.8.8.8"])

    def test_dns_failure_is_user_friendly(self):
        with patch.dict(os.environ, {"ALLOWED_TARGETS": "lab.example.com"}):
            with patch.object(scanner.socket, "getaddrinfo", side_effect=OSError("DNS failure")):
                with self.assertRaisesRegex(ValueError, "could not be resolved"):
                    scanner.network_target_info("lab.example.com")

    def test_network_scan_uses_pinned_ip_not_hostname(self):
        with patch.dict(os.environ, {"ALLOWED_TARGETS": "lab.example.com,8.8.8.8"}):
            with patch.object(scanner.socket, "getaddrinfo", return_value=[answer("8.8.8.8")]):
                with patch.object(scanner, "port_scan", return_value=([], [])) as scan:
                    output = scanner.analyze({"module":"network","target":"https://lab.example.com"})
                    scan.assert_called_once_with("8.8.8.8")
                    self.assertEqual(output[-1]["scan_ip"], "8.8.8.8")


if __name__ == "__main__":
    unittest.main()
