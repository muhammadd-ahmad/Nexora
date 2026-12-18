"""Offline tests for the separate Render FastAPI network target resolver."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as data_dir:
    with patch.dict(os.environ, {"DATA_DIR": data_dir}):
        spec = importlib.util.spec_from_file_location("nexora_render_backend", ROOT / "backend" / "main.py")
        backend = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(backend)


def answer(ip):
    return (2, 1, 6, "", (ip, 0))


class RenderNetworkTargetTests(unittest.TestCase):
    def resolve(self, value, allow, addresses, scan=False):
        with patch.dict(os.environ, {"ALLOWED_TARGETS": allow}):
            with patch.object(backend.socket, "getaddrinfo",
                              return_value=[answer(ip) for ip in addresses]):
                return backend.resolve_network_target(value, require_ip_scope=scan)

    def test_approved_hostname_resolves_and_pins(self):
        details = self.resolve("https://Lab.EXAMPLE.com/test",
                               "lab.example.com,8.8.8.8", ["8.8.8.8"], scan=True)
        self.assertEqual(details["hostname"], "lab.example.com")
        self.assertEqual(details["scan_ip"], "8.8.8.8")

    def test_host_without_approved_ip_cannot_be_scanned(self):
        preview = self.resolve("lab.example.com", "lab.example.com",
                               ["8.8.8.8"])
        self.assertFalse(preview["authorized"])
        with self.assertRaises(backend.HTTPException) as caught:
            self.resolve("lab.example.com", "lab.example.com",
                         ["8.8.8.8"], scan=True)
        self.assertEqual(caught.exception.status_code, 403)

    def test_multiple_answers_require_individual_allowlisting(self):
        with self.assertRaises(backend.HTTPException):
            self.resolve("lab.example.com", "lab.example.com,8.8.8.8",
                         ["8.8.8.8", "1.1.1.1"], scan=True)

    def test_non_public_ipv4_blocked(self):
        with self.assertRaises(backend.HTTPException) as caught:
            self.resolve("lab.example.com", "lab.example.com,127.0.0.1",
                         ["127.0.0.1"], scan=True)
        self.assertEqual(caught.exception.status_code, 403)

    def test_unauthorized_hostname_does_not_trigger_dns(self):
        with patch.dict(os.environ, {"ALLOWED_TARGETS": "8.8.8.8"}):
            with patch.object(backend.socket, "getaddrinfo") as lookup:
                with self.assertRaises(backend.HTTPException):
                    backend.resolve_network_target("unapproved.example.com")
                lookup.assert_not_called()

    def test_health_has_frontend_fields(self):
        with patch.dict(os.environ, {"SCAN_API_KEY": "test-key",
                                     "ALLOWED_TARGETS": "8.8.8.8"}):
            response = backend.health()
            self.assertTrue(response["api_ready"])
            self.assertTrue(response["network_scope_configured"])


if __name__ == "__main__":
    unittest.main()
