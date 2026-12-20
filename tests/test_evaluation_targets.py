"""Authorization regression tests. All DNS answers are mocked; no target is contacted."""
import os
import socket
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from backend import main, target_manager


class EvaluationTargetScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"DATA_DIR": self.tmp.name, "ALLOWED_TARGETS": "",
                                           "SCAN_API_KEY": "test-key"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.dns = patch.object(socket, "getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ])
        self.dns.start()
        self.addCleanup(self.dns.stop)

    def test_public_preview_does_not_authorize_new_hostname(self):
        result = main.dns_preview("https://example.com/path")
        self.assertEqual(result["hostname"], "example.com")
        self.assertFalse(result["web_authorized"])
        self.assertFalse(result["network_authorized"])
        self.assertIsNone(result["scan_ip"])

    def test_registered_domain_requires_proof_and_only_grants_web_scope(self):
        host = "example.com"
        record = target_manager.create(host)
        self.assertEqual(record["status"], "pending")
        with self.assertRaises(HTTPException):
            main.resolve_network_target(host, require_ip_scope=True, allow_verified_web=True)
        with patch.object(target_manager, "_txt_records", return_value=["incorrect"]):
            with self.assertRaises(HTTPException):
                target_manager.verify(host)
        with patch.object(target_manager, "_txt_records", return_value=[record["txt_value"]]):
            self.assertEqual(target_manager.verify(host)["status"], "verified")
        scope = main.resolve_network_target(host, require_ip_scope=True, allow_verified_web=True)
        self.assertTrue(scope["managed_web"])
        self.assertEqual(scope["scan_ip"], "93.184.216.34")
        with self.assertRaises(HTTPException):
            main.resolve_network_target(host, require_ip_scope=True)
        target_manager.delete(host)
        with self.assertRaises(HTTPException):
            main.resolve_network_target(host, require_ip_scope=True, allow_verified_web=True)

    def test_private_dns_answer_blocked(self):
        with patch.object(socket, "getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))
        ]):
            with self.assertRaises(HTTPException):
                main.dns_preview("example.com")
            with self.assertRaises(HTTPException):
                target_manager.create("example.com")

    def test_registry_requires_api_key(self):
        with self.assertRaises(HTTPException) as cm:
            main.add_target(main.TargetRegistration(hostname="example.com"), authorization=None)
        self.assertEqual(cm.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
