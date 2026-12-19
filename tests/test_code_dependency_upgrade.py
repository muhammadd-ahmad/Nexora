"""Offline tests for safe static rules and OSV dependency enrichment."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("nexora_code_upgrade", ROOT / "backend" / "heuristics.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


class CodeUpgradeTests(unittest.TestCase):
    def test_findings_include_filename_line_and_rule(self):
        code = "hello = 1\nresult = eval(user_input)\n"
        findings = scanner.source_scan("src/main.py", code)
        rule = next(x for x in findings if x["title"] == "Dynamic code execution")
        self.assertEqual(rule["line"], 2)
        self.assertEqual(rule["file"], "src/main.py")
        self.assertEqual(rule["rule_id"], "CODE-003")
        self.assertEqual(rule["confidence"], "heuristic")

    def test_secret_values_are_not_logged(self):
        code = 'password = "FAKE_SUPER_SECRET_987654321"\n'
        findings = scanner.source_scan("config.py", code)
        self.assertTrue(any(x["rule_id"] == "CODE-002" for x in findings))
        self.assertNotIn("FAKE_SUPER_SECRET_987654321", json.dumps(findings))

    def test_unknown_advisory_severity_stays_unknown(self):
        self.assertEqual(scanner.osv_severity({"id": "CVE-2026-9999"}), "unknown")
        self.assertEqual(scanner.osv_severity({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/..."}]}), "unknown")
        self.assertEqual(scanner.osv_severity({"database_specific": {"severity": "MODERATE"}}), "medium")
        self.assertEqual(scanner.osv_severity({"database_specific": {"severity": "CRITICAL"}}), "critical")

    def test_fixed_versions_are_affected_package_specific(self):
        advisory = {"affected": [
            {"package": {"ecosystem": "PyPI", "name": "demo-package"},
             "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.4.0"}]}]},
            {"package": {"ecosystem": "npm", "name": "other"},
             "ranges": [{"events": [{"fixed": "3.0.0"}]}]}
        ]}
        self.assertEqual(scanner.osv_fixed_versions(advisory, {"name": "demo-package", "ecosystem": "PyPI"}), ["1.4.0"])

    def test_osv_querybatch_fetches_bounded_details_and_fixed_version(self):
        calls = []
        class Response:
            def __init__(self, obj): self.raw = json.dumps(obj).encode()
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return self.raw[:limit]
        def fake_open(req, timeout=4):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            calls.append(url)
            if url.endswith("querybatch"):
                return Response({"results": [{"vulns": [{"id": "CVE-2026-12345"}]}]})
            if url.endswith("CVE-2026-12345"):
                return Response({"id": "CVE-2026-12345",
                                 "database_specific": {"severity": "MODERATE"},
                                 "affected": [{"package": {"name": "examplepkg", "ecosystem": "PyPI"},
                                               "ranges": [{"events": [{"fixed": "2.0.0"}]}]}]})
            raise AssertionError("Unexpected URL: " + url)
        with patch.object(scanner.urllib.request, "urlopen", side_effect=fake_open):
            findings = scanner.source_scan("requirements.txt", "examplepkg==1.0.0")
        advisory = next(x for x in findings if x["rule_id"] == "OSV-ADVISORY")
        self.assertEqual(advisory["severity"], "medium")
        self.assertEqual(advisory["line"], 1)
        self.assertIn("2.0.0", advisory["recommendation"])
        self.assertEqual(len(calls), 2)

    def test_unpinned_package_skips_advisory_lookup(self):
        with patch.object(scanner.urllib.request, "urlopen") as lookup:
            findings = scanner.source_scan("requirements.txt", "fastapi>=0.100")
            lookup.assert_not_called()
        self.assertTrue(any(x["rule_id"] == "DEP-001" for x in findings))

    def test_package_json_ranges_do_not_create_false_pinned_version(self):
        content = '{"dependencies":{"a":"^1.2.3","b":"1.2.3"}}'
        class Resp:
            def __enter__(self): return self
            def __exit__(self,*_): return False
            def read(self,limit): return b'{"results":[{"vulns":[]}]}'
        with patch.object(scanner.urllib.request, "urlopen", return_value=Resp()) as lookup:
            findings = scanner.source_scan("package.json", content)
        self.assertEqual(lookup.call_count, 1)
        self.assertTrue(any(x["rule_id"] == "DEP-001" for x in findings))


if __name__ == "__main__":
    unittest.main()
