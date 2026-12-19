import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from backend import nuclei_engine


class SafeNucleiTests(unittest.TestCase):
    def test_disabled_by_default(self):
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1",
                                      "NUCLEI_ENABLED": "0",
                                      "NUCLEI_ALLOWED_HOSTS": "example.com"}):
            outcome = nuclei_engine.run_nuclei("example.com")
        self.assertEqual(outcome["status"], "disabled")

    def test_requires_separate_hostname_approval(self):
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1",
                                      "NUCLEI_ENABLED": "1",
                                      "NUCLEI_ALLOWED_HOSTS": "lab.example.com"}):
            outcome = nuclei_engine.run_nuclei("other.example.com")
        self.assertEqual(outcome["status"], "unauthorized")

    @patch("backend.nuclei_engine.subprocess.run")
    @patch("backend.nuclei_engine.shutil.which", return_value="/usr/local/bin/nuclei")
    def test_parses_real_jsonl_without_accepting_user_arguments(self, which, run):
        sample = {"template-id": "nexora-missing-hsts",
                  "info": {"name": "HTTPS response lacks HSTS", "severity": "low"},
                  "matched-at": "https://lab.example.com/"}
        run.return_value = Mock(returncode=0, stdout=json.dumps(sample) + "\n", stderr="")
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1",
                                      "NUCLEI_ENABLED": "1",
                                      "NUCLEI_ALLOWED_HOSTS": "lab.example.com"}):
            result = nuclei_engine.run_nuclei("lab.example.com")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["rule_id"], "nexora-missing-hsts")
        argv = run.call_args.args[0]
        self.assertEqual(argv[argv.index("-u") + 1], "https://lab.example.com")
        self.assertIn("-no-interactsh", argv)
        self.assertIn("-disable-update-check", argv)
        self.assertNotIn("-headless", argv)
        self.assertNotIn("-fuzz", argv)

    @patch("backend.nuclei_engine.subprocess.run")
    @patch("backend.nuclei_engine.shutil.which", return_value="/usr/local/bin/nuclei")
    def test_empty_output_is_completed_with_no_findings(self, which, run):
        run.return_value = Mock(returncode=0, stdout="", stderr="")
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1", "NUCLEI_ENABLED": "1",
                                      "NUCLEI_ALLOWED_HOSTS": "lab.example.com"}):
            outcome = nuclei_engine.run_nuclei("lab.example.com")
        self.assertEqual(outcome["status"], "completed")
        self.assertEqual(outcome["findings"], [])

    @patch("backend.nuclei_engine.subprocess.run")
    @patch("backend.nuclei_engine.shutil.which", return_value="/usr/local/bin/nuclei")
    def test_invalid_jsonl_is_not_falsely_reported_success(self, which, run):
        run.return_value = Mock(returncode=0, stdout="not-json", stderr="")
        with patch.dict(os.environ, {"ENABLE_REAL_ENGINES": "1", "NUCLEI_ENABLED": "1",
                                      "NUCLEI_ALLOWED_HOSTS": "lab.example.com"}):
            outcome = nuclei_engine.run_nuclei("lab.example.com")
        self.assertEqual(outcome["status"], "failed")


if __name__ == "__main__":
    unittest.main()
