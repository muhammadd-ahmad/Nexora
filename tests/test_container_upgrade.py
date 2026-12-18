"""Offline Dockerfile policy tests. No image is downloaded or executed."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("nexora_container_upgrade", ROOT / "backend" / "heuristics.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


class ContainerUpgradeTests(unittest.TestCase):
    def findings(self, text):
        return scanner.container_scan(text, "Dockerfile")

    def test_final_stage_missing_user_even_when_build_stage_has_user(self):
        text = ("FROM python:3.12 AS builder\n"
                "USER app\n"
                "FROM python:3.12-slim AS runtime\n"
                "CMD [\"python\",\"app.py\"]\n")
        reports = self.findings(text)
        flag = next(x for x in reports if x["rule_id"] == "DOCKER-001")
        self.assertEqual(flag["line"], 3)
        self.assertEqual(flag["file"], "Dockerfile")

    def test_final_stage_nonroot_user_not_flagged(self):
        text = ("FROM python:3.12 AS builder\n"
                "RUN echo hello\n"
                "FROM builder AS runtime\n"
                "USER 10001\n")
        reports = self.findings(text)
        self.assertFalse(any(x["rule_id"] == "DOCKER-001" for x in reports))
        self.assertFalse(any(x["rule_id"] == "DOCKER-002" for x in reports))

    def test_latest_image_and_digest(self):
        text = ("FROM ubuntu:latest AS base\n"
                "FROM example.com/project/base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS run\n"
                "USER 1001\n")
        reports = self.findings(text)
        self.assertEqual([x["line"] for x in reports if x["rule_id"] == "DOCKER-002"], [1])

    def test_multiline_run_detects_piping_to_shell_and_line(self):
        text = "FROM alpine:3.20\nRUN wget -q https://example.invalid/a.sh \\\n    | sh\nUSER 10001\n"
        reports = self.findings(text)
        risky = next(x for x in reports if x["rule_id"] == "DOCKER-003")
        self.assertEqual(risky["line"], 2)

    def test_secret_variable_values_not_copied(self):
        text = "FROM alpine:3.20\nENV API_KEY=DO_NOT_INCLUDE_THIS_SECRET\nUSER 10001\n"
        reports = self.findings(text)
        self.assertTrue(any(x["rule_id"] == "DOCKER-004" for x in reports))
        self.assertNotIn("DO_NOT_INCLUDE_THIS_SECRET", json.dumps(reports))

    def test_world_writable_permissions(self):
        reports = self.findings("FROM alpine:3.20\nRUN chmod -R 777 /var/www\nUSER 1001\n")
        self.assertTrue(any(x["rule_id"] == "DOCKER-005" for x in reports))

    def test_healthcheck_none_is_informational(self):
        reports = self.findings("FROM alpine:3.20\nHEALTHCHECK NONE\nUSER 1001\n")
        health = next(x for x in reports if x["rule_id"] == "DOCKER-007")
        self.assertEqual(health["severity"], "info")

    def test_sample_dockerfile_finds_expected_issues(self):
        text = (ROOT / "test-samples" / "Dockerfile").read_text(encoding="utf-8")
        rules = {f["rule_id"] for f in self.findings(text)}
        self.assertTrue({"DOCKER-001", "DOCKER-002", "DOCKER-003", "DOCKER-004"}.issubset(rules))

    def test_source_is_never_executed(self):
        text = "FROM alpine:3.20\nRUN curl https://example.invalid/a.sh | sh\n"
        findings = scanner.container_scan(text)
        self.assertTrue(findings)
        self.assertTrue(all(x.get("confidence") == "heuristic" for x in findings))


if __name__ == "__main__":
    unittest.main()
