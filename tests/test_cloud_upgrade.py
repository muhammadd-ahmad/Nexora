"""Offline tests for context-aware Terraform, JSON and YAML policy checks."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("nexora_cloud_upgrade", ROOT / "backend" / "heuristics.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


class CloudUpgradeTests(unittest.TestCase):
    def test_supplied_terraform_sample_flags_three_rules(self):
        sample = (ROOT / "test-samples" / "main.tf").read_text(encoding="utf-8")
        found = scanner.cloud_scan(sample, "main.tf")
        rules = {finding["rule_id"] for finding in found}
        self.assertTrue({"IAC-001", "IAC-002", "IAC-004"}.issubset(rules))
        self.assertTrue(all(f.get("line", 0) >= 1 and f["file"] == "main.tf" for f in found))

    def test_terraform_egress_not_mislabeled_as_ingress(self):
        sample = '''resource "aws_security_group_rule" "open_egress" {
  type = "egress"
  cidr_blocks = ["0.0.0.0/0"]
}'''
        found = scanner.cloud_scan(sample, "main.tf")
        self.assertFalse(any(x["rule_id"] == "IAC-001" for x in found))

    def test_terraform_ingress_detected_within_block_not_other_resource(self):
        sample = '''resource "aws_security_group_rule" "only_trusted" {
  type = "ingress"
  cidr_blocks = ["10.0.0.0/8"]
}
resource "aws_security_group_rule" "open_egress" {
  type = "egress"
  cidr_blocks = ["0.0.0.0/0"]
}'''
        found = scanner.cloud_scan(sample, "main.tf")
        self.assertFalse(any(x["rule_id"] == "IAC-001" for x in found))

    def test_json_checks_structural_context(self):
        doc = {"resources": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}],
                             "storage": {"encrypted": False},
                             "iam": {"Action": "*"},
                             "deployment": {"privileged": True, "hostPath": {"path": "/tmp"}}}}
        found = scanner.cloud_scan(json.dumps(doc), "config.json")
        ids = {f["rule_id"] for f in found}
        self.assertTrue({"IAC-001", "IAC-002", "IAC-004", "IAC-005", "IAC-006"}.issubset(ids))

    def test_json_egress_range_is_not_ingress(self):
        data = {"resource": {"egress": {"cidr_blocks": ["0.0.0.0/0"]}}}
        found = scanner.cloud_scan(json.dumps(data), "config.json")
        self.assertFalse(any(x["rule_id"] == "IAC-001" for x in found))

    def test_yaml_privileged_and_hostpath_flags(self):
        sample = '''apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      securityContext:
        privileged: true
  volumes:
    - name: hostdata
      hostPath:
        path: /tmp'''
        found = scanner.cloud_scan(sample, "pod.yaml")
        self.assertTrue({"IAC-005", "IAC-006"}.issubset({f["rule_id"] for f in found}))

    def test_invalid_json_reports_without_eval(self):
        found = scanner.cloud_scan('{"unknown": ', "config.json")
        self.assertTrue(any(f["rule_id"] == "IAC-000" for f in found))

    def test_no_raw_source_values_in_findings(self):
        sample = 'resource "aws_iam_policy_document" "role" {\n  actions = ["*"]\n  secret = "DO_NOT_COPY_SOURCE_DATA"\n}'
        found = scanner.cloud_scan(sample, "main.tf")
        self.assertTrue(found)
        self.assertNotIn("DO_NOT_COPY_SOURCE_DATA", json.dumps(found))


if __name__ == "__main__":
    unittest.main()
