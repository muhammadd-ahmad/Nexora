# Scanner 5 — Cloud & IaC context upgrade

**Stacked on the Dockerfile hardening branch.** The production Nexora site is unchanged.

### Changes
- Terraform: scan individual bounded `resource` blocks rather than one regex across unrelated resources. Differentiate ingress from egress rules.
- JSON: recursively inspect appropriate fields for wildcard IAM actions, public-access controls, disabled encryption, privileged workloads, hostPath mounts and ingress ranges.
- YAML: report line-based heuristics for risky security settings using indentation-aware context.
- Output includes file, line, rule ID, remediation, and resource type where available. No values such as secrets are copied into findings.
- The scanner does **not** connect to AWS, GCP, Azure, Kubernetes clusters or cloud accounts.

### Test locally

```bash
python -m pip install -r backend/requirements.txt
python -m unittest discover -s tests -v
```

Tests use intentionally synthetic Terraform, JSON and YAML examples; they never deploy infrastructure.

### Limits
This is **not Checkov**, Prowler or a compliance certification. A robust implementation should eventually use actual HCL/YAML parsers and policy engines for syntax, module references, inheritance, provider defaults and more dependable context. These are conservative pattern observations, not claims about deployed cloud security.
