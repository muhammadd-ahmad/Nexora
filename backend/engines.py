"""Bounded, optional real CLI adapters for Nexora training scans.

Engines analyze ONLY a temporary single text file. They never run the uploaded
source, build a Dockerfile, deploy infrastructure, or run user-provided commands.
Run this worker in a non-root, resource-limited container you control.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ENGINE_LIMIT = 40
OUTPUT_LIMIT = 2_000_000
ALLOWED_EXTENSIONS = {
    "code": {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".rb", ".php"},
    "container": {".dockerfile", ".txt"},
    "cloud": {".tf", ".hcl", ".json", ".yaml", ".yml"},
}


def safe_filename(name, module):
    raw = os.path.basename(str(name or "").replace("\\", "/"))[:120]
    if raw.lower() == "dockerfile" and module == "container":
        return "Dockerfile"
    if not raw or raw.startswith(".") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", raw):
        raise ValueError("Use a simple file name containing only letters, numbers, dots, hyphens and underscores.")
    if Path(raw).suffix.lower() not in ALLOWED_EXTENSIONS[module]:
        raise ValueError("Unsupported file extension for this engine. Choose an accepted source or configuration file.")
    return raw


def run_cli(command, cwd, env=None, timeout=ENGINE_LIMIT):
    """subprocess only; no shell expansion, never include content in command args."""
    try:
        completed = subprocess.run(
            command, cwd=str(cwd), env=env or os.environ.copy(),
            capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError:
        return {"status": "unavailable", "reason": "Scanner executable not installed.", "data": None}
    except subprocess.TimeoutExpired:
        return {"status": "failed", "reason": "Engine timed out; scan was incomplete.", "data": None}
    except OSError:
        return {"status": "failed", "reason": "Scanner could not be started.", "data": None}
    if len(completed.stdout) > OUTPUT_LIMIT:
        return {"status": "failed", "reason": "Engine returned too much output.", "data": None}
    if completed.returncode not in (0, 1):
        # stderr may contain snippets or internal paths. Do not echo it to API callers.
        return {"status": "failed", "reason": f"Engine exited with status {completed.returncode}.", "data": None}
    try:
        payload = json.loads(completed.stdout)
    except (ValueError, TypeError):
        return {"status": "failed", "reason": "Engine did not return valid JSON.", "data": None}
    return {"status": "completed", "reason": "", "data": payload}


def minimal_finding(engine, title, severity, evidence, remediation, rule, line=None, filename=None, reference=None):
    return {
        "title": str(title)[:200],
        "severity": str(severity).lower() if str(severity).lower() in
                    {"critical", "high", "medium", "low", "info", "unknown"} else "unknown",
        "engine": engine,
        "rule_id": str(rule)[:120],
        "file": (filename or "")[:120],
        "line": line if isinstance(line, int) and 0 < line < 1_000_000 else None,
        "evidence": str(evidence)[:350],
        "recommendation": str(remediation)[:350],
        "validation": "Tool-reported static finding; review context and applicability. No exploitation performed.",
        **({"reference": str(reference)[:250]} if reference else {}),
    }


def parse_semgrep(data, filename):
    output = []
    for row in (data.get("results") or [])[:100]:
        meta = (row.get("extra") or {})
        sev = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}.get(
            str(meta.get("severity", "")).upper(), "unknown")
        line = (row.get("start") or {}).get("line")
        title = (meta.get("message") or row.get("check_id") or "Semgrep pattern match")
        output.append(minimal_finding("semgrep", title, sev,
            f"Semgrep rule {row.get('check_id', 'unknown')} matched {filename} at line {line}; matched code omitted.",
            "Review the indicated source logic and remove unsafe data flow or APIs.",
            row.get("check_id", "semgrep"), line, filename))
    return output


def parse_trivy(data, filename):
    output = []
    for result in (data.get("Results") or [])[:10]:
        for row in (result.get("Misconfigurations") or [])[:50]:
            meta = row.get("CauseMetadata") or {}
            start = meta.get("StartLine")
            output.append(minimal_finding(
                "trivy-config", row.get("Title") or row.get("ID") or "Container misconfiguration",
                row.get("Severity", "unknown"),
                f"Trivy config rule {row.get('ID', 'unknown')} matched {filename}" + (f":{start}" if start else "") + ".",
                row.get("Resolution") or "Review the container security policy and Dockerfile.",
                row.get("ID", "TRIVY"), start, filename,
                row.get("PrimaryURL")))
    return output[:100]


def parse_checkov(data, filename):
    output = []
    documents = data if isinstance(data, list) else [data]
    for doc in documents:
        if not isinstance(doc, dict):
            continue
        for row in ((doc.get("results") or {}).get("failed_checks") or [])[:100]:
            line_range = row.get("file_line_range") or []
            line = line_range[0] if line_range else None
            output.append(minimal_finding(
                "checkov", row.get("check_name") or row.get("check_id") or "IaC policy failure",
                (row.get("severity") or "unknown"),
                f"Checkov rule {row.get('check_id', 'unknown')} failed for {row.get('resource', 'resource')} in {filename}.",
                "Review this resource and apply the linked Checkov remediation guidance.",
                row.get("check_id", "CHECKOV"), line, filename,
                row.get("guideline")))
    return output[:100]


def run_engine(module, filename, content):
    """Return engine status separately so no one confuses fallback with a real scan."""
    if module not in ALLOWED_EXTENSIONS:
        return {"name": "none", "status": "unavailable", "findings": [], "reason": "Not an external-engine module."}
    name = {"code": "semgrep", "container": "trivy-config", "cloud": "checkov"}[module]
    if os.getenv("ENABLE_REAL_ENGINES", "0") != "1":
        return {"name": name, "status": "disabled", "findings": [],
                "reason": "Real engines disabled. Heuristic checks are still available."}
    try:
        filename = safe_filename(filename, module)
    except ValueError as exc:
        return {"name": name, "status": "unsupported", "findings": [], "reason": str(exc)}

    with tempfile.TemporaryDirectory(prefix="nexora-worker-") as tmp:
        workdir = Path(tmp)
        target = workdir / filename
        target.write_text(content, encoding="utf-8")
        env = os.environ.copy()
        env.update({"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
                    "CHECKOV_SKIP_DOWNLOAD": "true", "BC_API_KEY": "",
                    "PYTHONUNBUFFERED": "1", "HOME": str(workdir),
                    "XDG_CACHE_HOME": str(workdir / ".cache")})
        if module == "code":
            config = Path(__file__).resolve().parent / "semgrep_rules.yml"
            command = ["semgrep", "scan", "--json", "--metrics=off",
                       "--config", str(config), str(target)]
            parser = parse_semgrep
        elif module == "container":
            command = ["trivy", "config", "--format", "json", "--quiet",
                       "--misconfig-scanners", "dockerfile", str(target)]
            parser = parse_trivy
        else:
            # YAML is interpreted as Kubernetes YAML; JSON can vary widely, so
            # Checkov receives only known formats, not arbitrary cloud credentials.
            framework = "terraform" if filename.endswith((".tf", ".hcl")) else (
                "kubernetes" if filename.endswith((".yaml", ".yml")) else "json")
            command = ["checkov", "--file", str(target), "--framework", framework,
                       "--output", "json", "--quiet",
                       "--download-external-modules", "false"]
            parser = parse_checkov
        outcome = run_cli(command, workdir, env=env)
        if outcome["status"] != "completed":
            return {"name": name, "status": outcome["status"], "findings": [], "reason": outcome["reason"]}
        findings = parser(outcome["data"], filename)
        return {"name": name, "status": "completed", "findings": findings,
                "reason": f"Real {name} CLI ran on a temporary text file. Findings require human validation."}


def parse_trivy_image(data, image_ref):
    """Summarize Trivy package CVEs without inventing severity or exploitability."""
    findings = []
    for result in (data.get("Results") or [])[:20]:
        for vuln in (result.get("Vulnerabilities") or [])[:100]:
            cve = str(vuln.get("VulnerabilityID") or "UNKNOWN")[:60]
            pkg = str(vuln.get("PkgName") or "unknown")[:120]
            installed = str(vuln.get("InstalledVersion") or "unknown")[:80]
            fixed = str(vuln.get("FixedVersion") or "")[:80]
            findings.append(minimal_finding(
                "trivy-image", f"{cve} affects {pkg}", vuln.get("Severity", "unknown"),
                f"Trivy matched {pkg} {installed} in approved image {image_ref} to {cve}.",
                "Upgrade the affected package or base image" +
                    (f" to a compatible version including {fixed}." if fixed else
                     "; no fixed version was listed."),
                cve, None, image_ref, vuln.get("PrimaryURL")))
            if len(findings) >= 100:
                return findings
    return findings


def run_image_engine(image_ref):
    """Only scan image references explicitly allowlisted by the operator."""
    image_ref = str(image_ref or "").strip()
    allowed = {part.strip() for part in os.getenv("ALLOWED_IMAGE_REFERENCES", "").split(",") if part.strip()}
    if (not re.fullmatch(r"[A-Za-z0-9._/-]{2,150}(?::[A-Za-z0-9_.-]{1,100}|@sha256:[0-9a-f]{64})", image_ref)
            or image_ref.startswith(("/", "."))):
        return {"name": "trivy-image", "status": "unsupported", "findings": [],
                "reason": "Image reference format is unsupported."}
    if image_ref not in allowed:
        return {"name": "trivy-image", "status": "unauthorized", "findings": [],
                "reason": "Image reference is not on the operator's exact allowlist."}
    if os.getenv("ENABLE_REAL_ENGINES", "0") != "1":
        return {"name": "trivy-image", "status": "disabled", "findings": [],
                "reason": "Trivy image scanning is disabled in this backend."}
    with tempfile.TemporaryDirectory(prefix="nexora-image-") as tmp:
        env = os.environ.copy()
        env.update({"HOME": str(tmp), "XDG_CACHE_HOME": str(tmp)})
        result = run_cli(["trivy", "image", "--image-src", "remote",
                          "--scanners", "vuln", "--format", "json", "--quiet",
                          image_ref], Path(tmp), env=env, timeout=90)
        if result["status"] != "completed":
            return {"name": "trivy-image", "status": result["status"], "findings": [],
                    "reason": result["reason"]}
        return {"name": "trivy-image", "status": "completed",
                "findings": parse_trivy_image(result["data"], image_ref),
                "reason": "Actual image package vulnerability lookup; remediation requires manual verification."}
