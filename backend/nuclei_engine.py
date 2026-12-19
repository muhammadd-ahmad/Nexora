"""Optional, low-impact Nuclei check for explicitly approved hostnames.

This adapter runs ONLY repository-reviewed HEAD / templates. It does not accept
user-supplied templates, paths, flags, credentials or redirects. It is not a
general-purpose penetration-testing or exploitation endpoint.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

TEMPLATE_DIR = Path(__file__).resolve().parent / "nuclei_templates"
MAX_OUTPUT = 250_000


def run_nuclei(hostname):
    """Execute a small number of HEAD / requests, after API-side DNS/scope checks."""
    response = {"name": "nuclei-safe", "status": "disabled", "findings": [],
                "reason": "Nuclei is opt-in and is disabled."}
    if os.getenv("ENABLE_REAL_ENGINES") != "1" or os.getenv("NUCLEI_ENABLED") != "1":
        return response

    # Separate operator approval: the general Nmap/web allowlist is NOT sufficient.
    allowed = {x.strip().lower().rstrip(".")
               for x in os.getenv("NUCLEI_ALLOWED_HOSTS", "").split(",") if x.strip()}
    host = str(hostname or "").strip().lower().rstrip(".")
    if not host or host not in allowed:
        return {**response, "status": "unauthorized",
                "reason": "Host is not explicitly approved for Nuclei safe checks."}
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host):
        return {**response, "status": "unsupported", "reason": "Invalid host."}
    if not shutil.which("nuclei"):
        return {**response, "status": "unavailable", "reason": "Nuclei binary is not installed."}
    if not TEMPLATE_DIR.is_dir() or not list(TEMPLATE_DIR.glob("*.yaml")):
        return {**response, "status": "unavailable", "reason": "Reviewed templates are missing."}

    with tempfile.TemporaryDirectory(prefix="nexora-nuclei-") as tmp:
        env = os.environ.copy()
        env.update({"HOME": tmp, "XDG_CONFIG_HOME": tmp, "XDG_CACHE_HOME": tmp})
        cmd = ["nuclei", "-u", "https://" + host, "-t", str(TEMPLATE_DIR),
               "-jsonl", "-silent", "-no-color", "-no-interactsh",
               "-disable-update-check", "-rate-limit", "1", "-c", "1",
               "-timeout", "5", "-retries", "0"]
        try:
            completed = subprocess.run(
                cmd, cwd=tmp, env=env, capture_output=True, text=True,
                timeout=65, check=False)
        except FileNotFoundError:
            return {**response, "status": "unavailable", "reason": "Nuclei binary missing."}
        except (subprocess.TimeoutExpired, OSError):
            return {**response, "status": "failed", "reason": "Nuclei failed or timed out."}
        if completed.returncode != 0 or len(completed.stdout) > MAX_OUTPUT:
            return {**response, "status": "failed",
                    "reason": "Nuclei returned an error or exceeded the bounded output limit."}

        findings = []
        for line in completed.stdout.splitlines():
            if not line.strip():
                continue
            try:
                result = json.loads(line)
            except ValueError:
                return {**response, "status": "failed",
                        "reason": "Nuclei did not return valid JSONL."}
            if not isinstance(result, dict):
                continue
            rule = str(result.get("template-id") or "nuclei-unknown")[:100]
            info = result.get("info") if isinstance(result.get("info"), dict) else {}
            severity = str(info.get("severity") or "info").lower()
            if severity not in {"info", "low", "medium", "high", "critical"}:
                severity = "unknown"
            findings.append({
                "title": str(info.get("name") or rule)[:180],
                "severity": severity, "engine": "nuclei-safe",
                "rule_id": rule, "file": "", "line": None,
                "evidence": f"Nuclei reviewed template {rule} matched the approved HTTPS host {host}.",
                "recommendation": "Review the reported HTTP security header; verify its applicability and configure it where appropriate.",
                "validation": "Non-invasive HEAD / observation; no exploitation, crawling or redirected requests.",
            })
            if len(findings) >= 25:
                break
        return {"name": "nuclei-safe", "status": "completed", "findings": findings,
                "reason": "Reviewed Nuclei HEAD / templates completed; verify all observations."}
