"""Optional local-lab OWASP ZAP baseline runner.

This script is intentionally NOT an endpoint of the hosted FastAPI backend.
ZAP's spider can discover more than the single pinned-IP HEAD check, so this
runner accepts only loopback lab addresses and requires an explicit permission
flag. Use on Linux with Docker and an intentionally vulnerable localhost lab.
"""
import argparse
import json
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

def normalize_report(payload):
    results = []
    for site in (payload.get("site") or [])[:3]:
        for alert in (site.get("alerts") or [])[:100]:
            risk = str(alert.get("riskdesc", "Unknown")).split(" ", 1)[0].lower()
            if risk == "informational":
                risk = "info"
            if risk not in ("critical", "high", "medium", "low", "info"):
                risk = "unknown"
            results.append({
                "title": str(alert.get("name") or alert.get("alert") or "ZAP passive alert")[:160],
                "severity": risk, "engine": "zap-baseline",
                "rule_id": str(alert.get("pluginid", "ZAP"))[:30],
                "evidence": "ZAP reported a passive alert on the approved local lab. Request/attack data omitted.",
                "recommendation": str(alert.get("solution") or "Review ZAP rule guidance.")[:300],
                "validation": "Passive baseline observation only; not confirmed exploitation."
            })
    return results[:100]

def main():
    parser = argparse.ArgumentParser(description="Run OWASP ZAP baseline against your own localhost lab.")
    parser.add_argument("--target", required=True, help="http://127.0.0.1:PORT/ (local lab only)")
    parser.add_argument("--output-dir", default="./zap-results")
    parser.add_argument("--i-have-permission", action="store_true", required=True)
    args = parser.parse_args()
    url = urlsplit(args.target)
    if (url.scheme != "http" or url.hostname not in ("127.0.0.1", "localhost")
            or url.username or url.password or url.path not in ("", "/")
            or url.query or url.fragment or not url.port or not 1024 <= url.port <= 65535):
        parser.error("Only http://127.0.0.1:PORT/ or http://localhost:PORT/ lab roots are permitted.")
    outdir = Path(args.output_dir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    argv = ["docker", "run", "--rm", "--network", "host", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "-v", str(outdir) + ":/zap/wrk:rw",
            "ghcr.io/zaproxy/zaproxy:stable",
            "zap-baseline.py", "-t", args.target, "-m", "1", "-I", "-J", "zap-report.json",
            "--autooff"]
    try:
        completed = subprocess.run(argv, timeout=210, capture_output=True, text=True, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit("ZAP could not start or timed out. Check Docker and the local lab.")
    result_path = outdir / "zap-report.json"
    if not result_path.exists():
        raise SystemExit("ZAP did not create a JSON report; consult container logs locally.")
    try:
        alerts = normalize_report(json.loads(result_path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        raise SystemExit("ZAP report could not be parsed.")
    (outdir / "nexora-zap-findings.json").write_text(
        json.dumps({"module": "web", "engine": "zap-baseline",
                    "source": "local lab only", "findings": alerts}, indent=2),
        encoding="utf-8")
    print(f"Local ZAP baseline completed; {len(alerts)} passive alerts normalized.")
    print("Review reports in " + str(outdir) + ". These results are NOT automatically uploaded to Nexora.")

if __name__ == "__main__":
    main()
