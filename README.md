# Nexora VulnScan

A coursework-focused vulnerability assessment dashboard with five bounded modules and one FastAPI backend.

**Status:** The static dashboard and unified backend are separate deployments. A live frontend does not imply the scanner backend is running.

## Architecture

- **Vercel:** static landing page and dashboard (`index.html`, `dashboard.html`, `app.js`). It no longer hosts Python scanner routes.
- **FastAPI:** `backend/main.py` serves `/health`, `/scans` and `/scans/{id}` for all five modules.
- **Existing rules:** `backend/heuristics.py` contains the original scanners (migrated from the Vercel API).
- **Real scanner engines:** `backend/engines.py` integrates Semgrep, Trivy Dockerfile **config** and separately allowlisted image **CVE** scans, and Checkov when installed and explicitly enabled. Nmap powers network scans, while Web uses bounded pinned HTTP/TLS checks. ZAP baseline is a separate opt-in **localhost-only** lab tool.

See **[Engine Integration Guide](ENGINE_INTEGRATION_GUIDE.md)** for exact setup, requirements, and security limits.

## Quick local API check

From repository root, with Python 3.12:

```bash
python -m pip install -r backend/requirements.txt
python -m unittest discover -s tests -v
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Configure `SCAN_API_KEY` in the backend environment (don't commit it). To test static modules, no `ALLOWED_TARGETS` entries are required. For network/web scans, the exact approved hostname **and every resolved public IPv4** must be explicitly allowlisted and authorized.

Start a separate terminal in repo root:

```bash
python -m http.server 5500
```

Open `http://localhost:5500/dashboard.html`, select Settings, enter API URL `http://127.0.0.1:8000` and your private API key.

For all real CLI scanners on a sufficiently capable local machine, copy `.env.example` to `.env`, configure your private key, then run:

```bash
docker compose -f docker-compose.engines.yml up --build
```

**Avoid claiming an engine ran if `engine_details.status` is disabled, unavailable or failed.**

## Deployment

The current `render.yaml` proposes a paid full-engine Docker service with automatic deployment disabled. It is not a deployed service by itself. For the evaluation, prefer the local Docker runtime and `python local_dashboard.py` (instead of `python -m http.server 5500`) for the authenticated loopback gateway. For a privately controlled hosted backend, configure its exact frontend origin and connect through HTTPS using Settings. Never embed an API secret in frontend code.

This is a training platform, not a public unrestricted scanning service. Add persistent report storage, a proper job queue, per-user access, explicit asset verification and strict container/egress isolation before production use.

## Evaluation workflow: a new domain

1. For a supplied URL, open **Public DNS Recon**. This works without the scanner backend and queries only Google's public DNS resolver, not the target website. DNS observations are not vulnerability findings.
2. If the professor controls the site and authorizes web checks, open **Authorized Targets** while connected to the private backend. Paste the URL or hostname, then ask the authorized DNS administrator to publish the displayed TXT challenge.
3. Verify ownership, then enter the same exact hostname in Web Application. Verification expires after seven days. Only bounded HEAD/TLS checks are permitted.
4. Network and Nuclei still require explicit, separate infrastructure approval; DNS ownership alone does not authorize scans of shared or CDN addresses. Do not disable the allowlist. Code, container, and IaC modules need their corresponding artifacts.

Regression tests (mocked DNS; no external scans):
```bash
node --test tests/target-workflow.test.cjs
python -m unittest discover -s tests -p 'test_evaluation_targets.py' -v
```
