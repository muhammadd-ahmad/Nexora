# Nexora VulnScan

A coursework-focused vulnerability assessment dashboard with five bounded modules and one FastAPI backend.

**Status:** This branch contains the proposed unified-backend integration; the production website is not changed until the PR chain is merged and deployed.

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

Render's default `render.yaml` uses the **lightweight** image: Nmap, basic Web checks and built-in rules. The optional large Docker engine image is intended for an isolated self-hosted worker. On Vercel, update Dashboard Settings to the HTTPS FastAPI URL.

This is a training platform, not a public unrestricted scanning service. Add persistent report storage, a proper job queue, per-user access, explicit asset verification and strict container/egress isolation before production use.
