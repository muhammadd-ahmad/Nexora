# Nexora VulnScan — Unified API and real scanner engines

> **Draft feature branch, not deployed to production.** Consolidates the previous 5 module implementations into a single FastAPI service. Nmap runs in both backend images; Semgrep, Trivy config and Checkov require the large optional image. ZAP is local/manual only.

## Architecture

- Vercel hosts the **static frontend only**. `app.js` uses the explicit backend URL entered in Dashboard Settings; no more Vercel Python scan endpoints.
- `backend/main.py`: single authenticated `/health`, `/scans`, `/scans/{id}` API for all five modules.
- `backend/heuristics.py`: the five existing bounded module checks (moved from `api/scans.py`, not discarded).
- `backend/engines.py`: optional real CLI engines. Source/config text is written to an isolated temporary file, then parsed into the existing finding format. Never execute submitted scripts, Docker builds or cloud configuration.
- `backend/zap_local.py`: **optional** Docker ZAP passive baseline **only for a localhost lab**. Not called by the public API and not automatically uploaded into the dashboard.

| Module | Always-available engine | Opt-in advanced engine | Limits |
|---|---|---|---|
| Network | Nmap TCP connect + service detection | — | 14 fixed TCP ports; vetted public IPv4 |
| Web | Pinned HTTP HEAD + verified TLS + cookie/header checks | ZAP passive **manual localhost only** | No redirects, crawling or exploitation in hosted API |
| Code | Existing static rules + OSV | Semgrep OSS with local rules | No source execution; file size cap |
| Container | Existing Dockerfile rules | Trivy **config** and optional image CVE scanning | Image pulls require exact server-side image allowlisting |
| Cloud & IaC | Existing contextual rules | Checkov | Static Terraform/Kubernetes/JSON; no cloud login |

## Local backend — lightweight mode (no Docker required)

From repository root, using Python 3.12:

```bash
python -m pip install -r backend/requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Set `SCAN_API_KEY` beforehand in your shell and `ALLOWED_TARGETS` only for authorized remote network/web scans. All source/config modules work without a target allowlist. Without `ENABLE_REAL_ENGINES=1`, the code/container/cloud engines report **disabled** and the existing heuristics run.

In another terminal:

```bash
python -m http.server 5500
```

Open `http://localhost:5500/dashboard.html`, choose **Settings**, set API URL `http://127.0.0.1:8000`, and enter `SCAN_API_KEY`. Press **Test API**. Cross-origin use requires `FRONTEND_ORIGINS=http://localhost:5500` on the backend.

## Local backend — full CLI engine image

You need Docker with at least approximately 3 GB available RAM and a reliable network connection for the initial build and Trivy policy download.

1. Copy `.env.example` to `.env` (this file is gitignored); set a **strong private** `SCAN_API_KEY`.
2. Run from repo root:

```bash
docker compose -f docker-compose.engines.yml up --build
```

3. Start the frontend as above and configure Settings to use `http://127.0.0.1:8000`.
4. Run **Code**, **Container**, or **Cloud** with one of the harmless files in `test-samples/`. For image CVEs, add an exact image reference to `ALLOWED_IMAGE_REFERENCES` in `.env`, then select **Container Security** and enter that image reference in the optional field. It pulls container content only with explicit permission and an installed Trivy binary. 
5. Check each report's **Real engine** status. It must say `completed`, not `disabled`, `unavailable` or `failed`, before claiming the CLI actually ran.

The image installs Semgrep, Checkov and Trivy alongside Nmap. Image CVE lookups may download image layers and vulnerability databases; ensure enough network, disk, memory and registry authorization. It uses local Semgrep YAML rules to avoid sending source to the remote registry. Trivy may need to download a policy bundle the first time and could time out; retry only after confirming runtime networking and cache permissions. The CLI binaries are never run with arbitrary flags supplied by website users.

**Important:** The full engine Docker build has not been executed in GitHub CI. Python tests mock the CLI output and do not verify the heavyweight tool installations. Docker images should be reviewed, version-pinned and scanned before internet-facing production use.

## Optional local ZAP baseline

This is separate from the hosted Web Scanner and intentionally restricted to loopback HTTP lab applications. Use Linux Docker host networking with an app you own, e.g. a local Juice Shop training instance:

```bash
python -m backend.zap_local --target http://127.0.0.1:3000/ --i-have-permission
```

The command launches the official ZAP baseline Docker image with a short spider/passive check, writes `zap-results/zap-report.json` and normalizes passive alerts into `zap-results/nexora-zap-findings.json`. A ZAP spider can access more paths than Nexora's hosted HEAD checks, so it is **not** exposed as an arbitrary remote API action. The local JSON is not automatically imported into the dashboard.

## Render deployment

`render.yaml` continues to use `backend/Dockerfile`: Nmap + bounded Web checks + built-in static rules. This conservative image has `ENABLE_REAL_ENGINES=0`. Render Free has limited resources and an ephemeral filesystem; reports may disappear after restart. Do not assume a green deployment status proves all engines are available.

For a publicly reachable **full engine** backend, deploy `backend/Dockerfile.engines` on a suitably sized isolated worker/VPS, protect access, enforce rate limits and persistent report storage, then connect the frontend to its HTTPS URL. Do not put a shared scanner API key into the public JavaScript.

## Local demo convenience and DNS-only preview

On the private HTTP localhost dashboard, Settings now offers **Remember API key on this private computer** (opt-in via checkbox) and **Forget saved key**. The key is saved in browser localStorage for that origin, which keeps it through refreshes and browser restarts but can be read by scripts running on that origin. **Do not use this option on shared computers; it is disabled on deployed/public frontends.** The **Test API key** button now verifies the real private GET /scans endpoint, rather than only checking the public /health endpoint.

The **Preview public DNS (no scan)** action can display public IPv4 addresses for any valid public domain without running HTTP requests or Nmap. This is a preview, not authorization. Full HTTP/TLS and Nmap checks still require the hostname and **every resolved public IPv4** to be on the server allowlist and permission from the relevant asset/infrastructure owner. No automatic authorization of arbitrary third-party websites is provided.

## API contract

- `GET /health`: `api_ready`, `network_scope_configured`, `engines` flags.
- `POST /scans` with `{"action":"dns_preview","target":"https://example.com"}`: public DNS-only preview (no HTTP/Nmap), requires bearer key.
- `POST /scans` with `{"action":"resolve","target":"https://authorized-lab.example"}`: approved-domain DNS and scope check, requires bearer key.
- `POST /scans` with `{"module":"network"|"web","target":"approved-hostname-or-ip","consent":true}`: authorized network/web scan.
- `POST /scans` with `{"module":"code"|"container"|"cloud","filename":"main.py","content":"...","consent":true}`: bounded static scan with optional CLI.
- `POST /scans` with `{"module":"container","image_ref":"docker.io/library/alpine:3.20","consent":true}`: **only** when full engines are enabled **and** the exact reference is in `ALLOWED_IMAGE_REFERENCES`; runs actual Trivy image package vulnerability assessment.
- `GET /scans` and `GET /scans/{id}`: history and evidence. JSON reports contain `sha256` and `integrity_verified`. Reports are local and ephemeral by default.

All `/scans` operations require `Authorization: Bearer <private-api-key>`.

## Local and CI tests

```bash
python -m pip install -r backend/requirements.txt
python -m unittest discover -s tests -v
node --check app.js
```

Tests use synthetic sources, mocked DNS/Nmap/HTTP and mocked CLI responses. They do **not** send probes or install large engines.

## Next production-hardening phase

Add per-user authentication, a job queue with cancellation, rate limits, persistent database/object storage, scanner sandboxing with stronger egress isolation, audit logs and explicit ownership proof. This is a coursework/demo architecture, **not** an unrestricted public multi-user scanner.
