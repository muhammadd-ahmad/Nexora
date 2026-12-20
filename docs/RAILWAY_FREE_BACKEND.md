# Nexora Cloud Lite on Railway Free (card-free)

**Deployment status:** Repository is prepared; **not deployed** until the owner connects Railway.
**Source:** `muhammadd-ahmad/Nexora` (not the inaccessible `nino561/nexora-backend-final` repository).
**Intended cost:** Railway's `Free` $0 subscription, $5 included usage/month, no card. Monitor remaining credits. No paid upgrade should be selected.

## Why this is a *lite* backend

As of December 20, 2026, Railway Free is **1 vCPU, 0.5 GB RAM**, 1 GB ephemeral storage and 0.5 GB volume. The new-user Trial has 1 GB RAM for up to 30 days or $5 one-time usage credits. This is insufficient to promise Semgrep, Trivy, Checkov and Nuclei CLI together.

Root `Dockerfile` intentionally uses lightweight `backend/Dockerfile` semantics:
- **Real Nmap** CLI for *separately allowlisted, authorized infrastructure*; no arbitrary public scans.
- **Real bounded HTTPS / TLS HEAD checks** for exact domains with server-side TXT verification, fresh pinned public IP, or explicit server allowlist.
- **Code / Container / Cloud**: Nexora **built-in static heuristic checks** on user-supplied files; external Semgrep/Trivy/Checkov engines are **disabled**, not silently passed off as run.
- **Nuclei:** not installed or enabled.
- **Public DNS Recon:** already runs client-side on the Vercel dashboard for arbitrary public DNS queries.
- **Full six real binaries:** stay in local Docker, behind a private Tailnet if access from another device is needed.

## Railway connection

Connect the Railway integration in ChatGPT so the deployment manager can use your **Free** Railway account directly. Use **existing GitHub repository** `muhammadd-ahmad/Nexora`, branch containing this root Dockerfile after code review. Do not switch to a different account's private repository without an explicit account connection.

### Safe settings

| Field | Value |
|---|---|
| Service | `nexora-cloud-lite` |
| Plan | **Free** only. No Hobby or other paid upgrade. |
| Builder | Dockerfile (root `/Dockerfile`) |
| Service root directory | `/` |
| Public HTTPS domain | Generated `*.up.railway.app` |
| Health check | `/health` |
| `SCAN_API_KEY` | Generate a fresh, random secret **in Railway Variables**. Never commit or paste it in public messages. |
| `FRONTEND_ORIGINS` | `https://nexora-vulnscan-sigma.vercel.app` |
| `PUBLIC_SCANNER_MODE` | `1` (20 authenticated assessments/hour per process) |
| `ENABLE_REAL_ENGINES` | `0` — keep absent heavy CLIs explicitly disabled |
| `NUCLEI_ENABLED` | `0` |
| `ALLOWED_TARGETS` | Initially empty. Add **only** explicitly authorized, fixed network targets when permission exists. |
| `DATA_DIR` | `/tmp/nexora-data` (ephemeral without volume) |

**No secret is supplied by this repository.** The backend reports `setup_required` until Railway `SCAN_API_KEY` is set. All `/targets` and `/scans` operations require the API key. HTTPS is mandatory when the public dashboard connects to the backend.

### Persistence and guardrails

Use Railway's Free volume allowance if available, mounted at `/tmp/nexora-data`, to retain authorization proofs and scan reports across deploys; otherwise, proof records and reports may reset on restart/deployment. Avoid exposing Nmap to publicly submitted arbitrary targets: DNS ownership does **not** grant permission to port-scan CDN or shared IPs. Rate limiting is in-process and is not a substitute for user accounts or a job queue.

### Smoke test after deployment

1. Open `https://<assigned-railway-domain>/health`; verify `status: ok` and `api_ready: true` (**does not guarantee each scanner engine is present**).
2. Confirm `engines.nmap: true`, `engines.web_headers_tls: true`, and `engines.semgrep: false`, `engines.trivy: false`, `engines.checkov: false`, `engines.nuclei_safe: false`.
3. Open the Nexora Vercel dashboard, connect the Railway HTTPS backend in Settings with the **owner's private API key**. Do not publish the key or store it on a shared computer.
4. Confirm a `GET /scans` request without a key returns 401. Public DNS Recon remains unaffected.
5. Use **your own permitted** code/infra fixtures for static analysis. For website HEAD/TLS, verify your exact domain using the Authorized Target Manager. For Nmap, an independent authorization list is required.

## Troubleshooting

- **Build out-of-memory / kill:** The full engine image was accidentally selected. Force root `Dockerfile` and check Railway resource metrics.
- **Backend shows setup_required:** `SCAN_API_KEY` was not configured in Railway's secret variables.
- **Vercel login blocked by CORS:** `FRONTEND_ORIGINS` does not exactly match the browser origin.
- **Nuclei or Semgrep/Trivy/Checkov marked unavailable:** Expected on Cloud Lite. Use the local full-engine Docker backend.
- **Cannot scan third-party arbitrary URL:** Also expected. Public passive DNS is separate from active scanning.

**Security:** This is a single-owner university demonstration, not an open multi-tenant vulnerability scanning service.
