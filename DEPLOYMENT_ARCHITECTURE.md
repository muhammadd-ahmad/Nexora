# Nexora deploy architecture (December 2026)

## Repository

All sources live in this GitHub repository, rather than in copies with diverging versions.

- Root HTML/CSS/JS and `local_dashboard.py`: private localhost user experience. `Start-Nexora.cmd` starts the authenticated local gateway on 127.0.0.1:5500.
- `backend/`, `docker-compose.engines.yml`, `.env.example`: private Docker/FastAPI service and actual assessment engines. Real secrets belong in a local `.env`, which is gitignored.
- `site/`: versioned public web release, containing only the static UI and image assets. No Python backend, Docker scripts, user data, API secrets, or scanner endpoints are published.

## Vercel settings

- Framework: Other / no framework
- Root Directory: `site`
- Build command: none
- Output Directory: default static root
- Production branch: `main`

Public Vercel shows landing page and Public DNS Recon. DNS reconnaissance calls Google's public DNS-over-HTTPS JSON endpoint and does not contact/scan target websites. The other scanner cards are labeled **Local only**, rather than pretending there is a live scanning API on the public deployment.

Do **not** ship `SCAN_API_KEY`, `.env`, `ALLOWED_TARGETS`, or the private local proxy to Vercel. The public static site intentionally has no authenticated scanning API. When a securely hosted backend with per-user authentication, rate limits, and verified target ownership is added, configure its HTTPS origin and authorization architecture separately. Do not expose the shared development API key on a public website.

## Safe future customization

Once brand colors are provided, adjust `site/styles.css` and `site/landing.css` and mirror approved changes into the root local frontend. The Git-linked Vercel project will deploy commits from `main` automatically.

## Deployment verification

1. Check published main commit and CI.
2. Verify `/`, `/dashboard`, and `/assets/nexora-scan.svg` return expected content.
3. In the dashboard, choose Public DNS Recon, query a public DNS domain and export JSON.
4. Confirm the active scanner buttons report that a private local backend is required and do not request real API keys on the public site.
5. Verify no `.env` or private source files are served from the public root.
