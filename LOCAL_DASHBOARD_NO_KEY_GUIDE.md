# Nexora — permanent local dashboard authentication fix

## Why the old process kept failing

The original frontend stored a copy of `SCAN_API_KEY` in the browser. Each time you regenerated the key in `.env`, Docker and the browser stopped agreeing, producing HTTP 401. Docker restarts also required you to retype the key. The previous `python -m http.server 5500` did not know how to authenticate to Docker.

## The solution

The new **local_dashboard.py** runs on **127.0.0.1:5500**, serves only the approved public UI files, and forwards `/api/scans` requests to the Docker backend at **127.0.0.1:8000**. It reads the current secret from the existing local `.env` file on **every request**, injects it only into the server-to-server request, and never sends the key to browser JavaScript.

The Docker backend **continues requiring the API key**. No auth checks have been bypassed. The proxy binds to loopback, checks Host and browser Origin, rejects cross-origin POST and non-JSON requests, and refuses to serve `.env` or backend source files.

Production / Vercel authentication is unaffected. This local solution is **not appropriate for a shared classroom computer** or a publicly exposed server: anyone operating on your own computer can reach the local UI, so keep Windows secure. The allowlist/authorization requirements for real web and network scans are unchanged.

## One-time installation on Windows

From your existing **inner** Nexora project folder:

```powershell
cd "C:\Users\ACE\Downloads\Nexora-feature-unified-fastapi-real-engines\Nexora-feature-unified-fastapi-real-engines"
$base = "https://raw.githubusercontent.com/muhammadd-ahmad/Nexora/fix/local-dashboard-auto-auth"

Copy-Item app.js app.js.before-local-proxy.bak -Force
Copy-Item dashboard.html dashboard.html.before-local-proxy.bak -Force

Invoke-WebRequest "$base/app.js" -OutFile ".\app.js" -ErrorAction Stop
Invoke-WebRequest "$base/dashboard.html" -OutFile ".\dashboard.html" -ErrorAction Stop
Invoke-WebRequest "$base/local_dashboard.py" -OutFile ".\local_dashboard.py" -ErrorAction Stop
Invoke-WebRequest "$base/Start-Nexora.cmd" -OutFile ".\Start-Nexora.cmd" -ErrorAction Stop
```

**Do not change `.env` or generate another API key. Do not rebuild the Docker image.**

If you are currently running `python -m http.server 5500`, stop that terminal with **Ctrl+C** (only that old frontend server, not Docker). Port 5500 can serve only one process at a time.

### Daily use (no API key entry)

Double-click `Start-Nexora.cmd` inside the project folder. It starts or reuses the already-built Docker backend, then starts the protected local dashboard gateway. Leave that console open while using the dashboard.

Visit **http://127.0.0.1:5500/dashboard.html** and press Ctrl+Shift+R once. You should see **Local secure connection active**.

There is no API key entry step. Settings hides the secret field in this specific local mode; you can click **Test API** to confirm. The usual source, container, cloud, web, network and optional Nuclei modules continue using the same authenticated FastAPI backend.

### If it reports disconnected

- **Port 5500 already in use:** close the old `python -m http.server 5500` terminal and reopen `Start-Nexora.cmd`.
- **Docker unavailable:** open Docker Desktop; run the shortcut again. The launcher does **not rebuild** the scanner image.
- **Docker key differs from .env:** do **not** generate another key. You changed `.env` after Docker was started. Recreate the container once to load the current value: `docker compose -f docker-compose.engines.yml up -d --force-recreate`. After that normal restarts work without edits.
- **No `.env` / placeholder:** configure a strong real secret once. The proxy will never send the contents to the browser.
- **Accessing 5500 from another PC:** intentionally unsupported. The server binds to `127.0.0.1` only.

## For developers

- Server: `python local_dashboard.py` (Python standard library).
- API proxied routes: `GET /api/health`, `GET /api/scans`, `GET /api/scans/{uuid}`, `POST /api/scans`.
- No arbitrary URL fetches or paths. API is hardcoded to `127.0.0.1:8000`.
- `GET /api/health` probes authenticated `/scans` server-side to detect key drift.
- Offline tests: `python -m unittest discover -s tests -v` and `node --check app.js`.

This is a private local-development architecture; internet deployment still requires per-user identity, permissions, rate limits, a server-side gateway, and appropriately authorized scanning scope.
