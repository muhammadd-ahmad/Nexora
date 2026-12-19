# Nexora: Safe Nuclei integration and visual refresh

This feature is an **optional sixth scanner**, stacked on `feature/unified-fastapi-real-engines`. It does not replace the five verified scanners and is **not merged into main or deployed**.

## Changes

- Added `Nuclei Safe Web` with exactly two repository-reviewed templates:
  - `nexora-missing-hsts`
  - `nexora-missing-nosniff`
- Both templates issue **one HTTPS HEAD /** request, with redirects disabled. No crawling, fuzzing, API authentication attempts, payload injection, or community template execution.
- The Nuclei subprocess has a 65-second timeout, 1 request/sec limit, concurrency 1, bounded JSONL results and no Interactsh. User-supplied template files, CLI flags and request paths are not accepted.
- Existing `resolve_network_target` checks the hostname **and every resolved public IPv4** against `ALLOWED_TARGETS`, then the Nuclei adapter requires a second explicit `NUCLEI_ALLOWED_HOSTS` entry.
- New SVG security illustration, subtle floating/scanning animations, six-module dashboard navigation and landing page copy. No external animation libraries or stock imagery.
- The original private-localhost API-key remember option remains intact.

## Exact opt-in controls

All Nuclei checks are disabled by default. For a domain and IP(s) **you are explicitly authorized to assess at the hosting infrastructure level**, set these values in your local `.env` file:

```dotenv
# Illustrative values only; never scan third-party servers without permission.
ALLOWED_TARGETS=lab.example.com,203.0.113.10
NUCLEI_ENABLED=1
NUCLEI_ALLOWED_HOSTS=lab.example.com
```

You must include **every current resolved public IPv4** of the approved hostname. If the target shares hosting/CDN infrastructure you do not own or have permission to assess, leave Nuclei disabled and use DNS preview only.

Never store the API key in `.env.example`, front-end JavaScript or GitHub. Preserve the existing private `.env`. The classroom demo uses `http://localhost:5500/dashboard.html` with its local-only "Remember API key" setting.

## Bring this branch onto the existing Windows project

In PowerShell, enter the actual inner Nexora folder. Download these changed/new files directly from **this feature branch**, preserving `.env`:

```powershell
cd "C:\Users\ACE\Downloads\Nexora-feature-unified-fastapi-real-engines\Nexora-feature-unified-fastapi-real-engines"
$base = "https://raw.githubusercontent.com/muhammadd-ahmad/Nexora/feature/nuclei-safe-web-visuals"
$paths = @(
    "app.js", "dashboard.html", "styles.css", "index.html", "landing.css",
    "backend/main.py", "backend/nuclei_engine.py", "backend/Dockerfile.engines",
    "docker-compose.engines.yml", "assets/nexora-scan.svg",
    "backend/nuclei_templates/missing-hsts.yaml",
    "backend/nuclei_templates/missing-nosniff.yaml"
)
foreach ($p in $paths) {
    $destination = Join-Path (Get-Location) ($p -replace '/', '\')
    New-Item -ItemType Directory -Force -Path (Split-Path $destination) | Out-Null
    Invoke-WebRequest -Uri "$base/$p" -OutFile $destination -ErrorAction Stop
}
docker compose -f docker-compose.engines.yml up -d --build --force-recreate
```

Nuclei v3.11.1 is downloaded from the official ProjectDiscovery release in the **full engine Dockerfile** and checked against the release checksum. Its build has **not** yet been executed with the full heavy Docker image in CI; inspect actual build output.

Finally, refresh `http://localhost:5500/dashboard.html` with **Ctrl+Shift+R**. Open **Nuclei Safe Web** to review the new module, and run it only after the explicit opt-in scope is configured.

## Run offline tests

```bash
python -m pip install -r backend/requirements.txt
python -m compileall -q backend tests
python -m unittest discover -s tests -v
node --check app.js
```

The new `tests/test_nuclei_safe.py` mocks the CLI, verifies disabled/unauthorized gates, checks bounded command arguments and parses JSONL. Passing unit tests do **not** prove the binary installs or real HTTPS templates fire correctly. A zero-finding result is not proof of safety.

## Security & technical limits

- A user cannot bypass the back-end host/IP scope check just by clicking a consent checkbox. DNS preview alone is allowed for public domain names.
- This is a minimal header posture check; it is **not** a general Nuclei community-template scan, penetration test or CVE exploitation system.
- DNS changes between resolution and actual Nuclei connection are an SSRF/pinning risk; deploy only in a restricted lab worker with egress filtering. For production, add a trusted pinned outbound proxy and provider authorization workflow.
- No real provider infrastructure scanning or live Nuclei CLI verification was performed while preparing this branch.
- Do not expose the shared scanner key or local worker on a public Vercel deployment; build a per-user authentication and authorization gateway first.
