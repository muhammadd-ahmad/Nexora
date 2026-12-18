# Network Scanner — Service fingerprint and exposure reporting upgrade

This change is stacked on **Scanner 1: URL/domain resolution** (`feature/network-domain-resolution`). Do not merge it directly into `main` before its parent branch is reviewed.

## What changed

- `backend/main.py`: Parse Nmap `-sV` XML fields `product`, `version`, `extrainfo`, `method`, and `conf`. Distinguish a probed fingerprint from a port-number lookup. Keep the same fixed 14 TCP ports and server-side IP allowlist; do not enable NSE exploit scripts.
- `api/scans.py`: Its Vercel socket scanner does **not** perform Nmap detection. Returns `detection_method: port_heuristic` and null confidence, leaving product/version blank.
- `app.js`: A results table showing product, version, detection method, and confidence (when available). Include scan engine and selected vetted IP.
- `backend/main.py` reports now include `module: network` and `integrity_verified: true` in the immediate response, matching the frontend's expected report format; the hash is checked again on retrieval.
- `tests/test_service_insights.py`: Offline Nmap XML parsing, findings, report verification, and frontend field checks.

## Test locally

```bash
python -m pip install -r backend/requirements.txt
python -m unittest discover -s tests -v
```

Automated tests do not scan any real IP. For a manual demonstration, configure a private approved test host **only if** reachable from a local backend with separate internal-network allowlisting; the hosted scanners intentionally restrict targets to approved public IPv4 addresses.

## What the results mean

- **Nmap probed**: A response was identified using Nmap's service probes; the version is present only if Nmap obtained one.
- **Nmap port lookup**: Nmap determined the service name from the port table. This is a guess, not a product or version fingerprint.
- **Port-based guess**: Vercel's basic scanner established a TCP connection; the service label comes from the port number.
- **Exposure observation**: Selected services like FTP, SMB, and publicly accessible database ports are flagged for review. This does **not** assert exploitability or claim a CVE.
- **Confidence**: 0–10 when supplied by Nmap. This is confidence in service identification, not the severity of a vulnerability.

## Scope limits

- No automated CVE enumeration, exploit tests, brute forcing, or arbitrary port lists.
- Nmap version probes may send application protocol messages; scan only with explicit permission.
- Scan history is still ephemeral and will be addressed separately.
- Render and Vercel still use different engines; full backend consolidation is a later step.
