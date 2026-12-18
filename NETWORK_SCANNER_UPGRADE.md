# Scanner 1 — authorized URL/domain → IPv4 upgrade

This branch adds DNS resolution preview and **strict IP pinning** to both existing backends, without consolidating the five-module API.

## Changed files

- `api/scans.py`: authenticated DNS-only preview via `POST /scans` with `{"action":"resolve","target":"https://approved.example.com"}`; checks hostname and **every** DNS IPv4 against `ALLOWED_TARGETS` before running fixed-port scans.
- `backend/main.py`: same preview contract; Nmap receives the vetted literal IPv4 address rather than an unverified hostname.
- `app.js`: lets Network Security accept HTTPS URLs, domains, and IPv4; adds **Resolve & check scope** button and displays DNS/IP scope status.
- `tests/`: offline tests with mocked DNS (no external probes).
- `.github/workflows/network-tests.yml`: syntax and unit test workflow.

## Run tests locally

```bash
python -m pip install -r backend/requirements.txt
python -m unittest discover -s tests -v
```

No Nmap installation or live DNS traffic is needed for these unit tests.

## Configure

Set `SCAN_API_KEY` in your backend's environment. Do not commit or share the key.

`ALLOWED_TARGETS` is **not** a free-form scan list. It must include the exact approved hostname **and each of its approved public IPv4 addresses**, for example:

```text
ALLOWED_TARGETS=lab.example.com,203.0.113.10
```

This is **documentation only**: `203.0.113.10` is a reserved example address and will not pass the public-address check. For real testing, use only an actual public IP you own or are explicitly authorized to scan.

If your approved domain resolves to shared/CDN addresses, DNS preview can show those addresses, but scans remain **blocked** until the actual IP owner authorizes each address. Never allowlist someone else's IP just to bypass this rule.

Network scans still check **one** pinned, allowlisted IPv4 (the lowest IPv4 in a multi-address response), using the pre-existing 14-port scope. Web Application checks remain unchanged.

## Test from the Nexora dashboard

1. Deploy the branch as a preview rather than merging to production.
2. Go to Dashboard → Settings and enter your backend URL + API key.
3. Choose Network Security → type an allowlisted hostname or URL.
4. Select **Resolve & check scope**. It should display hostname, resolved IPv4s and whether scanning is authorized.
5. Run a scan only when the target IP owner has authorized the traffic.
6. Confirm reports include `hostname`, `resolved_ips` and `scan_ip`.

**Expected errors**: invalid URL = 400; unapproved hostname/IP = 403; missing allowlist = 503; DNS lookup failure = 400. These status codes are provided by the respective backend handlers.

## Scope and limitations

- IPv4 only; IPv6 and CIDR targets are not supported.
- Redirects are not followed during DNS resolution.
- DNS preview never sends a TCP port scan.
- Private, loopback, and other non-global addresses are rejected on the hosted scanner.
- Neither backend establishes domain *ownership*; the `ALLOWED_TARGETS` operator must have real authorization to scan.
- Do not confuse successful DNS resolution with scan permission.
- The Vercel backend still uses socket-based port checks; the Render backend uses Nmap.
- These code changes do not automatically activate on the live production deployment.
