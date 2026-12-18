# Scanner 2 — Web Application Security: TLS, headers and cookie observations

Stacked feature branch: `feature/web-tls-cookie-analysis` based on `feature/network-service-insights`. This **does not** deploy to production.

## Files changed

- `api/scans.py`: upgrades the existing five-module Vercel web scan with HTTPS/TLS metadata, certificate expiry check, security headers on successful responses and cookie-flag observations. Only the approved hostname and its pinned, public IPv4 may be contacted.
- `app.js`: shows HTTPS version, cipher, verified certificate expiration and number of cookies observed in a new HTTP & TLS results section.
- `tests/test_web_security.py`: offline tests with fake sockets/HTTP responses; never contacts websites.
- `.github/workflows/network-tests.yml`: run tests for the new branch.

## How it works

1. Authenticate with `SCAN_API_KEY` and submit an approved domain/IP. Only exact entries in `ALLOWED_TARGETS` are accepted.
2. The backend resolves the domain once to IPv4, checks the resolved addresses are public, and pins each HTTP/TLS connection to a literal resolved IPv4. No URL redirects are followed.
3. At most two `HEAD /` requests are sent: one over HTTP port 80 and one over HTTPS port 443. Connections have a 3-second timeout each.
4. For HTTPS, the standard Python TLS trust store validates the certificate and hostname. The report records the negotiated TLS protocol, cipher suite and verified certificate expiry if available.
5. For successful HTML responses, it checks CSP, clickjacking-framing headers and an explicit Referrer-Policy. It checks `X-Content-Type-Options: nosniff` on other successful responses too.
6. On HTTPS, it checks an active HSTS max-age. It checks Secure on observed HTTPS cookies and HttpOnly/SameSite for *session-like* cookie names (heuristic). Cookie values are never retained.
7. It marks endpoints as **incomplete** if they can't be reached or the TLS connection fails. A 405/501 response is labeled **head_unsupported** rather than generating missing-header findings.

## Test locally (from repository root)

```bash
python -m pip install -r backend/requirements.txt
python -m unittest discover -s tests -v
```

If local tests pass, use a Vercel preview with your **own approved domain** and connect the dashboard to the Vercel API (origin) using your private API key. The separate Render backend still only implements the network scanner: backend consolidation is a later phase.

## Scope and accuracy

- These are **configuration observations**, not proof of exploitable XSS, clickjacking or CSRF.
- Only the root `HEAD /` response is tested. Some applications set cookies only on `GET` or logged-in sessions, and missing cookies in this scan must **not** be treated as a security pass.
- No POST requests, login attempts, crawling, ZAP, Nikto, path fuzzing or redirect-following.
- The scanner examines only the TLS protocol negotiated by its modern client; it **does not** test whether legacy TLS versions could also be supported.
- A TLS trust failure may result from local trust configuration as well as server certificate problems; verify independently.
- No cookie values are recorded, only names and missing protection flags.
- Results on 301/302 redirects are not treated like fully-rendered HTML pages.
- This is not an asset-ownership proof. A domain must belong to you or be included in written authorization; avoid testing infrastructure beyond that scope.
- Scanner history is still ephemeral and remains for a later upgrade.

## Relevant guidance

- OWASP Secure Headers Project: https://secure-headers-project.owasp.org/response-headers/
- OWASP Web Security Testing Guide (cookie attributes): https://owasp.github.io/www-project-web-security-testing-guide/latest/
