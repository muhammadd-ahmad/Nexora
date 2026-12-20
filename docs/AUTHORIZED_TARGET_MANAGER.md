# Nexora Authorized Target Manager and online-scanning readiness

## Purpose
The manager reduces repetitive IP entry **without removing server-side target authorization**.

### Register and verify your own website
1. Open **Authorized Targets** in the private/local scanner dashboard.
2. Enter the exact public domain name, for example `sixermediaclub.com`.
3. Create the DNS TXT record provided by Nexora:
   - **Name:** `_nexora-verify.sixermediaclub.com`
   - **Value:** `nexora-verify=<random per-host challenge>`
4. Return to Nexora and click **Verify DNS**.
5. After verification, **Web Application** uses live DNS resolution to pin one *public* IPv4 and performs two limited HTTP/TLS HEAD checks. The domain proof expires after **7 days**, and verification must be renewed.

No manual IP input is required for these domain-owned Web Application checks. Targets cannot have wildcard scope, be IP literals, or resolve to loopback/private ranges. Challenge checking is done server-side with a real DNS TXT lookup.

### Important access restrictions
- **Network Security / Nmap** continues to require the exact resolved public IPs in the server-side `ALLOWED_TARGETS` setting. Owning a domain alone is not permission to port-scan shared hosting/CDN IPs.
- **Nuclei Safe Web** still needs both `NUCLEI_ENABLED=1` and its separately approved hostname in `NUCLEI_ALLOWED_HOSTS`, plus the original explicit IP scope.
- **Web Application** permits proven domain ownership to substitute for manually allowlisting current IPv4s **for HEAD/TLS checks only**. It does not authorize arbitrary URLs, redirects, intranet hosts, port scans, or exploitation.
- Registrations, verification and removal require authenticated owner API access. The public site never contains the operator API key.
- **DNS proof is time-limited**. The `authorized_targets.json` registry and reports are stored in a persistent Docker volume. Backup Docker volumes when moving hosts.

### Local
Keep your existing secret `.env` and run your normal launcher. Pull the updated branch and rebuild once to add the new `dnspython` dependency. Do not copy the `.env` or secret key into source control.

### Protected online backend
The static Vercel site remains a **public landing/dashboard** with live client-side Public DNS Recon; it does not automatically run all six engines. A six-engine instance requires a separate, appropriately sized container host and authenticated owner access.

The public site now allows **Settings → Connect owner backend**:
1. Enter the **HTTPS backend URL** and a **private API key** from the hosting provider's secret manager.
2. After successful authentication, illustrative demo records disappear and real scanner reports load.
3. The key is held **in browser memory only**, never included in site source code or stored in LocalStorage/sessionStorage. You must reconnect after a page reload for safety.
4. The backend must allow only the approved Vercel frontend origin in `FRONTEND_ORIGINS`; CORS is not an authentication mechanism.

Never create a public scanner endpoint without authentication, rate limits, an ownership verification path, and adequate RAM/CPU for engine processes. The full six-engine Docker image is heavy and is not suitable for typical free 512 MB hosting. Persistent storage is required for verified targets and reports.

### API contract (protected)
- `GET /targets`: list registered hosts and owner TXT challenges.
- `POST /targets` `{"hostname":"example.org"}`: register exact hostname; returns DNS TXT record.
- `POST /targets/verify` `{"hostname":"example.org"}`: verify TXT and public DNS.
- `DELETE /targets/{hostname}`: revoke registration.
- `POST /scans` (Web Application): allows verified owner domain for bounded HEAD/TLS checks, with a fresh DNS public-IP pin.
- `POST /scans` (Network and Nuclei): retains additional infrastructure authorization gates.

## Hosting limitation
An owner-only API does not constitute public per-user multi-tenant authentication. For a public product with multiple scanner customers, add per-user login, tenant-scoped target records, job queue, audit trail, durable database/storage, scans-per-owner limits, and abuse monitoring before enabling unauthenticated signup.
