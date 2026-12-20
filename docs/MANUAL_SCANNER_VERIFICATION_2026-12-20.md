# Nexora VulnScan — Six-scanner manual validation

**Test date:** 20 December 2026  
**GitHub source tested:** `main` at `02a0281609783b0f14531de2efd1aedbaaaf1a06`  
**Live frontend tested:** https://nexora-vulnscan-sigma.vercel.app  
**Executor:** Disposable, isolated Vercel Sandbox with the same GitHub commit; no user production API key was copied.

## Critical deployment distinction

The public Vercel deployment is a **static frontend**, not a hosted scanning service.

- `/`: HTTP **200**.
- `/dashboard.html`: HTTP **200**.
- `/api/health`: HTTP **404** (no FastAPI backend deployed).
- Public DNS Recon is client-side DNS-over-HTTPS. Sample graph, history, and findings on the hosted dashboard are **illustrative**, not real scan results.

**Conclusion:** All six backend modules can execute in an appropriately provisioned isolated runtime, as tested below. This does **not** mean that all six can run from the public Vercel website.

## Manual execution results

Each module was invoked via its real FastAPI `POST /scans` endpoint with a temporary test API key and explicit consent. Where a local test host was used, only the sandbox test harness patched the target resolution to permit loopback; the production allowlist remained unchanged. Each returned report had `integrity_verified=true`.

| Module | Real engine under test | Target / fixture | Observed result | Outcome |
|---|---|---|---|---|
| Network Security | Nmap 7.98, TCP service/version detection | Two lab Python HTTP servers bound to 127.0.0.1 on ports 80 and 8080 | Completed; both open HTTP services detected, 0 vulnerability findings | **PASS — isolated lab** |
| Web Application | Pinned TCP HTTP HEAD + TLS validation | Live **owned Vercel hostname** `nexora-vulnscan-sigma.vercel.app` | HTTP/80 **308**, HTTPS/443 **200**, **TLS 1.3** verified; 1 finding: missing Content-Security-Policy | **PASS — actual HTTPS host** |
| Nuclei Safe Web | Nuclei v3.11.1 and two reviewed HEAD-only templates | Local HTTPS server with missing security headers, with separate explicit test opt-in | Completed; 2 detections: missing HSTS and missing nosniff | **PASS — isolated lab** |
| Code & Dependencies | Semgrep CLI + Nexora static heuristics | `test-samples/sample_source.py` containing deliberate `eval()` and placeholder credential | Completed; 3 total findings, **1 from Semgrep** | **PASS — isolated fixture** |
| Container Security | Trivy config CLI + Nexora heuristics | `test-samples/Dockerfile` containing deliberate weak settings | Completed; 8 total findings, **4 from Trivy** | **PASS — isolated fixture** |
| Cloud & IaC | Checkov CLI + Nexora heuristics | `test-samples/main.tf` containing intentionally weak Terraform policy | Completed; 4 total findings, **1 from Checkov** | **PASS — isolated fixture** |

**Important:** These are functionality checks using test fixtures, not claims that a website is vulnerable. The live Web Application module tested only non-invasive HEAD requests to the owned Vercel hostname. Nmap and Nuclei were *not* used against shared third-party hosting infrastructure.

## Automated regression tests

The project test suite completed with **95 tests passed**, no failures in the tested GitHub revision.

## Authentication and authorization checks

- `GET /scans` without a Bearer API key returned **401**.
- `POST /scans` without the consent flag returned **400**.
- Network/Web/Nuclei with no `ALLOWED_TARGETS` scope configured returned **503**; no active scan started.
- Nuclei required separate explicit hostname opt-in in the controlled local experiment.
- Reports for all six test modules verified their integrity hashes.

## Findings / further work

1. **Production backend unavailable (critical for a fully online scanner):** The public Vercel frontend cannot perform active vulnerability assessments. Deploy the FastAPI/Docker scanner privately on authorized always-on compute, behind secure per-user authentication and strict target ownership checks, before claiming online live scanning. **Never** expose the local shared `SCAN_API_KEY` in public JavaScript.
2. **Inconsistent completion semantics:** For code/container/cloud, the overall report may say `completed` when the optional external engine's `engine_details.status` is `disabled` or `unavailable`. The heuristic portion did complete, but the UI should distinguish partial/heuristic-only execution.
3. **Partial web coverage semantics:** The overall Web Application status can be `completed` even when individual HTTP/TLS check results are `incomplete`. Show a partial-coverage warning to avoid false reassurance.
4. **Missing CSP on the owned Vercel site:** Live HTTP/TLS observation found that HTTPS responses lack a `Content-Security-Policy` header. A reviewed, tested CSP should account for existing assets and DNS-over-HTTPS connections so it does not break the site.
5. **Not included in this representative run:** Trivy package CVE scanning of an actual container image, Code & Dependencies external OSV advisories, and every supported IaC format. The six principal modules were tested with representative fixtures.

## Safety and reproducibility

The test used a temporary sandbox and a throwaway API key. Local/private-only test-server scoping was patched **in the test process only**; no production safety gates were relaxed, no deployment environment secrets were read, and no destructive exploitation took place.

**Verdict:** Six scanner modules **functioned in the isolated runtime**; public Vercel **remains frontend-only**. Do not conflate the two.
