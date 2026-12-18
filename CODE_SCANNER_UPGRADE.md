# Scanner 3 — Code & Dependencies upgrade

**Stacked on the Web Scanner changes.** The main branch is not modified by this draft.

### Changes
- Heuristic source findings now include exact filename, line number, rule ID and a suggested fix. Source snippets and matched credential values are intentionally omitted from reports.
- For exact package versions in `requirements.txt` and `package.json`, Nexora sends only package name, version and ecosystem to the OSV `querybatch` API.
- OSV `querybatch` provides advisory ID stubs, so Nexora fetches at most three individual advisory detail records. Severity comes only from an explicit severity field in those records. Missing data yields **unknown**, never a made-up "high" from the presence of a CVE number.
- When available, affected-package fixed versions are included in the recommended remediation. No source content is sent to OSV.
- A local text-file input is available in the dashboard for code, Dockerfile and IaC content. The file is read in the browser and uploaded only if the user explicitly runs the scan.

### Tests

```bash
python -m pip install -r backend/requirements.txt
python -m unittest discover -s tests -v
```

All tests use locally mocked OSV responses. No real secrets or external targets are accessed.

### Limits
This is still a pattern-based learning scanner. It does **not** run Semgrep, build code, assess full data flow, or scan transitive dependencies. OSV detail lookups are intentionally bounded and may be incomplete under serverless resource limits. Pin dependency versions or provide a resolved lockfile for reliable advisory coverage. Before analyzing source, remove actual credentials and private data. 
