# Scanner 4 — Dockerfile security upgrade

**Stacked on the Code & Dependencies branch.** This does not deploy to production.

### Changes
- Parses Dockerfile instructions, including backslash-continued lines, and reports their original line numbers.
- Understands that the final Docker image stage controls runtime `USER`; a non-root `USER` in an earlier builder stage is not enough.
- Flags `FROM` images using implicit or `:latest` tags, but does not confuse an earlier named build stage with a remote image reference.
- Flags remote install scripts piped to a shell, credential-like build variables (without their values), world-writable file mode 777, remote `ADD`, and disabled `HEALTHCHECK`.
- Preserves current limitations: **static Dockerfile inspection only**. No image is built or downloaded.

### Test locally

```bash
python -m unittest discover -s tests -v
```

Tests use text fixtures only and never run Docker or any shell commands.

### Limits
This does **not** run Trivy or inspect CVEs in image layers, packages, or registries. Dockerfile syntax is processed heuristically, not with a complete Docker BuildKit parser. A missing `USER` may be acceptable if the base image defaults to a non-root user; inspect the final image to confirm. 
