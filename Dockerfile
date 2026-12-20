# RAILWAY FREE — CLOUD LITE ONLY. Never call this a full six-engine cloud deployment.
# Max 512 MiB RAM on Railway Free. Do not install Semgrep/Trivy/Checkov/Nuclei here.
# Explicit API authentication and target authorization still apply.
# Lightweight deployment: real Nmap and bounded HTTP/TLS plus fallback static heuristics.
# Use Dockerfile.engines for actual Semgrep/Trivy/Checkov CLI integration.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=10000 \
    DATA_DIR=/tmp/nexora-data \
    ENABLE_REAL_ENGINES=0 \
    PUBLIC_SCANNER_MODE=1 \
    FRONTEND_ORIGINS=https://nexora-vulnscan-sigma.vercel.app

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends nmap ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY backend /app/backend

RUN useradd --create-home --uid 10001 scanner && \
    mkdir -p /tmp/nexora-data && \
    chown -R scanner:scanner /app /tmp/nexora-data

USER scanner
EXPOSE 10000
CMD ["sh", "-c", "uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-10000}"]
