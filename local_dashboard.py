"""Private Nexora dashboard with a same-origin, server-side API-key proxy.

The browser never receives SCAN_API_KEY. The frontend is only accessible on
127.0.0.1:5500 and the Docker API stays at 127.0.0.1:8000.
This is a local coursework/development launcher, NOT an internet-facing server.
"""
import http.client
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 5500
API_HOST = "127.0.0.1"
API_PORT = 8000
MAX_REQUEST = 100_000
MAX_RESPONSE = 4_000_000

# Never use SimpleHTTPRequestHandler directory traversal/listing. Only explicitly
# public UI assets can be read, even if users click a sensitive local path.
PUBLIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/dashboard.html": "dashboard.html",
    "/app.js": "app.js",
    "/styles.css": "styles.css",
    "/landing.css": "landing.css",
    "/landing.js": "landing.js",
    "/assets/nexora-scan.svg": "assets/nexora-scan.svg",
    "/assets/hacker-hoodie.svg": "assets/hacker-hoodie.svg",
}
MIMES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
}
ALLOWED_HOSTS = {"127.0.0.1:5500", "localhost:5500"}
ALLOWED_ORIGINS = {"http://127.0.0.1:5500", "http://localhost:5500"}
LIVE_TUNNEL_FILE = ROOT / ".nexora-live-host"
LIVE_HOST_PATTERN = re.compile(r"[a-z0-9-]{1,63}\\.trycloudflare\\.com")


def current_live_host():
    """Permit exactly the temporary HTTPS tunnel created by the local launcher.

    Remote access is optional. No arbitrary Host or Origin values are trusted.
    Stopping the tunnel script deletes the host authorization file.
    """
    try:
        host = LIVE_TUNNEL_FILE.read_text(encoding="utf-8").strip().lower()
    except OSError:
        return None
    return host if LIVE_HOST_PATTERN.fullmatch(host) else None


def read_api_key():
    """Read current .env on each request. Never put it in browser storage."""
    env_file = ROOT / ".env"
    try:
        for line in env_file.read_text(encoding="utf-8-sig").splitlines():
            if line.startswith("SCAN_API_KEY="):
                key = line.partition("=")[2].strip().strip('"').strip("'")
                if len(key) >= 32 and key != "replace-with-a-random-long-secret":
                    return key
                break
    except OSError:
        pass
    return None


def upstream(method, path, key=None, body=None):
    """Only forward API paths to a fixed loopback address; never a user URL."""
    headers = {"Accept": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    if body is not None:
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection(API_HOST, API_PORT, timeout=145)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        payload = response.read(MAX_RESPONSE + 1)
        if len(payload) > MAX_RESPONSE:
            return 502, b'{"detail":"Backend response exceeded the safe size limit."}'
        return response.status, payload
    finally:
        conn.close()


class LocalDashboardHandler(BaseHTTPRequestHandler):
    server_version = "NexoraLocalGateway/1.0"

    def _json(self, status, result):
        payload = json.dumps(result, separators=(",", ":")).encode("utf-8")
        self._send(status, payload, "application/json; charset=utf-8")

    def _send(self, status, payload, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(payload)

    def _trusted_browser(self, require_origin=False, public_asset=False):
        # Local Host prevents DNS-rebinding attacks, even for static resources.
        host = self.headers.get("Host", "").lower()
        remote_host = current_live_host()
        allowed_hosts = ALLOWED_HOSTS | ({remote_host} if remote_host else set())
        if host not in allowed_hosts:
            return False
        origin = self.headers.get("Origin")
        allowed_origins = ALLOWED_ORIGINS | ({"https://" + remote_host} if remote_host else set())
        if origin is not None and origin not in allowed_origins:
            return False
        if require_origin and origin not in allowed_origins:
            return False
        fetch_site = self.headers.get("Sec-Fetch-Site")
        # Chrome labels a user clicking a link from an external site as
        # Sec-Fetch-Site: cross-site. Public dashboard HTML/CSS/JS is safe to
        # navigate to; the private API must keep strict same-origin checks.
        if not public_asset and fetch_site and fetch_site not in {"same-origin", "none"}:
            return False
        return True

    def _api_response(self, method, path, body=None):
        key = read_api_key()
        if not key:
            self._json(503, {"detail": "Local .env has no valid SCAN_API_KEY. Configure it once."})
            return
        try:
            status, payload = upstream(method, path, key, body)
        except (OSError, TimeoutError, http.client.HTTPException):
            self._json(502, {"detail": "Docker backend unavailable on 127.0.0.1:8000. Start Nexora Docker."})
            return
        if status == 401:
            self._json(503, {"detail": "The Docker key differs from .env. Restart Docker once to load the existing key; do not generate another key."})
            return
        self._send(status, payload, "application/json; charset=utf-8")

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if not self._trusted_browser(public_asset=path in PUBLIC_FILES):
            self._json(403, {"detail": "Local browser origin required."})
            return
        if path == "/api/health":
            try:
                status, payload = upstream("GET", "/health")
                if status != 200:
                    self._json(502, {"detail": "Docker health check failed."})
                    return
                health = json.loads(payload)
                key = read_api_key()
                authenticated = False
                if key:
                    auth_status, _ = upstream("GET", "/scans", key)
                    authenticated = auth_status == 200
                health["local_proxy"] = True
                health["local_proxy_authenticated"] = authenticated
                health["api_ready"] = health.get("api_ready") is True and authenticated
                self._json(200, health)
            except (OSError, TimeoutError, ValueError, http.client.HTTPException):
                self._json(502, {"detail": "Docker backend unavailable. Start Nexora Docker."})
            return
        if path in {"/api/targets", "/api/scans"} or re.fullmatch(r"/api/scans/[0-9a-fA-F-]{36}", path):
            self._api_response("GET", path.removeprefix("/api"))
            return
        filename = PUBLIC_FILES.get(path)
        if not filename:
            self._json(404, {"detail": "File not found."})
            return
        file_path = ROOT / filename
        try:
            payload = file_path.read_bytes()
        except OSError:
            self._json(404, {"detail": "Public UI file missing."})
            return
        if path == "/dashboard.html":
            # Serve the same-origin private proxy under the protected tunnel;
            # never embed SCAN_API_KEY in the HTML or browser.
            payload = payload.replace(b'<script src="app.js"></script>',
                         b'<script>window.NEXORA_REMOTE_GATEWAY=true;</script><script src="app.js"></script>')
        self._send(200, payload, MIMES.get(file_path.suffix, "application/octet-stream"))

    def do_POST(self):
        path = unquote(urlsplit(self.path).path)
        if not self._trusted_browser(require_origin=True):
            self._json(403, {"detail": "Same-origin local browser request required."})
            return
        if path not in {"/api/scans", "/api/targets", "/api/targets/verify"}:
            self._json(404, {"detail": "Unknown API route."})
            return
        if self.headers.get("Transfer-Encoding"):
            self._json(400, {"detail": "Chunked requests are not supported."})
            return
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            self._json(415, {"detail": "JSON content type required."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"detail": "Invalid request size."})
            return
        if not 0 < size <= MAX_REQUEST:
            self._json(413, {"detail": "Request body exceeds limit."})
            return
        body = self.rfile.read(size)
        try:
            json.loads(body)
        except ValueError:
            self._json(400, {"detail": "Invalid JSON."})
            return
        self._api_response("POST", path.removeprefix("/api"), body=body)

    def do_DELETE(self):
        path = unquote(urlsplit(self.path).path)
        if not self._trusted_browser(require_origin=True):
            self._json(403, {"detail": "Same-origin local browser request required."})
            return
        if not re.fullmatch(r"/api/targets/[A-Za-z0-9.-]{3,253}", path):
            self._json(404, {"detail": "Unknown API route."})
            return
        self._api_response("DELETE", path.removeprefix("/api"))

    def log_message(self, format_string, *args):
        # Don't log secrets, POST bodies, or URL query strings.
        if self.path.startswith("/api/"):
            return
        super().log_message(format_string, *args)


def serve():
    try:
        server = ThreadingHTTPServer((HOST, PORT), LocalDashboardHandler)
    except OSError as exc:
        raise SystemExit(
            "Could not start localhost:5500. Close the previous 'python -m http.server 5500' "
            "terminal (Ctrl+C), then run this script again. " + str(exc)
        ) from exc
    print("NEXORA LOCAL DASHBOARD: http://127.0.0.1:5500/dashboard.html", flush=True)
    print("Private same-origin API proxy active. No API key entry needed.", flush=True)
    print("Your .env secret is read on the server; Docker still enforces it.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping local dashboard.")
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
