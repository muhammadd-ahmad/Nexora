"""Server-side proof-of-domain-control registry for bounded Nexora assessments.

The owner proves control with one TXT record per exact hostname:
  _nexora-verify.<hostname> TXT "nexora-verify=<random token>"

This is not permission to scan shared hosting IPs. Network/Nuclei retain
their stricter independent allowlists. TXT proof is necessary but not
sufficient for infrastructure scans.

All endpoints using this module must be authenticated by the FastAPI gateway.
"""
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import threading

from fastapi import HTTPException

_LOCK = threading.RLock()
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(_LABEL + r"(?:\." + _LABEL + r")+")
PROOF_TTL_DAYS = 7
MAX_TARGETS = 30


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def canonical_host(value):
    """Accept a hostname only. No URL credentials, wildcards, IPs, or localhost."""
    host = str(value or "").strip().lower().rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise HTTPException(400, "Invalid domain name.") from exc
    if (not _HOST_RE.fullmatch(host) or len(host) > 253 or
            re.fullmatch(r"[0-9.]+", host) or
            host.endswith((".local", ".localhost", ".internal", ".test", ".invalid", ".example", ".onion"))):
        raise HTTPException(400, "Enter an exact, public DNS hostname, not an IP or URL.")
    return host


def registry_path():
    return Path(os.environ.get("DATA_DIR", "./data")) / "authorized_targets.json"


def _load():
    path = registry_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (ValueError, OSError) as exc:
        raise HTTPException(503, "Authorized target registry could not be read.") from exc
    if not isinstance(data, dict):
        raise HTTPException(503, "Authorized target registry format invalid.")
    return data


def _save(registry):
    path = registry_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    import tempfile
    descriptor, temp = tempfile.mkstemp(prefix="targets-", dir=str(path.parent))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as fh:
            json.dump(registry, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass


def is_verified(record):
    try:
        expires = datetime.datetime.fromisoformat(record.get("verified_until", ""))
        return expires.tzinfo is not None and expires > utcnow()
    except (ValueError, TypeError, AttributeError):
        return False


def _public_ips(host):
    """Never allow loopback, private, link-local or otherwise non-global DNS answers."""
    try:
        answers = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        addresses = sorted({r[4][0] for r in answers}, key=lambda v: int(ipaddress.IPv4Address(v)))
    except (OSError, ValueError) as exc:
        raise HTTPException(400, "Could not resolve the domain to public IPv4.") from exc
    if not addresses or len(addresses) > 32 or any(not ipaddress.ip_address(v).is_global for v in addresses):
        raise HTTPException(403, "Domain does not resolve exclusively to public IPv4.")
    return addresses


def public_view(host, record, include_proof=False):
    result = {"hostname": host,
              "status": "verified" if is_verified(record) else "pending",
              "verification_name": "_nexora-verify." + host,
              "verified_until": record.get("verified_until"),
              "allowlisted_for_network": False}
    # Challenge is returned only to authorized operator via the authenticated endpoint.
    if include_proof and not is_verified(record):
        result["txt_value"] = "nexora-verify=" + record["token"]
    return result


def create(hostname):
    host = canonical_host(hostname)
    _public_ips(host)  # Block private/intranet names before registration.
    with _LOCK:
        db = _load()
        if host in db:
            return public_view(host, db[host], include_proof=True)
        if len(db) >= MAX_TARGETS:
            raise HTTPException(429, "Target manager limit reached.")
        db[host] = {"token": secrets.token_hex(32), "created_at": utcnow().isoformat(), "verified_until": None}
        _save(db)
        return public_view(host, db[host], include_proof=True)


def list_targets():
    with _LOCK:
        db = _load()
        return [public_view(host, record, include_proof=True) for host, record in sorted(db.items())]


def _txt_records(name):
    # Scoped DNS TXT resolver, not HTTP retrieval from the target website.
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = 2.5
        resolver.lifetime = 6
        results = resolver.resolve(name, "TXT", search=False)
        # Handle multiple TXT character-strings concatenated in one TXT record.
        return [b"".join(answer.strings).decode("utf-8", "replace") for answer in results]
    except Exception as exc:
        # Don't surface resolver internals; a missing TXT record is not proof.
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        return []


def verify(hostname):
    host = canonical_host(hostname)
    with _LOCK:
        db = _load()
        record = db.get(host)
        if not record:
            raise HTTPException(404, "Register this hostname first.")
        expected = "nexora-verify=" + record["token"]
    # Do not hold lock across external DNS lookup.
    answers = _txt_records("_nexora-verify." + host)
    if not any(secrets.compare_digest(x.strip(), expected) for x in answers):
        raise HTTPException(409, "TXT record not detected. Publish the exact challenge and try again after DNS propagation.")
    _public_ips(host)
    with _LOCK:
        db = _load()
        record = db.get(host)
        if not record or not secrets.compare_digest(record.get("token", ""), expected.partition("=")[2]):
            raise HTTPException(409, "Target registration changed. Try again.")
        record["verified_until"] = (utcnow() + datetime.timedelta(days=PROOF_TTL_DAYS)).isoformat()
        _save(db)
        return public_view(host, record)


def delete(hostname):
    host = canonical_host(hostname)
    with _LOCK:
        db = _load()
        if host not in db:
            raise HTTPException(404, "Target not registered.")
        del db[host]
        _save(db)
        return {"removed": host}


def verified_host(hostname):
    """Return True for exact hostname only, within the short proof-validity window."""
    host = canonical_host(hostname)
    with _LOCK:
        record = _load().get(host)
    return bool(record and is_verified(record))
