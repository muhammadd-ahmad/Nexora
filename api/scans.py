import hashlib, hmac, http.client, ipaddress, json, os, re, socket, ssl, threading, time, urllib.error, urllib.request, uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

PORTS = (21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 5432, 6379, 8080, 8443)
NAMES = {21:"ftp",22:"ssh",25:"smtp",53:"dns",80:"http",110:"pop3",143:"imap",443:"https",445:"smb",3306:"mysql",5432:"postgresql",6379:"redis",8080:"http-alt",8443:"https-alt"}
MODULES = {"network":"Network Security","web":"Web Application","code":"Code & Dependencies","container":"Container Security","cloud":"Cloud & IaC"}
REPORTS = {}
LOCK = threading.Lock()
LAST_NETWORK_SCAN = 0.0

def now():
    return datetime.now(timezone.utc).isoformat()

def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()

def add_finding(items, title, severity, evidence, recommendation, validation):
    items.append({"title":title,"severity":severity,"evidence":evidence,"recommendation":recommendation,"validation":validation})

def scoped_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("Enter one IPv4 address.")
    if address.version != 4 or not address.is_global:
        raise PermissionError("Only public IPv4 targets can be checked from this hosted scanner.")
    allowed = {item.strip() for item in os.getenv("ALLOWED_TARGETS", "").split(",") if item.strip()}
    if not allowed:
        raise RuntimeError("Server scan scope is not configured.")
    if str(address) not in allowed:
        raise PermissionError("Target is not on the authorized server allowlist.")
    return str(address)

def scoped_web_target(value):
    raw = str(value or "").strip()
    if not raw or len(raw) > 253 or "/" in raw or "@" in raw or ":" in raw:
        raise ValueError("Enter a domain only, such as sixermediaclub.com.")
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        address = None
    if address is not None:
        target = scoped_ip(raw)
        return target, [target]
    try:
        host = raw.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Enter a valid domain name.")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not re.fullmatch(label + r"(?:\." + label + r")+", host):
        raise ValueError("Enter a valid public domain name.")
    allowed = {item.strip().rstrip(".").encode("idna").decode("ascii").lower()
               for item in os.getenv("ALLOWED_TARGETS", "").split(",") if item.strip()}
    if not allowed:
        raise RuntimeError("Server scan scope is not configured.")
    if host not in allowed:
        raise PermissionError("Domain is not on the authorized server allowlist.")
    try:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)})
    except OSError:
        raise ValueError("The approved domain did not resolve to an IPv4 address.")
    if not addresses or any(not ipaddress.ip_address(item).is_global for item in addresses):
        raise PermissionError("The domain must resolve only to public IPv4 addresses.")
    return host, addresses


def network_target_info(value, require_ip_scope=False):
    """Resolve a scoped hostname and pin the eventual scan to a vetted IPv4.

    Domain authorization alone never authorizes scanning the domain's provider/CDN
    addresses. Every resolved IPv4 must also be explicitly allowlisted.
    """
    raw = str(value or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("Enter an approved IPv4, hostname, or HTTP(S) URL.")
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                raise ValueError("Only HTTP(S) URLs are supported.")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("URLs containing credentials are not allowed.")
            _ = parsed.port  # Reject invalid port formats even though scanning ignores ports.
            host = parsed.hostname
        except ValueError as exc:
            raise ValueError(str(exc) or "Invalid URL.") from exc
    else:
        if re.search(r"[/@?#:\\\s]", raw):
            raise ValueError("Use an IPv4 address, hostname, or full HTTP(S) URL.")
        host = raw
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if addr is not None:
        target = scoped_ip(str(addr))
        return {"hostname": target, "resolved_ips": [target], "scan_ip": target,
                "authorized": True, "reason": "Public IPv4 is explicitly allowlisted."}

    try:
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid hostname.") from exc
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (len(host) > 253 or not re.fullmatch(label + r"(?:\." + label + r")+", host)
            or re.fullmatch(r"[0-9.]+", host)):
        raise ValueError("Enter a valid hostname or public IPv4 address.")

    allowed = {entry.strip().rstrip(".").lower()
               for entry in os.getenv("ALLOWED_TARGETS", "").split(",") if entry.strip()}
    if not allowed:
        raise RuntimeError("Server scan scope is not configured.")
    if host not in allowed:
        raise PermissionError("Hostname is not on the server-side authorized allowlist.")
    try:
        answers = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("Approved hostname could not be resolved to IPv4.") from exc
    addresses = sorted({answer[4][0] for answer in answers},
                       key=lambda ip: int(ipaddress.IPv4Address(ip)))
    if not addresses or len(addresses) > 32:
        raise ValueError("No IPv4 records found, or DNS returned too many addresses.")
    if any(not ipaddress.ip_address(ip).is_global for ip in addresses):
        raise PermissionError("Approved host resolves to a non-public IPv4 address.")
    unapproved = [ip for ip in addresses if ip not in allowed]
    authorized = not unapproved
    if require_ip_scope and not authorized:
        raise PermissionError("The hostname's resolved IPs are not all explicitly allowlisted. "
                              "Do not scan CDN/shared-provider IPs without separate authorization.")
    return {"hostname": host, "resolved_ips": addresses,
            "scan_ip": addresses[0] if authorized else None,
            "authorized": authorized,
            "reason": ("Hostname and all resolved IPv4 addresses are allowlisted."
                       if authorized else
                       "DNS resolved, but scanning is blocked: explicitly allowlist each IP only "
                       "if its owner has authorized the scan.")}


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, address, port, timeout=3):
        super().__init__(host, port, timeout=timeout)
        self.address = address
    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)

class PinnedHTTPSConnection(PinnedHTTPConnection):
    def __init__(self, host, address, port, timeout=3):
        super().__init__(host, address, port, timeout)
        self.context = ssl.create_default_context()
    def connect(self):
        raw = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self.context.wrap_socket(raw, server_hostname=self.host)

def port_scan(target):
    services, findings = [], []
    for port in PORTS:
        try:
            with socket.create_connection((target, port), timeout=0.2):
                services.append({"port":port,"protocol":"tcp","service":NAMES.get(port,"unknown"),"product":"","version":"","extra_info":"","detection_method":"port_heuristic","confidence":None})
        except OSError:
            pass
    for service in services:
        port = service["port"]
        if port in (21, 23, 445, 3306, 5432, 6379):
            add_finding(findings, "Review exposed " + service["service"] + " port " + str(port), "medium",
                        "TCP connection accepted on port " + str(port) + ".",
                        "Confirm the service is required and restrict access with firewall rules.",
                        "Exposure observation; product, version and CVE applicability not established.")
    return services, findings

def inspect_web_headers(port, status, header_pairs):
    """Assess observed HEAD response headers; never store cookie values."""
    findings = []
    headers = {}
    cookies = []
    for key, value in header_pairs:
        name = str(key).lower()
        if name == "set-cookie":
            cookies.append(str(value))
        else:
            headers[name] = str(value)

    is_success = 200 <= status < 300
    is_html = ("text/html" in headers.get("content-type", "").lower()
               or "application/xhtml+xml" in headers.get("content-type", "").lower())
    if is_success:
        if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
            add_finding(findings, "Missing or ineffective X-Content-Type-Options", "low",
                        f"HTTP {status} on port {port}; nosniff was not present.",
                        "Set X-Content-Type-Options: nosniff.",
                        "Based only on the root HEAD response; content handling not tested.")
        if is_html:
            if not headers.get("content-security-policy", "").strip():
                add_finding(findings, "Missing Content-Security-Policy", "low",
                            f"HTML HEAD response HTTP {status} on port {port} did not set CSP.",
                            "Review and deploy a restrictive CSP that fits the application.",
                            "Header presence only; does not demonstrate an exploitable injection.")
            csp = headers.get("content-security-policy", "").lower()
            has_frame_policy = bool(re.search(r"(?:^|;)\s*frame-ancestors\b", csp)
                                    or headers.get("x-frame-options", "").strip().lower() in ("deny", "sameorigin"))
            if not has_frame_policy:
                add_finding(findings, "No effective framing policy observed", "low",
                            f"HTML HEAD response HTTP {status} on port {port} lacks CSP frame-ancestors or supported X-Frame-Options.",
                            "Define CSP frame-ancestors or X-Frame-Options based on framing requirements.",
                            "Header observation only; clickjacking exploitability not established.")
            if not headers.get("referrer-policy", "").strip():
                add_finding(findings, "Referrer-Policy header not set", "info",
                            f"HTML HEAD response HTTP {status} on port {port} lacks an explicit Referrer-Policy.",
                            "Consider a policy such as strict-origin-when-cross-origin or no-referrer.",
                            "Browsers may apply their own default policy.")
        if port == 443:
            hsts = headers.get("strict-transport-security", "")
            match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.I)
            if not match or int(match.group(1)) == 0:
                add_finding(findings, "HSTS not enabled on HTTPS response", "low",
                            f"HTTPS HEAD response HTTP {status} does not set an active Strict-Transport-Security max-age.",
                            "Evaluate HSTS and enable a suitable max-age after confirming HTTPS works consistently.",
                            "Only the observed response was inspected; preload is not recommended automatically.")

    # HEAD endpoints may not set cookies. Only evaluate flags on observed cookies.
    checked_cookies = 0
    for raw_cookie in cookies[:25]:
        if "=" not in raw_cookie.split(";", 1)[0]:
            continue
        name = raw_cookie.split(";", 1)[0].split("=", 1)[0].strip()[:80]
        if not name:
            continue
        checked_cookies += 1
        segments = raw_cookie.split(";")[1:]
        attributes = {}
        for segment in segments:
            part = segment.strip()
            if not part:
                continue
            key, _, value = part.partition("=")
            attributes[key.strip().lower()] = value.strip().lower()
        is_session = bool(re.search(r"(?:session|sess|sid|auth|token|jwt|login)", name, re.I))
        # The server-side report records cookie names and flags, not cookie values.
        if port == 443 and "secure" not in attributes:
            add_finding(findings, f"Cookie {name}: Secure attribute missing",
                        "medium" if is_session else "low",
                        "Observed HTTPS Set-Cookie lacks the Secure attribute; cookie value omitted.",
                        "Set Secure for HTTPS cookies; verify usage and browser compatibility.",
                        "Cookie attributes from HEAD response only; cookie purpose was inferred from its name.")
        if is_session and "httponly" not in attributes:
            add_finding(findings, f"Cookie {name}: HttpOnly attribute missing", "low",
                        "Session-like cookie observed without HttpOnly; cookie value omitted.",
                        "Set HttpOnly if client-side JavaScript does not require access.",
                        "Heuristic session cookie classification; validate application intent.")
        if is_session and "samesite" not in attributes:
            add_finding(findings, f"Cookie {name}: SameSite attribute missing", "low",
                        "Session-like cookie observed without an explicit SameSite attribute; cookie value omitted.",
                        "Choose SameSite=Lax or Strict when appropriate; review cross-site authentication flows.",
                        "Cookie observation does not establish CSRF exploitability.")
        if attributes.get("samesite") == "none" and "secure" not in attributes and port != 443:
            add_finding(findings, f"Cookie {name}: SameSite=None without Secure", "medium",
                        "Cookie includes SameSite=None without Secure; cookie value omitted.",
                        "Add Secure when cross-site cookies are required; review application functionality.",
                        "Browser behavior depends on client and context.")
    return findings, checked_cookies


def inspect_tls_socket(sock):
    """Inspect only the already-verified current TLS connection; no downgrade probes."""
    from datetime import timedelta
    tls = {"protocol": sock.version() or "unknown", "cipher": None,
           "certificate_expires_at": None, "certificate_days_remaining": None}
    cipher = sock.cipher()
    if cipher:
        tls["cipher"] = str(cipher[0])[:100]
    try:
        cert = sock.getpeercert() or {}
        not_after = cert.get("notAfter")
        if not_after:
            expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
            tls["certificate_expires_at"] = expiry.isoformat()
            tls["certificate_days_remaining"] = (expiry - datetime.now(timezone.utc)).days
    except (ValueError, TypeError, OverflowError):
        pass
    findings = []
    if tls["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        add_finding(findings, "Legacy negotiated TLS protocol", "medium",
                    f"Current connection negotiated {tls['protocol']}.",
                    "Require TLS 1.2 or newer after compatibility testing.",
                    "Only the negotiated protocol was inspected; supported older versions were not probed.")
    days = tls["certificate_days_remaining"]
    if days is not None and days < 30:
        add_finding(findings, "TLS certificate approaching expiration", "low",
                    f"Verified TLS certificate expires in {days} day(s).",
                    "Renew the certificate and verify automatic renewal.",
                    "Certificate validity verified by the system trust store for the scoped hostname.")
    return tls, findings


def web_headers(target, addresses):
    """Two bounded HEAD requests, pinned to resolved IPv4; never follow redirects."""
    services, findings, checks = [], [], []
    for port in (80, 443):
        connection = None
        check = {"port": port, "scheme": "https" if port == 443 else "http",
                 "method": "HEAD", "path": "/", "status": "incomplete",
                 "http_status": None, "cookies_observed": 0, "tls": None,
                 "redirect_followed": False}
        try:
            address = addresses[0]  # Resolved/validated before opening a socket.
            connection = (PinnedHTTPSConnection(target, address, port)
                          if port == 443 else PinnedHTTPConnection(target, address, port))
            connection.connect()
            if port == 443:
                check["tls"], tls_findings = inspect_tls_socket(connection.sock)
                findings.extend(tls_findings)
            connection.request("HEAD", "/", headers={"User-Agent": "Nexora-VulnScan/1.1"})
            response = connection.getresponse()
            check["http_status"] = response.status
            check["status"] = "completed" if response.status not in (405, 501) else "head_unsupported"
            services.append({"port": port, "protocol": "tcp", "service": check["scheme"],
                             "product": "", "version": "", "detection_method": "http_response",
                             "confidence": None})
            pairs = response.getheaders()
            if check["status"] == "completed":
                new_findings, count = inspect_web_headers(port, response.status, pairs)
                check["cookies_observed"] = count
                findings.extend(new_findings)
        except ssl.SSLCertVerificationError:
            check["status"] = "tls_verification_failed"
            add_finding(findings, "HTTPS certificate verification failed", "medium",
                        "TLS verification failed using the current system trust store.",
                        "Verify the certificate chain, hostname and expiry using an independent client.",
                        "The HTTPS header assessment was incomplete; this is not proof of an exploit.")
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError, ValueError):
            check["status"] = "incomplete"
        finally:
            if connection:
                connection.close()
            checks.append(check)
    return services, findings, checks


def line_number(text, pattern, flags=0):
    match = re.search(pattern, text, flags)
    return text.count("\n", 0, match.start()) + 1 if match else None


def structured_finding(items, filename, rule, title, severity, line, recommendation, validation,
                       *, reference=None, confidence="heuristic"):
    """Report location without copying potentially sensitive source lines."""
    item = {"title": title, "severity": severity, "file": filename[:120],
            "line": line, "rule_id": rule, "confidence": confidence,
            "evidence": f"Rule {rule} matched {filename[:120]} at line {line}; source values omitted.",
            "recommendation": recommendation, "validation": validation}
    if reference:
        item["reference"] = reference
    items.append(item)


def osv_severity(advisory):
    """Only trust an explicit text severity; CVSS vector strings are not numeric scores."""
    label = (advisory.get("database_specific") or {}).get("severity", "")
    if not isinstance(label, str):
        return "unknown"
    names = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
             "MEDIUM": "medium", "LOW": "low", "INFO": "info"}
    return names.get(label.strip().upper(), "unknown")


def osv_fixed_versions(advisory, package):
    fixed = []
    for affected in advisory.get("affected", []) or []:
        pkg = affected.get("package") or {}
        if pkg.get("name", "").lower() != package["name"].lower() or pkg.get("ecosystem") != package["ecosystem"]:
            continue
        for item in affected.get("ranges", []) or []:
            for event in item.get("events", []) or []:
                version = event.get("fixed")
                if version and version not in fixed:
                    fixed.append(str(version)[:80])
    return fixed[:3]


def source_scan(filename, text):
    findings = []
    # Regex heuristics: these suggest a manual review, not a proven exploit.
    rules = [
        ("CODE-001", "Embedded private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "high",
         "Remove exposed keys and rotate credentials; use a secret manager."),
        ("CODE-002", "Hard-coded credential-like value",
         r"(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{12,}['\"]",
         "high", "Move hard-coded credentials to a secret store and rotate actual secrets."),
        ("CODE-003", "Dynamic code execution", r"\b(?:eval|exec)\s*\(", "medium",
         "Avoid evaluating untrusted expressions; prefer safe parsers."),
        ("CODE-004", "Unsafe Python deserialization", r"\bpickle\.loads?\s*\(", "high",
         "Never deserialize untrusted pickle content."),
        ("CODE-005", "Unsafe YAML loading", r"\byaml\.load\s*\(", "medium",
         "Use safe_load when input is not trusted."),
        ("CODE-006", "TLS verification disabled",
         r"(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*['\"]?\s*[:=]\s*['\"]?0)",
         "medium", "Validate TLS certificates in deployed applications."),
        ("CODE-007", "DOM HTML injection sink", r"\.innerHTML\s*=", "medium",
         "Use safe DOM APIs, or sanitize untrusted input before setting innerHTML."),
        ("CODE-008", "Shell command execution", r"(?:os\.system\s*\(|shell\s*=\s*True)",
         "medium", "Use a fixed argument array and avoid invoking a shell with untrusted input."),
    ]
    for rule_id, title, pattern, severity, fix in rules:
        for hit in list(re.finditer(pattern, text))[:3]:
            line = text.count("\n", 0, hit.start()) + 1
            structured_finding(findings, filename, rule_id, title, severity, line, fix,
                               "Static pattern check. Review code context to confirm whether the input is untrusted.")

    packages = []
    base = os.path.basename(filename).lower()
    if base == "requirements.txt":
        for lineno, row in enumerate(text.splitlines(), 1):
            if not row.strip() or row.lstrip().startswith(("#", "-", ".")):
                continue
            match = re.match(r"\s*([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)\s*(?:#.*)?$", row)
            if match:
                packages.append({"name": match.group(1), "version": match.group(2), "ecosystem": "PyPI", "line": lineno})
            elif re.match(r"\s*[A-Za-z0-9_.-]+\s*(?:[><=!~]|\[|$)", row):
                structured_finding(findings, filename, "DEP-001", "Dependency not exactly pinned",
                                   "info", lineno,
                                   "Use a lockfile or an exact resolved dependency version for advisory analysis.",
                                   "Advisory lookup skipped because the resolved version is unknown.")
    elif base == "package.json":
        try:
            parsed = json.loads(text)
            for group in ("dependencies", "devDependencies"):
                deps = parsed.get(group) or {}
                if not isinstance(deps, dict):
                    continue
                for name, version in list(deps.items())[:100]:
                    version = str(version).strip()
                    line = line_number(text, re.escape(json.dumps(name)) + r"\s*:")
                    if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?", version):
                        packages.append({"name": name, "version": version, "ecosystem": "npm", "line": line})
                    else:
                        structured_finding(findings, filename, "DEP-001", "Dependency not exactly pinned",
                                           "info", line or 1,
                                           "Use a lockfile and scan the resolved version rather than a range.",
                                           "Advisory lookup skipped for this dependency's version range.")
        except (json.JSONDecodeError, AttributeError, TypeError):
            structured_finding(findings, filename, "DEP-002", "Invalid package.json", "low", 1,
                               "Correct the manifest JSON and retry.", "Manifest parsing failed.")
    if len(packages) > 25:
        add_finding(findings, "Dependency lookup limited", "info",
                    f"Only the first 25 of {len(packages)} exact package versions were queried.",
                    "Scan the complete resolved dependency inventory using a dedicated dependency scanner.",
                    "Resource-bounded educational API.")
    packages = packages[:25]

    if packages:
        reqbody = {"queries": [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]},
                                "version": p["version"]} for p in packages]}
        try:
            req = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                         data=json.dumps(reqbody).encode(),
                                         headers={"Content-Type": "application/json", "User-Agent": "Nexora-VulnScan/1.2"},
                                         method="POST")
            with urllib.request.urlopen(req, timeout=4) as response:
                results = json.loads(response.read(128000)).get("results", [])
            details_cache = {}
            lookups = 0
            for p, result in zip(packages, results):
                for stub in (result or {}).get("vulns", [])[:3]:
                    advisory_id = str(stub.get("id", ""))
                    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,100}", advisory_id):
                        continue
                    if advisory_id not in details_cache and lookups < 3:
                        lookups += 1
                        detail_url = "https://api.osv.dev/v1/vulns/" + advisory_id
                        try:
                            with urllib.request.urlopen(detail_url, timeout=3) as response:
                                details_cache[advisory_id] = json.loads(response.read(100000))
                        except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
                            details_cache[advisory_id] = {}
                    detail = details_cache.get(advisory_id) or {}
                    severity = osv_severity(detail)
                    fixed = osv_fixed_versions(detail, p)
                    item = {"title": f"{advisory_id} affects {p['name']} {p['version']}",
                            "severity": severity, "file": filename[:120],
                            "line": p["line"], "rule_id": "OSV-ADVISORY",
                            "confidence": "OSV exact-version match",
                            "reference": "https://osv.dev/vulnerability/" + advisory_id,
                            "evidence": f"OSV returned {advisory_id} for {p['ecosystem']} {p['name']} {p['version']}.",
                            "recommendation": ("Review advisory and update to a fixed version when applicable"
                                               + (": " + ", ".join(fixed) if fixed else ".")
                                               + " Verify compatibility."),
                            "validation": ("OSV advisory match; severity unknown if detail is unavailable. "
                                           "Applicability and exploitability were not verified.")}
                    findings.append(item)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
            add_finding(findings, "Dependency advisory lookup unavailable", "info",
                        "OSV batch API did not respond or returned malformed data.",
                        "Retry or inspect pinned packages using OSV directly.",
                        "Static source rules completed; no dependency security conclusion is available.")
    return findings


def docker_instructions(text):
    """Preserve first line of continued Dockerfile instructions; no shell execution."""
    instructions = []
    current, first = "", None
    for lineno, row in enumerate(text.splitlines(), 1):
        line = row.strip()
        if not line or line.startswith("#"):
            continue
        if not current:
            first = lineno
        continued = line.endswith("\\")
        current += line[:-1].rstrip() + " " if continued else line
        if not continued:
            match = re.match(r"([A-Za-z]+)\s+(.*)", current, re.S)
            if match:
                instructions.append((match.group(1).upper(), match.group(2).strip(), first))
            current, first = "", None
    if current:
        match = re.match(r"([A-Za-z]+)\s+(.*)", current, re.S)
        if match:
            instructions.append((match.group(1).upper(), match.group(2).strip(), first))
    return instructions


def container_scan(text, filename="Dockerfile"):
    findings = []
    commands = docker_instructions(text)
    stages = []
    current_stage = None
    for command, args, number in commands:
        if command == "FROM":
            token = args.split()
            image = token[0] if token else ""
            if image.startswith("--platform=") and len(token) > 1:
                image = token[1]
            if not image:
                continue
            stages.append({"image": image, "line": number, "user": None})
            current_stage = stages[-1]
        elif command == "USER" and current_stage is not None:
            current_stage["user"] = (args.split() or [""])[0]

    # Final-stage user is what matters; a USER in a builder stage is not inherited.
    if stages:
        last = stages[-1]
        user = last["user"]
        if not user or user.lower() in ("root", "0", "0:0", "root:root"):
            structured_finding(findings, filename, "DOCKER-001", "Final image may run as root",
                               "medium", last["line"],
                               "Set USER to a dedicated non-root account in the final stage.",
                               "Static Dockerfile only; runtime user and base-image defaults not verified.")
    else:
        structured_finding(findings, filename, "DOCKER-000", "No FROM instruction found",
                           "low", 1, "Check the Dockerfile syntax.",
                           "Cannot establish which image configuration is used.")

    stage_aliases = set()
    for command, args, number in commands:
        if command != "FROM":
            continue
        tokens = args.split()
        image = tokens[1] if tokens and tokens[0].startswith("--platform=") and len(tokens) > 1 else (tokens[0] if tokens else "")
        if not image:
            continue
        # 'FROM buildstage' does not refer to an external image.
        if image.lower() not in stage_aliases and image.lower() != "scratch":
            tail = image.rsplit("/", 1)[-1]
            if "@sha256:" not in image and (":" not in tail or tail.endswith(":latest")):
                structured_finding(findings, filename, "DOCKER-002", "Unpinned external base image",
                                   "low", number,
                                   "Pin to a reviewed version and consider an immutable image digest.",
                                   "Image tag inspection only; actual digest and package inventory were not analyzed.")
        match = re.search(r"\s+AS\s+([A-Za-z0-9_.-]+)\s*$", args, re.I)
        if match:
            stage_aliases.add(match.group(1).lower())

    for command, args, number in commands:
        if command == "RUN" and re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:/bin/)?(?:sh|bash)\b", args, re.I):
            structured_finding(findings, filename, "DOCKER-003", "Remote download piped to shell", "high",
                               number, "Download, pin and verify scripts before running them.",
                               "Static shell pattern only; no script was downloaded or executed.")
        if command in ("ARG", "ENV") and re.search(r"(?i)\b(?:PASSWORD|TOKEN|SECRET|API_KEY|PRIVATE_KEY)\b", args):
            structured_finding(findings, filename, "DOCKER-004", "Credential-like build variable",
                               "medium", number,
                               "Use a runtime secret store or build secret mounts; rotate real exposed credentials.",
                               "Variable names only; no variable values were stored.")
        if command == "RUN" and re.search(r"\bchmod\s+(?:-R\s+)?(?:0?777)\b", args):
            structured_finding(findings, filename, "DOCKER-005", "World-writable permissions", "medium",
                               number, "Use least-privilege file permissions.",
                               "Text pattern only; effective file permissions were not evaluated.")
        if command == "ADD":
            is_remote = bool(re.match(r"(?:--\S+\s+)*(?:https?://|git@)", args, re.I))
            structured_finding(findings, filename, "DOCKER-006",
                               "Remote ADD source" if is_remote else "ADD instruction needs review",
                               "medium" if is_remote else "info", number,
                               "Prefer COPY for local files and verify any remote download and its digest.",
                               "Static Dockerfile source inspection; ADD behavior depends on arguments.")
        if command == "HEALTHCHECK" and args.upper().startswith("NONE"):
            structured_finding(findings, filename, "DOCKER-007", "Healthcheck explicitly disabled",
                               "info", number,
                               "Consider a bounded HEALTHCHECK if this image runs a long-lived service.",
                               "Not all container images require a healthcheck.")
    return findings


def hcl_resource_blocks(text):
    """Extract bounded Terraform resource blocks; no HCL evaluation or provider calls."""
    pattern = re.compile(r'(?m)^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*{')
    for match in pattern.finditer(text):
        depth, end = 0, None
        # Simplified brace matching; expression interpolation may make complex HCL
        # require a dedicated parser. Keep results explicitly heuristic.
        for i in range(match.end() - 1, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        if end:
            yield {"type": match.group(1).lower(), "name": match.group(2),
                   "text": text[match.start():end], "start": match.start()}


def cloud_scan(text, filename="main.tf"):
    """Context-limited IaC heuristics; never execute templates or read cloud credentials."""
    findings = []
    seen = set()

    def emit(rule, title, severity, pos, fix, validation, *, context=None):
        line = text.count("\n", 0, max(0, pos)) + 1
        identity = (rule, line)
        if identity in seen:
            return
        seen.add(identity)
        structured_finding(findings, filename, rule, title, severity, line, fix, validation)
        if context:
            findings[-1]["resource_type"] = context[:100]

    def flag_patterns(chunk, pos, rtype, *, is_json=False):
        lower = rtype.lower()
        ingress_resource = any(x in lower for x in ("security_group_rule", "security_group", "firewall", "ingress_rule"))
        ingress_setting = (bool(re.search(r'\btype\s*=\s*["\']ingress["\']', chunk, re.I))
                           or bool(re.search(r'\bingress\s*{[^}]*', chunk, re.I | re.S))
                           or "ingress" in lower)
        public_ip = re.search(r'0\.0\.0\.0/0|::/0', chunk)
        if ingress_resource and ingress_setting and public_ip:
            # For explicit ingress { } prefer checking CIDRs inside the ingress stanza.
            if not (re.search(r'\bingress\s*{', chunk) and
                    not re.search(r'\bingress\s*{[^}]*?(?:0\.0\.0\.0/0|::/0)', chunk, re.S) and
                    not re.search(r'\btype\s*=\s*["\']ingress["\']', chunk)):
                emit("IAC-001", "Unrestricted inbound network range", "high",
                     pos + public_ip.start(),
                     "Restrict ingress ranges to explicitly trusted CIDRs; review intended public endpoints.",
                     "Static configuration observation; effective firewall rules were not queried.", context=rtype)
        if any(x in lower for x in ("iam", "policy")):
            match = re.search(r'\b(?:actions?|Action)\b\s*[:=]\s*(?:\[\s*)?["\']\*["\']', chunk, re.I)
            if match:
                emit("IAC-002", "Wildcard IAM actions", "high", pos + match.start(),
                     "Specify the minimum API actions needed for this role/policy.",
                     "Wildcard action string observed; effective granted permissions were not evaluated.", context=rtype)
        if any(x in lower for x in ("bucket", "storage", "s3", "gcs")):
            match = re.search(r'\b(?:acl)\b\s*[:=]\s*["\']public-read(?:-write)?["\']|'
                              r'\bblock_public_(?:acls|policy)\b\s*[:=]\s*false', chunk, re.I)
            if match:
                emit("IAC-003", "Storage public access configuration", "high",
                     pos + match.start(),
                     "Block public access unless explicitly required and documented.",
                     "Static IaC rule; inheritance and effective cloud permissions were not checked.", context=rtype)
        if any(x in lower for x in ("bucket", "storage", "s3", "ebs", "rds", "disk", "volume")):
            match = re.search(r'\b(?:encrypted|encryption)\b\s*[:=]\s*false\b', chunk, re.I)
            if match:
                emit("IAC-004", "Storage encryption disabled", "medium",
                     pos + match.start(), "Enable encryption at rest where supported.",
                     "Static configuration rule; provider defaults and runtime state were not checked.", context=rtype)
        if any(x in lower for x in ("kubernetes", "pod", "deployment", "container", "workload")):
            match = re.search(r'\bprivileged\b\s*[:=]\s*true\b', chunk, re.I)
            if match:
                emit("IAC-005", "Privileged workload", "high", pos + match.start(),
                     "Remove privileged mode and grant only required capabilities.",
                     "Text configuration rule; actual workload configuration not queried.", context=rtype)
            match = re.search(r'\bhostPath\s*:', chunk, re.I)
            if match:
                emit("IAC-006", "Host filesystem mount", "medium", pos + match.start(),
                     "Use restricted volumes and avoid unnecessary hostPath mounts.",
                     "Static YAML/JSON key check; actual pod permissions unknown.", context=rtype)

    base = os.path.basename(filename).lower()
    if base.endswith(".tf") or base.endswith(".hcl"):
        blocks = list(hcl_resource_blocks(text))
        for block in blocks:
            flag_patterns(block["text"], block["start"], block["type"])
        if not blocks:
            add_finding(findings, "No Terraform resource blocks identified", "info",
                        "No resource declarations were recognized in this text.",
                        "Provide the Terraform source with resource blocks.",
                        "HCL syntax and modules were not fully parsed.")
    elif base.endswith(".json"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            structured_finding(findings, filename, "IAC-000", "Invalid JSON", "low", 1,
                               "Fix JSON syntax and retry.", "JSON parsing failed; no cloud policy result.")
            return findings
        def walk(node, path=()):
            if isinstance(node, dict):
                context = "/".join(path).lower()
                if len(path) > 25:
                    return
                for key, value in node.items():
                    here = path + (str(key),)
                    key_lower = str(key).lower()
                    key_pos = text.find(json.dumps(str(key)))
                    pos = key_pos if key_pos >= 0 else 0
                    if key_lower in ("action", "actions") and (
                        value == "*" or isinstance(value, list) and "*" in value):
                        emit("IAC-002", "Wildcard IAM actions", "high", pos,
                             "Use least-privilege action permissions.",
                             "Static JSON permission check; effective IAM policy not evaluated.",
                             context="IAM policy")
                    if key_lower in ("block_public_acls", "block_public_policy") and value is False:
                        emit("IAC-003", "Storage public access guard disabled", "high", pos,
                             "Enable public access blocking where applicable.",
                             "Static JSON rule; effective cloud policy not queried.",
                             context="storage")
                    if key_lower in ("encrypted", "encryption") and value is False and (
                        any(x in context for x in ("storage", "volume", "bucket", "disk", "s3", "rds"))):
                        emit("IAC-004", "Storage encryption disabled", "medium", pos,
                             "Enable encryption at rest.",
                             "Static JSON rule; cloud resource configuration not queried.",
                             context="storage")
                    if key_lower == "privileged" and value is True:
                        emit("IAC-005", "Privileged workload", "high", pos,
                             "Disable privileged containers where possible.",
                             "Static JSON rule; workload not deployed or queried.",
                             context="container")
                    if key_lower == "hostpath":
                        emit("IAC-006", "Host filesystem mount", "medium", pos,
                             "Avoid mounting host paths unless strictly required.",
                             "Static JSON rule; mount privileges not verified.",
                             context="container")
                    if key_lower in ("cidr_blocks", "cidr_ipv4", "source_ranges", "cidr") and (
                        value in ("0.0.0.0/0", "::/0") if isinstance(value, str)
                        else isinstance(value, list) and any(x in ("0.0.0.0/0", "::/0") for x in value)):
                        if "ingress" in context or "security_group" in context or "inbound" in context:
                            emit("IAC-001", "Unrestricted inbound network range", "high", pos,
                                 "Narrow inbound ranges to approved sources.",
                                 "Static JSON rule; actual ingress reachability not tested.",
                                 context="security_group")
                    walk(value, here)
            elif isinstance(node, list):
                for value in node[:100]:
                    walk(value, path)
        walk(parsed)
    else:
        # YAML is checked per-line with a small indentation-aware context stack.
        stack = []
        for lineno, raw in enumerate(text.splitlines(), 1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip())
            while stack and stack[-1][0] >= indent:
                stack.pop()
            head = re.match(r'[- ]*([A-Za-z0-9_-]+)\s*:', stripped)
            context = "/".join(x[1] for x in stack).lower()
            pos = sum(len(x) + 1 for x in text.splitlines()[:lineno-1])
            if re.search(r'(?:0\.0\.0\.0/0|::/0)', stripped) and (
                "ingress" in context or "inbound" in context or "securitygroup" in context):
                emit("IAC-001", "Unrestricted inbound network range", "high", pos,
                     "Restrict inbound CIDRs.", "Static YAML observation only.", context=context)
            if re.search(r'(?i)\b(?:action|actions)\s*:\s*(?:\[\s*)?["\']?\*["\']?', stripped):
                emit("IAC-002", "Wildcard IAM actions", "high", pos,
                     "Restrict action permissions to the minimum needed.",
                     "Static YAML observation only.", context=context)
            if re.search(r'(?i)\bblock_public_(?:acls|policy)\s*:\s*false\b', stripped):
                emit("IAC-003", "Storage public access guard disabled", "high", pos,
                     "Enable block-public-access controls.", "Static YAML observation only.", context=context)
            if re.search(r'(?i)\b(?:encryption|encrypted)\s*:\s*false\b', stripped) and any(
                x in context for x in ("storage", "bucket", "volume", "disk", "s3")):
                emit("IAC-004", "Storage encryption disabled", "medium", pos,
                     "Enable encryption at rest.", "Static YAML observation only.", context=context)
            if re.search(r'(?i)\bprivileged\s*:\s*true\b', stripped):
                emit("IAC-005", "Privileged workload", "high", pos,
                     "Avoid privileged containers.", "Static YAML observation only.", context=context)
            if re.search(r'\bhostPath\s*:', stripped):
                emit("IAC-006", "Host filesystem mount", "medium", pos,
                     "Prefer non-hostPath volumes.", "Static YAML observation only.", context=context)
            if head:
                stack.append((indent, head.group(1).lower()))
    return findings


def analyze(data):
    module = data.get("module", "network")
    if module not in MODULES:
        raise ValueError("Choose one of the five supported scanner modules.")
    findings, services, events, network_info = [], [], [], {}
    if module in ("network", "web"):
        if module == "network":
            network_info = network_target_info(data.get("target", ""), require_ip_scope=True)
            target = network_info["scan_ip"]  # A literal vetted IP, never a DNS hostname.
            services, findings = port_scan(target)
            network_info["engine"] = "tcp-connect"
            detail = "Fixed TCP port list using socket connections; service names are inferred from port numbers, not fingerprinted."
        else:
            target, addresses = scoped_web_target(data.get("target", ""))
            services, findings, web_checks = web_headers(target, addresses)
            network_info = {"engine": "pinned-http-head", "resolved_ips": addresses,
                            "scan_ip": addresses[0], "web_checks": web_checks}
            detail = "Two bounded HEAD / requests on ports 80 and 443; TLS, headers and cookies observed; no redirects, crawling or exploitation."
            for check in web_checks:
                events.append({"timestamp": now(), "event": "web_check." + check["status"],
                               "details": f"{check['scheme']}:{check['port']} HEAD status={check['http_status']}"})
        label = network_info["hostname"] if module == "network" else target
    else:
        text = data.get("content", "")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Paste the file or configuration text to scan.")
        if len(text) > 25000:
            raise ValueError("Text limit is 25,000 characters.")
        filename = os.path.basename(str(data.get("filename", "input.txt")).replace("\\", "/"))[:120]
        label = MODULES[module] + ": " + filename
        if module == "code":
            findings = source_scan(filename, text)
            detail = "Heuristic source checks and exact-version OSV dependency lookup where a supported manifest was supplied."
        elif module == "container":
            findings = container_scan(text, filename)
            detail = "Multi-stage-aware Dockerfile checks for final USER, base images, build secrets and risky commands. No image layer scanning."
        else:
            findings = cloud_scan(text, filename)
            detail = "Context-limited Terraform/JSON/YAML rules with line, resource and recommendation; no cloud account access."
    return module, label, services, findings, detail, events, network_info

class handler(BaseHTTPRequestHandler):
    def out(self, status, data):
        body = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def auth(self):
        key = os.getenv("SCAN_API_KEY", "")
        if not key:
            self.out(503, {"detail":"API key is not configured."})
            return False
        if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + key):
            self.out(401, {"detail":"Invalid API key."})
            return False
        return True
    def do_GET(self):
        if not self.auth():
            return
        path = re.sub(r"^/api", "", urlsplit(self.path).path)
        if path in ("/scans", "/scans/"):
            result = [{"id":r["id"],"target":r["target"],"created_at":r["created_at"],"status":r["status"],
                       "findings":len(r["findings"]),"integrity_verified":r["integrity_verified"],"module":r["module"]}
                      for r in sorted(REPORTS.values(), key=lambda r:r["created_at"], reverse=True)[:30]]
            self.out(200, result)
            return
        match = re.fullmatch(r"/scans/([0-9a-fA-F-]{36})/?", path)
        if match and match.group(1) in REPORTS:
            self.out(200, REPORTS[match.group(1)])
        else:
            self.out(404, {"detail":"Report expired or unavailable."})
    def do_POST(self):
        global LAST_NETWORK_SCAN
        if not self.auth():
            return
        if re.sub(r"^/api", "", urlsplit(self.path).path).rstrip("/") != "/scans":
            self.out(404, {"detail":"Route not found."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 32768:
                raise ValueError("Request must contain no more than 32 KB.")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
            if data.get("action") == "resolve":
                # Authenticated DNS-only preview. No TCP probes occur on this path.
                self.out(200, network_target_info(data.get("target", "")))
                return
            if data.get("consent") is not True:
                raise ValueError("Confirm that you are authorized to scan this target or content.")
            module = data.get("module", "network")
            if module == "network":
                network_target_info(data.get("target", ""), require_ip_scope=True)
            elif module == "web":
                scoped_web_target(data.get("target", ""))
            if module in ("network", "web"):
                with LOCK:
                    current = time.monotonic()
                    if current - LAST_NETWORK_SCAN < 10:
                        raise TimeoutError("Wait 10 seconds between network scans.")
                    LAST_NETWORK_SCAN = current
        except PermissionError as exc:
            self.out(403, {"detail":str(exc)})
            return
        except RuntimeError as exc:
            self.out(503, {"detail":str(exc)})
            return
        except TimeoutError as exc:
            self.out(429, {"detail":str(exc)})
            return
        except (ValueError, TypeError, AttributeError, json.JSONDecodeError) as exc:
            self.out(400, {"detail":str(exc) or "Invalid request."})
            return
        try:
            module, label, services, findings, scope, events, network_info = analyze(data)
        except PermissionError as exc:
            self.out(403, {"detail":str(exc)})
            return
        except RuntimeError as exc:
            self.out(503, {"detail":str(exc)})
            return
        except (ValueError, TypeError, AttributeError) as exc:
            self.out(400, {"detail":str(exc) or "Invalid request."})
            return
        report = {"id":str(uuid.uuid4()),"module":module,"module_label":MODULES[module],"target":label,
                  "scope":scope,"created_at":now(),"status":"completed","services":services,"findings":findings,"events":events, **network_info}
        previous = "0" * 64
        for event in report["events"]:
            event.setdefault("timestamp", now())
            event["previous_sha256"] = previous
            event["entry_sha256"] = sha(event)
            previous = event["entry_sha256"]
        event = {"timestamp":now(),"event":module + ".completed","details":scope,"previous_sha256":previous}
        event["entry_sha256"] = sha(event)
        report["events"].append(event)
        report["sha256"] = sha(report)
        report["integrity_verified"] = report["sha256"] == sha({k:v for k,v in report.items() if k not in ("sha256","integrity_verified")})
        REPORTS[report["id"]] = report
        self.out(200, report)
    def log_message(self, *_args):
        return
