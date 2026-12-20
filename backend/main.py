import os, json, hashlib, hmac, subprocess, uuid, ipaddress, datetime, pathlib, threading, socket, re, shutil, time
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from backend import heuristics, engines, nuclei_engine, target_manager

app = FastAPI(title='Nexora VulnScan API', version='0.1.0')
app.add_middleware(CORSMiddleware, allow_origins=[x.strip() for x in os.getenv('FRONTEND_ORIGINS','http://localhost:3000').split(',') if x.strip()], allow_methods=['GET','POST','DELETE'], allow_headers=['Authorization','Content-Type'])
DATA = pathlib.Path(os.getenv('DATA_DIR', './data')); DATA.mkdir(parents=True, exist_ok=True)
LOCK = threading.Lock()
SCAN_TIMES = []  # Admin-only self-hosted public deployment rate limit, one process.
PORTS = '21,22,25,53,80,110,143,443,445,3306,5432,6379,8080,8443'

class TargetRegistration(BaseModel):
    hostname: str


class TargetVerification(BaseModel):
    hostname: str


class ScanRequest(BaseModel):
    target: str = ""
    module: str = "network"
    filename: str = "input.txt"
    content: str = ""
    image_ref: str = ""
    consent: bool = False
    action: str | None = None


def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def canonical(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def digest(v): return hashlib.sha256(canonical(v)).hexdigest()
def api_auth(authorization):
    key = os.getenv('SCAN_API_KEY','')
    if not key:
        raise HTTPException(503, 'Scan API key is not configured')
    if not authorization or not hmac.compare_digest(authorization, 'Bearer '+key):
        raise HTTPException(401, 'Invalid API key')

def dns_preview(value):
    """DNS-only public IP preview; never makes HTTP requests or runs a scanner."""
    raw = str(value or "").strip()
    if not raw or len(raw) > 2048:
        raise HTTPException(400, "Enter a valid public URL, hostname or IPv4.")
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                raise HTTPException(400, "Only HTTP(S) URLs are supported.")
            if parsed.username is not None or parsed.password is not None:
                raise HTTPException(400, "URLs containing credentials are not allowed.")
            _ = parsed.port
            host = parsed.hostname
        except ValueError as exc:
            raise HTTPException(400, "Invalid URL or port.") from exc
    else:
        if re.search(r"[/@?#:\\\s]", raw):
            raise HTTPException(400, "Enter a public hostname, IPv4 or HTTP(S) URL.")
        host = raw
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.version != 4 or not ip.is_global:
            raise HTTPException(403, "Only public IPv4 addresses can be previewed.")
        host = str(ip)
        addresses = [host]
    else:
        try:
            host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise HTTPException(400, "Invalid hostname.") from exc
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if len(host) > 253 or not re.fullmatch(label + r"(?:\." + label + r")+", host):
            raise HTTPException(400, "Invalid public hostname.")
        try:
            answers = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        except OSError as exc:
            raise HTTPException(400, "Hostname could not be resolved.") from exc
        addresses = sorted({row[4][0] for row in answers},
                           key=lambda item: int(ipaddress.IPv4Address(item)))
        if not addresses or len(addresses) > 32 or any(
                not ipaddress.ip_address(item).is_global for item in addresses):
            raise HTTPException(403, "DNS did not return a valid public IPv4 set.")
    allow = {v.strip().lower().rstrip(".") for v in
             os.getenv("ALLOWED_TARGETS", "").split(",") if v.strip()}
    infrastructure_approved = host in allow and all(item in allow for item in addresses)
    web_approved = False if ip is not None else target_manager.verified_host(host)
    approved = infrastructure_approved or web_approved
    return {
        "hostname": host,
        "resolved_ips": addresses,
        "scan_ip": addresses[0] if approved else None,
        "authorized": approved,
        "network_authorized": infrastructure_approved,
        "web_authorized": approved,
        "reason": ("Verified DNS ownership; bounded Web HEAD/TLS checks authorized. Nmap/Nuclei require separate host/IP approval." if web_approved and not infrastructure_approved else
                   "DNS preview complete. Server-approved scope found; scans still require permission."
                   if approved else
                   "DNS preview only. No scanning performed. An authorized server scope is needed for HTTP/Nmap checks."),
    }


def allowed_target(value):
    try:
        addr=ipaddress.ip_address(value)
        if addr.version != 4: raise ValueError('Only IPv4 supported in MVP')
    except ValueError:
        raise HTTPException(400,'Enter a single IPv4 address (no hostnames, URLs, or ranges)')
    allow=[v.strip() for v in os.getenv('ALLOWED_TARGETS','').split(',') if v.strip()]
    if not allow: raise HTTPException(503,'Server scan scope is not configured')
    if value not in allow: raise HTTPException(403,'This target is not on the server-side authorized allowlist')
    return value

def resolve_network_target(value, require_ip_scope=False, allow_verified_web=False):
    """Normalize an approved domain/URL and pin scans to explicitly approved IPv4."""
    raw = str(value or '').strip()
    if not raw or len(raw) > 2048:
        raise HTTPException(400, 'Enter a valid approved URL, hostname or IPv4.')
    if '://' in raw:
        try:
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in ('http', 'https') or not parsed.hostname:
                raise HTTPException(400, 'Only HTTP(S) URLs are supported.')
            if parsed.username is not None or parsed.password is not None:
                raise HTTPException(400, 'URLs containing credentials are not allowed.')
            _ = parsed.port
            host = parsed.hostname
        except ValueError as exc:
            raise HTTPException(400, 'Invalid URL or port.') from exc
    else:
        if re.search(r'[/@?#:\\\s]', raw):
            raise HTTPException(400, 'Enter a hostname, IPv4 or HTTP(S) URL.')
        host = raw
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.version != 4 or not ip.is_global:
            raise HTTPException(403, 'Only authorized public IPv4 is supported.')
        allowed_target(str(ip))
        return {'hostname': str(ip), 'resolved_ips': [str(ip)], 'scan_ip': str(ip),
                'authorized': True, 'reason': 'Public IPv4 explicitly allowlisted.'}
    try:
        host = host.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise HTTPException(400, 'Invalid hostname.') from exc
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if len(host) > 253 or not re.fullmatch(label + r'(?:\.' + label + r')+', host) or re.fullmatch(r'[0-9.]+', host):
        raise HTTPException(400, 'Invalid public hostname.')
    allow = {a.strip().lower().rstrip('.') for a in os.getenv('ALLOWED_TARGETS', '').split(',') if a.strip()}
    verified = target_manager.verified_host(host) if allow_verified_web else False
    if not verified and not allow:
        raise HTTPException(503, 'Server scan scope is not configured. Use Target Manager for approved web checks.')
    if not verified and host not in allow:
        raise HTTPException(403, 'Hostname is not approved. Register and verify it in Authorized Target Manager.')
    try:
        answers = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        raise HTTPException(400, 'Approved hostname could not be resolved.') from exc
    addresses = sorted({row[4][0] for row in answers}, key=lambda ip: int(ipaddress.IPv4Address(ip)))
    if not addresses or len(addresses) > 32:
        raise HTTPException(400, 'Invalid number of DNS IPv4 answers.')
    if any(not ipaddress.ip_address(ip).is_global for ip in addresses):
        raise HTTPException(403, 'Hostname resolved to a non-public IPv4.')
    authorized = (host in allow and all(ip in allow for ip in addresses))
    managed_web = verified and not authorized
    if require_ip_scope and not (authorized or managed_web):
        raise HTTPException(403, 'Every resolved IPv4 must be separately authorized and allowlisted; do not scan third-party/CDN infrastructure.')
    return {'hostname': host, 'resolved_ips': addresses,
            'scan_ip': addresses[0] if (authorized or managed_web) else None,
            'authorized': authorized or managed_web, 'managed_web': managed_web,
            'reason': ('Verified domain ownership: bounded HTTP/TLS HEAD checks allowed; infrastructure Nmap still requires explicit IP permission.'
                       if managed_web else 'Domain and all IPv4s approved.' if authorized
                       else 'DNS resolved; scanning blocked until every IPv4 is explicitly approved.')}

def save_report(report):
    body={k:v for k,v in report.items() if k!='sha256'}
    report['sha256']=digest(body)
    path=DATA/(report['id']+'.json')
    path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    return {**report, 'integrity_verified': True}

def read_report(identifier):
    try: uuid.UUID(identifier)
    except ValueError: raise HTTPException(400,'Invalid scan ID')
    path=DATA/(identifier+'.json')
    if not path.exists(): raise HTTPException(404,'Scan not found')
    report=json.loads(path.read_text(encoding='utf-8'))
    expected=report.get('sha256')
    verified=(expected==digest({k:v for k,v in report.items() if k!='sha256'}))
    return {**report,'integrity_verified':verified}

def parse_nmap_services(xml_output):
    """Interpret Nmap -sV XML without confusing port guesses with probed versions."""
    root = ET.fromstring(xml_output)
    services = []
    for node in root.findall('.//port'):
        state = node.find('state')
        if state is None or state.get('state') != 'open':
            continue
        service = node.find('service')
        try:
            port = int(node.get('portid', '0'))
        except ValueError:
            continue
        if port < 1 or port > 65535:
            continue
        info = service.attrib if service is not None else {}
        method = info.get('method', 'unknown')
        method = method if method in ('probed', 'table') else 'unknown'
        try:
            confidence = int(info['conf']) if 'conf' in info else None
        except (TypeError, ValueError):
            confidence = None
        if confidence is not None and not 0 <= confidence <= 10:
            confidence = None
        services.append({
            'port': port,
            'protocol': node.get('protocol', 'tcp')[:8],
            'service': info.get('name', 'unknown')[:80],
            'product': info.get('product', '')[:120],
            'version': info.get('version', '')[:80],
            'extra_info': info.get('extrainfo', '')[:160],
            'detection_method': method,
            'confidence': confidence,
        })
    return services

EXPOSURE_GUIDANCE = {
    21: ('FTP', 'Consider SFTP/FTPS if FTP is required; restrict exposure and disable anonymous access.'),
    23: ('Telnet', 'Disable unencrypted Telnet and use SSH where possible.'),
    445: ('SMB', 'Block access from untrusted networks and review SMB hardening.'),
    3306: ('MySQL', 'Limit database connections to authorized application hosts.'),
    5432: ('PostgreSQL', 'Limit database connections to authorized application hosts.'),
    6379: ('Redis', 'Restrict access to trusted networks and enable authentication where applicable.'),
}

def service_exposure_findings(services):
    """Exposure observations only; an open port or banner is not proof of a CVE."""
    findings = []
    for svc in services:
        port = svc['port']
        if port not in EXPOSURE_GUIDANCE:
            continue
        label, remedy = EXPOSURE_GUIDANCE[port]
        # Only include fingerprint evidence when Nmap actually probed the service.
        identified = ' '.join(x for x in (svc.get('product'), svc.get('version')) if x)
        fingerprint = (f' Nmap probed fingerprint: {identified}.'
                       if svc.get('detection_method') == 'probed' and identified else '')
        findings.append({
            'title': f'Review externally reachable {label} service (TCP {port})',
            'severity': 'medium',
            'category': 'exposure',
            'port': port,
            'evidence': f'TCP {port} was open from the scanner location.' + fingerprint,
            'recommendation': remedy,
            'validation': 'Exposure observation; exploitability and CVE applicability have not been established.',
        })
    return findings

@app.get('/targets')
def get_targets(authorization: str | None = Header(default=None)):
    api_auth(authorization)
    return {'targets': target_manager.list_targets(),
            'policy': 'DNS TXT proof permits bounded Web HEAD/TLS checks. Nmap and Nuclei require separate infrastructure/host approvals.'}


@app.post('/targets')
def add_target(req: TargetRegistration, authorization: str | None = Header(default=None)):
    api_auth(authorization)
    return target_manager.create(req.hostname)


@app.post('/targets/verify')
def verify_target(req: TargetVerification, authorization: str | None = Header(default=None)):
    api_auth(authorization)
    return target_manager.verify(req.hostname)


@app.delete('/targets/{hostname}')
def remove_target(hostname: str, authorization: str | None = Header(default=None)):
    api_auth(authorization)
    return target_manager.delete(hostname)


@app.get('/health')
def health():
    engine_on = os.getenv('ENABLE_REAL_ENGINES', '0') == '1'
    return {
        'status': 'ok' if os.getenv('SCAN_API_KEY') else 'setup_required',
        'api_ready': bool(os.getenv('SCAN_API_KEY')),
        'network_scope_configured': bool(os.getenv('ALLOWED_TARGETS', '').strip()),
        'authorized_target_manager': True,
        'engines': {
            'nmap': bool(shutil.which('nmap')),
            'semgrep': engine_on and bool(shutil.which('semgrep')),
            'trivy': engine_on and bool(shutil.which('trivy')),
            'checkov': engine_on and bool(shutil.which('checkov')),
            'nuclei_safe': engine_on and os.getenv('NUCLEI_ENABLED') == '1' and bool(shutil.which('nuclei')),
            'web_headers_tls': True,
            'zap': 'manual-only',
        },
        'timestamp': now(),
    }


def run_nmap_scan(target):
    """Execute only bounded Nmap TCP version detection on a pinned IP."""
    argv = ['nmap', '-sT', '-sV', '--version-light', '-Pn', '-T2',
            '--max-retries', '1', '-p', PORTS, '-oX', '-', target]
    try:
        proc = subprocess.run(argv, shell=False, capture_output=True,
                              text=True, timeout=85, check=False)
    except FileNotFoundError:
        raise RuntimeError('Nmap executable is not installed.')
    except subprocess.TimeoutExpired:
        raise RuntimeError('Nmap scan timed out.')
    if proc.returncode != 0:
        raise RuntimeError('Nmap failed; verify the scanner runtime and approved target scope.')
    if len(proc.stdout) > 2_000_000:
        raise RuntimeError('Nmap output exceeded the scan limit.')
    try:
        return parse_nmap_services(proc.stdout)
    except ET.ParseError as exc:
        raise RuntimeError('Nmap returned malformed XML.') from exc


def event(report, label, details):
    previous = report['events'][-1]['entry_sha256'] if report['events'] else '0' * 64
    record = {'timestamp': now(), 'event': label, 'details': str(details)[:180],
              'previous_sha256': previous}
    record['entry_sha256'] = digest(record)
    report['events'].append(record)


@app.post('/scans')
def scan(req: ScanRequest, authorization: str | None = Header(default=None)):
    """Unified API contract for the core modules and optional Nuclei safe check."""
    api_auth(authorization)
    if req.action == 'dns_preview':
        return dns_preview(req.target)
    if req.action == 'resolve':
        return resolve_network_target(req.target)
    if req.action is not None:
        raise HTTPException(400, 'Unsupported action.')
    if not req.consent:
        raise HTTPException(400, 'Confirm you own or are authorized to assess this target/content.')
    if req.module not in ('network', 'web', 'code', 'container', 'cloud', 'nuclei'):
        raise HTTPException(400, 'Unsupported scanner module.')
    is_image = req.module == 'container' and bool(req.image_ref.strip())
    if req.module in ('network', 'web', 'nuclei'):
        # Resolve and authorize *before* opening any external connection.
        if req.module == 'web':
            scope = resolve_network_target(req.target, require_ip_scope=True, allow_verified_web=True)
        else:
            scope = resolve_network_target(req.target, require_ip_scope=True)
    elif is_image:
        if req.content.strip():
            raise HTTPException(400, 'Choose either an image reference or Dockerfile text, not both.')
        permitted = {x.strip() for x in os.getenv('ALLOWED_IMAGE_REFERENCES', '').split(',') if x.strip()}
        if req.image_ref.strip() not in permitted:
            raise HTTPException(403, 'Image reference is not explicitly allowlisted.')
        if os.getenv('ENABLE_REAL_ENGINES', '0') != '1':
            raise HTTPException(503, 'Trivy image scanning is not enabled in this backend.')
    else:
        if not isinstance(req.content, str) or not req.content.strip() or len(req.content) > 25_000:
            raise HTTPException(400, 'Provide 1–25,000 characters of source/configuration text.')
        raw_name = os.path.basename(str(req.filename).replace('\\', '/'))[:120]
        if (not raw_name or raw_name.startswith('.') or
                not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,119}', raw_name)):
            raise HTTPException(400, 'Invalid file name.')
    # Serialize engine processes in this small demonstration service.
    # Production workloads should move to a rate-limited background job queue.
    with LOCK:
        if os.getenv("PUBLIC_SCANNER_MODE") == "1":
            moment = time.monotonic()
            SCAN_TIMES[:] = [t for t in SCAN_TIMES if moment - t < 3600]
            if len(SCAN_TIMES) >= 20:
                raise HTTPException(429, "Owner scanner limit reached (20 assessments/hour).")
            SCAN_TIMES.append(moment)
        report = {
            'id': str(uuid.uuid4()),
            'module': req.module,
            'module_label': heuristics.MODULES.get(req.module, 'Nuclei Safe Web'),
            'target': scope['hostname'] if req.module in ('network', 'web', 'nuclei') else
                      (req.image_ref.strip() if is_image else f"{heuristics.MODULES[req.module]}: {raw_name}"),
            'scope': '', 'created_at': now(), 'status': 'completed',
            'services': [], 'findings': [], 'events': [],
        }
        event(report, 'scan.started', f'Bounded {req.module} assessment authorized.')
        try:
            if req.module == 'network':
                report.update({
                    'hostname': scope['hostname'],
                    'resolved_ips': scope['resolved_ips'],
                    'scan_ip': scope['scan_ip'],
                    'engine': 'nmap-sV',
                    'scope': 'Fixed 14 TCP ports with bounded Nmap service/version detection.',
                })
                report['services'] = run_nmap_scan(scope['scan_ip'])
                report['findings'] = service_exposure_findings(report['services'])
                event(report, 'nmap.completed', f"{len(report['services'])} open services.")
            elif req.module == 'web':
                services, findings, checks = heuristics.web_headers(
                    scope['hostname'], scope['resolved_ips'])
                report.update({
                    'hostname': scope['hostname'], 'scan_ip': scope['scan_ip'],
                    'resolved_ips': scope['resolved_ips'],
                    'engine': 'pinned-http-head', 'services': services,
                    'findings': findings, 'web_checks': checks,
                    'scope': 'HEAD / on ports 80/443 with verified TLS; no redirects or crawling.',
                })
                completed = sum(c.get('status') == 'completed' for c in checks)
                report['web_coverage'] = {'completed': completed, 'attempted': len(checks)}
                if completed < len(checks):
                    report['status'] = 'partial' if completed else 'failed'
                event(report, 'web.' + report['status'], f"{completed}/{len(checks)} HTTP/TLS endpoint checks completed.")
            elif req.module == 'nuclei':
                # The existing DNS/IP scope gate applies before the subprocess.
                # The Nuclei worker also requires separate explicit host opt-in.
                outcome = nuclei_engine.run_nuclei(scope['hostname'])
                report.update({
                    'hostname': scope['hostname'], 'resolved_ips': scope['resolved_ips'],
                    'scan_ip': scope['scan_ip'], 'engine': outcome['name'],
                    'engine_details': {
                        'name': outcome['name'], 'status': outcome['status'],
                        'reason': outcome['reason'], 'heuristics': 'not applicable',
                    },
                    'findings': outcome['findings'],
                    'scope': 'Explicitly approved HTTPS hostname; two reviewed HEAD / templates, no redirects, no crawling, no exploitation.',
                })
                if outcome['status'] != 'completed':
                    report['status'] = 'failed'
                event(report, 'engine.' + outcome['status'], outcome['name'])
            elif is_image:
                outcome = engines.run_image_engine(req.image_ref.strip())
                report['engine'] = 'trivy-image'
                report['scope'] = 'Explicitly allowed container image package vulnerability scan (Trivy).'
                report['engine_details'] = {
                    'name': outcome['name'], 'status': outcome['status'],
                    'reason': outcome['reason'], 'heuristics': 'not applicable',
                }
                report['findings'] = outcome['findings']
                if outcome['status'] != 'completed':
                    report['status'] = 'failed'
                event(report, 'trivy-image.' + outcome['status'], outcome['reason'])
            else:
                module, label, services, findings, detail, events, metadata = heuristics.analyze({
                    'module': req.module, 'filename': raw_name, 'content': req.content
                })
                report.update({'target': label, 'scope': detail, 'services': services,
                               'findings': findings, 'engine': 'nexora-heuristics'})
                extra = engines.run_engine(req.module, raw_name, req.content)
                report['engine_details'] = {
                    'name': extra['name'], 'status': extra['status'],
                    'reason': extra['reason'],
                    'heuristics': 'completed',
                }
                report['findings'].extend(extra['findings'][:100])
                if extra['status'] == 'completed':
                    report['engine'] = extra['name'] + '+heuristics'
                event(report, 'engine.' + extra['status'], extra['name'])
            event(report, 'scan.' + report['status'], f"{len(report['findings'])} potential findings.")
        except Exception as exc:
            # Don't return untrusted source snippets, OSV errors or internal paths.
            report['status'] = 'failed'
            report['findings'] = []
            event(report, 'scan.failed', type(exc).__name__)
        return save_report(report)


@app.get('/scans')
def scans(authorization:str|None=Header(default=None)):
    api_auth(authorization)
    results=[]
    for p in sorted(DATA.glob('*.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:50]:
        try:
            r=read_report(p.stem)
            results.append({'id':r['id'],'target':r['target'],'created_at':r['created_at'],'status':r['status'],'findings':len(r['findings']),'integrity_verified':r['integrity_verified'],'module':r.get('module','network')})
        except Exception: pass
    return results

@app.get('/scans/{identifier}')
def one_scan(identifier:str,authorization:str|None=Header(default=None)):
    api_auth(authorization)
    return read_report(identifier)
