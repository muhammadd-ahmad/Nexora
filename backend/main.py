import os, json, hashlib, subprocess, uuid, ipaddress, datetime, pathlib, threading, socket, re
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import httpx

app = FastAPI(title='Nexora VulnScan API', version='0.1.0')
app.add_middleware(CORSMiddleware, allow_origins=[x.strip() for x in os.getenv('FRONTEND_ORIGINS','http://localhost:3000').split(',') if x.strip()], allow_methods=['GET','POST'], allow_headers=['Authorization','Content-Type'])
DATA = pathlib.Path(os.getenv('DATA_DIR', './data')); DATA.mkdir(parents=True, exist_ok=True)
LOCK = threading.Lock()
PORTS = '21,22,25,53,80,110,143,443,445,3306,5432,6379,8080,8443'

class ScanRequest(BaseModel):
    target: str
    consent: bool = False
    action: str | None = None


def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def canonical(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def digest(v): return hashlib.sha256(canonical(v)).hexdigest()
def api_auth(authorization):
    key = os.getenv('SCAN_API_KEY','')
    if not key or authorization != 'Bearer '+key:
        raise HTTPException(401,'Invalid API key')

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

def resolve_network_target(value, require_ip_scope=False):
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
    if not allow:
        raise HTTPException(503, 'Server scan scope is not configured.')
    if host not in allow:
        raise HTTPException(403, 'Hostname is not allowlisted.')
    try:
        answers = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        raise HTTPException(400, 'Approved hostname could not be resolved.') from exc
    addresses = sorted({row[4][0] for row in answers}, key=lambda ip: int(ipaddress.IPv4Address(ip)))
    if not addresses or len(addresses) > 32:
        raise HTTPException(400, 'Invalid number of DNS IPv4 answers.')
    if any(not ipaddress.ip_address(ip).is_global for ip in addresses):
        raise HTTPException(403, 'Hostname resolved to a non-public IPv4.')
    authorized = all(ip in allow for ip in addresses)
    if require_ip_scope and not authorized:
        raise HTTPException(403, 'Every resolved IPv4 must be separately authorized and allowlisted; do not scan third-party/CDN infrastructure.')
    return {'hostname': host, 'resolved_ips': addresses,
            'scan_ip': addresses[0] if authorized else None, 'authorized': authorized,
            'reason': 'Domain and all IPv4s approved.' if authorized else 'DNS resolved; scanning blocked until every IPv4 is explicitly approved.'}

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

@app.get('/health')
def health(): return {'status':'ok' if os.getenv('SCAN_API_KEY') else 'setup_required','api_ready':bool(os.getenv('SCAN_API_KEY')),'network_scope_configured':bool(os.getenv('ALLOWED_TARGETS','').strip()),'timestamp':now()}

@app.post('/scans')
async def scan(req:ScanRequest,authorization:str|None=Header(default=None)):
    api_auth(authorization)
    if req.action == 'resolve':
        return resolve_network_target(req.target)
    if req.action is not None:
        raise HTTPException(400,'Unsupported action')
    if not req.consent: raise HTTPException(400,'You must confirm authorization before scanning')
    scope=resolve_network_target(req.target, require_ip_scope=True)
    target=scope['scan_ip']
    with LOCK:
        report={'id':str(uuid.uuid4()),'module':'network','module_label':'Network Security','scope':'14 fixed TCP ports on one vetted IPv4; Nmap service detection','target':scope['hostname'],'scan_ip':target,'resolved_ips':scope['resolved_ips'],'hostname':scope['hostname'],'engine':'nmap-sV','created_at':now(),'status':'completed','services':[],'findings':[],'events':[]}
        def event(label,details=''):
            prev=report['events'][-1]['entry_sha256'] if report['events'] else '0'*64
            entry={'timestamp':now(),'event':label,'details':details,'previous_sha256':prev}
            entry['entry_sha256']=digest(entry)
            report['events'].append(entry)
        event('scan.started','Approved domain and all IPv4 addresses confirmed against server allowlist')
        try:
            # Fixed, bounded non-script TCP connect scan. No user-supplied flags.
            proc=subprocess.run(['nmap','-sT','-sV','--version-light','-Pn','-T2','--max-retries','1','-p',PORTS,'-oX','-',target],capture_output=True,text=True,timeout=100,check=False)
            if proc.returncode != 0: raise RuntimeError(proc.stderr.strip()[:300] or 'Nmap exited with an error')
            report['services'] = parse_nmap_services(proc.stdout)
            event('nmap.completed',f"{len(report['services'])} open ports discovered")
            report['findings'].extend(service_exposure_findings(report['services']))
            for svc in report['services']:
                p=svc['port']
                if p not in (80,443,8080,8443): continue
                scheme='https' if p in (443,8443) else 'http'
                try:
                    async with httpx.AsyncClient(timeout=6,follow_redirects=False,verify=True,trust_env=False) as client:
                        res=await client.get(f'{scheme}://{target}:{p}/')
                    headers={k.lower():v for k,v in res.headers.items()}
                    checks={'x-content-type-options':'Set X-Content-Type-Options: nosniff','content-security-policy':'Define a restrictive Content-Security-Policy'}
                    if scheme=='https': checks['strict-transport-security']='Enable HTTP Strict Transport Security (HSTS) if appropriate'
                    for name,fix in checks.items():
                        if name not in headers:
                            report['findings'].append({'title':f'Missing {name} header (port {p})','severity':'low','evidence':f'HTTP {res.status_code}; {name} absent','recommendation':fix,'validation':'Confirmed by inspecting the HTTP response headers; not an exploitation test'})
                    event('http.checked',f'{scheme} port {p}: HTTP {res.status_code}')
                except Exception as exc:
                    event('http.check_incomplete',f'port {p}: {type(exc).__name__}')
            event('scan.completed',f"{len(report['findings'])} potential findings")
        except (subprocess.TimeoutExpired, FileNotFoundError, RuntimeError, ET.ParseError) as exc:
            report['status']='failed'; event('scan.failed',str(exc)[:250])
        return save_report(report)

@app.get('/scans')
def scans(authorization:str|None=Header(default=None)):
    api_auth(authorization)
    results=[]
    for p in sorted(DATA.glob('*.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:50]:
        try:
            r=read_report(p.stem)
            results.append({'id':r['id'],'target':r['target'],'created_at':r['created_at'],'status':r['status'],'findings':len(r['findings']),'integrity_verified':r['integrity_verified']})
        except Exception: pass
    return results

@app.get('/scans/{identifier}')
def one_scan(identifier:str,authorization:str|None=Header(default=None)):
    api_auth(authorization)
    return read_report(identifier)
