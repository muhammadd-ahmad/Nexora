'use strict';
const MODULES={
 network:{name:'Network Security',icon:'⌘',desc:'Resolve an approved URL or domain and check 14 fixed TCP ports on an authorized IPv4.',engine:'DNS preview · Fixed-list TCP connect',state:'Available',detail:'Resolve a domain/URL, verify the hostname and every resulting IPv4 is allowlisted, then scan one pinned IP. No exploitation.'},
 web:{name:'Web Application',icon:'◎',desc:'Inspect HTTPS TLS, security headers and observed cookie attributes on an approved domain.',engine:'TLS + pinned HTTP HEAD',state:'Available',detail:'Inspect verified TLS, basic browser security headers and only cookies observed on HEAD / on ports 80 and 443. No redirects, crawling or exploitation.'},
 nuclei:{name:'Nuclei Safe Web',icon:'◈',desc:'Run two reviewed HEAD-only Nuclei templates on explicitly approved HTTPS hosts.',engine:'Nuclei · reviewed HEAD templates',state:'Opt-in',detail:'Opt-in, rate-limited Nuclei checks for missing HSTS and nosniff headers. No crawling, redirects, exploitation or user-supplied templates.'},
 code:{name:'Code & Dependencies',icon:'⌘',desc:'Analyze uploaded or pasted source and pinned dependencies with line-numbered findings.',engine:'Semgrep (optional) · Rules · OSV',state:'Available',detail:'Review uploaded source or manifests with line numbers and bounded OSV advisory detail lookups. No user source is sent to OSV.'},
 container:{name:'Container Security',icon:'▣',desc:'Review Dockerfile stages, runtime user, pinned images, risky commands and secrets.',engine:'Trivy config (optional) · Dockerfile rules',state:'Available',detail:'Static checks for final-stage USER, base image tags, remote shell scripts, secret-like variables, ADD and permissive file modes. Trivy configuration checks and an optional, explicitly approved image-CVE scan are available when the full engine is enabled.'},
 cloud:{name:'Cloud & IaC',icon:'☁',desc:'Check Terraform, JSON and YAML configuration with contextual policy rules.',engine:'Checkov (optional) · IaC rules',state:'Available',detail:'Review ingress, IAM actions, storage exposure, encryption and Kubernetes privileges with file/line evidence. No cloud API or credentials accessed.'}
};const LOCAL_DEMO=location.protocol==='http:'&&['localhost','127.0.0.1'].includes(location.hostname);
// When served from the private gateway, keys stay in .env on the server.
const LOCAL_PROXY=LOCAL_DEMO&&location.port==='5500';
if(LOCAL_PROXY)localStorage.removeItem('nexora_local_api_key');
const savedLocalKey=LOCAL_DEMO&&!LOCAL_PROXY?(localStorage.getItem('nexora_local_api_key')||''):'';
// Public Vercel serves the visual dashboard and public DNS only; CLI engines run privately.
let HOSTED_PUBLIC=!LOCAL_DEMO;
if(HOSTED_PUBLIC){for(const module of Object.values(MODULES))module.state='Local backend';}

const state={view:'overview',module:'network',apiUrl:LOCAL_PROXY?(location.origin+'/api'):(sessionStorage.getItem('nexora_api_url')||(LOCAL_DEMO?(localStorage.getItem('nexora_local_api_url')||'http://127.0.0.1:8000'):(window.NEXORA_API_URL||''))),apiKey:savedLocalKey,reports:(()=>{try{const r=JSON.parse(sessionStorage.getItem('nexora_last_report')||'null');return r?[{...r,findings:(r.findings||[]).length}]:[]}catch{return[]}})(),current:null,busy:false,health:false};

/* PUBLIC DEMONSTRATION ONLY: fabricated illustrative examples, never actual security results.
   Reserved .example hostnames and training filenames are used to prevent accusations
   against real websites. These rows are never submitted to the private API. */
const DEMO_ACTIVITY=[3,4,2,5,6,4,7];
const DEMO_SAMPLE_ITEMS=[
 {id:'demo-web-001',module:'web',target:'demo-web.example',when:'2026-12-19T13:10:00Z',severity:'low',findings:[
  ['Missing HTTP Strict Transport Security (HSTS)','low','Simulated HTTPS response without Strict-Transport-Security.','Serve HSTS only after HTTPS is correctly configured across the intended hostnames.'],
  ['Missing X-Content-Type-Options','low','Simulated HEAD response lacks X-Content-Type-Options.','Send X-Content-Type-Options: nosniff with appropriate Content-Type values.']]},
 {id:'demo-code-002',module:'code',target:'training-app/source.py',when:'2026-12-19T11:40:00Z',severity:'high',findings:[
  ['Unsafe eval() usage','high','Simulated source contains eval(user_input) in training-app/source.py:18.','Avoid evaluating untrusted input; use an explicit parser or allowlisted operations.'],
  ['Potential hardcoded credential','medium','Simulated source contains an API_KEY assignment in training-app/config.py:9.','Use secret storage and rotate exposed credentials in a real remediation.']]},
 {id:'demo-cloud-003',module:'cloud',target:'training-infra/main.tf',when:'2026-12-18T16:25:00Z',severity:'high',findings:[
  ['SSH rule exposed to the internet','high','Simulated Terraform ingress allows 0.0.0.0/0 on port 22.','Restrict ingress to trusted administrator IP addresses and use a bastion or VPN.'],
  ['Storage encryption not declared','medium','Simulated example storage configuration lacks an encryption setting.','Use provider-managed or customer-managed encryption according to policy.']]},
 {id:'demo-network-004',module:'network',target:'lab-node.example',when:'2026-12-18T09:15:00Z',severity:'medium',findings:[
  ['Review exposed SSH service','medium','Simulated TCP port 22 reported open in a lab snapshot.','Restrict management ports using firewall rules and strong authentication.']]},
 {id:'demo-container-005',module:'container',target:'training-image:1.0',when:'2026-12-17T15:40:00Z',severity:'medium',findings:[
  ['Container defaults to privileged user','medium','Simulated Dockerfile ends without a USER instruction.','Create and use an unprivileged runtime user.'],
  ['Base image version not pinned','low','Simulated FROM node:latest in the training Dockerfile.','Pin a maintained image by immutable digest when practicable.']]},
 {id:'demo-nuclei-006',module:'nuclei',target:'demo-security.example',when:'2026-12-16T12:30:00Z',severity:'low',findings:[
  ['HTTPS response lacks HSTS','low','Illustrative Nuclei rule match on a fictional example hostname.','Set Strict-Transport-Security only when the HTTPS deployment is ready.'],
  ['Response lacks nosniff','low','Illustrative Nuclei header match; no request was made.','Configure X-Content-Type-Options: nosniff.']]},
 {id:'demo-web-007',module:'web',target:'sample-portal.example',when:'2026-12-15T10:25:00Z',severity:'medium',findings:[
  ['Cookie missing Secure attribute','medium','A fictional Set-Cookie response omits the Secure attribute.','Set Secure, HttpOnly and appropriate SameSite attributes on session cookies.']]},
 {id:'demo-code-008',module:'code',target:'lab-package/package.json',when:'2026-12-14T08:10:00Z',severity:'low',findings:[
  ['Review outdated dependency','low','A fictional dependency is marked as outdated for illustration only.','Review vendor advisories and update tested dependencies.']]}
];
const DEMO_REPORTS=DEMO_SAMPLE_ITEMS.map(item=>({
 id:item.id,target:item.target,module:item.module,module_label:MODULES[item.module].name,
 created_at:item.when,status:'Illustrative',demo:true,integrity_verified:false,sha256:null,
 engine:'illustration-only',scope:'Fictional training example; no requests, scans or verification occurred.',
 services:item.module==='network'?[{port:22,protocol:'tcp',service:'ssh',product:'Fictional service',version:'—',detection_method:'demo',confidence:null}]:[],
 findings:item.findings.map(([title,severity,evidence,recommendation])=>({
  title,severity,evidence,recommendation,validation:'Illustrative only — not tested or validated.'
 })),
 engine_details:{name:'Illustration only',status:'not run',reason:'Static demonstration record, not a scan result.',heuristics:'Not applicable'},
 events:[]
}));
if(HOSTED_PUBLIC){
 state.reports=DEMO_REPORTS.map(r=>({...r,findings:r.findings.length}));
 state.current=DEMO_REPORTS[0];
}
const demoBanner=()=>'<div class="demo-banner" role="note"><span class="demo-dot"></span><div><strong>ILLUSTRATIVE ANALYTICS</strong><span>History and findings are illustrative, not actual scans. Public DNS lookups are live.</span></div></div>';
function demoChart(){
 const data=DEMO_ACTIVITY, labels=['Mon','Tue','Wed','Thu','Fri','Sat','Sun'], max=8;
 const coords=data.map((n,i)=>({x:42+i*94,y:165-(n/max)*134}));
 const path=coords.map((p,i)=>(i?'L':'M')+p.x+' '+p.y).join(' ');
 const area=path+' L '+coords[coords.length-1].x+' 174 L '+coords[0].x+' 174 Z';
 return '<div class="chart demo-chart"><svg viewBox="0 0 650 195" role="img" aria-label="Simulated assessments per day from Monday to Sunday, values 3, 4, 2, 5, 6, 4, 7"><defs><linearGradient id="demoChartFill" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#7c3aed" stop-opacity=".25"/><stop offset="1" stop-color="#7c3aed" stop-opacity=".01"/></linearGradient></defs>'+
 [0,2,4,6,8].map(n=>'<line x1="35" x2="625" y1="'+(165-n/max*134)+'" y2="'+(165-n/max*134)+'" stroke="#eae8f2" stroke-width="1"/><text x="15" y="'+(169-n/max*134)+'" font-size="10" fill="#778094">'+n+'</text>').join('')+
 '<path d="'+area+'" fill="url(#demoChartFill)"/><path d="'+path+'" stroke="#7c3aed" stroke-width="3.5" stroke-linejoin="round" fill="none"/>'+
 coords.map((p,i)=>'<circle cx="'+p.x+'" cy="'+p.y+'" r="5" stroke="#fff" stroke-width="2" fill="#7c3aed"><title>'+labels[i]+': '+data[i]+' simulated assessments</title></circle>').join('')+
 '</svg></div><div class="axis">'+labels.map(x=>'<span>'+x+'</span>').join('')+'</div>';
}
function demoFindingCards(){
 const all=DEMO_REPORTS.flatMap(r=>r.findings.map(f=>({...f,report:r})));
 const scores={high:0,medium:0,low:0};
 for(const f of all){if(f.severity in scores)scores[f.severity]++;}
 return demoBanner()+
 '<div class="demo-kpis">'+Object.entries(scores).map(([severity,count])=>'<div class="demo-kpi"><span>'+severity.toUpperCase()+' SEVERITY</span><strong>'+count+'</strong><small>Illustrative findings</small></div>').join('')+'</div>'+
 '<div class="section-head"><div><h2>Findings & remediation</h2><p>Training records based on common security scenarios, not real tested websites.</p></div></div>'+
 '<div class="demo-finding-list">'+all.map((f,i)=>'<article class="demo-finding"><div class="demo-finding-top">'+statusPill(f.severity)+'<span>ITEM '+String(i+1).padStart(2,'0')+'</span></div><h3>'+esc(f.title)+'</h3><p><strong>Example evidence:</strong> '+esc(f.evidence)+'</p><p><strong>Recommended fix:</strong> '+esc(f.recommendation)+'</p><div class="demo-finding-bottom"><code>'+esc(f.report.target)+'</code><button class="btn tiny ghost" data-report="'+esc(f.report.id)+'">View report →</button></div></article>').join('')+'</div>';
}
function demoReportDetails(r){
 const items=r.findings||[];
 return demoBanner()+
 '<div class="section-head"><h2>Assessment report</h2><button class="btn tiny ghost" data-download>↓ Export JSON</button></div>'+
 '<div class="demo-report-head"><span class="pill purple">ILLUSTRATIVE RECORD</span><h2>'+esc(r.module_label)+'</h2><p>'+esc(r.target)+' · '+esc(dateFmt(r.created_at))+'</p>'+
 '<p>Illustrative findings and remediation; no live security assessment was conducted.</p></div>'+
 '<div class="demo-kpis"><div class="demo-kpi"><span>STATUS</span><strong style="font-size:21px">Illustrative</strong><small>Not executed</small></div><div class="demo-kpi"><span>FINDINGS</span><strong>'+items.length+'</strong><small>Illustrative issues</small></div><div class="demo-kpi"><span>EVIDENCE</span><strong style="font-size:21px">N/A</strong><small>No SHA-256 verification</small></div></div>'+
 '<div class="section-head"><h2>Findings & remediation</h2></div>'+
 items.map(f=>'<article class="finding"><div class="finding-header">'+statusPill(f.severity)+'<h4>'+esc(f.title)+'</h4></div><p><b>Example evidence:</b> '+esc(f.evidence)+'</p><p><b>Recommendation:</b> '+esc(f.recommendation)+'</p><p><b>Validation:</b> Illustration only; not tested.</p></article>').join('')+
 '<p class="demo-footnote">No SHA-256 verification or audit events exist for illustrative records. Genuine results are available through your authorized local installation.</p>';
}


/* Authenticated Authorized Target Manager. Ownership is proven via DNS TXT;
   the browser never adds IPs directly or grants network scanning permissions. */
const managedTargets={items:[],busy:false,error:'',notice:''};
const managerIsPublic=()=>HOSTED_PUBLIC;
function targetManagerView(){
 const locked=managerIsPublic();
 let html=renderHeader('Authorized Target Manager',
  'Register a domain, prove DNS control once, and automatically resolve its public IPs for limited HTTPS checks.');
 html+='<div class="panel form-panel"><div class="panel-header"><div><h2 class="panel-title">Verified domain ownership</h2><span class="panel-sub">Authenticated server-side DNS TXT challenge · 7-day verification</span></div></div>'+
 '<div class="notice">DNS TXT proof authorizes only bounded Web Application HTTPS/TLS HEAD checks for that exact hostname. Network Nmap and Nuclei remain separately restricted to approved infrastructure. DNS proof is not permission to scan shared hosting IPs.</div>';
 if(locked){
  html+='<div class="form-message">The public Vercel website does not run a private scanning backend. Target registration is available in your localhost Nexora Docker dashboard. A protected live backend must be connected before online registration is enabled.</div></div>';
 }else{
  html+='<form id="target-form"><div class="field"><label for="managed-host">Your website hostname</label><input id="managed-host" name="hostname" required placeholder="sixermediaclub.com" maxlength="253" autocomplete="off"/><div class="hint">Exact hostname only; enter www separately if required. Don’t paste a URL or IP address.</div></div><button class="btn primary" type="submit"'+(managedTargets.busy?' disabled':'')+'>+ Register domain</button> <button class="btn ghost" type="button" data-target-refresh>Refresh</button></form><div class="form-message '+(managedTargets.error?'error':'success')+'">'+esc(managedTargets.error||managedTargets.notice)+'</div></div>';
 }
 if(!locked){
  html+='<div class="section-head"><h2>Registered domains</h2><p>Publish the TXT record at your DNS provider, then verify.</p></div>';
  if(!managedTargets.items.length)html+='<div class="panel"><p class="page-sub">No managed domains yet. Register your website above to generate its TXT verification record.</p></div>';
  for(const row of managedTargets.items){
   html+='<div class="panel target-record"><div class="panel-header"><div><h2 class="panel-title">'+esc(row.hostname)+'</h2><span class="panel-sub">'+(row.status==='verified'?'Ownership verified until '+esc(row.verified_until||'expiry'):'Awaiting DNS ownership verification')+'</span></div>'+statusPill(row.status)+'</div>';
   if(row.status!=='verified')html+='<div class="field"><label>DNS TXT record name</label><code class="target-txt">'+esc(row.verification_name)+'</code><label>TXT record value</label><code class="target-txt">'+esc(row.txt_value||'')+'</code><p class="hint">DNS records may take time to propagate. Keep the TXT record published to renew ownership proof later.</p></div>';
   else html+='<p class="page-sub">Automatic DNS-to-public-IP resolution is enabled for bounded Web/TLS checks. Nmap/Nuclei still require separate infrastructure approvals.</p>';
   html+='<div class="target-buttons">'+(row.status==='verified'?'':'<button class="btn primary tiny" type="button" data-target-verify="'+esc(row.hostname)+'">Verify DNS</button>')+'<button class="btn ghost tiny" type="button" data-target-remove="'+esc(row.hostname)+'">Remove</button></div></div>';
  }
 }
 return html+footer();
}
async function refreshManagedTargets(){
 if(managerIsPublic)return;
 if(!state.apiKey&&!LOCAL_PROXY){managedTargets.error='Connect to your private scanner backend first.';render();return}
 try{const data=await api('/targets');managedTargets.items=Array.isArray(data.targets)?data.targets:[];managedTargets.error=''}
 catch(err){managedTargets.error='Could not load targets: '+err.message}
 if(state.view==='target-manager')render();
}
async function registerManagedTarget(){
 const value=document.getElementById('managed-host')?.value.trim();
 if(!value)return;
 managedTargets.busy=true;managedTargets.error='';managedTargets.notice='';render();
 try{
  const result=await api('/targets',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({hostname:value})});
  managedTargets.notice='Registered '+result.hostname+'. Add the TXT record and press Verify DNS.';
  await refreshManagedTargets();
 }catch(err){managedTargets.error=err.message}
 finally{managedTargets.busy=false;if(state.view==='target-manager')render()}
}
async function verifyManagedTarget(host){
 managedTargets.notice='Checking public DNS TXT record…';managedTargets.error='';render();
 try{
  const result=await api('/targets/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({hostname:host})});
  managedTargets.notice='Verified '+result.hostname+'. Web HTTPS checks can now resolve the public IP automatically.';
  await refreshManagedTargets();
 }catch(err){managedTargets.error=err.message}
 if(state.view==='target-manager')render();
}
async function removeManagedTarget(host){
 if(!window.confirm('Remove '+host+' from verified targets?'))return;
 try{
  await api('/targets/'+encodeURIComponent(host),{method:'DELETE'});
  managedTargets.notice='Target removed.';managedTargets.error='';
  await refreshManagedTargets();
 }catch(err){managedTargets.error=err.message}
 if(state.view==='target-manager')render();
}

const page=document.getElementById('page'); const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const dateFmt=v=>{try{return new Date(v).toLocaleString()}catch{return v}};
const serviceDetection=v=>v==='probed'?'Nmap probed':v==='table'?'Nmap port lookup':v==='port_heuristic'?'Port-based guess':'Not identified';
const button=(text,attrs='')=>`<button class="btn primary" ${attrs}>${text}</button>`;
function renderHeader(title,subtitle,cta=''){return `<div class="page-intro"><div><div class="eyebrow">NEXORA SECURITY PLATFORM</div><h1 class="page-title">${title}</h1><p class="page-sub">${subtitle}</p></div>${cta}</div>`}
function statusPill(s){return `<span class="pill ${s==='Available'||s==='completed'?'green':s==='failed'?'red':'purple'}">${esc(s)}</span>`}
function getCounts(){let reports=state.reports;return {total:reports.length,findings:reports.reduce((a,b)=>a+(b.findings||0),0),verified:reports.filter(r=>r.integrity_verified).length}}
function chart(){if(HOSTED_PUBLIC)return demoChart();return `<div class="chart"><svg viewBox="0 0 650 190" preserveAspectRatio="none" aria-label="Illustrative activity chart"><defs><linearGradient id="gr" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#7c3aed" stop-opacity=".15"/><stop offset="100%" stop-color="#7c3aed" stop-opacity="0"/></linearGradient></defs><g stroke="#eff0f7"><path d="M0 35H650 M0 80H650 M0 125H650 M0 170H650"/></g><path d="M0 152 C50 135 75 150 110 105 S180 125 215 95 S280 100 316 70 S370 91 420 55 S490 100 532 65 S590 48 650 24 L650 190H0Z" fill="url(#gr)"/><path d="M0 152 C50 135 75 150 110 105 S180 125 215 95 S280 100 316 70 S370 91 420 55 S490 100 532 65 S590 48 650 24" stroke="#7c3aed" fill="none" stroke-width="3" stroke-linecap="round"/></svg></div><div class="axis"><span>Mon</span><span>Tue</span><span>Wed</span><span>Thu</span><span>Fri</span><span>Sat</span><span>Sun</span></div>`}
function moduleCards(){return `<div class="module-grid">${Object.entries(MODULES).map(([id,m])=>`<div class="module-card"><div class="glyph">${m.icon}</div><h3>${m.name}</h3><p>${m.desc}</p><div class="card-foot"><span>${m.state==='Available'?'● Ready':m.state==='Opt-in'?'◌ Opt-in':m.state==='Local backend'?'◌ Local only':'◌ Planned'}</span><button data-open-module="${id}" class="btn tiny ghost">Open →</button></div></div>`).join('')}</div>`}
function reportTable(){return `<div class="table-wrap"><table><thead><tr><th>Target</th><th>Date</th><th>Result</th><th>Findings</th><th>Integrity</th><th></th></tr></thead><tbody>${state.reports.length?state.reports.map(r=>`<tr><td><code>${esc(r.target)}</code></td><td>${esc(dateFmt(r.created_at))}</td><td>${statusPill(r.demo?'Illustrative':r.status)}</td><td><strong>${r.findings}</strong></td><td>${r.demo?'<span class="pill purple">N/A · Illustrative</span>':r.integrity_verified?'<span class="pill green">Verified</span>':'<span class="pill orange">Review</span>'}</td><td><button class="btn tiny ghost" data-report="${esc(r.id)}">View</button></td></tr>`).join(''):`<tr><td colspan="6"><div class="empty"><div class="big">◇</div>No scans yet. Run an authorized assessment to populate this browser session.</div></td></tr>`}</tbody></table></div>`}
function securityBanner(){return `<section class="nexora-intro" aria-label="Security scanning illustration"><div class="nexora-intro-copy"><span class="nexora-intro-eyebrow">NEXORA SECURITY ENGINE</span><h2>From signal to security insight.</h2><p>Six focused assessment modules, verifiable reports, and transparent scan scope.</p><span class="nexora-intro-status"><span class="nexora-intro-dot"></span> Local engine workspace</span></div><div class="nexora-intro-art"><img src="assets/nexora-scan.svg" alt="Illustration of a protected browser being scanned" width="720" height="440" loading="lazy" /></div></section>`}

/* Public Recon: DNS-only OSINT. No requests to the target website or scanning engine.
   Records come from Google's documented public DNS-over-HTTPS JSON resolver. */
const RECON_TYPES=[
 {id:'A',type:1,target:'host',title:'IPv4 (A)'},
 {id:'AAAA',type:28,target:'host',title:'IPv6 (AAAA)'},
 {id:'CNAME',type:5,target:'host',title:'Alias (CNAME)'},
 {id:'NS',type:2,target:'domain',title:'Nameservers (NS)'},
 {id:'MX',type:15,target:'domain',title:'Mail servers (MX)'},
 {id:'TXT',type:16,target:'domain',title:'Domain TXT / SPF'},
 {id:'CAA',type:257,target:'domain',title:'Certificate authority (CAA)'},
 {id:'DMARC',type:16,target:'dmarc',title:'DMARC email policy'}
];
const recon={busy:false,result:null,error:''};
function publicReconHost(raw){
 const value=String(raw||'').trim();
 if(!value||value.length>2048)throw Error('Enter a public domain or HTTPS URL.');
 let url;
 try{url=new URL(value.includes('://')?value:'https://'+value)}
 catch{throw Error('Enter a valid public hostname or HTTPS URL.')}
 if(!['http:','https:'].includes(url.protocol)||url.username||url.password)throw Error('Only HTTP(S) website addresses without credentials are supported.');
 const host=url.hostname.toLowerCase().replace(/\.$/,'');
 const label=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
 const labels=host.split('.');
 if(host.length>253||labels.length<2||labels.some(l=>!label.test(l))||/^[0-9.]+$/.test(host))throw Error('Enter a valid public DNS hostname (not an IP address).');
 if(['local','localhost','internal','test','invalid','example','onion','lan'].includes(labels[labels.length-1]))throw Error('Private or example domains are not supported in public reconnaissance.');
 return host;
}
function reconRecords(id){
 const r=recon.result;
 return r&&Array.isArray(r.records[id])?r.records[id]:[];
}
function renderPublicRecon(){
 const r=recon.result;
 let html='<div class="hero"><div class="hero-icon">◎</div><div><h2>Public Recon — DNS Intelligence</h2><p>Explore public domain records without sending HTTP requests, running port scans, or attempting exploitation against the target.</p></div><span class="hero-action"><span class="pill green">Public DNS</span></span></div>';
 html+='<div class="panel form-panel"><div class="panel-header"><div><h2 class="panel-title">Inspect a public domain</h2><span class="panel-sub">Read-only DNS-over-HTTPS · no scan permission checkbox needed</span></div></div>';
 html+='<form id="recon-form"><div class="fields"><div class="field full"><label for="recon-domain">Website URL or domain</label><input id="recon-domain" type="text" value="'+esc(r?.input||'https://www.ilovepdf.com/')+'" placeholder="https://www.ilovepdf.com/" maxlength="2048" required/><div class="hint">Public DNS records only: A, AAAA, CNAME, NS, MX, TXT, CAA and DMARC.</div></div></div><div class="notice">This sends the hostname to Google Public DNS (dns.google) for DNS lookups. It does NOT contact or scan the target website. DNS records and missing email-policy signals alone are not proof of a vulnerability. Authorized active scans remain separate.</div><button class="btn primary" id="recon-run-btn" type="submit"'+(recon.busy?' disabled':'')+'>'+(recon.busy?'Looking up public records…':'▶ Run Public Recon')+'</button><div id="recon-message" class="form-message '+(recon.error?'error':'')+'">'+esc(recon.error||'')+'</div></form></div>';
 if(!r)return html+footer();
 const count=Object.values(r.records).reduce((sum,items)=>sum+items.length,0);
 const spf=reconRecords('TXT').some(x=>/^"?v=spf1\b/i.test(x.data||''));
 const dmarc=reconRecords('DMARC').some(x=>/^"?v=dmarc1\b/i.test(x.data||''));
 html+='<div class="section-head"><h2>DNS reconnaissance results</h2><button type="button" id="export-recon" class="btn tiny ghost">↓ Export DNS JSON</button></div>';
 html+='<div class="stats"><div class="stat"><div class="stat-top">Domain</div><div class="stat-num" style="font-size:17px;overflow-wrap:anywhere">'+esc(r.host)+'</div></div><div class="stat"><div class="stat-top">Records observed</div><div class="stat-num">'+count+'</div></div><div class="stat"><div class="stat-top">SPF TXT observed</div><div style="margin-top:15px">'+statusPill(spf?'Observed':'Not observed')+'</div></div><div class="stat"><div class="stat-top">DMARC observed</div><div style="margin-top:15px">'+statusPill(dmarc?'Observed':'Not observed')+'</div></div></div>';
 html+='<div class="panel"><div class="panel-header"><div><h2 class="panel-title">Public DNS records</h2><span class="panel-sub">Queried '+esc(r.queried_at)+' · DNS answers may differ by resolver or location</span></div></div>';
 for(const item of RECON_TYPES){
  const rows=reconRecords(item.id);
  html+='<div class="section-head"><h3>'+esc(item.title)+'</h3><span class="pill purple">'+rows.length+' records</span></div>';
  if(rows.length){html+='<div class="table-wrap"><table><thead><tr><th>DNS name</th><th>Value</th><th>TTL (seconds)</th></tr></thead><tbody>'+rows.map(record=>'<tr><td>'+esc(record.name)+'</td><td><code style="overflow-wrap:anywhere;white-space:normal">'+esc(record.data)+'</code></td><td>'+esc(record.ttl)+'</td></tr>').join('')+'</tbody></table></div>';}
  else html+='<p class="page-sub">'+esc(r.errors[item.id]?'DNS lookup unavailable: '+r.errors[item.id]:'No DNS answers returned for this record type.')+'</p>';
 }
 html+='<div class="notice">Observations only: no port scanning, Nuclei templates, HTTP requests to this domain or vulnerability claims. Missing SPF/DMARC/CAA records are not automatically vulnerabilities. To assess a website actively, use the separately approved Network or Nuclei modules after permission and infrastructure scope are confirmed.</div></div>';
 return html+footer();
}
async function runPublicRecon(){
 const input=document.getElementById('recon-domain')?.value||'';
 let host;
 try{host=publicReconHost(input)}catch(error){recon.error=error.message;render();return}
 const domain=host.startsWith('www.')?host.slice(4):host;
 recon.busy=true;recon.error='';recon.result=null;render();
 const lookups=RECON_TYPES.map(async item=>{
  const name=item.target==='host'?host:item.target==='dmarc'?'_dmarc.'+domain:domain;
  const endpoint='https://dns.google/resolve?name='+encodeURIComponent(name)+'&type='+item.type;
  const ctrl=new AbortController();
  const timeout=setTimeout(()=>ctrl.abort(),9000);
  try{
   const response=await fetch(endpoint,{method:'GET',cache:'no-store',signal:ctrl.signal,referrerPolicy:'no-referrer'});
   if(!response.ok)throw Error('resolver HTTP '+response.status);
   const payload=await response.json();
   if(!payload||!Number.isInteger(payload.Status)||!Array.isArray(payload.Answer||[]))throw Error('Invalid resolver response');
   const answers=(payload.Answer||[]).filter(x=>x&&x.type===item.type&&typeof x.data==='string').slice(0,40).map(x=>({name:String(x.name||name).slice(0,253),data:x.data.slice(0,1500),ttl:Number.isInteger(x.TTL)?x.TTL:null}));
   return {id:item.id,answers,error:payload.Status===0?'':payload.Status===3?'NXDOMAIN':'DNS status '+payload.Status};
  }catch(error){return {id:item.id,answers:[],error:error.name==='AbortError'?'Resolver timed out':error.message}}
  finally{clearTimeout(timeout)}
 });
 const rows=await Promise.all(lookups);
 const records={},errors={};
 for(const x of rows){records[x.id]=x.answers;if(x.error)errors[x.id]=x.error}
 recon.busy=false;
 recon.result={kind:'public_dns_recon',host,input,queried_at:new Date().toISOString(),source:'Google Public DNS JSON DoH',records,errors,scope:'Public DNS lookups only; no target HTTP requests and no active vulnerability checks.'};
 if(rows.every(x=>!!x.error))recon.error='DNS resolver is unavailable; check internet access and try again.';
 render();
}
function exportPublicRecon(){
 if(!recon.result)return;
 const report=JSON.stringify(recon.result,null,2);
 const blob=new Blob([report],{type:'application/json'});
 const url=URL.createObjectURL(blob),a=document.createElement('a');
 a.href=url;a.download='nexora-public-dns-'+recon.result.host+'.json';a.click();
 setTimeout(()=>URL.revokeObjectURL(url),1000);
}


/* Nexora Command Center V1: all charts/signals are derived from real reports.
   Hosted-only mock values remain clearly labeled as illustrative.
   Radar animation during the synchronous scan request is visual progress,
   not a claim of streaming vulnerability discovery. */
let ccPreviewStep=0, ccPreviewRun=0;
const ccIsIllustrative=()=>typeof HOSTED_PUBLIC!=='undefined'&&HOSTED_PUBLIC;
function ccDetailedReports(){
 return ccIsIllustrative()&&typeof DEMO_REPORTS!=='undefined'?DEMO_REPORTS:[...(state.current&&!state.current.demo?[state.current]:[])];
}
function ccAllFindings(){
 return ccDetailedReports().flatMap(report=>(report.findings||[]).map(item=>({...item,report})));
}
function ccPad(v){return String(v).padStart(2,'0')}
function ccShortDate(value){const d=new Date(value);return Number.isNaN(d.getTime())?'—':d.toLocaleDateString(undefined,{month:'short',day:'numeric',year:'numeric'})}
function ccTrendData(){
 if(ccIsIllustrative()&&typeof DEMO_ACTIVITY!=='undefined')
  return {values:DEMO_ACTIVITY.slice(),labels:['Mon','Tue','Wed','Thu','Fri','Sat','Sun']};
 const today=new Date(),vals=[],labels=[];
 for(let d=6;d>=0;d--){
  const when=new Date(today.getFullYear(),today.getMonth(),today.getDate()-d);
  const key=[when.getFullYear(),ccPad(when.getMonth()+1),ccPad(when.getDate())].join('-');
  labels.push(when.toLocaleDateString(undefined,{weekday:'short'}));
  vals.push(state.reports.filter(r=>{const x=new Date(r.created_at);return !Number.isNaN(x.getTime())&&[x.getFullYear(),ccPad(x.getMonth()+1),ccPad(x.getDate())].join('-')===key}).length);
 }
 return {values:vals,labels};
}
function ccTrendMarkup(){
 const {values,labels}=ccTrendData(),max=Math.max(3,...values)+1;
 const coords=values.map((n,i)=>({x:41+i*89,y:168-(n/max)*138}));
 const line=coords.map((p,i)=>(i?'L':'M')+p.x.toFixed(1)+' '+p.y.toFixed(1)).join(' ');
 const area=line+' L '+coords[6].x+' 168 L '+coords[0].x+' 168 Z';
 return '<svg class="cc-trend-svg" viewBox="0 0 620 206" role="img" aria-label="Assessments per day: '+values.join(', ')+'"><defs><linearGradient id="ccAreaFill" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#b6ee07" stop-opacity=".32"/><stop offset="1" stop-color="#b6ee07" stop-opacity="0"/></linearGradient></defs>'+
 [0,.25,.5,.75,1].map(t=>'<line x1="34" x2="586" y1="'+(168-138*t)+'" y2="'+(168-138*t)+'" stroke="#e4e5e6" stroke-dasharray="3 6"/><text x="10" y="'+(172-138*t)+'" font-size="10" fill="#8a8e96">'+Math.round(t*max)+'</text>').join('')+
 '<path d="'+area+'" fill="url(#ccAreaFill)"/><path d="'+line+'" stroke="#91c000" stroke-width="3.5" stroke-linejoin="round" stroke-linecap="round" fill="none"/>'+
 coords.map((p,i)=>'<circle cx="'+p.x+'" cy="'+p.y+'" r="4" fill="#a5d606" stroke="#f9f9f7" stroke-width="2"><title>'+labels[i]+': '+values[i]+'</title></circle>').join('')+
 labels.map((label,i)=>'<text x="'+coords[i].x+'" y="195" text-anchor="middle" font-size="11" font-weight="600" fill="#888e97">'+label+'</text>').join('')+'</svg>';
}
function ccSeverityMarkup(){
 const fs=ccAllFindings(),groups=['critical','high','medium','low','info'];
 const data=groups.map(severity=>({severity,count:fs.filter(f=>String(f.severity||'').toLowerCase()===severity).length}));
 const max=Math.max(1,...data.map(r=>r.count));
 return data.map(({severity,count})=>'<div class="cc-severity-row"><span class="cc-sev-name">'+severity+'</span><div class="cc-sev-track"><div class="cc-sev-fill cc-'+severity+'" style="width:'+(count/max*100)+'%"></div></div><b>'+count+'</b></div>').join('');
}
function ccModuleMarkup(){
 const entries=Object.entries(MODULES);
 const counts=entries.map(([id,m])=>({id,label:m.name,n:state.reports.filter(x=>x.module===id).length}));
 const total=Math.max(1,counts.reduce((sum,x)=>sum+x.n,0));
 const colors=['#b6ed0a','#20252f','#a2a9b8','#758092','#e19b9b','#bca8df'];
 let cursor=0;
 const stops=counts.map((item,i)=>{const start=cursor;cursor+=item.n/total*100;return colors[i]+' '+start+'% '+cursor+'%' }).filter((_,i)=>counts[i].n>0);
 const gradient=stops.length?'conic-gradient('+stops.join(',')+')':'conic-gradient(#e5e8e8 0% 100%)';
 return '<div class="cc-module-body"><div class="cc-donut" style="background:'+gradient+'"><div class="cc-donut-center"><strong>'+state.reports.length+'</strong><span>assessments</span></div></div><div class="cc-module-legend">'+counts.map((x,i)=>'<div><i style="background:'+colors[i]+'"></i><span>'+esc(x.label)+'</span><b>'+x.n+'</b></div>').join('')+'</div></div>';
}
function ccRadarMarkup(opts={}){
 const {running=false,report=null,illustrative=false,compact=false}=opts;
 const findings=running?[]:report&&Array.isArray(report.findings)?report.findings:[];
 const placements=[[32,29],[66,28],[74,55],[29,69],[57,76],[42,45],[83,33],[20,46],[51,22],[77,76]];
 const dots=findings.slice(0,10).map((f,i)=>'<span class="cc-radar-blip '+(String(f.severity||'').toLowerCase()==='high'||String(f.severity||'').toLowerCase()==='critical'?'cc-alert-high':'')+'" style="left:'+placements[i][0]+'%;top:'+placements[i][1]+'%;animation-delay:'+(i*.11)+'s" title="'+esc((illustrative?'Illustrative: ':'')+(f.title||'Finding'))+'"></span>').join('');
 const current=running?'ANALYZING':findings.length?'SIGNALS MAPPED':'STANDBY';
 const count=running?'··':ccPad(findings.length);
 return '<div class="cc-radar-stage '+(compact?'cc-radar-compact ':'')+(running?'cc-radar-running':'')+'">'+
 '<div class="cc-radar-header"><span><i class="cc-radar-led"></i> NEXORA RADAR SYSTEM</span><span>'+current+'</span></div>'+
 '<div class="cc-radar-circle" role="img" aria-label="'+(running?'Scanning in progress; awaiting server report':findings.length+' finding markers '+(illustrative?'from fictional sample data':'from last completed report'))+'">'+
 '<div class="cc-radar-sweep"></div><div class="cc-radar-crosshair cc-cross-x"></div><div class="cc-radar-crosshair cc-cross-y"></div><i class="cc-radar-core"></i>'+dots+
 '<span class="cc-radar-bearing cc-n">0°</span><span class="cc-radar-bearing cc-e">90°</span><span class="cc-radar-bearing cc-s">180°</span><span class="cc-radar-bearing cc-w">270°</span>'+
 '</div><div class="cc-radar-bottom"><div><span>DETECTION SIGNALS</span><strong>'+count+'</strong></div><div><span>SCAN STATE</span><b>'+(running?'In progress':illustrative?'Illustrative':'Ready')+'</b></div></div>'+
 (illustrative?'<div class="cc-radar-illustrative">VISUAL EXAMPLE · NOT LIVE FINDINGS</div>':'')+'</div>';
}
function ccFindingCardsMarkup(){
 const illustrative=ccIsIllustrative(), all=ccAllFindings().slice(0,4);
 if(illustrative&&ccPreviewStep===1)return '<div class="cc-finding-await"><div class="cc-progress-circle"></div><b>Visualizing a scan sequence…</b><span>Fictional findings will appear after the radar sweep.</span></div>';
 if(!all.length)return '<div class="cc-finding-await"><span class="cc-empty-icon">◎</span><b>No findings to display</b><span>Run an authorized assessment to populate this section from a real report.</span></div>';
 return '<div class="cc-sticky-grid">'+all.map((f,i)=>{
 const sev=String(f.severity||'info').toLowerCase(),report=f.report;
 return '<article class="cc-sticky-card cc-sticky-'+(i%4)+'" style="--cc-index:'+i+'" aria-label="'+esc(sev)+' finding">'+
 '<div class="cc-sticky-pin cc-pin-'+esc(sev)+'"></div><span class="cc-sticky-count">0'+(i+1)+' / '+(illustrative?'EXAMPLE':'FINDING')+'</span>'+
 '<h3>'+esc(f.title||'Untitled finding')+'</h3><p>'+esc(f.evidence||'Review the detailed report for evidence.')+'</p>'+
 '<div class="cc-sticky-bottom"><span class="cc-sticky-sev cc-sev-'+esc(sev)+'">'+esc(sev)+'</span>'+
 '<button class="cc-text-link" '+(illustrative?'data-report="'+esc(report.id)+'"':'data-goto="reports"')+'>View details <span aria-hidden="true">↗</span></button></div></article>';
 }).join('')+'</div>';
}
function ccAssessmentTable(){
 const rows=state.reports.slice(0,6),illustrative=ccIsIllustrative();
 if(!rows.length)return '<div class="cc-table-empty">No assessments recorded. Start an authorized assessment to see actual results.</div>';
 return '<div class="cc-table-scroll"><table class="cc-assess-table"><thead><tr><th>Target</th><th>Scanner</th><th>Findings</th><th>Status</th><th>Date</th><th></th></tr></thead><tbody>'+
 rows.map(r=>'<tr><td><span class="cc-target-name">'+esc(r.target)+'</span></td><td>'+esc(MODULES[r.module]?.name||r.module||'Unknown')+'</td><td><strong>'+Number(r.findings||0)+'</strong></td>'+
 '<td><span class="cc-table-status '+(r.demo?'cc-status-sample':r.status==='completed'?'cc-status-done':r.status==='failed'?'cc-status-failed':'cc-status-pending')+'"><i></i>'+esc(r.demo?'Illustrative':r.status||'Unknown')+'</span></td>'+
 '<td>'+esc(ccShortDate(r.created_at))+'</td><td><button class="cc-row-link" data-report="'+esc(r.id)+'" aria-label="View '+esc(r.target)+' report">↗</button></td></tr>').join('')+'</tbody></table></div>';
}
function ccOverview(){
 const illustrative=ccIsIllustrative(),all=ccAllFindings();
 const sample=illustrative&&typeof DEMO_REPORTS!=='undefined'?DEMO_REPORTS[0]:null;
 const radarReport=illustrative?(ccPreviewStep===1?null:{findings:ccPreviewStep>=2?ccAllFindings().slice(0,6):sample?.findings||[]}):state.current;
 const total=state.reports.length,completed=illustrative?state.reports.length:state.reports.filter(r=>r.status==='completed').length;
 const verified=illustrative?'—':state.reports.filter(r=>r.integrity_verified).length;
 const findingCount=state.reports.reduce((n,r)=>n+Number(r.findings||0),0);
 return '<div class="cc-dashboard">'+
 '<div class="cc-heading"><div><span class="cc-overline"><span class="cc-overline-dot"></span> SECURITY OPERATIONS / OVERVIEW</span><h1>Security at a glance<span class="cc-title-spark">.</span></h1><p>Observe, assess and understand your security posture in one workspace.</p></div><div class="cc-heading-actions"><span class="cc-daytag">'+esc(new Date().toLocaleDateString(undefined,{weekday:'short',month:'short',day:'numeric'}))+'</span><button class="cc-primary" data-goto="new-scan">New assessment <span>↗</span></button></div></div>'+
 (illustrative?'<div class="cc-sample-note"><i></i> DESIGN PREVIEW · Charts, finding markers and table records below are fictional examples. Public DNS Recon remains live.</div>':'')+
 '<section class="cc-hero"><div class="cc-hero-copy"><span class="cc-small-label"><i class="cc-green-dot"></i> NEXORA SECURITY COMMAND CENTER</span><h2>See beyond<br/>the <em>surface.</em></h2><p>Spot important security signals, review evidence and make confident decisions—without the noise.</p><div class="cc-hero-actions"><button class="cc-primary" data-goto="new-scan">Launch an assessment <span>↗</span></button>'+
 (illustrative?'<button class="cc-soft-button" data-cc-preview>↻ '+(ccPreviewStep===1?'Animating preview…':'Replay radar preview')+'</button>':'<button class="cc-soft-button" data-goto="history">Explore activity →</button>')+
 '</div><div class="cc-hero-foot"><span>6 assessment modules</span><span>•</span><span>'+ (illustrative?'Fictional showcase':'Server reports only')+'</span></div></div>'+
 '<div class="cc-hero-radar">'+ccRadarMarkup({running:illustrative&&ccPreviewStep===1||state.busy,report:radarReport,illustrative})+'</div></section>'+
 '<div class="cc-metric-grid">'+
 [['Total assessments',total,'Recorded sessions','▦'],['Potential findings',findingCount,illustrative?'Illustrative examples':'Based on saved reports','⚑'],['Completed scans',completed,illustrative?'Illustrative records':'Successfully completed','✓'],['Verified evidence',verified,illustrative?'Only real reports verify SHA-256':'SHA-256 checked','◇']].map(([title,num,sub,glyph],i)=>'<div class="cc-metric"><div class="cc-metric-top"><span>'+title+'</span><i class="cc-metric-icon">'+glyph+'</i></div><strong>'+num+'</strong><small>'+sub+'</small><span class="cc-metric-accent '+(i===1?'cc-accent-alert':'')+'"></span></div>').join('')+'</div>'+
 '<div class="cc-analytics-grid"><section class="cc-surface cc-trend-panel"><div class="cc-panel-title"><div><span class="cc-panel-kicker">ANALYTICS / 01</span><h2>Assessment activity</h2><p>Seven-day assessment trend</p></div><span class="cc-panel-chip">'+(illustrative?'Sample data':'Last 7 days')+'</span></div>'+ccTrendMarkup()+'</section>'+
 '<section class="cc-surface cc-severity-panel"><div class="cc-panel-title"><div><span class="cc-panel-kicker">ANALYTICS / 02</span><h2>Finding severity</h2><p>'+(illustrative?'Illustrative examples':'Latest available report')+'</p></div><span class="cc-panel-chip">Breakdown</span></div>'+ccSeverityMarkup()+'</section></div>'+
 '<div class="cc-lower-grid"><section class="cc-surface cc-findings-panel"><div class="cc-panel-title"><div><span class="cc-panel-kicker">FINDING EXPLORER / 03</span><h2>Security findings</h2><p>Sequential note cards inspired by your reference</p></div><button class="cc-text-link" data-goto="findings">All findings ↗</button></div>'+ccFindingCardsMarkup()+'</section>'+
 '<section class="cc-surface cc-modules-panel"><div class="cc-panel-title"><div><span class="cc-panel-kicker">MODULES / 04</span><h2>Scanner usage</h2><p>Distribution by assessment type</p></div></div>'+ccModuleMarkup()+'</section></div>'+
 '<section class="cc-surface cc-recent-panel"><div class="cc-panel-title"><div><span class="cc-panel-kicker">RECENT ACTIVITY / 05</span><h2>Assessment history</h2><p>Latest reports, status and completion dates</p></div><button class="cc-text-link" data-goto="history">View all ↗</button></div>'+ccAssessmentTable()+'</section>'+
 '<footer class="cc-dashboard-footer">NEXORA / VULNSCAN <span>•</span> '+(illustrative?'Illustrative preview. No live vulnerability scan has run on Vercel.':'Authorized targets only. Check report scope and engine coverage.')+'</footer></div>';
}
function ccScanMonitor(){
 const report=state.current&&!state.current.demo&&state.current.module===state.module?state.current:null;
 const running=state.busy;
 return '<section class="cc-scan-monitor"><div class="cc-scan-monitor-info"><span class="cc-panel-kicker">SCANNING VISUALIZER</span><h2>'+ (running?'Assessment in progress':report?'Assessment findings visualized':'Radar standing by') +'</h2><p>'+(running?'The backend is processing your authorized assessment. Finding markers will appear when its report is returned.':report?'Only the returned report findings are mapped to radar markers. Review evidence before interpreting results.':'Select a scanner and submit an authorized target or file. No scan runs until you press the button below.')+'</p>'+
 (report?'<span class="cc-table-status cc-status-done">✓ '+esc(report.findings?.length||0)+' findings returned</span>':'<span class="cc-radar-caption">'+(running?'RUNNING SERVER REQUEST':'WAITING FOR AUTHORIZED SCAN')+'</span>')+'</div>'+ccRadarMarkup({running,report,compact:true})+'</section>';
}

function overview(){return ccOverview()}
function scanForm(){const m=MODULES[state.module],isNetwork=state.module==='network'||state.module==='web'||state.module==='nuclei',targetLabel=state.module==='web'||state.module==='nuclei'?'Authorized website domain':'Authorized website, URL or IPv4',consentText=isNetwork?'I confirm I own this target or have written authorization to assess it.':'I confirm this source/configuration is mine or I have written permission to assess it.',fileDefault=state.module==='code'?'source.py':state.module==='container'?'Dockerfile':'main.tf',placeholder=state.module==='code'?'Paste source code, requirements.txt, or package.json here.':state.module==='container'?'Paste the Dockerfile text here.':'Paste Terraform, YAML, or JSON configuration here.',warning=state.module==='network'?'DNS preview works for public sites; only approved domains and all their IPv4 addresses may be scanned. Only 14 fixed ports are checked.':state.module==='web'?'Use Authorized Target Manager to register and verify your exact domain once. DNS-to-IP happens automatically at scan time. Only bounded HEAD/TLS requests; no crawling or redirects. Nmap and Nuclei need separate approvals.':state.module==='nuclei'?'Requires separate, explicit NUCLEI_ALLOWED_HOSTS approval in addition to NUCLEI_ENABLED=1, ALLOWED_TARGETS (hostname and all resolved IPv4s), and permission for the actual hosting infrastructure. DNS preview or website ownership does not grant Nuclei authorization. A blocked scan returns no findings because it was not executed.':state.module==='code'?'Static rules can produce false positives. Only dependency name/version data is sent to OSV; pasted source is not.':state.module==='container'?'Dockerfile mode runs static rules and optional Trivy config. Approved image-reference mode uses Trivy for package CVEs; requires full engine runtime and exact server allowlisting.':'Terraform resource blocks and JSON/YAML fields are reviewed heuristically; this is not a Checkov replacement and does not access cloud accounts.';return `<div class="hero"><div class="hero-icon">${m.icon}</div><div><h2>${m.name}</h2><p>${m.detail}</p></div><span class="hero-action">${statusPill(m.state)}</span></div><div id="cc-scan-visual">${ccScanMonitor()}</div><div class="panel form-panel"><div class="panel-header"><div><h2 class="panel-title">Configure ${m.name.toLowerCase()} check</h2><span class="panel-sub">${esc(m.engine)} · authorized use only</span></div></div><form id="scan-form"><div class="fields">${isNetwork?`<div class="field"><label for="target">${targetLabel}</label><input id="target" name="target" value="" placeholder="${state.module==='network'?'https://your-approved-site.com or IPv4':'approved-domain.com'}" required/><div class="hint">${state.module==='network'?'DNS resolution previews only approved hostnames. An explicit allowlist of every resolved IP is required to scan.':'Web checks accept an approved domain or IP.'}</div><button type="button" class="btn ghost" id="resolve-btn" data-resolve>Preview public DNS (no scan)</button><div id="resolve-result" class="form-message" role="status"></div></div><div class="field"><label>Check scope</label><input value="${state.module==='network'?'14 fixed TCP ports (DNS verified)':state.module==='nuclei'?'Two reviewed HTTPS HEAD / templates':'HTTP HEAD on ports 80 and 443'}" disabled/><div class="hint">A public IPv4 address is required for network checks; web checks accept an approved domain.</div></div>`:`<div class="field full"><label for="source-file-upload">Load local text file (optional)</label><input id="source-file-upload" type="file" accept=".py,.js,.jsx,.ts,.tsx,.json,.txt,.tf,.hcl,.yaml,.yml,.dockerfile,.conf"/><div class="hint" id="file-load-status">File contents stay in the browser until you explicitly run the check. Maximum 25,000 characters. Never upload real secrets.</div></div>${state.module==='container'?'<div class="field full"><label for="image-ref">Approved image reference (optional)</label><input id="image-ref" name="image-ref" placeholder="docker.io/library/alpine:3.20"/><div class="hint">Requires a real Trivy image engine and an exact server-side ALLOWED_IMAGE_REFERENCES entry. Leave blank for Dockerfile checks.</div></div>':''}<div class="field full"><label for="source-filename">File name</label><input id="source-filename" value="${fileDefault}" maxlength="120" ${state.module==='container'?'':'required'}/><div class="hint">Used to select applicable static checks and dependency format.</div></div><div class="field full"><label for="source-content">File or configuration text</label><textarea id="source-content" rows="12" maxlength="25000" placeholder="${placeholder}" ${state.module==='container'?'':'required'} style="width:100%;resize:vertical;padding:12px;border:1px solid #dfe1eb;border-radius:10px;font:13px/1.5 ui-monospace,monospace;color:#111827"></textarea><div class="hint">Maximum 25,000 characters. Do not paste live credentials or secrets.</div></div>`}<div class="field full"><label class="check-line"><input type="checkbox" id="consent" required/>${consentText}</label></div></div><div class="notice">${warning}</div><button id="run-btn" type="submit" class="btn primary">${state.busy?'Scanning...':'▶ Run '+m.name+' check'}</button><div id="scan-message" class="form-message"></div></form></div>${state.current?reportDetails(state.current):''}${footer()}`}
function webSummary(r){
 const checks=r.web_checks||[];
 if(!checks.length)return '<p class="page-sub">This backend did not return HTTP/TLS check details for this scan.</p>';
 return '<div class="section-head"><h2>HTTP & TLS observations</h2></div>'+
 '<p class="page-sub" style="margin-bottom:12px">Only HEAD / responses were checked. Redirects were not followed. Cookie values are never included in scan evidence; a HEAD response may omit cookies.</p>'+
 '<div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Check</th><th>HTTP</th><th>TLS</th><th>Cipher</th><th>Cert expiry</th><th>Cookies seen</th></tr></thead><tbody>'+
 checks.map(c=>'<tr><td>'+esc((c.scheme||'http')+' :'+c.port)+'</td><td>'+esc(c.status||'unknown')+
 '</td><td>'+esc(c.http_status==null?'—':c.http_status)+'</td><td>'+esc(c.tls?.protocol||'—')+
 '</td><td>'+esc(c.tls?.cipher||'—')+'</td><td>'+esc(c.tls?.certificate_expires_at||'—')+
 '</td><td>'+esc(c.cookies_observed??0)+'</td></tr>').join('')+
 '</tbody></table></div>';
}
function reportDetails(r){if(r?.demo)return demoReportDetails(r);const events=r.events||[],findings=r.findings||[],services=r.services||[],networkLike=r.module==='network'||r.module==='web';return `<div class="section-head"><h2>Assessment results</h2><button class="btn tiny ghost" data-download>↓ Export JSON</button></div><div class="stats"><div class="stat"><div class="stat-top">Scan status</div><div style="margin-top:16px">${statusPill(r.status)}</div></div><div class="stat"><div class="stat-top">${networkLike?(r.module==='web'?'HTTP endpoints':'Open services'):'Check type'}</div><div class="stat-num" style="font-size:18px">${networkLike?services.length:esc(r.module_label||r.module||'Static')}</div></div><div class="stat"><div class="stat-top">Findings</div><div class="stat-num">${findings.length}</div></div><div class="stat"><div class="stat-top">Evidence integrity</div><div style="margin-top:16px">${statusPill(r.integrity_verified?'Verified':'Unverified')}</div></div></div><div class="panel"><div class="panel-header"><div><h2 class="panel-title">${esc(r.target)} · ${esc(dateFmt(r.created_at))}</h2><span class="panel-sub">Scope: ${esc(r.scope||'Configured checks only; no exploitation performed.')}</span></div></div>${networkLike?`<h3 class="panel-title">Observed open services</h3><p class="page-sub" style="margin-bottom:12px">Engine: ${esc(r.engine||'Unspecified')} · Scanned IPv4: ${esc(r.scan_ip||r.target)}. ${r.module==='web'?'HEAD-only metadata. TLS is validated against the server hostname; browser responses may differ.':'A port-based guess is not a verified product/version fingerprint.'}</p>${services.length?`<div class="table-wrap"><table><thead><tr><th>Port</th><th>Protocol</th><th>Service</th><th>Product</th><th>Version</th><th>Detection</th><th>Confidence</th></tr></thead><tbody>${services.map(s=>`<tr><td><code>${s.port}</code></td><td>${esc(s.protocol)}</td><td>${esc(s.service)}</td><td>${esc(s.product||'Not identified')}</td><td>${esc(s.version||'—')}</td><td>${esc(serviceDetection(s.detection_method))}</td><td>${s.confidence==null?'—':esc(s.confidence+'/10')}</td></tr>`).join('')}</tbody></table></div>`:`<p class="page-sub">No open services identified on the limited scanned ports. This does not prove the host is secure.</p>`}`:`<p class="page-sub">${r.engine==='trivy-image'?'An approved container image reference was evaluated using the Trivy package vulnerability database.':r.module==='nuclei'?(r.engine_details?.status==='completed'?'Two reviewed HTTPS HEAD checks completed; no exploitation was performed.':'Nuclei was not executed on this host. No HTTP security-header results were collected.'):'Submitted text was analyzed as data and was not executed.'}</p>`}${r.module==='web'?webSummary(r):''}${r.engine_details?'<div class="panel" style="padding:15px;margin:14px 0"><b>Real engine:</b> '+esc(r.engine_details.name)+' · '+esc(r.engine_details.status)+'<p class="page-sub">'+esc(r.engine_details.reason)+'</p><p class="page-sub">Built-in rules: '+esc(r.engine_details.heuristics)+'</p></div>':''}<div class="section-head"><h2>Findings and remediation</h2></div>${findings.length?findings.map(f=>`<div class="finding"><div class="finding-header">${statusPill(f.severity||'info')}<h4>${esc(f.title)}</h4></div><p>${f.file?'<b>File:</b> '+esc(f.file)+(f.line!=null?' · line '+esc(f.line):'')+(f.rule_id?' · rule '+esc(f.rule_id):'')+' · ':''}<b>Evidence:</b> ${esc(f.evidence)}</p>${f.reference?'<p><b>Reference:</b> '+esc(f.reference)+'</p>':''}<p><b>Recommendation:</b> ${esc(f.recommendation)}</p><p><b>Validation:</b> ${esc(f.validation)}</p></div>`).join(''):`<p class="page-sub">${r.module==='nuclei'&&r.engine_details?.status!=='completed'?'No security findings are available because Nuclei did not complete. Check its authorization status above.':'No findings were returned by these limited checks. This does not prove the asset or code is secure.'}</p>`}<div class="section-head"><h2>Audit events</h2></div><p class="mono">Report SHA-256: ${esc(r.sha256)}</p><div class="code-box">${events.map(e=>`<div>${esc(e.timestamp)} · ${esc(e.event)} — ${esc(e.details)}<br>SHA-256: ${esc(e.entry_sha256)}</div>`).join('<hr style="border-color:#29364d">')}</div></div>`}
function history(){return renderHeader('Scan history',HOSTED_PUBLIC?'Review illustrative assessment history. No live scans were conducted.':'Review recent authorized assessments and their integrity status.',HOSTED_PUBLIC?button('Public DNS Recon','data-goto="public-recon"'):button('+ New Assessment','data-goto="new-scan"'))+(HOSTED_PUBLIC?demoBanner():'')+reportTable()+footer()}
function reports(){return renderHeader('Reports & evidence',HOSTED_PUBLIC?'Review illustrative findings and remediation. No live evidence is included.':'Inspect archived findings and validate SHA-256 evidence integrity.')+(state.current?reportDetails(state.current):`<div class="panel"><div class="empty"><div class="big">▤</div>Select a scan in the history table to see its full evidence report.</div><button class="btn ghost" data-goto="history">Open scan history</button></div>`)+footer()}
function footer(){return `<div class="footer-note">${HOSTED_PUBLIC?'Nexora VulnScan · Illustrative analytics; no live scans or verified evidence. Public DNS lookups are real.':'Nexora VulnScan · Research and training platform · Authorized targets only · Module readiness shown transparently'}</div>`}
function findings(){return renderHeader('Findings',HOSTED_PUBLIC?'Explore illustrative security findings and remediation guidance.':'View security findings from completed authorized assessments.')+(HOSTED_PUBLIC?demoFindingCards():state.reports.length?'<div class="panel"><p>Open a completed assessment in Scan History to review its findings and evidence.</p><button class="btn ghost" data-goto="history">View scan history</button></div>':'<div class="panel"><p>No findings yet. Run an authorized assessment first.</p></div>')+footer()}
function render(){document.querySelectorAll('.nav-item').forEach(n=>n.classList.toggle('selected',n.dataset.view===state.view||(state.view==='new-scan'&&n.dataset.module===state.module)));const titles={overview:'Overview','new-scan':'New Assessment','public-recon':'Public DNS Recon','target-manager':'Authorized Targets',history:'Scan History',findings:'Findings',reports:'Reports & Evidence'};document.getElementById('crumb').textContent=titles[state.view];document.getElementById('today').textContent=new Date().toLocaleDateString(undefined,{day:'numeric',month:'short',year:'numeric'});page.innerHTML=state.view==='target-manager'?targetManagerView():state.view==='public-recon'?renderPublicRecon():state.view==='overview'?overview():state.view==='new-scan'?renderHeader('New assessment','Choose a scanner module and configure an authorized security assessment.')+`<div class="section-head"><h2>Select scanner</h2></div><div class="module-grid" style="margin-bottom:23px">${Object.entries(MODULES).map(([id,m])=>`<button class="module-card" data-open-module="${id}" style="text-align:left;border-color:${state.module===id?'#bba3fc':''}"><div class="glyph">${m.icon}</div><h3>${m.name}</h3><p>${m.engine}</p><div class="card-foot">${statusPill(m.state)}</div></button>`).join('')}</div>`+scanForm()+footer():state.view==='history'?history():state.view==='findings'?findings():reports()}
function go(view){state.view=view;render();if(view==='target-manager')refreshManagedTargets();window.scrollTo({top:0,behavior:'smooth'})}
function openModule(id){state.module=id;go('new-scan')}
async function api(path,options={}){let headers={...(LOCAL_PROXY?{}:{'Authorization':'Bearer '+state.apiKey}),...options.headers};const response=await fetch(state.apiUrl.replace(/\/$/,'')+path,{...options,headers});let content=await response.json().catch(()=>({}));if(!response.ok)throw Error(typeof content.detail==='string'?content.detail:`Request failed (${response.status})`);return content}
async function checkHealth(){const dot=document.getElementById('api-dot'),label=document.getElementById('api-status');if(HOSTED_PUBLIC){state.health=false;dot.className='status-dot online';label.textContent='DNS Recon · Online';return false;}if(!state.apiUrl){state.health=false;dot.className='status-dot offline';label.textContent='Backend not configured';return false}try{const controller=new AbortController();let timeout=setTimeout(()=>controller.abort(),4500);let r=await fetch(state.apiUrl.replace(/\/$/,'')+'/health',{signal:controller.signal});clearTimeout(timeout);if(!r.ok)throw Error('unavailable');const info=await r.json().catch(()=>({}));state.health=!!info.api_ready&&(!LOCAL_PROXY||info.local_proxy_authenticated===true);dot.className='status-dot '+(state.health?'online':'offline');label.textContent=LOCAL_PROXY?(state.health?'Local secure connection active':'Local gateway could not authenticate Docker (check .env)'):(!state.health?'Scanner offline':info.network_scope_configured?'Backend online':'Backend online · network IP scope needed')}catch(e){state.health=false;dot.className='status-dot offline';label.textContent=LOCAL_PROXY?'Start local_dashboard.py (stop old http.server)':'Scanner offline'}return state.health}
async function fetchReports(){if(!state.apiKey&&!LOCAL_PROXY)return;try{const remote=await api('/scans');const merged=new Map([...state.reports,...remote].map(r=>[r.id,r]));state.reports=[...merged.values()].sort((a,b)=>String(b.created_at).localeCompare(String(a.created_at))).slice(0,30);render()}catch(e){console.warn('Could not load private scan history:',e.message)}}
async function readReport(id){if(HOSTED_PUBLIC){const report=DEMO_REPORTS.find(r=>r.id===id);if(report){state.current=report;go('reports');return}}try{const cached=JSON.parse(sessionStorage.getItem('nexora_last_report')||'null');state.current=cached&&cached.id===id?cached:await api('/scans/'+encodeURIComponent(id));go('reports')}catch(e){alert('Could not retrieve scan: '+e.message)}}
async function previewNetworkTarget(){
 const el=document.getElementById('resolve-result'),field=document.getElementById('target'),btn=document.getElementById('resolve-btn');
 if(!el||!field)return;
 if(!state.apiKey&&!LOCAL_PROXY){el.textContent='Set your API key in Settings before resolving an approved target.';el.className='form-message error';return;}
 if(!field.value.trim()){el.textContent='Enter an approved URL, domain, or IPv4.';el.className='form-message error';return;}
 btn.disabled=true;el.textContent='Resolving public DNS only; no security requests are sent…';el.className='form-message';
 try{
   const info=await api('/scans',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'dns_preview',target:field.value.trim()})});
   el.textContent='Hostname: '+info.hostname+' | IPv4: '+(info.resolved_ips||[]).join(', ')+' | '+info.reason;
   el.className='form-message '+(info.authorized?'success':'');
 }catch(err){el.textContent='DNS preview failed: '+err.message;el.className='form-message error'}
 finally{btn.disabled=false}
}
async function runScan(){const msg=document.getElementById('scan-message'),consent=document.getElementById('consent').checked;if(!consent){msg.textContent='Confirm that you are authorized to assess this target or content.';msg.className='form-message error';return}if(HOSTED_PUBLIC){msg.textContent='This Vercel website is a public DNS demonstration. The full vulnerability scanners are available in your private local Nexora Docker installation; no public scan API is exposed.';msg.className='form-message error';return}if(!state.apiKey&&!LOCAL_PROXY){msg.textContent='Connect the API in Settings before scanning.';msg.className='form-message error';showSettings();return}const payload={module:state.module,consent:true};if(state.module==='network'||state.module==='web'||state.module==='nuclei'){const field=document.getElementById('target');payload.target=field?field.value.trim():'';if(!payload.target){msg.textContent=state.module==='web'?'Enter a domain on the server allowlist.':'Enter a URL, domain or IPv4 target on the server allowlist.';msg.className='form-message error';return}}else{payload.filename=document.getElementById('source-filename').value.trim();payload.content=document.getElementById('source-content').value;if(state.module==='container'){const ref=document.getElementById('image-ref')?.value.trim();if(ref){payload.image_ref=ref;payload.content='';}}if(!payload.content.trim()&&!payload.image_ref){msg.textContent='Paste the file text or enter an approved image reference.';msg.className='form-message error';return}if(payload.content.length>25000){msg.textContent='Text limit is 25,000 characters.';msg.className='form-message error';return}}state.busy=true;const visual=document.getElementById('cc-scan-visual');if(visual)visual.innerHTML=ccScanMonitor();const run=document.getElementById('run-btn');run.disabled=true;run.textContent='Scanning…';msg.textContent='Running '+MODULES[state.module].name+' checks. Please wait.';msg.className='form-message';try{state.current=await api('/scans',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});state.reports=[{...state.current,findings:(state.current.findings||[]).length},...state.reports.filter(r=>r.id!==state.current.id)].slice(0,30);sessionStorage.setItem('nexora_last_report',JSON.stringify(state.current));msg.textContent=state.current.module==='nuclei'&&state.current.engine_details?.status==='unauthorized'?'Nuclei scan blocked: this hostname was not explicitly approved. No external Nuclei requests were made.':state.current.status==='failed'?'Engine run failed or was incomplete; check the report status.':'Check completed. Review the scope and findings below.';msg.className='form-message success';state.busy=false;await fetchReports();render()}catch(e){msg.textContent='Scan failed: '+e.message;msg.className='form-message error';if(['network','web','nuclei'].includes(state.module)&&/allowlist|authoriz|approved|resolved IPv4/i.test(e.message)){const btn=document.createElement('button');btn.type='button';btn.className='btn tiny ghost';btn.setAttribute('data-goto','public-recon');btn.textContent='Explore public DNS instead →';btn.style.marginLeft='12px';msg.appendChild(btn)}}finally{state.busy=false;if(document.getElementById('run-btn')){document.getElementById('run-btn').disabled=false;document.getElementById('run-btn').textContent='▶ Run '+MODULES[state.module].name+' check'}}}
function showSettings(){
 document.getElementById('api-url').value=state.apiUrl;
 document.getElementById('api-url').readOnly=LOCAL_PROXY;
 document.getElementById('test-api').textContent=LOCAL_PROXY?'Test local connection':'Test API key';
 document.getElementById('save-settings').textContent=LOCAL_PROXY?'Close settings':'Save connection';
 document.getElementById('api-key-wrap').hidden=LOCAL_PROXY;
 document.getElementById('api-key').value=LOCAL_PROXY?'':state.apiKey;
 document.getElementById('remember-key-wrap').hidden=LOCAL_PROXY||!LOCAL_DEMO;
 document.getElementById('remember-key').checked=LOCAL_DEMO&&!LOCAL_PROXY && (!!localStorage.getItem('nexora_local_api_key') || !state.apiKey);
 document.getElementById('settings-overlay').classList.remove('hidden');
 document.getElementById('settings-message').textContent=LOCAL_PROXY?'Local private gateway: the API key stays in .env and never enters your browser.':'';
}
function closeSettings(){document.getElementById('settings-overlay').classList.add('hidden')}
async function verifyCredentials(url,key){
 if(!/^https?:\/\//.test(url))throw Error('Enter a complete HTTP(S) backend URL.');
 if(location.protocol==='https:'&&url.startsWith('http:'))throw Error('HTTPS dashboard requires an HTTPS backend.');
 if(!key&&!LOCAL_PROXY)throw Error('Enter your private backend API key. Never share it in public chat or URLs.');
 const controller=new AbortController(), timer=setTimeout(()=>controller.abort(),6000);
 try{
  const response=await fetch(url.replace(/\/$/,'')+'/scans',{
   method:'GET',headers:LOCAL_PROXY?{}:{'Authorization':'Bearer '+key},
   cache:'no-store',signal:controller.signal
  });
  if(response.status===401)throw Error('Invalid API key (401). Check the private backend credentials.');
  if(!response.ok){const problem=await response.json().catch(()=>({}));throw Error(typeof problem.detail==='string'?problem.detail:'Backend refused connection test (HTTP '+response.status+').');}
  return true;
 }catch(error){
  if(error.name==='AbortError')throw Error('Backend connection timed out. Check Docker and the API URL.');
  throw error;
 }finally{clearTimeout(timer)}
}
async function saveSettings(){
 const proposedUrl=LOCAL_PROXY?(location.origin+'/api'):document.getElementById('api-url').value.trim().replace(/\/$/,'');
 const proposedKey=LOCAL_PROXY?'':document.getElementById('api-key').value.trim();
 const message=document.getElementById('settings-message');
 const save=document.getElementById('save-settings');
 save.disabled=true;
 message.textContent=LOCAL_PROXY?'Checking private gateway access…':'Checking API key against the protected backend…';
 try{
  await verifyCredentials(proposedUrl,proposedKey);
  state.apiUrl=proposedUrl;state.apiKey=proposedKey;
  if(!LOCAL_DEMO&&HOSTED_PUBLIC){
    HOSTED_PUBLIC=false;
    state.reports=[];state.current=null;
    for(const [id,m] of Object.entries(MODULES))m.state=id==='nuclei'?'Opt-in':'Available';
    managedTargets.items=[];
  }
  if(LOCAL_PROXY){
    localStorage.removeItem('nexora_local_api_key');
    localStorage.removeItem('nexora_local_api_url');
    sessionStorage.removeItem('nexora_api_url');
   }else{
    sessionStorage.setItem('nexora_api_url',state.apiUrl);
    if(LOCAL_DEMO)localStorage.setItem('nexora_local_api_url',state.apiUrl);
    if(LOCAL_DEMO&&document.getElementById('remember-key').checked){
     localStorage.setItem('nexora_local_api_key',state.apiKey);
    }else if(LOCAL_DEMO){localStorage.removeItem('nexora_local_api_key')}
   }
   closeSettings();
  checkHealth();
  fetchReports();
 }catch(error){message.textContent='Not saved: '+error.message;message.className='form-message error'}
 finally{save.disabled=false}
}
function download(){if(!state.current)return;const blob=new Blob([JSON.stringify(state.current,null,2)],{type:'application/json'});const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=(state.current.demo?'nexora-illustrative-':'nexora-')+state.current.id+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
document.addEventListener('click',e=>{const el=e.target.closest('[data-goto],[data-view],[data-module],[data-open-module],[data-report],[data-download],[data-resolve]');if(!el)return;if(el.hasAttribute('data-resolve')){previewNetworkTarget();return;}if(el.dataset.goto)go(el.dataset.goto);else if(el.dataset.view)go(el.dataset.view);else if(el.dataset.module)openModule(el.dataset.module);else if(el.dataset.openModule)openModule(el.dataset.openModule);else if(el.dataset.report)readReport(el.dataset.report);else if(el.hasAttribute('data-download'))download()});document.addEventListener('submit',e=>{if(e.target.id==='scan-form'){e.preventDefault();runScan()}else if(e.target.id==='recon-form'){e.preventDefault();runPublicRecon()}else if(e.target.id==='target-form'){e.preventDefault();registerManagedTarget()}});
document.addEventListener('click',e=>{const b=e.target.closest('[data-target-refresh],[data-target-verify],[data-target-remove]');if(!b)return;if(b.hasAttribute('data-target-refresh'))refreshManagedTargets();else if(b.hasAttribute('data-target-verify'))verifyManagedTarget(b.dataset.targetVerify);else if(b.hasAttribute('data-target-remove'))removeManagedTarget(b.dataset.targetRemove)});
 document.addEventListener('click',e=>{if(!e.target.closest('[data-cc-preview]'))return;if(!ccIsIllustrative())return;const seq=++ccPreviewRun;ccPreviewStep=1;render();setTimeout(()=>{if(seq!==ccPreviewRun)return;ccPreviewStep=2;render();},2600)});
document.addEventListener('change',async e=>{if(e.target.id!=='source-file-upload')return;const file=e.target.files?.[0];if(!file)return;const status=document.getElementById('file-load-status');if(file.size>100000){status.textContent='File too large for this lightweight scanner.';return;}try{const text=await file.text();if(text.includes(String.fromCharCode(0))||text.length>25000){status.textContent='Only text files up to 25,000 characters are supported.';return;}document.getElementById('source-filename').value=file.name.slice(0,120);document.getElementById('source-content').value=text;status.textContent='Loaded '+file.name+' locally. Check the content before scanning.';}catch{status.textContent='Could not read this file.'}});document.getElementById('settings-btn').onclick=showSettings;document.getElementById('close-settings').onclick=closeSettings;document.getElementById('save-settings').onclick=saveSettings;document.getElementById('refresh-api').onclick=checkHealth;document.getElementById('test-api').onclick=async()=>{
 const el=document.getElementById('settings-message');
 el.textContent='Testing authenticated API access…';
 try{
  await verifyCredentials(LOCAL_PROXY?(location.origin+'/api'):document.getElementById('api-url').value.trim(),LOCAL_PROXY?'':document.getElementById('api-key').value.trim());
  el.textContent=LOCAL_PROXY?'Local proxy authenticated. No API key entry needed.':'Authenticated: your API key is accepted. Click Save connection.';
  el.className='form-message success';
 }catch(error){el.textContent='Connection test failed: '+error.message;el.className='form-message error'}
};document.getElementById('forget-key').onclick=()=>{
 if(LOCAL_DEMO)localStorage.removeItem('nexora_local_api_key');
 state.apiKey='';
 document.getElementById('api-key').value='';
 document.getElementById('remember-key').checked=false;
 document.getElementById('settings-message').textContent='Local saved key cleared. Enter the new key and save.';
};
document.addEventListener('click',e=>{if(e.target.closest('#export-recon'))exportPublicRecon()});
document.getElementById('settings-overlay').onclick=e=>{if(e.target.id==='settings-overlay')closeSettings()};render();checkHealth();if(state.apiKey||LOCAL_PROXY)fetchReports();
