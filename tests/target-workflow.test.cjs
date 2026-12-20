// Run: node --test tests/target-workflow.test.cjs
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'..','app.js'),'utf8').replace(/;render\(\);checkHealth\(\);if\(state.apiKey\|\|LOCAL_PROXY\)fetchReports\(\);\s*$/, ';');
function harness() {
 const fields={}; const calls=[];
 const context=vm.createContext({URL,AbortController,setTimeout,clearTimeout,console,
 location:{protocol:'https:',hostname:'dashboard.example.com',origin:'https://dashboard.example.com',port:''},
 localStorage:{getItem:()=>null,removeItem:()=>{}},sessionStorage:{getItem:()=>null},
 window:{},document:{getElementById:id=>fields[id]??(fields[id]={}),addEventListener:()=>{}},
 fetch:async(url,opts)=>{calls.push({url,opts});return {ok:true,json:async()=>({Status:0,Answer:[]})}}});
 vm.runInContext(source,context);
 vm.runInContext('render=()=>{}',context);
 return {fields,calls,context,run:code=>vm.runInContext(code,context)};
}
test('valid URL normalization preserves exact hostname; invalid domains and credentials rejected',()=>{
 const h=harness();
 assert.equal(h.run('publicReconHost("https://WWW.example.com/some/path")'),'www.example.com');
 for(const value of ['localhost','127.0.0.1','https://u:p@example.com','ftp://example.com','site.internal']) {
  assert.throws(()=>h.run('publicReconHost('+JSON.stringify(value)+')'));
 }
});
test('registration submits normalized hostname only to authenticated target API',async()=>{
 const h=harness(); h.fields['managed-host']={value:'https://www.example.com/path'};
 h.run('state.apiUrl="https://backend.example.com";state.apiKey="test-only";');
 h.context.fetch=async(url,opts)=>{h.calls.push({url,opts});return {ok:true,json:async()=>url.endsWith('/targets')&&opts.method==='POST'?{hostname:'www.example.com'}:{targets:[]}}};
 await h.run('registerManagedTarget()');
 assert.equal(h.calls[0].url,'https://backend.example.com/targets');
 assert.deepEqual(JSON.parse(h.calls[0].opts.body),{hostname:'www.example.com'});
 assert.equal(h.calls[0].opts.headers.Authorization,'Bearer test-only');
 assert.match(h.run('managedTargets.notice'),/Add the TXT record/);
});
test('unconnected registration does not call backend',async()=>{
 const h=harness();h.fields['managed-host']={value:'example.com'};
 await h.run('registerManagedTarget()');
 assert.equal(h.calls.length,0);
 assert.equal(h.run('managerConnected()'),false);
});
test('DNS-only recon retains user input and never contacts the target host',async()=>{
 const h=harness();h.fields['recon-domain']={value:'https://www.example.com/abc'};
 await h.run('runPublicRecon()');
 assert.equal(h.calls.length,8);
 assert.ok(h.calls.every(x=>new URL(x.url).hostname==='dns.google'));
 assert.equal(h.run('recon.input'),'https://www.example.com/abc');
 assert.equal(h.run('recon.result.host'),'www.example.com');
});
test('NXDOMAIN is distinguished from resolver outage',async()=>{
 const h=harness();h.fields['recon-domain']={value:'example.com'};
 h.context.fetch=async()=>({ok:true,json:async()=>({Status:3})});
 await h.run('runPublicRecon()');
 assert.match(h.run('recon.error'),/NXDOMAIN/);
});
