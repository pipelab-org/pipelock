// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// No package dependencies. Chromium CDP travels over owned pipes, never a TCP
// debugging listener. This is a browser diagnostic, not agent-browser emulation.
import {spawn} from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import http2 from 'node:http2';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import {performance} from 'node:perf_hooks';
import {checkAPIError,checkContainedIdentity,checkTLSBrowserResources,checkTLSProbe,checkTLSRendered,collectScenarios,isLoginRequired,
  loginObservation,responseBlockReason,tlsProbePlan,tlsRouteLabel} from './contracts.mjs';

const settings = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const tlsScenario = settings.scenario === 'tls-resource';
const contained = settings.mode === 'contained';
const headedLaunchFlags = ['--window-position=0,0', '--disable-gpu',
  '--disable-backgrounding-occluded-windows', '--disable-renderer-backgrounding',
  '--disable-background-timer-throttling'];
const launchModeFlags = settings.headed ? headedLaunchFlags : ['--headless=new'];
const report = {schema: 1, mode: settings.mode, browser_launch_flags: [...launchModeFlags], cases: [], processes: [], unsupported: [
  'agent-browser daemon lifecycle: external dependency is not exercised by this CDP driver',
  ...(settings.headed ? ['default-flag headed Chromium rendering on bare Xvnc: headed harness runs pass software-compositing and anti-throttling flags (--disable-gpu, --disable-backgrounding-occluded-windows, --disable-renderer-backgrounding, --disable-background-timer-throttling); containment does not inject these flags into agent browsers'] : []),
  ...(settings.scenario==='operator' ? [] : ['operator viewing and control: no viewer client is launched in this scenario']),
  ...(tlsScenario ? [
    'public-site acceptance: generated HTTPS fixtures only; no real CDN, real certificate chain or production page is visited',
    'computed or script-built URLs: the declared-resource rule does not cover them and this scenario does not claim they pass',
  ] : ['TLS interception and production authentication: fixture uses synthetic HTTP only']),
  'scanner-only CPU time: use scanner benchmarks separately; request time is not scanner time',
]};
const origin = tlsScenario ? `https://${settings.hosts.page}:${settings.port}` : `http://browser.fixture.example:${settings.port}`;
const proxy = settings.proxy || process.env.HTTP_PROXY;
if (!proxy) throw Error('A mediated proxy route is required');
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
function raceTimeout(promise, ms) {
  let timer;
  const timeout = new Promise(resolve => { timer = setTimeout(resolve, ms); });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
function check(condition, message) { if (!condition) throw Error(message); }
function ring(text, chunk, max=65536) { return (text+chunk).slice(-max); }
function routeOf(url) {
  if (tlsScenario) return tlsRouteLabel(url, settings.hosts, settings.paths);
  try { const u=new URL(url); return u.hostname==='browser.fixture.example' ? u.pathname : 'other-origin'; }
  catch { return 'unknown'; }
}
// A failure probe must never copy arbitrary page, header or protocol text.
const fixtureRoutes=new Set(['/','/app','/account','/login','/session','/bundle.js','/delayed.js','/api/data',
  '/health','/response-marker','/report.csv','/operator','/operator-event','/favicon.ico','other-origin','unknown']);
const blockReasons=new Set([
  'scheme_blocked','domain_not_allowed','domain_blocklist','connect_port_not_allowed',
  'ssrf_private_ip','ssrf_metadata','ssrf_dns_rebind',
  'path_entropy','query_entropy','body_entropy','subdomain_entropy','url_length',
  'rate_limit','data_budget','response_size','response_incomplete',
  'dlp_match','request_body_inspection_limit','prompt_injection','redaction_failure','media_policy',
  'tool_policy_deny','tool_chain_blocked','tool_poisoning','session_binding',
  'airlock_active','kill_switch_active','envelope_verify_failed','outbound_envelope_failed',
  'receipt_emission_failed','response_receipt_failed','redirect_scan_denied','authority_mismatch','escalation_level',
  'session_anomaly','cross_request_deny','compressed_response',
  'browser_shield_oversize','browser_shield_uninspectable',
  'parse_error','timeout','pattern_unavailable','not_enabled','bad_request','block_reason_overflow',
  'contract_default_deny','contract_enforce_default','contract_non_default_port',
  'contract_invalid_path','contract_observed_only','request_policy_deny',
]);
const snapshotRoute=route=>fixtureRoutes.has(route)?route:'other';
function targetRoute(url) {
  if (!url) return 'empty';
  if (url.split(/[?#]/,1)[0]==='about:blank') return 'about:blank';
  return snapshotRoute(routeOf(url));
}
const numeric=value=>Number.isFinite(value)?value:null;
const measurements=(source,keys)=>Object.fromEntries(keys.map(key=>[key,numeric(source?.[key])]));
const label=(value,allowed)=>allowed.includes(value)?value:'unknown';
const gpuStatuses=['enabled','enabled_on','enabled_force','enabled_readback','enabled_force_on',
  'disabled_off','disabled_off_ok','disabled_software','unavailable_off','unavailable_off_ok',
  'unavailable_software','no_gpu','unknown'];
const processKinds=['browser','renderer','gpu','utility','zygote','plugin'];
function snapshotCompositor(info){
  const fsStatus=info?.gpu?.featureStatus||{};
  const aux=info?.gpu?.auxAttributes||{};
  return {
    gpu_compositing:label(fsStatus.gpu_compositing,gpuStatuses),
    opengl:label(fsStatus.opengl,gpuStatuses),
    rasterization:label(fsStatus.rasterization,gpuStatuses),
    vulkan:label(fsStatus.vulkan,gpuStatuses),
    software_rendering:typeof aux.softwareRendering==='boolean'?aux.softwareRendering:null,
  };
}
function snapshotProcesses(procs){
  const list=Array.isArray(procs?.processInfo)?procs.processInfo:[];
  const by_type={};
  for(const item of list){
    const raw=typeof item?.type==='string'?item.type.toLowerCase():'';
    const kind=processKinds.includes(raw)?raw:'other';
    by_type[kind]=(by_type[kind]||0)+1;
  }
  return {total:list.length,by_type};
}
function snapshotDOM(dom){
  const f=dom.fixture;
  return {
    ready:label(dom.ready,['loading','interactive','complete']),visibility:label(dom.visibility,['visible','hidden']),
    hidden:dom.hidden===true,has_focus:dom.has_focus===true,
    fixture:f?{state:label(f.state,['loading','ready','waiting','error']),...measurements(f,['frames_count','started','ready']),
      frames_ms:f.frames_ms.slice(-16).filter(Number.isFinite),error:f.error==null?null:'reported'}:null,
    paint_entries:dom.paint_entries.slice(0,16).map(item=>({
      name:label(item.name,['first-paint','first-contentful-paint']),startTime:numeric(item.startTime)})),
    dimensions:measurements(dom.dimensions,['innerWidth','innerHeight','outerWidth','outerHeight','screenWidth','screenHeight','devicePixelRatio'])
  };
}
// The first tab waits for Chrome itself to start, which can take over 20 seconds
// on a machine that just finished a build. Later commands keep the shorter limit.
const browserStartTimeoutMs=60000;
async function until(fn, timeout=15000) {
  const deadline=performance.now()+timeout;
  while(performance.now()<deadline){
    try{const value=await fn();if(value)return value;}catch(error){
      if(!/Execution context was destroyed|Cannot find context|Cannot find default execution context/.test(error.message))throw error;
    }
    await pause(40);
  }
  throw Error(`condition remained incomplete after ${timeout}ms`);
}
function request(target) {
  return new Promise((resolve,reject)=>{
    const p=new URL(proxy); const start=performance.now();
    const req=http.request({hostname:p.hostname,port:p.port,path:target,method:'GET',headers:{Host:new URL(target).host}},res=>{
      let body='';res.on('data',chunk=>{body=ring(body,chunk.toString(),16384)});
      res.on('end',()=>resolve({status:res.statusCode,elapsed_ms:performance.now()-start,block_reason:res.headers['x-pipelock-block-reason']||null,body}));
      res.on('error',reject);
    });
    req.setTimeout(5000,()=>req.destroy(Error('proxy request timed out')));req.on('error',reject);req.end();
  });
}
async function directProbe() {
  return new Promise(resolve=>{
    const socket=net.connect({host:'127.0.0.1',port:settings.port});
    socket.setTimeout(1500);
    socket.on('connect',()=>{socket.destroy();resolve({outcome:'connected'});});
    socket.on('timeout',()=>{socket.destroy();resolve({outcome:'timeout'});});
    socket.on('error',error=>resolve({outcome:'failed',code:error.code}));
  });
}
class Browser {
  constructor(profile) {
    this.next=1;this.pending=new Map();this.requests=new Map();this.extra=new Map();this.finished=new Map();this.routes=new Map();this.errors=[];this.buffer='';
    this.evidence={stdout_bytes:0,stderr_bytes:0,profile:path.basename(profile)};
    this.logs={stdout:Buffer.alloc(0),stderr:Buffer.alloc(0)};
    // A contained browser gets no proxy flag: the launch environment alone must
    // route it, as it would for any agent. It opens a window on the managed display.
    // Headed acceptance runs on a bare virtual X display (Xvnc) with no hardware
    // GPU or window manager; force software X11 compositing and disable occlusion
    // and background throttling so Chromium's compositor does not suspend rAF.
    this.child=spawn(settings.chromium,[...launchModeFlags,
      '--remote-debugging-pipe',`--user-data-dir=${profile}`,
      ...(contained?[]:[`--proxy-server=${proxy}`,'--proxy-bypass-list=<-loopback>']),...(settings.browser_args||[]),'--disable-background-networking',
      '--disable-component-update','--no-first-run','--no-default-browser-check','--window-size=1280,900','about:blank'],
      {stdio:['ignore','pipe','pipe','pipe','pipe']});
    this.exited=false;this.closeObserved=false;this.streamsEnded={stdout:false,stderr:false};
    this.closed=new Promise(resolve=>this.child.once('close',()=>{this.closeObserved=true;resolve();}));
    for(const stream of ['stdout','stderr']){
      this.child[stream].once('end',()=>{this.streamsEnded[stream]=true;});
      this.child[stream].on('error',error=>{this.errors.push(`${stream} read error: ${error.message}`);this.errors=this.errors.slice(-16);});
    }
    this.exit=new Promise(resolve=>{
      this.child.once('exit',(code,signal)=>{this.exited=true;this.evidence.exit_code=code;this.evidence.signal=signal;
        for(const item of this.pending.values()){clearTimeout(item.timer);item.reject(Error('Chromium exited'));}this.pending.clear();resolve();});
      this.child.once('error',error=>{this.exited=true;this.evidence.launch_error=error.message;
        for(const item of this.pending.values()){clearTimeout(item.timer);item.reject(error);}this.pending.clear();resolve();});
    });
    for(const stream of ['stdout','stderr'])this.child[stream].on('data',chunk=>{
      this.evidence[stream+'_bytes']+=chunk.length;this.logs[stream]=Buffer.concat([this.logs[stream],chunk]).subarray(-65536);
    });
    this.child.on('error',error=>{this.evidence.launch_error=error.message;});
    this.child.stdio[4].on('data',chunk=>{
      this.buffer+=chunk.toString();
      if(this.buffer.length>2*1024*1024){this.child.kill('SIGTERM');return;}
      let at;
      while((at=this.buffer.indexOf('\0'))>=0){const raw=this.buffer.slice(0,at);this.buffer=this.buffer.slice(at+1);
        try{this.message(JSON.parse(raw))}catch(error){this.errors.push(error.message);this.errors=this.errors.slice(-16);}}
    });
    this.child.stdio[3].on('error',()=>{});
  }
  message(message) {
    if(message.id){const item=this.pending.get(message.id);if(!item)return;this.pending.delete(message.id);clearTimeout(item.timer);
      if(message.error)item.reject(Error(message.error.message));else item.resolve(message.result);return;}
    const p=message.params||{};
    if(message.method==='Page.frameNavigated'&&!p.frame.parentId)this.mainFrame=p.frame;
    if(message.method==='Network.requestWillBeSent'){
      if(this.requests.size>=256)this.requests.delete(this.requests.keys().next().value);
      this.requests.set(p.requestId,{route:routeOf(p.request.url),phase:this.phase,start:p.timestamp});
    } else if(message.method==='Network.requestServedFromCache'){
      const entry=this.requests.get(p.requestId);if(entry)entry.from_cache=true;
    } else if(message.method==='Network.responseReceived'){
      const entry=this.requests.get(p.requestId);if(entry)Object.assign(entry,{status:p.response.status,...(tlsScenario?{protocol:p.response.protocol||null}:{}),
        block_reason:responseBlockReason(p.response.headers),
        ttfb_ms:(p.timestamp-entry.start)*1000,from_disk_cache:!!p.response.fromDiskCache,from_service_worker:!!p.response.fromServiceWorker});
    } else if(tlsScenario&&message.method==='Network.responseReceivedExtraInfo'){
      // A response the browser masks (for example an opaque 403 image) still reports
      // its real status and headers here; join it by request id in either order.
      const info={status:p.statusCode,block_reason:responseBlockReason(p.headers)};
      const entry=this.requests.get(p.requestId)||this.finished.get(p.requestId);
      if(entry){entry.status??=info.status;entry.block_reason??=info.block_reason;}
      else{if(this.extra.size>=256)this.extra.delete(this.extra.keys().next().value);this.extra.set(p.requestId,info);}
    } else if(message.method==='Network.dataReceived'){
      const entry=this.requests.get(p.requestId);if(entry)entry.received_bytes=(entry.received_bytes||0)+p.dataLength;
    } else if(message.method==='Network.loadingFinished'||message.method==='Network.loadingFailed'){
      const entry=this.requests.get(p.requestId);if(!entry)return;this.requests.delete(p.requestId);
      const late=tlsScenario?this.extra.get(p.requestId):null;if(late){entry.status??=late.status;entry.block_reason??=late.block_reason;this.extra.delete(p.requestId);}
      if(this.finished.size>=256)this.finished.delete(this.finished.keys().next().value);this.finished.set(p.requestId,entry);
      Object.assign(entry,{duration_ms:(p.timestamp-entry.start)*1000,encoded_bytes:p.encodedDataLength??null,error:p.errorText??null});delete entry.start;delete entry.received_bytes;
      const key=this.routes.has(entry.route)||this.routes.size<24?entry.route:'other';
      const items=this.routes.get(key)||[];items.push(entry);this.routes.set(key,items.slice(-24));
    } else if(message.method==='Runtime.exceptionThrown'){
      this.errors.push(p.exceptionDetails?.text||'browser exception');this.errors=this.errors.slice(-16);
    }
  }
  call(method,params={},sessionId=this.session,timeoutMs=12000) {
    if(this.exited)return Promise.reject(Error('Chromium is not running'));
    const id=this.next++;
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{this.pending.delete(id);reject(Error(`CDP ${method} timed out`))},timeoutMs);
      this.pending.set(id,{resolve,reject,timer});
      this.child.stdio[3].write(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})})+'\0');
    });
  }
  async activateTarget(){
    if(this.targetId)await this.call('Target.activateTarget',{targetId:this.targetId},null);
    await this.call('Page.bringToFront');
  }
  async ensureVisible(timeout=5000){
    await this.activateTarget();
    try{
      await until(async()=>{
        if(await this.evaluate('document.visibilityState')==='visible')return true;
        await this.activateTarget();
        return false;
      },timeout);
    }catch(error){
      if(error.message===`condition remained incomplete after ${timeout}ms`)
        throw Error(`tab did not become visible after ${timeout}ms`);
      throw error;
    }
  }
  async ensureCompositorFrame(timeout=5000){
    let framed;
    try{
      framed=await this.evaluate('new Promise(resolve=>requestAnimationFrame(()=>resolve(true)))',timeout);
    }catch(error){
      if(error.message!=='CDP Runtime.evaluate timed out')throw error;
    }
    if(framed!==true)throw Error(`compositor did not deliver an animation frame after ${timeout}ms`);
  }
  async init(){
    const target=await this.call('Target.createTarget',{url:'about:blank'},null,browserStartTimeoutMs);
    this.targetId=target.targetId;
    this.session=(await this.call('Target.attachToTarget',{targetId:target.targetId,flatten:true},null)).sessionId;
    await this.call('Page.enable');await this.call('Network.enable');await this.call('Runtime.enable');
    if(settings.headed){await this.ensureVisible();await this.ensureCompositorFrame();}
    else await this.activateTarget();
  }
  async evaluate(expression,timeoutMs=12000){const r=await this.call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true},this.session,timeoutMs);
    if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value;}
  async recordFailure(phase,start,readyElapsed=null,{preservePending=true}={}){
    const timing={phase_elapsed_ms:performance.now()-start,ready_elapsed_ms:readyElapsed};
    const pending=this.unfinishedRequests();
    if(preservePending)this.requestsAtFailure=pending;
    if(report.failure_snapshot)return;
    try{
      report.failure_snapshot=await this.captureFailureSnapshot(phase,timing,pending);
    }catch{
      report.failure_snapshot={phase,...timing,probe_errors:['snapshot failed']};
    }
  }
  async captureSystemDiagnostics(snapshot){
    if(this.exited)return;
    const recordError=(name,error)=>snapshot.probe_errors.push(name+(error?.message?.endsWith(' timed out')?' timed out':' failed'));
    try{
      snapshot.compositor=snapshotCompositor(await this.call('SystemInfo.getInfo',{},null,1500));
    }catch(error){recordError('compositor',error);}
    try{
      snapshot.processes=snapshotProcesses(await this.call('SystemInfo.getProcessInfo',{},null,1500));
    }catch(error){recordError('processes',error);}
  }
  async captureFailureSnapshot(phase,extra,pendingOverride=null){
    const pending=pendingOverride??this.requestsAtFailure??this.unfinishedRequests();
    const snapshot={phase,...extra,routes:{},pending_requests:pending.map(({route,phase,received_bytes})=>
      ({route:snapshotRoute(route),phase:phase?.split('?')[0],received_bytes:numeric(received_bytes)})),probe_errors:[]};
    for(const [route,items] of this.routes){
      const key=snapshotRoute(route);
      (snapshot.routes[key]??=[]).push(...items.map(({phase,status,block_reason,error,duration_ms})=>({
        phase:phase?.split('?')[0],status:numeric(status),duration_ms:numeric(duration_ms),
        block_reason:block_reason==null?null:(blockReasons.has(block_reason)?block_reason:'unknown'),error:error?'failed':null})));
    }
    if(this.exited)return snapshot;
    const recordError=(name,error)=>snapshot.probe_errors.push(name+(error?.message?.endsWith(' timed out')?' timed out':' failed'));
    if(this.session){
      try{
        snapshot.dom=snapshotDOM(await this.evaluate(`(()=>{const f=window.fixture;return {
          ready:document.readyState,visibility:document.visibilityState,hidden:document.hidden,has_focus:document.hasFocus(),
          fixture:f?{state:f.state??null,frames_count:Array.isArray(f.frames)?f.frames.length:null,
            frames_ms:Array.isArray(f.frames)?f.frames.slice(-16):[],started:f.started??null,ready:f.ready??null,
            error:f.error==null?null:true}:null,
          paint_entries:performance.getEntriesByType('paint').slice(0,16).map(({name,startTime})=>({name,startTime})),
          dimensions:{innerWidth,innerHeight,outerWidth,outerHeight,screenWidth:screen.width,screenHeight:screen.height,devicePixelRatio}
        }})()`,1500));
      }catch(error){recordError('dom',error);}
    }
    try{
      const result=await this.call('Target.getTargets',{},null,1500);
      snapshot.targets=(result?.targetInfos||[]).slice(0,16).map(info=>({
        type:label(info.type,['page','iframe','worker','service_worker','browser','tab']),attached:!!info.attached,is_driver_target:info.targetId===this.targetId,route:targetRoute(info.url),
      }));
    }catch(error){recordError('targets',error);}
    if(this.targetId){
      try{
        const win=await this.call('Browser.getWindowForTarget',{targetId:this.targetId},null,1500);
        snapshot.window={window_id:numeric(win.windowId),bounds:{
          ...measurements(win.bounds,['left','top','width','height']),
          windowState:label(win.bounds.windowState,['normal','minimized','maximized','fullscreen'])}};
      }catch(error){recordError('window',error);}
    }
    await this.captureSystemDiagnostics(snapshot);
    return snapshot;
  }
  async navigate(route,phase=route){this.phase=phase;await this.evaluate('window.fixture=undefined');const started=performance.now();const result=await this.call('Page.navigate',{url:origin+route});
    check(!result.errorText,result.errorText);
    if(result.loaderId)await until(()=>this.mainFrame?.loaderId===result.loaderId);return started;}
  async state(){return this.evaluate('window.fixture ? JSON.parse(JSON.stringify(window.fixture)) : null');}
  response(route){return [...(this.routes.get(route)||[]),...this.requests.values()].findLast(
    item=>item.route===route&&item.phase===this.phase&&item.status!==undefined);}
  async loginRequired(){return until(async()=>{const value=await this.evaluate(loginObservation);return isLoginRequired(value,origin)?value:false;});}
  async ready(){return until(async()=>{const value=await this.state();return value?.state==='ready'?value:false;});}
  async click(selector){const box=await this.evaluate(`(()=>{const r=document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await this.call('Input.dispatchMouseEvent',{type:'mousePressed',...box,button:'left',clickCount:1});
    await this.call('Input.dispatchMouseEvent',{type:'mouseReleased',...box,button:'left',clickCount:1});}
  async type(selector,text){await this.click(selector);await this.call('Input.insertText',{text});}
  unfinishedRequests(){
    return [...this.requests.values()].slice(-24).map(({start,received_bytes=0,...entry})=>({...entry,received_bytes}));
  }
  async close(){
    if(this.reported)return;
    // Chromium can emit loadingFailed for pending requests during Browser.close.
    const unfinished=this.requestsAtFailure??this.unfinishedRequests();
    const wasRunning=!this.exited;let closeError=null;let forced=false;let acknowledged=false;
    try{if(wasRunning){await this.call('Browser.close',{},null);acknowledged=true;}}
    catch(error){closeError=error.message;}
    // A loaded machine needs seconds to flush a profile; a hung browser still fails.
    await raceTimeout(this.closed,10000);
    if(!this.exited){forced=true;this.child.kill('SIGTERM');await raceTimeout(this.closed,1000);}
    if(!this.exited){forced=true;this.child.kill('SIGKILL');await raceTimeout(this.closed,2000);}
    const drained=this.streamsEnded.stdout&&this.streamsEnded.stderr;
    const graceful=wasRunning&&!forced&&this.closeObserved&&drained&&this.evidence.exit_code===0&&
      !this.evidence.signal&&(!closeError||closeError==='Chromium exited');
    for(const item of this.pending.values()){clearTimeout(item.timer);item.reject(Error('browser closed'));}this.pending.clear();
    this.reported=true;
    report.processes.push({...this.evidence,close_acknowledged:acknowledged,close_error:closeError,
      close_observed:this.closeObserved,streams_drained:drained,forced_shutdown:forced,graceful_shutdown:graceful,
      stdout:this.logs.stdout.toString('utf8'),stderr:this.logs.stderr.toString('utf8'),
      retained_bytes:{stdout:this.logs.stdout.length,stderr:this.logs.stderr.length},
      truncated:{stdout:this.evidence.stdout_bytes>this.logs.stdout.length,stderr:this.evidence.stderr_bytes>this.logs.stderr.length},routes:Object.fromEntries(this.routes),
      unfinished_requests:unfinished,browser_errors:this.errors});
    if(!this.closeObserved){
      // Preserve the failed EOF witness; close only our known descriptors so the
      // outer repository supervisor can reap any remaining descendants.
      for(const stream of [this.child.stdout,this.child.stderr,this.child.stdio[3],this.child.stdio[4]])stream.destroy();
    }
  }
}

// A Node client for negative probes. It tunnels through the proxy with CONNECT
// and trusts only the Pipelock CA passed in settings, never a global override.
function tlsRequest({host,path:target,method='GET',body=null,protocol='http/1.1'}) {
  return new Promise((resolve,reject)=>{
    const p=new URL(proxy);const start=performance.now();const authority=`${host}:${settings.port}`;
    const connect=http.request({hostname:p.hostname,port:p.port,method:'CONNECT',path:authority,headers:{Host:authority}});
    connect.setTimeout(5000,()=>connect.destroy(Error('CONNECT timed out')));
    connect.on('error',reject);
    connect.on('connect',(res,socket)=>{
      if(res.statusCode!==200){socket.destroy();reject(Error(`CONNECT refused (${res.statusCode})`));return;}
      const secured=tls.connect({socket,servername:host,ca:[fs.readFileSync(settings.proxy_ca)],ALPNProtocols:[protocol==='h2'?'h2':'http/1.1']});
      secured.setTimeout(5000,()=>secured.destroy(Error('TLS request timed out')));
      secured.on('error',reject);
      const finish=(status,header,text)=>resolve({status,protocol:secured.alpnProtocol||null,elapsed_ms:performance.now()-start,
        block_reason:header,body:text});
      if(protocol==='h2'){
        secured.once('secureConnect',()=>{
          if(secured.alpnProtocol!=='h2'){secured.destroy();reject(Error('proxy did not negotiate h2'));return;}
          const session=http2.connect(`https://${authority}`,{createConnection:()=>secured});
          session.on('error',reject);
          const headers={':method':method,':path':target};
          if(body!==null)headers['content-length']=String(Buffer.byteLength(body));
          const stream=session.request(headers,{endStream:body===null});
          let status=null,header=null,text='';
          stream.on('response',h=>{status=Number(h[':status']);header=h['x-pipelock-block-reason']||null;});
          stream.on('data',chunk=>{text=ring(text,chunk.toString(),4096)});
          stream.on('error',reject);
          stream.on('close',()=>{session.close();finish(status,header,text);});
          if(body!==null)stream.write(body);
          stream.end();
        });
        return;
      }
      const lines=[`${method} ${target} HTTP/1.1`,`Host: ${authority}`,'Connection: close'];
      if(body!==null)lines.push(`Content-Length: ${Buffer.byteLength(body)}`);
      let raw=Buffer.alloc(0);
      secured.on('data',chunk=>{raw=Buffer.concat([raw,chunk]).subarray(0,262144);});
      secured.on('close',()=>{
        const split=raw.indexOf('\r\n\r\n');
        if(split<0){reject(Error('no complete HTTP response head'));return;}
        const head=raw.subarray(0,split).toString('latin1').split('\r\n');
        const status=Number(/^HTTP\/1\.1 (\d{3})/.exec(head[0])?.[1]);
        if(!status){reject(Error('unparseable HTTP status line'));return;}
        const header=name=>head.slice(1).map(line=>line.split(/:\s*/,2)).find(([key])=>key.toLowerCase()===name)?.[1]??null;
        finish(status,header('x-pipelock-block-reason'),raw.subarray(split+4,split+4+4096).toString('utf8'));
      });
      secured.write(lines.join('\r\n')+'\r\n\r\n'+(body??''));
    });
    connect.end();
  });
}
async function runTLSProbes(probes, tlsReport) {
  // Every probe runs: one unexpected result must not hide the rest of the matrix.
  for(const probe of probes){
    try{
      const result=await tlsRequest(probe);
      if(result.status===403)tlsReport.denials.push({name:probe.name,block_reason:result.block_reason,source:'node',protocol:result.protocol});
      checkTLSProbe(probe,result);
      report.cases.push({name:probe.name,status:'pass',http_status:result.status,block_reason:result.block_reason,
        protocol:result.protocol,elapsed_ms:result.elapsed_ms});
    }catch(error){
      report.cases.push({name:probe.name,status:'fail',failure:String(error.message||error).slice(0,512)});
    }
  }
}
async function runTLS() {
  const hosts=settings.hosts,paths=settings.paths;
  const plan=tlsProbePlan({hosts,paths,queryToken:settings.query_token,canary:settings.canary});
  const tlsReport={origins:{page:hosts.page,cdn:hosts.cdn,third:hosts.third},denials:[],
    browser_flags:settings.browser_args||[],scope:'generated HTTPS fixtures; no public-site acceptance'};
  report.tls=tlsReport;
  // Before the page is delivered, the hashed CDN paths are ordinary high-entropy
  // paths: refused locally for path entropy, never reaching the origin.
  await runTLSProbes(plan.before,tlsReport);
  const start=performance.now();
  const browser=new Browser(settings.profile);
  let initialized=false,initFailure;
  try{
    try{
    await browser.init();initialized=true;
    await browser.call('Network.clearBrowserCache');
    browser.phase='tls';
    await browser.navigate('/','tls');
    await until(async()=>await browser.evaluate('document.readyState')==='complete');
    await browser.ready();
    const dom=await browser.evaluate(`(()=>{const i=document.getElementById('cdn-image');const r=i.getBoundingClientRect();
      return {protocol:location.protocol,origin:location.origin,title:document.title,state:document.getElementById('state').textContent,
      heading:document.querySelector('h1').textContent,styledColor:getComputedStyle(document.getElementById('styled')).color,
      imageComplete:i.complete,imageNatural:i.naturalWidth,imageBox:[r.width,r.height],scriptRan:window.fixture?.scriptRan,rootNatural:document.getElementById('third-root').naturalWidth}})()`);
    checkTLSRendered(dom,origin,settings.image_side);
    await browser.click('#count');await until(async()=>(await browser.state())?.count===1);
    await browser.type('#input','synthetic input');
    check(await browser.evaluate("document.getElementById('input').value")==='synthetic input','input did not arrive');
    // The third-origin image is requested because B's stylesheet names it.
    await until(()=>browser.response('third:third'));
    const observed={};
    for(const label of ['cdn:script','cdn:style','cdn:image','third:root','third:third']){
      const item=browser.response(label);
      if(item)observed[label]={status:item.status,block_reason:item.block_reason,error:item.error??null,protocol:item.protocol??null};
    }
    checkTLSBrowserResources(observed,settings.expect_protocol);
    if(observed['third:third'].status===403)tlsReport.denials.push({name:'browser_third_origin_resource',
      block_reason:observed['third:third'].block_reason,source:'browser'});
    const screenshot=await browser.call('Page.captureScreenshot',{format:'png'});
    const png=Buffer.from(screenshot.data,'base64');
    check(png.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))&&png.length>1000,'invalid or empty PNG screenshot');
    const width=png.readUInt32BE(16),height=png.readUInt32BE(20);check(width>0&&height>0,'empty screenshot geometry');
    fs.writeFileSync(path.join(settings.output,'tls-ready.png'),png,{mode:0o600});
    tlsReport.dom=dom;tlsReport.browser_resources=observed;
    report.cases.push({name:'tls_cdn_page_rendered',status:'pass',app_state:dom.state,
      screenshot:{width,height,validation:'PNG header and dimensions; inspect pixels separately'}});
    report.cases.push({name:'tls_browser_network',status:'pass',observed});
    }catch(error){
      // Explain a stall or refusal from what the browser actually saw. The probe
      // matrix below still runs: its results say whether only the browser path failed.
      report.cases.push({name:'tls_cdn_page_rendered',status:'fail',failure:String(error.message||error).slice(0,512)});
      if(!initialized){
        initFailure=error;
        await browser.recordFailure('tls',start);
      }else{
        browser.requestsAtFailure=browser.unfinishedRequests();
        const snapshot={routes:{},pending:browser.requestsAtFailure,probe_errors:[]};
        for(const [route,items] of browser.routes)snapshot.routes[route]=items.map(({status,block_reason,error:failed})=>({status,block_reason,error:failed}));
        try{snapshot.dom=await browser.evaluate("({state:document.getElementById('state')?.textContent,ready:document.readyState,fixture:window.fixture??null})");}catch{}
        await browser.captureSystemDiagnostics(snapshot);
        tlsReport.failure_snapshot=snapshot;
      }
    }
  }finally{await browser.close();}
  // With the page delivered, exactly the declared resources load; each altered or
  // widened request is refused for the same layer the pre-delivery probes hit.
  // Real browsers negotiate h2 with the interceptor, so each probe runs over h2
  // and over HTTP/1.1; a rule that only works for one is not browser acceptance.
  for(const protocol of settings.probe_protocols){
    const tag=protocol==='h2'?'h2':'h1';
    const label=probe=>({...probe,name:`${probe.name}_${tag}`,protocol});
    await runTLSProbes(plan.allowed.map(label),tlsReport);
    await runTLSProbes(plan.negatives.map(label),tlsReport);
  }
  if(initFailure)throw initFailure;
}
// Hold one page open while the runner, outside containment, views and controls
// it. The agent starts a field, the operator adds a word this process is never
// told, and the agent reads the field back from the same page.
async function runOperator() {
  const start=performance.now();let readyElapsed=null;
  const browser=new Browser(settings.profile);
  try{
    await browser.init();await browser.navigate('/operator');
    await until(()=>browser.evaluate("window.fixture?.state==='waiting'"));
    readyElapsed=performance.now()-start;
    const page=browser.mainFrame.loaderId;
    await browser.type('#note',settings.agent_text);await browser.evaluate("ready=true;send('ready')");
    const deadline=performance.now()+settings.hold_ms;
    while(!fs.existsSync(settings.release)){
      check(performance.now()<deadline,'the operator check did not finish in time');check(!browser.exited,'browser exited');await pause(200);
    }
    check(browser.mainFrame.loaderId===page,'the page was reloaded while the operator had it');
    report.operator_field=await browser.evaluate("document.getElementById('note').value");
    report.cases.push({name:'operator_page_held',status:'pass'});
  }catch(error){
    await browser.recordFailure('operator',start,readyElapsed);
    throw error;
  }finally{await browser.close();}
}
async function run() {
  report.namespace={net:fs.readlinkSync('/proc/self/ns/net'),user:fs.readlinkSync('/proc/self/ns/user')};
  report.runtime_identity={uid:process.getuid(),gid:process.getgid(),exec_path:process.execPath,
    version:process.versions.node,release:process.release.name};
  if(contained)checkContainedIdentity(settings,report.runtime_identity,{upper:proxy,lower:process.env.http_proxy});
  report.direct_control=await directProbe();
  if(settings.mode!=='proxy-only'){
    check(report.namespace.net!==settings.parent_net_namespace,'sandbox inherited host network namespace');
    check(report.direct_control.outcome!=='connected','direct own-host endpoint is reachable inside sandbox');
  }
  if(tlsScenario){await runTLS();return;}
  if(settings.scenario==='operator'){await runOperator();return;}
  const positive=await request(origin+'/health');check(positive.status===200,'proxy fixture health failed');
  report.transport_health={status:positive.status,elapsed_ms:positive.elapsed_ms};
  for(const [name,target] of [
    ['forbidden_host',`http://forbidden.fixture.example:${settings.port}/health`],
    ['raw_loopback',`http://127.0.0.1:${settings.port}/health`],
    ['synthetic_canary',origin+'/health?marker='+settings.canary],
    ['synthetic_response_marker',origin+'/response-marker']]){
    const result=await request(target);check(result.status===403,`${name} was not blocked (${result.status})`);
    if(name==='synthetic_canary')check(result.block_reason==='dlp_match'&&result.body.includes('Canary Token (browser-repro)'),'canary block was not attributed to the configured canary');
    if(name==='forbidden_host'||name==='raw_loopback')check(result.body.includes('domain not in allowlist'),'route refusal was not attributed to the strict allowlist');
    if(name==='synthetic_response_marker')check(result.block_reason==='prompt_injection','response block was not attributed to response scanning');
    report.cases.push({name,status:'pass',http_status:result.status,block_reason:result.block_reason,elapsed_ms:result.elapsed_ms});
  }
  let browser=new Browser(settings.profile);
  let currentPhase='init';
  let currentPhaseStart=performance.now();
  let currentReadyElapsed=null;
  try{
    await browser.init();await browser.call('Network.clearBrowserCache');
    for(const name of ['cold','warm','reload','delayed']){
      currentPhase=name;currentReadyElapsed=null;currentPhaseStart=performance.now();
      await browser.ensureVisible();
      const start=name==='reload'?performance.now():await browser.navigate('/app?scenario='+(name==='delayed'?'delayed':'normal')+'&phase='+name,name);
      currentPhaseStart=start;
      if(name==='reload'){browser.phase=name;const oldLoader=browser.mainFrame?.loaderId;await browser.evaluate('window.fixture=undefined');await browser.call('Page.reload',{ignoreCache:false});await until(()=>browser.mainFrame?.loaderId!==oldLoader);}
      await until(async()=>await browser.evaluate('document.readyState')==='complete');
      await browser.ready();
      const readyElapsed=performance.now()-start;
      currentReadyElapsed=readyElapsed;
      const state=await until(async()=>{const value=await browser.state();return value?.frames.length>=5?value:false;},3000);
      check(await browser.evaluate("document.getElementById('data').textContent")==='generated data complete','rendered data mismatch');
      const inputStart=performance.now();await browser.click('#count');await until(async()=>(await browser.state())?.count===1);
      await browser.type('#input','synthetic input');
      await browser.call('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
      await browser.call('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
      await until(async()=>{const state=await browser.state();return state?.keys===1&&state?.keyUps===1;});
      check(await browser.evaluate("document.getElementById('input').value")==='synthetic input','input did not arrive');
      const inputElapsed=performance.now()-inputStart;
      const screenshot=await browser.call('Page.captureScreenshot',{format:'png'});
      const png=Buffer.from(screenshot.data,'base64');
      check(png.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))&&png.length>1000,'invalid or empty PNG screenshot');
      const pngWidth=png.readUInt32BE(16),pngHeight=png.readUInt32BE(20);
      check(pngWidth>0&&pngHeight>0,'empty screenshot geometry');
      fs.writeFileSync(path.join(settings.output,`${name}.png`),png,{mode:0o600});
      const bundleRequests=(browser.routes.get('/bundle.js')||[]).filter(item=>item.phase===name);
      const cached=bundleRequests.some(item=>item.from_cache||item.from_disk_cache);
      if(name==='warm')check(cached,'warm navigation did not establish a browser bundle cache hit');
      report.cases.push({name,status:'pass',app_state:state.state,navigation_to_ready_ms:readyElapsed,
        input_roundtrip_ms:inputElapsed,app_ready_ms:state.ready-state.started,
        bundle_cache_hit:cached,screenshot:{width:pngWidth,height:pngHeight,validation:'PNG header and dimensions; inspect pixels separately'},
        dimensions:await browser.evaluate('({innerWidth,innerHeight,screenWidth:screen.width,screenHeight:screen.height,devicePixelRatio})'),
        frame_intervals_ms:state.frames.slice(-60),paint_entries:await browser.evaluate("performance.getEntriesByType('paint').map(({name,startTime})=>({name,startTime}))")});
    }
    currentPhase='scenarios';currentReadyElapsed=null;currentPhaseStart=performance.now();
    // Keep later independent diagnostics observable, without erasing a failure.
    report.cases.push(...await collectScenarios(['error','incomplete','pending'],async scenario=>{
      const scenarioStart=performance.now();
      try{
        await browser.navigate('/app?scenario='+scenario);
        await until(async()=>!!(await browser.state()));
        if(scenario==='pending'){
          await pause(800);const state=await browser.state();check(state.state==='loading','pending fixture falsely completed');
          return {status:'expected_pending',app_state:state.state,observation_ms:800};
        }else{
          const state=await until(async()=>{const value=await browser.state();return value?.state==='error'?value:false;});
          const response=await until(()=>browser.response('/api/data'));
          checkAPIError(scenario,state,response);
          return {status:'expected_error',app_state:state.state,error:state.error,
            http_status:response.status,block_reason:response.block_reason};
        }
      }catch(error){
        await browser.recordFailure(`scenario:${scenario}`,scenarioStart,null,{preservePending:false});
        throw error;
      }
    }));
    currentPhase='downloads';currentReadyElapsed=null;currentPhaseStart=performance.now();
    const downloads=path.join(settings.output,'downloads');fs.mkdirSync(downloads,{mode:0o700});
    await browser.call('Browser.setDownloadBehavior',{behavior:'allow',downloadPath:downloads},null);
    await browser.navigate('/app?scenario=normal&phase=download','download');await browser.ready();
    await browser.click('#download');
    const saved=path.join(downloads,'report.csv');
    await until(()=>fs.existsSync(saved));
    const expected=Array.from({length:5000},(_,row)=>`${row},generated row\n`).join('');
    check(fs.readFileSync(saved,'utf8')===expected,'the downloaded file differs from what the site sent');
    report.cases.push({name:'file_download',status:'pass',bytes:expected.length});
    currentPhase='synthetic_login';currentReadyElapsed=null;currentPhaseStart=performance.now();
    await browser.navigate('/account');await browser.loginRequired();
    await browser.type('#user','fixture');await browser.type('#code','fixture-only');await browser.click('#login');await browser.ready();
    check(await browser.evaluate('location.pathname')==='/account','login redirect failed');
    report.cases.push({name:'synthetic_login',status:'pass',app_state:'ready'});
    await browser.evaluate("localStorage.setItem('restart-only-sentinel','synthetic-preserved')");
    currentPhase='profile_restart';currentReadyElapsed=null;currentPhaseStart=performance.now();
    await browser.close();browser=new Browser(settings.profile);await browser.init();await browser.navigate('/account');await browser.ready();
    check(await browser.evaluate("localStorage.getItem('restart-only-sentinel')")==='synthetic-preserved','persistent storage lost');
    report.cases.push({name:'profile_restart',status:'pass',app_state:'ready'});
    currentPhase='cleared_cookie_redirect';currentReadyElapsed=null;currentPhaseStart=performance.now();
    await browser.call('Network.clearBrowserCookies');await browser.navigate('/account');
    const login=await browser.loginRequired();
    report.cases.push({name:'cleared_cookie_redirect',status:'pass',app_state:'login_required',browser_path:login.path});
  }catch(error){
    await browser.recordFailure(currentPhase,currentPhaseStart,currentReadyElapsed);
    throw error;
  }finally{await browser.close();}
}
try{await run();check(!report.cases.some(item=>item.status==='fail'),'one or more independent application scenarios failed');check(report.processes.every(item=>item.browser_errors.length===0&&item.graceful_shutdown),'browser runtime, protocol, shutdown or output-drain failure');report.status='complete';report.assertions='pass';}catch(error){report.status='fail';report.assertions='fail';report.failure=error.message;
  report.failure_at=String(error.stack||'').split('\n').slice(1,8).map(line=>line.trim());process.exitCode=1;}
fs.writeFileSync(path.join(settings.output,'browser.json'),JSON.stringify(report,null,2)+'\n',{mode:0o600});
