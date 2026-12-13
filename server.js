'use strict';
/*
 * Remote Browser v2 — private server-side web browser / reverse proxy.
 * Pages, AJAX, forms and downloads are fetched by this server, so sites
 * see the hosting server's region/IP. Built for ASP.NET Core ERPs
 * (antiforgery tokens, Select2, DataTables) as well as general browsing.
 * No credentials, cookies or form data are logged anywhere.
 */
const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const dns = require('dns').promises;

const VERSION = '3.1.0';
// Access password removed at the owner's request (2026-12-12). Anyone with
// the link can use the browser; per-visitor anonymous sessions still keep
// each person's site/ERP cookies separate. Set to true to restore the gate.
const REQUIRE_PASSWORD = false;
// Dedicated ERP sites: these hostnames act as the ERP itself — the root
// opens the ERP directly, paths are preserved (ideas1.hmza.store/Production/…
// shows in the address bar), the ERP IP is hidden, and there is no browser
// chrome/address bar. RB_DEDICATED_MAP is a local-test override only.
const DEDICATED_HOSTS = {
  'ideas1.hmza.store': 'http://202.141.225.82:8080',
  'ideas2.hmza.store': 'http://202.141.225.82:7070'
};
try {
  if (process.env.RB_DEDICATED_MAP) Object.assign(DEDICATED_HOSTS, JSON.parse(process.env.RB_DEDICATED_MAP));
} catch (_) {}
function requestHost(req) {
  return String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0].trim().split(':')[0].toLowerCase();
}
function dedicatedOrigin(req) {
  return DEDICATED_HOSTS[requestHost(req)] || null;
}
const PORT = process.env.PORT || 3000;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const MAX_BODY = 20 * 1024 * 1024;        // uploads
const MAX_REWRITE = 12 * 1024 * 1024;     // HTML/CSS buffered for rewriting
const MAX_STREAM = 200 * 1024 * 1024;     // downloads / media streamed

// ---------- persistent state (access-password hash + session secret) ----------
// /tmp first: a redeploy replaces the app directory, /tmp usually survives.
const DATA_CANDIDATES = [
  process.env.DATA_FILE,
  '/tmp/remote-browser-data.json',
  path.join(__dirname, 'data.json')
].filter(Boolean);
let state = { passwordHash: null, salt: null, secret: crypto.randomBytes(32).toString('hex') };
let dataFile = null;
for (const f of DATA_CANDIDATES) {
  try {
    if (fs.existsSync(f)) { state = { ...state, ...JSON.parse(fs.readFileSync(f, 'utf8')) }; dataFile = f; break; }
  } catch (_) {}
}
function saveState() {
  let ok = false;
  for (const f of DATA_CANDIDATES) {
    try { fs.writeFileSync(f, JSON.stringify(state), { mode: 0o600 }); dataFile = f; ok = true; } catch (_) {}
  }
  return ok;
}
if (!dataFile) saveState();

// ---------- helpers ----------
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      const raw = part.slice(i + 1).trim();
      try { out[part.slice(0, i).trim()] = decodeURIComponent(raw); }
      catch (_) { out[part.slice(0, i).trim()] = raw; }
    }
  }
  return out;
}
function sign(v) { return crypto.createHmac('sha256', state.secret).update(v).digest('hex'); }
function isHttps(req) {
  return String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
}
function makeSession(req, res) {
  const id = crypto.randomBytes(18).toString('hex');
  const val = id + '.' + sign(id);
  const cookie = `rb_session=${encodeURIComponent(val)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${30 * 24 * 3600}${isHttps(req) ? '; Secure' : ''}`;
  res.setHeader('Set-Cookie', cookie);
  res._rbSessionCookie = cookie;
  return id;
}
function ensureSession(req, res, sid) {
  return sid || makeSession(req, res);
}
function sessionId(req) {
  const v = parseCookies(req).rb_session || '';
  const [id, sig] = v.split('.');
  if (!id || !sig) return null;
  try { if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(sign(id)))) return null; }
  catch (_) { return null; }
  return id;
}
function hashPassword(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString('hex'); }
function checkPassword(pw) {
  if (!state.passwordHash || !state.salt) return false;
  try { return crypto.timingSafeEqual(Buffer.from(hashPassword(pw, state.salt)), Buffer.from(state.passwordHash)); }
  catch (_) { return false; }
}
function sendHtml(res, code, html, extra = {}) {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow', ...extra });
  res.end(html);
}
function sendJson(res, code, obj, extra = {}) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra });
  res.end(JSON.stringify(obj));
}
function redirect(res, to, status = 302, extra = {}) {
  res.writeHead(status, { Location: to, 'Cache-Control': 'no-store', ...extra });
  res.end();
}
function readBody(req, limit = MAX_BODY) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > limit) { reject(new Error('Request too large (limit ' + Math.round(limit / 1048576) + ' MB)')); req.destroy(); }
      else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
const hits = new Map();
function rateLimited(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now); hits.set(key, arr);
  if (hits.size > 5000) hits.clear();
  return arr.length > max;
}
const clientIp = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
function isAjax(req) {
  const xrw = String(req.headers['x-requested-with'] || '').toLowerCase();
  const accept = String(req.headers.accept || '').toLowerCase();
  const mode = String(req.headers['sec-fetch-mode'] || '');
  const dest = String(req.headers['sec-fetch-dest'] || '');
  return xrw === 'xmlhttprequest' || accept.includes('application/json') ||
    (mode === 'cors' && (dest === '' || dest === 'empty'));
}

// ---------- SSRF protection ----------
function isPrivateIp(ip) {
  if (!ip) return true;
  ip = ip.replace(/^::ffff:/i, '');
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||
      p[0] >= 224;
  }
  const low = ip.toLowerCase();
  return low === '::1' || low.startsWith('fe80') || low.startsWith('fc') || low.startsWith('fd') || low === '::';
}
async function assertPublicUrl(u) {
  if (!['http:', 'https:', 'ws:', 'wss:'].includes(u.protocol)) throw new Error('Only http/https URLs are allowed');
  // Local integration tests only. Never set this in production.
  if (process.env.RB_ALLOW_PRIVATE_TARGETS === '1') return;
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) throw new Error('Blocked host');
  if (net.isIP(host)) { if (isPrivateIp(host)) throw new Error('Blocked private address'); return; }
  const records = await dns.lookup(host, { all: true });
  if (!records.length || records.some(r => isPrivateIp(r.address))) throw new Error('Blocked private address');
}

// ---------- cookie jar (per access session, in memory only) ----------
// Host-only cookies are scoped to the exact origin, so the ERP on :8080
// and the ERP on :7070 keep separate sessions in the same browser.
// Cookies with an explicit Domain attribute are scoped to that domain.
const jars = new Map();          // sid -> Map(scope -> Map(name -> {value, expires}))
const browserCookieNames = new Map(); // sid -> Set(names passed through to the browser)
const browserCookieOrigins = new Map(); // sid -> Map(name -> Set(origin))
function jarFor(sid) { if (!jars.has(sid)) jars.set(sid, new Map()); return jars.get(sid); }
function splitSetCookie(combined) {
  // Fallback splitter for runtimes without Headers.getSetCookie().
  const out = []; let start = 0;
  for (let i = 0; i < combined.length; i++) {
    if (combined[i] === ',') {
      const rest = combined.slice(i + 1);
      if (/^\s*[^=;,\s]+=[^;]*/.test(rest) && !/^\s*\d{1,2}\s/.test(rest)) {
        out.push(combined.slice(start, i).trim()); start = i + 1;
      }
    }
  }
  out.push(combined.slice(start).trim());
  return out.filter(Boolean);
}
function getSetCookies(headers) {
  try { if (headers.getSetCookie) return headers.getSetCookie(); } catch (_) {}
  const combined = headers.get('set-cookie');
  return combined ? splitSetCookie(combined) : [];
}
function parseSetCookie(sc) {
  const parts = String(sc).split(';').map(s => s.trim());
  const i = parts[0].indexOf('=');
  if (i < 1) return null;
  const out = { name: parts[0].slice(0, i).trim(), value: parts[0].slice(i + 1), attrs: {} };
  for (const attr of parts.slice(1)) {
    const j = attr.indexOf('=');
    if (j > 0) out.attrs[attr.slice(0, j).trim().toLowerCase()] = attr.slice(j + 1).trim();
    else if (attr) out.attrs[attr.toLowerCase()] = true;
  }
  return out;
}
function storeCookies(sid, target, setCookies) {
  const jar = jarFor(sid);
  const now = Date.now();
  for (const sc of setCookies || []) {
    const c = parseSetCookie(sc);
    if (!c || c.name === 'rb_session') continue;
    let expires = null;
    if (c.attrs['max-age'] !== undefined) expires = now + Number(c.attrs['max-age']) * 1000;
    else if (c.attrs.expires) { const t = Date.parse(c.attrs.expires); if (!Number.isNaN(t)) expires = t; }
    const scope = c.attrs.domain
      ? 'domain:' + String(c.attrs.domain).replace(/^\./, '').toLowerCase()
      : 'origin:' + target.origin;
    if (!jar.has(scope)) jar.set(scope, new Map());
    if (c.value === '' || (expires !== null && expires <= now)) jar.get(scope).delete(c.name);
    else jar.get(scope).set(c.name, { value: c.value, expires });
  }
}
function jarCookieMap(sid, target) {
  const jar = jarFor(sid); const map = new Map(); const now = Date.now();
  for (const [scope, cookies] of jar) {
    const applies = scope === 'origin:' + target.origin ||
      (scope.startsWith('domain:') && (target.hostname === scope.slice(7) || target.hostname.endsWith('.' + scope.slice(7))));
    if (!applies) continue;
    for (const [name, entry] of cookies) {
      if (entry.expires && entry.expires <= now) { cookies.delete(name); continue; }
      map.set(name, entry.value);
    }
  }
  return map;
}
function mergedCookieHeader(req, sid, target, dedicated = false) {
  const map = new Map();
  // Cookies the page's own JS set via document.cookie arrive from the
  // browser. Only forward a browser cookie to the origin it belongs to,
  // so an ERP session cookie can never leak to another site. Server-jar
  // cookies (precise per origin) win on name clashes.
  if (!browserCookieOrigins.has(sid)) browserCookieOrigins.set(sid, new Map());
  const origins = browserCookieOrigins.get(sid);
  let refererOrigin = '';
  try {
    const inner = new URL(req.headers.referer || '').searchParams.get('url');
    if (inner) refererOrigin = new URL(inner).origin;
  } catch (_) {}
  for (const [k, v] of Object.entries(parseCookies(req))) {
    if (k === 'rb_session') continue;
    if (dedicated) { map.set(k, v); continue; }
    const known = origins.get(k);
    if (known) {
      if (known.has(target.origin)) map.set(k, v);
    } else if (refererOrigin === target.origin) {
      origins.set(k, new Set([target.origin]));
      map.set(k, v);
    }
  }
  for (const [k, v] of jarCookieMap(sid, target)) {
    // Dedicated mode: the browser's own cookies (set on the ideas domain)
    // are authoritative; the jar only fills gaps.
    if (!dedicated || !map.has(k)) map.set(k, v);
  }
  return [...map.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}
// Also pass upstream cookies to the browser (rewritten to this origin) so
// page JS reading document.cookie behaves like it would on the real site.
function browserSetCookies(req, sid, setCookies, target) {
  const out = [];
  if (!browserCookieNames.has(sid)) browserCookieNames.set(sid, new Set());
  if (!browserCookieOrigins.has(sid)) browserCookieOrigins.set(sid, new Map());
  const tracked = browserCookieNames.get(sid);
  const origins = browserCookieOrigins.get(sid);
  for (const sc of setCookies || []) {
    const c = parseSetCookie(sc);
    if (!c || c.name === 'rb_session' || /[\s;]/.test(c.name)) continue;
    tracked.add(c.name);
    if (target) {
      if (!origins.has(c.name)) origins.set(c.name, new Set());
      origins.get(c.name).add(target.origin);
    }
    let s = `${c.name}=${c.value}; Path=/; SameSite=Lax`;
    if (c.attrs.expires) s += `; Expires=${c.attrs.expires}`;
    if (c.attrs['max-age'] !== undefined) s += `; Max-Age=${c.attrs['max-age']}`;
    if (c.attrs.httponly) s += '; HttpOnly';
    if (isHttps(req)) s += '; Secure';
    out.push(s);
  }
  return out;
}

// ---------- URL rewriting ----------
const proxyUrl = abs => '/proxy?url=' + encodeURIComponent(abs);
function resolveAndProxy(value, base, opts = null) {
  const v = String(value || '').trim();
  if (!v || v.startsWith('#') || /^(javascript|mailto|tel|sms|data|blob|about|chrome):/i.test(v)) return value;
  if (v.startsWith('/proxy?') || v === '/sw.js') return v;
  try {
    const abs = new URL(v, base);
    if (!['http:', 'https:'].includes(abs.protocol)) return value;
    if (opts && opts.dedicatedOrigin) {
      // Dedicated ERP mode: ERP URLs become clean paths on the ideas
      // domain (IP hidden); only truly external URLs go via /proxy.
      if (abs.origin === opts.dedicatedOrigin || abs.origin === opts.publicOrigin) {
        return abs.pathname + abs.search + abs.hash;
      }
      return abs.href; // external links stay exactly as the site made them
    }
    return proxyUrl(abs.href);
  } catch (_) { return value; }
}
function rewriteSrcset(value, base, opts = null) {
  // srcset entries may contain commas inside data: URLs; keep those intact.
  return value.split(',').map(part => {
    const bits = part.trim().split(/\s+/);
    if (bits[0] && !bits[0].startsWith('data:')) bits[0] = resolveAndProxy(bits[0], base, opts);
    return bits.join(' ');
  }).join(', ');
}
function rewriteCss(css, base, opts = null) {
  return css
    .replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, u) =>
      u.trim().startsWith('data:') ? m : `url(${q}${resolveAndProxy(u, base, opts)}${q})`)
    .replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, u) => `@import ${q}${resolveAndProxy(u, base, opts)}${q}`);
}
function identityScript(identity) {
  return `
// --- country identity (Remote Browser mode only): timezone, language and
// geolocation matching the server location, like a real browser there ---

 try{
  var ID=${JSON.stringify(identity || serverIdentity)};
  try{Object.defineProperty(navigator,'language',{get:function(){return ID.locale;}});}catch(e){}
  try{Object.defineProperty(navigator,'languages',{get:function(){return [ID.locale,'en'];}});}catch(e){}
  try{
   var pos={coords:{latitude:ID.latitude,longitude:ID.longitude,accuracy:50,altitude:null,altitudeAccuracy:null,heading:null,speed:null},timestamp:Date.now()};
   if(navigator.geolocation){
    navigator.geolocation.getCurrentPosition=function(ok){setTimeout(function(){ok(pos);},10);};
    navigator.geolocation.watchPosition=function(ok){setTimeout(function(){ok(pos);},10);return 1;};
   }
  }catch(e){}
  try{
   var OrigDTF=Intl.DateTimeFormat;
   var patched=function(locales,options){
    options=Object.assign({},options||{});
    if(!options.timeZone)options.timeZone=ID.timezone;
    return new OrigDTF(locales||ID.locale,options);
   };
   patched.prototype=OrigDTF.prototype;
   patched.supportedLocalesOf=OrigDTF.supportedLocalesOf;
   Intl.DateTimeFormat=patched;
  }catch(e){}
 }catch(e){}
 // find-in-page + reader mode from the browser chrome
 window.addEventListener('message',function(e){
  if(!e.data)return;
  if(e.data.type==='rb-find'&&e.data.text){try{window.find(e.data.text);}catch(err){}}
  if(e.data.type==='rb-reader'){
   try{
    var old=document.getElementById('rb-reader');if(old){old.remove();return;}
    var src=document.querySelector('article,main,[role=main]')||document.body;
    var text=(src.innerText||'').replace(/\\n{3,}/g,'\\n\\n').trim();
    var div=document.createElement('div');div.id='rb-reader';
    div.style.cssText='position:fixed;inset:0;z-index:2147483647;background:#fff;color:#111;overflow:auto;padding:28px 20px;font:18px/1.65 Georgia,serif';
    var close=document.createElement('button');close.textContent='✕ Close reader';
    close.style.cssText='position:sticky;top:0;float:right;padding:8px 14px;border-radius:999px;border:1px solid #ccc;background:#f8fafc;cursor:pointer';
    close.onclick=function(){div.remove();};
    var h=document.createElement('h1');h.textContent=document.title;h.style.fontSize='26px';
    var pre=document.createElement('div');pre.style.whiteSpace='pre-wrap';pre.style.maxWidth='720px';pre.style.margin='0 auto';
    pre.textContent=text;
    div.appendChild(close);div.appendChild(h);div.appendChild(pre);
    document.body.appendChild(div);
   }catch(err){}
  }
 });
`;
}
function injectScript(base, dedicated = false, dedicatedOrigin = '', identity = null) {
  return `<script>(function(){
var BASE=${JSON.stringify(base)};
var DEDICATED=${JSON.stringify(dedicated)};
var DEDICATED_ORIGIN=${JSON.stringify(dedicatedOrigin ? 'b64:' + Buffer.from(dedicatedOrigin).toString('base64') : '')};
try{if(DEDICATED_ORIGIN.indexOf('b64:')===0)DEDICATED_ORIGIN=atob(DEDICATED_ORIGIN.slice(4));}catch(e){}
var nativeOpen=window.open.bind(window);
var ORIGIN='';try{ORIGIN=new URL(BASE).origin;}catch(e){}
function prox(u){
 try{
  var a=new URL(u,BASE);
  if(a.protocol!=='http:'&&a.protocol!=='https:')return u;
  if(a.origin===location.origin&&(a.pathname==='/proxy'||a.pathname==='/sw.js'))return u;
  if(DEDICATED&&(a.origin===DEDICATED_ORIGIN||a.origin===location.origin))return a.pathname+a.search+a.hash;
  return '/proxy?url='+encodeURIComponent(a.href);
 }catch(e){return u;}
}
function effectiveUrl(){
 var b=BASE;
 try{if(location.hash&&b.indexOf('#')<0)b+=location.hash;}catch(e){}
 return b;
}
function notify(){try{parent.postMessage({type:'rb-nav',url:effectiveUrl(),title:document.title},'*');}catch(e){}}
window.addEventListener('load',notify);
window.addEventListener('hashchange',notify);
document.addEventListener('DOMContentLoaded',notify);
notify();
// Service worker safety net: catches anything the patches below miss
// (absolute URLs built in JS, dynamic resources, location changes).
try{if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js',{scope:'/'}).catch(function(){});}catch(e){}

${dedicated ? '' : identityScript(identity)}
// --- storage namespacing: isolate each site/ERP port like a real origin ---
try{
 var prefix='rb:'+ORIGIN+':';
 [window.localStorage,window.sessionStorage].forEach(function(store){
  if(!store||store.__rbPatched)return;
  var get=store.getItem.bind(store),set=store.setItem.bind(store),rem=store.removeItem.bind(store);
  store.getItem=function(k){return get(prefix+k);};
  store.setItem=function(k,v){return set(prefix+k,v);};
  store.removeItem=function(k){return rem(prefix+k);};
  store.__rbPatched=true;
 });
}catch(e){}
// --- fetch / XHR / beacon / EventSource / WebSocket ---
function authExpired(headers){
 try{
  if(headers&&headers.get&&headers.get('x-rb-auth-expired')){
   parent.postMessage({type:'rb-auth-expired',url:BASE},'*');
  }
 }catch(e){}
}
var of=window.fetch;
if(of){
 window.fetch=function(input,init){
  var p;
  try{
   if(typeof input==='string'||input instanceof URL){
    init=init||{};if(!init.credentials)init.credentials='same-origin';
    p=of.call(this,prox(String(input)),init);
   }else if(input&&input.url){
    try{p=of.call(this,new Request(prox(input.url),input));}
    catch(e2){
     init=init||{method:input.method,headers:input.headers,credentials:'same-origin'};
     p=of.call(this,prox(input.url),init);
    }
   }else p=of.call(this,input,init);
  }catch(e){p=of.call(this,input,init);}
  return p.then(function(r){authExpired(r.headers);return r;});
 };
}
var xo=XMLHttpRequest.prototype.open;
XMLHttpRequest.prototype.open=function(m,u){
 try{arguments[1]=prox(u);}catch(e){}
 var xhr=this;
 xhr.addEventListener('load',function(){
  try{if(xhr.getResponseHeader('x-rb-auth-expired'))parent.postMessage({type:'rb-auth-expired',url:BASE},'*');}catch(e){}
 });
 return xo.apply(this,arguments);
};
try{
 var sb=navigator.sendBeacon&&navigator.sendBeacon.bind(navigator);
 if(sb)navigator.sendBeacon=function(u,data){return sb(prox(u),data);};
}catch(e){}
try{
 var OES=window.EventSource;
 if(OES)window.EventSource=function(u,opts){return new OES(prox(u),opts);};
}catch(e){}
try{
 var OWS=window.WebSocket;
 if(OWS){
  window.WebSocket=function(u,protocols){
   var abs;try{abs=new URL(u,BASE);}catch(e){abs=null;}
   if(abs&&(abs.protocol==='ws:'||abs.protocol==='wss:')){
    var scheme=location.protocol==='https:'?'wss:':'ws:';
    u=scheme+'//'+location.host+'/ws?url='+encodeURIComponent(abs.href);
   }
   return protocols?new OWS(u,protocols):new OWS(u);
  };
  window.WebSocket.prototype=OWS.prototype;
  window.WebSocket.CONNECTING=OWS.CONNECTING;window.WebSocket.OPEN=OWS.OPEN;
  window.WebSocket.CLOSING=OWS.CLOSING;window.WebSocket.CLOSED=OWS.CLOSED;
 }
}catch(e){}
// --- navigation: links, forms, window.open, history ---
document.addEventListener('click',function(e){
 var a=e.target.closest&&e.target.closest('a[href]');
 if(!a)return;
 var h=a.getAttribute('href');
 if(!h||h.charAt(0)==='#'||/^(javascript|mailto|tel|sms):/i.test(h))return;
 try{
  var abs=new URL(h,BASE);
  if(DEDICATED&&abs.origin!==DEDICATED_ORIGIN&&abs.origin!==location.origin)return;
  if(abs.origin===location.origin&&abs.pathname==='/proxy'){
   var targetUrl=new URL(abs.href).searchParams.get('url')||'';
   if(((a.target&&a.target!=='_self')||e.ctrlKey||e.metaKey)&&window.parent!==window&&!DEDICATED){
    e.preventDefault();
    parent.postMessage({type:'rb-open-tab',url:targetUrl},'*');
   }
   return;
  }
  e.preventDefault();
  if(((a.target&&a.target!=='_self')||e.ctrlKey||e.metaKey)&&window.parent!==window&&!DEDICATED){
   parent.postMessage({type:'rb-open-tab',url:abs.href},'*');
  }else if(a.target&&a.target!=='_self'&&(window.parent===window||DEDICATED)){
   nativeOpen(prox(abs.href),'_blank');
  }else location.href=prox(abs.href);
 }catch(err){}
},true);
function fixForm(f){
 try{
  var action=f.getAttribute('action')||BASE;
  var abs=new URL(action,BASE);
  if(!(abs.origin===location.origin&&abs.pathname==='/proxy')){
   f.setAttribute('action',prox(abs.href));
  }
 }catch(e){}
}
document.addEventListener('submit',function(e){fixForm(e.target);},true);
try{
 var fSubmit=HTMLFormElement.prototype.submit;
 HTMLFormElement.prototype.submit=function(){fixForm(this);return fSubmit.apply(this,arguments);};
 if(HTMLFormElement.prototype.requestSubmit){
  var fReq=HTMLFormElement.prototype.requestSubmit;
  HTMLFormElement.prototype.requestSubmit=function(){fixForm(this);return fReq.apply(this,arguments);};
 }
}catch(e){}
try{
 window.open=function(u){
  if(u&&(window.parent===window||DEDICATED))return nativeOpen(prox(u),'_blank');
  if(u){
   try{parent.postMessage({type:'rb-open-tab',url:new URL(u,BASE).href},'*');}catch(e){location.href=prox(u);}
  }
  return {focus:function(){},close:function(){},closed:false,location:{href:''},document:{write:function(){},close:function(){}}};
 };
}catch(e){}
try{
 ['pushState','replaceState'].forEach(function(name){
  var orig=history[name].bind(history);
  history[name]=function(state,title,url){
   if(url){
    try{
     var abs=new URL(url,BASE);
     var res=orig(state,title,prox(abs.href)+(abs.hash||''));
     BASE=abs.href;notify();
     return res;
    }catch(e){}
   }
   return orig(state,title,url);
  };
 });
}catch(e){}
// --- dynamic DOM: rewrite URLs added later by JS (grids, modals) ---
function fixNode(node){
 if(!node||node.nodeType!==1)return;
 var attrs=['href','src','action','poster','formaction','data-src','data-href','data-url'];
 var nodes=[node];
 try{nodes=nodes.concat(Array.prototype.slice.call(node.querySelectorAll('[href],[src],[action],[poster],[formaction],[data-src],[data-href],[data-url],[srcset]')));}catch(e){}
 nodes.forEach(function(el){
  attrs.forEach(function(attr){
   try{
    var v=el.getAttribute&&el.getAttribute(attr);
    if(v&&v.charAt(0)!=='#'&&!/^(javascript|mailto|tel|data|blob):/i.test(v)){
     var nv=prox(v);
     if(nv!==v)el.setAttribute(attr,nv);
    }
   }catch(e){}
  });
  try{
   var ss=el.getAttribute&&el.getAttribute('srcset');
   if(ss&&ss.indexOf('/proxy?')<0){
    el.setAttribute('srcset',ss.split(',').map(function(part){
     var bits=part.trim().split(/\\s+/);
     if(bits[0]&&bits[0].indexOf('data:')!==0)bits[0]=prox(bits[0]);
     return bits.join(' ');
    }).join(', '));
   }
  }catch(e){}
 });
}
try{
 var mo=new MutationObserver(function(mutations){
  mutations.forEach(function(m){
   m.addedNodes&&Array.prototype.forEach.call(m.addedNodes,fixNode);
   if(m.type==='attributes')fixNode(m.target);
  });
 });
 var startObserve=function(){
  if(document.documentElement)mo.observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:['href','src','action','poster','formaction','data-src','data-href','data-url','srcset']});
 };
 if(document.documentElement)startObserve();
 else document.addEventListener('DOMContentLoaded',startObserve);
}catch(e){}
// --- fit / zoom (screen only, print layout untouched) ---
var userZoom=1;try{userZoom=parseFloat(sessionStorage.getItem('rb_zoom')||'1')||1;}catch(e){}
function fit(){
 if(DEDICATED)return; // dedicated ERP: leave the site's own layout exactly as-is
 try{
  var de=document.documentElement,b=document.body;if(!b)return;
  b.style.zoom='';de.style.overflowX='hidden';b.style.overflowX='hidden';
  var vw=window.innerWidth||de.clientWidth;
  var sw=Math.max(de.scrollWidth||0,b.scrollWidth||0);
  var fitZoom=1;
  if(sw>vw+2)fitZoom=Math.max(0.35,vw/sw);
  var z=fitZoom*userZoom;
  if(Math.abs(z-1)>0.01)b.style.zoom=z;
 }catch(e){}
}
window.addEventListener('load',function(){fit();setTimeout(fit,600);setTimeout(fit,1800);});
window.addEventListener('resize',function(){clearTimeout(window.__rbFitT);window.__rbFitT=setTimeout(fit,200);});
document.addEventListener('DOMContentLoaded',fit);
window.addEventListener('beforeprint',function(){try{document.body.style.zoom='';}catch(e){}});
window.addEventListener('afterprint',fit);
window.addEventListener('message',function(e){
 if(!e.data)return;
 if(e.data.type==='rb-zoom'){userZoom=Math.min(2,Math.max(0.4,e.data.zoom||1));try{sessionStorage.setItem('rb_zoom',String(userZoom));}catch(err){}fit();}
 if(e.data.type==='rb-fit-now')fit();
});
fit();
})();</script>`;
}

// Dialog auto-accept helper for the dedicated ERP sites: cloud browser
// automation auto-cancels native confirm() dialogs, so ERP Create/Save/
// Delete never submits. Injected as the FIRST script in <head> of HTML
// responses on ideas1/ideas2 only. Disable per browser with
// ?dialoghelper=off (sets a cookie), re-enable with ?dialoghelper=on.
const DIALOG_HELPER = `<script>
(function(){
  if (window.__erpDialogHelperInstalled) return;
  window.__erpDialogHelperInstalled = true;
  var accept = [/are you sure/i,/invoice/i,/create/i,/confirm/i,/save/i,/proceed/i,/continue/i,/submit/i,/delete/i,/convert/i,/post/i,/unpost/i];
  var reject = [/error/i,/invalid/i,/required/i,/missing/i,/failed/i,/cannot/i,/please (select|enter|fill)/i];
  var origConfirm = window.confirm.bind(window);
  window.confirm = function(msg){
    var m = String(msg || "");
    var ok = accept.some(function(r){return r.test(m)}) && !reject.some(function(r){return r.test(m)});
    try {
      var log = JSON.parse(localStorage.getItem("__erpDialogLog") || "[]");
      log.push({type:"confirm",message:m,accepted:ok,time:new Date().toISOString(),url:location.href});
      localStorage.setItem("__erpDialogLog", JSON.stringify(log.slice(-100)));
    } catch(e) {}
    return ok ? true : origConfirm(msg);
  };
  window.alert = function(msg){
    try {
      var log = JSON.parse(localStorage.getItem("__erpDialogLog") || "[]");
      log.push({type:"alert",message:String(msg||""),time:new Date().toISOString(),url:location.href});
      localStorage.setItem("__erpDialogLog", JSON.stringify(log.slice(-100)));
    } catch(e) {}
  };
  window.prompt = function(msg, def){
    var value = def;
    if (/weight/i.test(String(msg||""))) {
      var w = localStorage.getItem("__erpWeight");
      if (w) value = w;
    }
    return value;
  };
})();
</script>`;

function rewriteHtml(html, base, opts = null) {
  let out = html;
  // Honour a <base href> for resolving relative URLs, then remove it.
  let effectiveBase = base;
  const baseMatch = out.match(/<base\b[^>]*href\s*=\s*("([^"]*)"|'([^']*)')[^>]*>/i);
  if (baseMatch) {
    try { effectiveBase = new URL(baseMatch[2] ?? baseMatch[3] ?? '', base).href; } catch (_) {}
  }
  out = out.replace(/<base\b[^>]*>/gi, '');
  out = out.replace(/<meta\b[^>]*http-equiv\s*=\s*["']?(content-security-policy|x-frame-options)["']?[^>]*>/gi, '');
  out = out.replace(/\s(integrity|crossorigin)\s*=\s*("[^"]*"|'[^']*')/gi, '');
  const urlAttrs = 'href|src|action|poster|data-src|data-href|data-url|data-ajax-url|formaction|background|cite|longdesc|manifest|xlink:href';
  out = out.replace(new RegExp('\\b(' + urlAttrs + ')\\s*=\\s*("([^"]*)"|\'([^\']*)\')', 'gi'),
    (m, attr, q, dq, sq) => {
      const val = dq !== undefined ? dq : sq;
      const quote = dq !== undefined ? '"' : "'";
      return `${attr}=${quote}${esc(resolveAndProxy(val.replace(/&amp;/g, '&'), effectiveBase, opts))}${quote}`;
    });
  out = out.replace(/\bsrcset\s*=\s*("([^"]*)"|'([^']*)')/gi, (m, q, dq, sq) => {
    const val = dq !== undefined ? dq : sq;
    const quote = dq !== undefined ? '"' : "'";
    return `srcset=${quote}${esc(rewriteSrcset(val.replace(/&amp;/g, '&'), effectiveBase, opts))}${quote}`;
  });
  out = out.replace(/<meta\b([^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*)>/gi, (m, attrs) =>
    '<meta' + attrs.replace(/url\s*=\s*([^"'>;]+)/i, (mm, u) => 'url=' + resolveAndProxy(u.trim(), effectiveBase, opts)) + '>');
  out = out.replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, css, b) => a + rewriteCss(css, effectiveBase, opts) + b);
  out = out.replace(/\bstyle\s*=\s*("([^"]*)"|'([^']*)')/gi, (m, q, dq, sq) => {
    const val = dq !== undefined ? dq : sq;
    const quote = dq !== undefined ? '"' : "'";
    return `style=${quote}${esc(rewriteCss(val, effectiveBase, opts))}${quote}`;
  });
  const dedicated = !!(opts && opts.dedicatedOrigin);
  // Fit-to-screen (screen media only so print/PDF layout stays intact).
  // Dedicated ERP mode keeps the site's own viewport/layout exactly as-is.
  if (!dedicated) out = out.replace(/<meta\b[^>]*name\s*=\s*["']?viewport["']?[^>]*>/gi, '');
  const fitHead = '<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">'
    + '<style id="rb-fit">@media screen{'
    + 'html,body{max-width:100vw!important;overflow-x:hidden!important}'
    + '*,*::before,*::after{box-sizing:border-box}'
    + 'body *{max-width:100%!important}'
    + 'img,video,iframe,embed,object,canvas,svg{max-width:100%!important;height:auto!important}'
    + 'table{display:block;max-width:100%!important;overflow-x:auto}'
    + 'pre,code{white-space:pre-wrap!important;word-break:break-word}'
    + 'p,div,span,a,li,td,th,h1,h2,h3,h4{overflow-wrap:break-word}'
    + 'input,select,textarea{max-width:100%!important}'
    + '}</style>';
  // Inject at the very start of <head> so fetch/XHR patches are installed
  // before any page script (Select2/DataTables init) can run.
  if (dedicated && opts.publicOrigin) {
    // Hide the ERP IP in inline scripts/config too (before injecting ours).
    out = out.split(opts.dedicatedOrigin).join(opts.publicOrigin);
  }
  const injectedBase = dedicated && opts.publicOrigin
    ? effectiveBase.split(opts.dedicatedOrigin).join(opts.publicOrigin)
    : effectiveBase;
  const injected = (dedicated && opts.dialogHelper !== false ? DIALOG_HELPER : '') +
    (dedicated ? '' : fitHead) +
    injectScript(injectedBase, dedicated, dedicated ? opts.dedicatedOrigin : '', opts && opts.identity);
  if (/<head\b[^>]*>/i.test(out)) out = out.replace(/<head\b[^>]*>/i, m => m + injected);
  else if (/<\/head>/i.test(out)) out = out.replace(/<\/head>/i, injected + '</head>');
  else if (/<body\b[^>]*>/i.test(out)) out = out.replace(/<body\b[^>]*>/i, m => m + injected);
  else out = injected + out;
  return out;
}

// ---------- service worker (safety-net URL rewriting) ----------
function swJs(dedicatedOrigin = '') {
  const encoded = dedicatedOrigin ? Buffer.from(dedicatedOrigin).toString('base64') : '';
  return `
var DEDICATED_ORIGIN=${JSON.stringify(encoded)};
try{if(DEDICATED_ORIGIN)DEDICATED_ORIGIN=atob(DEDICATED_ORIGIN);}catch(e){}
self.addEventListener('install',function(e){self.skipWaiting();});
self.addEventListener('activate',function(e){e.waitUntil(self.clients.claim());});
var OWN=DEDICATED_ORIGIN?['/proxy','/ws','/sw.js','/health']:['/proxy','/ws','/sw.js','/login','/setup','/logout','/health','/favicon.ico'];
function isOwnPath(p){
 if(p==='/'&&!DEDICATED_ORIGIN)return true;
 for(var i=0;i<OWN.length;i++){if(p===OWN[i]||p.indexOf(OWN[i]+'/')===0)return true;}
 if(p.indexOf('/api/')===0)return true;
 return false;
}
function clientBase(event){
 var id=event.clientId||event.resultingClientId;
 if(!id)return Promise.resolve(null);
 return self.clients.get(id).then(function(client){
  if(!client||!client.url)return null;
  try{
   var u=new URL(client.url);
   if(u.pathname==='/proxy')return u.searchParams.get('url');
  }catch(e){}
  return null;
 }).catch(function(){return null;});
}
function rewriteRequest(req,targetUrl,direct){
 var headers=new Headers(req.headers);
 headers.delete('host');
 var init={method:req.method,headers:headers,credentials:'same-origin',redirect:'follow'};
 var dest=direct?targetUrl:self.location.origin+'/proxy?url='+encodeURIComponent(targetUrl);
 if(req.method==='GET'||req.method==='HEAD'){
  return Promise.resolve(new Request(dest,init));
 }
 return req.clone().arrayBuffer().then(function(body){
  if(body&&body.byteLength)init.body=body;
  return new Request(dest,init);
 });
}
self.addEventListener('fetch',function(event){
 var req=event.request;
 var url;
 try{url=new URL(req.url);}catch(e){return;}
 if(url.protocol!=='http:'&&url.protocol!=='https:')return;
 var sameOrigin=url.origin===self.location.origin;
 if(sameOrigin&&isOwnPath(url.pathname))return;
 if(DEDICATED_ORIGIN&&sameOrigin)return; // server maps paths to the ERP
 if(DEDICATED_ORIGIN&&req.mode==='navigate'&&url.origin!==DEDICATED_ORIGIN)return;
 event.respondWith(clientBase(event).then(function(base){
  if(DEDICATED_ORIGIN&&url.origin===DEDICATED_ORIGIN){
   var dest=self.location.origin+url.pathname+url.search+url.hash;
   if(req.mode==='navigate'&&req.method==='GET')return Response.redirect(dest,302);
   return rewriteRequest(req,dest,true).then(function(r){return fetch(r);});
  }
  var target=null;
  if(!sameOrigin){
   target=url.href;
  }else if(base){
   try{target=new URL(url.pathname+url.search+url.hash,new URL(base).origin).href;}catch(e){}
  }
  if(!target)return fetch(req);
  if(req.mode==='navigate'&&req.method==='GET'){
   return Response.redirect(self.location.origin+'/proxy?url='+encodeURIComponent(target),302);
  }
  return rewriteRequest(req,target).then(function(r){return fetch(r);});
 }).catch(function(){return fetch(req);}));
});
`;
}

// ---------- pages ----------
const pageCss = `*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0}
a{color:#38bdf8}.card{max-width:420px;margin:12vh auto;background:#1e293b;padding:28px;border-radius:16px;box-shadow:0 20px 50px rgba(0,0,0,.4)}
input,button,select{font:inherit}input[type=password],input[type=text]{width:100%;padding:12px;border-radius:10px;border:1px solid #475569;background:#0f172a;color:#fff;margin:8px 0}
button{background:#0284c7;color:#fff;border:0;padding:12px 18px;border-radius:10px;cursor:pointer;font-weight:600}button:hover{background:#0369a1}
.muted{color:#94a3b8;font-size:14px;line-height:1.5}.err{color:#f87171}`;
function authPage(mode, error = '') {
  const isSetup = mode === 'setup';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>${isSetup ? 'Set up' : 'Unlock'} Remote Browser</title><style>${pageCss}</style></head>
<body><div class="card"><h1 style="margin-top:0">🌐 Remote Browser</h1>
<p class="muted">${isSetup
  ? 'First visit: set your own access password. After this, only someone with this password can use your browser, so strangers cannot abuse your hosting.'
  : 'Enter your access password to open your browser. Pages and searches load from the Hostinger server region.'}</p>
${error ? `<p class="err">${esc(error)}</p>` : ''}
<form method="post" action="/${isSetup ? 'setup' : 'login'}">
<input type="password" name="password" placeholder="${isSetup ? 'Create password (min 8 characters)' : 'Password'}" required autofocus autocomplete="${isSetup ? 'new-password' : 'current-password'}">
${isSetup ? '<input type="password" name="confirm" placeholder="Confirm password" required autocomplete="new-password">' : ''}
<button type="submit" style="width:100%">${isSetup ? 'Set password & open browser' : 'Open browser'}</button></form>
<p class="muted" id="region">Checking server region…</p></div>
<script>fetch('/api/region').then(r=>r.json()).then(d=>{document.getElementById('region').textContent=d.ok?('Server location: '+[d.city,d.region,d.country].filter(Boolean).join(', ')+' · IP '+d.ip):'Server region check unavailable.';}).catch(()=>{});</script>
</body></html>`;
}
function errorPage(status, title, message, targetHref) {
  const retry = targetHref ? '/proxy?url=' + encodeURIComponent(targetHref) : '/';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>${esc(title)} — Remote Browser</title><style>${pageCss}</style></head>
<body><div class="card"><h1 style="margin-top:0">⚠️ ${esc(title)}</h1>
<p class="muted"><strong>Status:</strong> ${esc(status)}</p>
<p class="muted">${esc(message)}</p>
${targetHref ? `<p class="muted" style="word-break:break-all">${esc(targetHref)}</p>` : ''}
<p><a href="${esc(retry)}"><button type="button">Retry</button></a>
<button type="button" onclick="history.back()" style="background:#334155">Go back</button></p>
<p class="muted">If this is the ERP: check it is powered on and reachable, and that your ERP session has not expired — reloading the ERP home page and signing in again usually fixes expired sessions.</p>
</div></body></html>`;
}
function browserPage() {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Remote Browser</title><style>
*{box-sizing:border-box}html,body{height:100%}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;flex-direction:column}
#tabbar{display:flex;gap:4px;align-items:center;padding:6px 8px 0;background:#111c30;overflow-x:auto}
.tab{display:flex;align-items:center;gap:6px;background:#1e293b;color:#cbd5e1;border:1px solid #334155;border-bottom:0;border-radius:10px 10px 0 0;padding:7px 10px;cursor:pointer;max-width:190px;white-space:nowrap;font-size:13px}
.tab.active{background:#334155;color:#fff}
.tab .t{overflow:hidden;text-overflow:ellipsis}
.tab .x{opacity:.7;padding:0 2px}.tab .x:hover{opacity:1;color:#f87171}
#newtab{background:#1e293b;color:#fff;border:1px solid #334155;border-radius:8px;padding:5px 11px;cursor:pointer;font:inherit}
header{display:flex;gap:6px;align-items:center;padding:8px;background:#1e293b;border-bottom:1px solid #334155;flex-wrap:wrap}
header button{background:#334155;color:#fff;border:0;border-radius:8px;padding:9px 12px;cursor:pointer;font:inherit}header button:hover{background:#475569}
#addr{flex:1;min-width:180px;padding:10px 14px;border-radius:999px;border:1px solid #475569;background:#0f172a;color:#fff;font:inherit}
select{padding:9px;border-radius:8px;background:#334155;color:#fff;border:0;font:inherit}
#status{font-size:12px;color:#94a3b8;padding:4px 10px;background:#111c30;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#views{flex:1;position:relative}
#views iframe{position:absolute;inset:0;width:100%;height:100%;max-width:100vw;border:0;background:#fff;display:none}
#views iframe.active{display:block}
@media(max-width:640px){header{gap:4px;padding:6px}header button{padding:8px 9px}#addr{min-width:110px;padding:9px 12px}select{padding:8px 4px;max-width:92px}#status{font-size:11px}.tab{max-width:120px}}
</style></head><body>
<div id="tabbar"></div>
<header>
<button id="back" title="Back">←</button><button id="fwd" title="Forward">→</button>
<button id="reload" title="Reload">⟳</button><button id="home" title="Home">⌂</button>
<input id="addr" placeholder="Search, website, or ERP address (e.g. 202.141.225.82:8080)…" autocomplete="off">
<select id="engine" title="Search engine"><option value="bing">Bing</option><option value="google">Google</option><option value="ddg">DuckDuckGo</option><option value="brave">Brave</option></select>
<select id="sregion" title="Region (auto = detect from site/search)"><option value="AUTO">🌍 Auto</option>${Object.entries(REGION_PRESETS).map(([code,r])=>`<option value="${code}">${r.flag} ${code}</option>`).join('')}</select>
<button id="go">Go</button><button id="star" title="Bookmark this page">☆</button><button id="find" title="Find in page">🔍</button><button id="reader" title="Reader mode">📖</button><button id="uamode" title="Desktop/mobile site">🖥️</button><button id="full" title="Fullscreen">⛶</button><button id="zout" title="Smaller">A−</button><button id="zin" title="Bigger">A+</button><button id="zfit" title="Fit to screen">Fit</button><button id="logout" title="Clear remote session (site/ERP cookies)">🧹 Clear</button>
</header><div id="status">Loading server region…</div>
<div id="views"></div>
<script>
var addr=document.getElementById('addr'),statusEl=document.getElementById('status');
var tabbar=document.getElementById('tabbar'),views=document.getElementById('views');
var tabs=[],activeTab=null,tabSeq=0,regionText='';
if('serviceWorker' in navigator){navigator.serviceWorker.register('/sw.js',{scope:'/'}).catch(function(){});}
var regionData=null;
var REGIONS=${JSON.stringify(REGION_PRESETS)};
function selectedRegion(){try{return localStorage.getItem('rb_sregion')||'AUTO';}catch(e){return 'AUTO';}}
function regionPreset(){var c=selectedRegion();return REGIONS[c]||null;}
function escHtml(x){return String(x==null?'':x).replace(/&/g,'&amp;').replace(/</g,'&lt;');}
function homeHtml(){
 var hist=[];try{hist=JSON.parse(localStorage.getItem('rb_history')||'[]');}catch(e){}
 var marks=[];try{marks=JSON.parse(localStorage.getItem('rb_bookmarks')||'[]');}catch(e){}
 var links=[['🏭 ERP 8080','http://202.141.225.82:8080/'],['🏭 ERP 7070','http://202.141.225.82:7070/'],['▶️ YouTube','https://www.youtube.com'],['✉️ Gmail','https://mail.google.com'],['🗺️ Maps','https://maps.google.com'],['📰 BBC','https://www.bbc.com'],['📚 Wikipedia','https://en.wikipedia.org'],['💬 ChatGPT','https://chatgpt.com'],['🐙 GitHub','https://github.com'],['🛒 Amazon','https://www.amazon.com'],['𝕏 X','https://x.com'],['👽 Reddit','https://www.reddit.com']];
 var d=regionData||{};
 var preset=regionPreset();
 if(preset)d=Object.assign({},d,preset);
 var place=[d.city,d.region,d.country].filter(Boolean).join(', ')||'Phoenix, Arizona, United States';
 var card='<div class=card><div class=flag>'+escHtml(d.flag||'🇺🇸')+'</div><div class=place>Browsing from<br><b>'+escHtml(place)+'</b></div>'
  +'<div class=clock id=rb-clock>--:--:--</div><div class=tz>'+escHtml(d.timezone||'America/Phoenix')+'</div>'
  +'<div class=rows>'
  +(d.ip?'<span>Server IP</span><b>'+escHtml(d.ip)+'</b>':'')
  +(d.isp?'<span>Network</span><b>'+escHtml(d.isp)+'</b>':'')
  +(d.latitude?'<span>Coordinates</span><b>'+Number(d.latitude).toFixed(3)+', '+Number(d.longitude).toFixed(3)+'</b>':'')
  +'<span>Language</span><b>'+escHtml(d.locale||'en-US')+'</b>'
  +(d.currency?'<span>Currency</span><b>'+escHtml(d.currency)+'</b>':'')
  +'<span>Your time</span><b id=rb-yourtime>--:--</b>'
  +'</div><p class=note>'+(preset?'Region mode: sites get this country timezone, language, GPS and search results. Exit IP stays Phoenix, US.':'Auto region: country identity is detected from each site/search. Exit IP is Phoenix, US.')+'</p></div>';
 var clockScript='<script>(function(){var tz='+JSON.stringify(d.timezone||'America/Phoenix')+';function tick(){try{document.getElementById("rb-clock").textContent=new Intl.DateTimeFormat("en-US",{timeZone:tz,hour:"2-digit",minute:"2-digit",second:"2-digit",weekday:"short",month:"short",day:"numeric"}).format(new Date());}catch(e){}try{document.getElementById("rb-yourtime").textContent=new Intl.DateTimeFormat([],{hour:"2-digit",minute:"2-digit"}).format(new Date());}catch(e){}}tick();setInterval(tick,1000);})();<\\/script>';
 return '<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:28px 16px;text-align:center}h1{font-size:30px;margin:6px}.card{background:#1e293b;border:1px solid #334155;border-radius:20px;padding:20px;max-width:520px;margin:18px auto}.flag{font-size:44px}.place{color:#94a3b8}.place b{color:#fff;font-size:19px}.clock{font-size:30px;font-weight:700;margin-top:10px}.tz{color:#7dd3fc}.rows{display:grid;grid-template-columns:1fr 1fr;gap:7px 14px;text-align:left;margin:16px auto 4px;max-width:420px;font-size:14px}.rows span{color:#94a3b8}.rows b{text-align:right;word-break:break-all}.note{color:#94a3b8;font-size:13px}.grid{display:flex;flex-wrap:wrap;gap:10px;justify-content:center;margin:20px auto;max-width:760px}a{background:#1e293b;border:1px solid #334155;padding:11px 17px;border-radius:999px;color:#7dd3fc;text-decoration:none;font-weight:600}.hist{max-width:760px;margin:18px auto;text-align:left}.hist a{display:block;background:transparent;border:0;padding:6px 4px;font-weight:400;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}p{color:#94a3b8}</style></head><body><h1>🌐 Remote Browser Pro</h1>'
 +card
 +'<div class=grid>'+links.map(function(l){return '<a href="/proxy?url='+encodeURIComponent(l[1])+'">'+l[0]+'</a>';}).join('')+'</div>'
 +(marks.length?'<div class=hist><h3>⭐ Bookmarks</h3>'+marks.map(function(h){return '<a href="/proxy?url='+encodeURIComponent(h)+'">'+escHtml(h)+'</a>';}).join('')+'</div>':'')
 +(hist.length?'<div class=hist><h3>Recent</h3>'+hist.slice(0,10).map(function(h){return '<a href="/proxy?url='+encodeURIComponent(h)+'">'+escHtml(h)+'</a>';}).join('')+'</div>':'')
 +clockScript+'</body></html>';
}
function tabTitle(tab){
 if(tab.title)return tab.title;
 if(tab.current){try{return new URL(tab.current).host;}catch(e){}}
 return 'New tab';
}
function renderTabs(){
 tabbar.innerHTML='';
 tabs.forEach(function(tab){
  var el=document.createElement('div');
  el.className='tab'+(tab===activeTab?' active':'');
  var t=document.createElement('span');t.className='t';t.textContent=tabTitle(tab);t.title=tab.current||'';
  var x=document.createElement('span');x.className='x';x.textContent='×';x.title='Close tab';
  x.onclick=function(e){e.stopPropagation();closeTab(tab);};
  el.onclick=function(){activateTab(tab);};
  el.appendChild(t);el.appendChild(x);tabbar.appendChild(el);
 });
 var nb=document.createElement('button');nb.id='newtab';nb.textContent='+';nb.title='New tab';
 nb.onclick=function(){activateTab(newTab());};
 tabbar.appendChild(nb);
}
function newTab(url){
 var iframe=document.createElement('iframe');
 iframe.title='Remote browser view';
 iframe.setAttribute('allow','clipboard-read; clipboard-write; fullscreen; microphone; camera; geolocation; payment');
 views.appendChild(iframe);
 var tab={id:++tabSeq,iframe:iframe,stack:[],idx:-1,current:'',title:''};
 tabs.push(tab);
 iframe.addEventListener('load',function(){
  if(tab===activeTab&&regionText)statusEl.textContent=regionText;
 });
 if(url)navigate(tab,url,true);else showHome(tab,true);
 return tab;
}
function activateTab(tab){
 activeTab=tab;
 tabs.forEach(function(t){t.iframe.className=(t===tab?'active':'');});
 addr.value=tab.current||'';
 document.title=(tab.title?tab.title+' — ':'')+'Remote Browser';
 renderTabs();
}
function closeTab(tab){
 var i=tabs.indexOf(tab);if(i<0)return;
 tabs.splice(i,1);
 tab.iframe.remove();
 if(!tabs.length){activateTab(newTab());return;}
 if(activeTab===tab)activateTab(tabs[Math.max(0,i-1)]);
 else renderTabs();
}
function showHome(tab,push){
 tab.iframe.srcdoc=homeHtml();tab.current='';tab.title='';
 if(tab===activeTab)addr.value='';
 if(push!==false){tab.stack=tab.stack.slice(0,tab.idx+1);tab.stack.push('');tab.idx++;}
 renderTabs();
}
function navigate(tab,url,push){
 tab.current=url;tab.title='';
 if(tab===activeTab)addr.value=url;
 tab.iframe.removeAttribute('srcdoc');
 var hash='';try{var u=new URL(url);hash=u.hash;u.hash='';url=u.href;}catch(e){}
 tab.iframe.src='/proxy?url='+encodeURIComponent(url)+hash;
 if(push!==false){tab.stack=tab.stack.slice(0,tab.idx+1);tab.stack.push(tab.current);tab.idx++;}
 try{var h=JSON.parse(localStorage.getItem('rb_history')||'[]');h=[tab.current].concat(h.filter(function(x){return x!==tab.current;})).slice(0,30);localStorage.setItem('rb_history',JSON.stringify(h));}catch(e){}
 statusEl.textContent='Loading '+tab.current+' …';
 renderTabs();
}
function submit(){
 var q=addr.value.trim();if(!q||!activeTab)return;
 var isUrl=/^https?:\\/\\//i.test(q)||(/^[\\w.-]+(:\\d+)?(\\/\\S*)?$/.test(q)&&q.indexOf(' ')<0&&(q.indexOf('.')>0||q.indexOf(':')>0));
 if(isUrl){
  if(/^https?:\\/\\//i.test(q))navigate(activeTab,q,true);
  else if(/:\\d+(\\/|$)/.test(q)||/^\\d+\\.\\d+\\.\\d+\\.\\d+/.test(q))navigate(activeTab,'http://'+q,true);
  else navigate(activeTab,'https://'+q,true);
  return;
 }
 var e=document.getElementById('engine').value;
 var cc=document.getElementById('sregion').value;
 try{localStorage.setItem('rb_sregion',cc);}catch(err){}
 if(cc==='AUTO'){
  cc='US';
  if(/[\\u0600-\\u06FF]/.test(q)||/\\b(pakistan|karachi|lahore|urdu)\\b/i.test(q))cc='PK';
  else if(/[\\u0900-\\u097F]/.test(q)||/\\b(india|mumbai|delhi)\\b/i.test(q))cc='IN';
  else if(/\\b(dubai|uae|emirates)\\b/i.test(q))cc='AE';
  else if(/\\b(london|uk|britain)\\b/i.test(q))cc='GB';
  else if(/[\\u3040-\\u30FF]/.test(q))cc='JP';
 }
 var urls={
  ddg:'https://html.duckduckgo.com/html/?kl='+cc.toLowerCase()+'-en&q=',
  bing:'https://www.bing.com/search?cc='+cc+'&mkt=en-'+cc+'&q=',
  brave:'https://search.brave.com/search?country='+cc.toLowerCase()+'&q=',
  google:'https://www.google.com/search?gl='+cc+'&hl=en&q='};
 navigate(activeTab,urls[e]+encodeURIComponent(q),true);
}
document.getElementById('go').onclick=submit;
addr.addEventListener('keydown',function(e){if(e.key==='Enter')submit();});
document.getElementById('home').onclick=function(){if(activeTab)showHome(activeTab,true);};
document.getElementById('reload').onclick=function(){if(!activeTab)return;if(activeTab.current)navigate(activeTab,activeTab.current,false);else showHome(activeTab,false);};
document.getElementById('back').onclick=function(){var tab=activeTab;if(tab&&tab.idx>0){tab.idx--;var u=tab.stack[tab.idx];if(u)navigate(tab,u,false);else showHome(tab,false);}};
document.getElementById('fwd').onclick=function(){var tab=activeTab;if(tab&&tab.idx<tab.stack.length-1){tab.idx++;var u=tab.stack[tab.idx];if(u)navigate(tab,u,false);else showHome(tab,false);}};
document.getElementById('star').onclick=function(){
 if(!activeTab||!activeTab.current){statusEl.textContent='Open a page first, then tap ☆ to bookmark it.';return;}
 try{
  var m=JSON.parse(localStorage.getItem('rb_bookmarks')||'[]');
  if(m.indexOf(activeTab.current)>=0){m=m.filter(function(x){return x!==activeTab.current;});statusEl.textContent='Bookmark removed.';document.getElementById('star').textContent='☆';}
  else{m=[activeTab.current].concat(m).slice(0,50);statusEl.textContent='⭐ Bookmarked — find it on the home page.';document.getElementById('star').textContent='★';}
  localStorage.setItem('rb_bookmarks',JSON.stringify(m));
 }catch(e){}
};
document.getElementById('find').onclick=function(){
 var q=prompt('Find in page:');if(!q||!activeTab)return;
 try{activeTab.iframe.contentWindow.postMessage({type:'rb-find',text:q},'*');}catch(e){}
};
document.getElementById('reader').onclick=function(){
 if(!activeTab||!activeTab.current){statusEl.textContent='Open an article page first, then tap 📖.';return;}
 try{activeTab.iframe.contentWindow.postMessage({type:'rb-reader'},'*');}catch(e){}
};
document.getElementById('uamode').onclick=function(){
 var desktop=document.cookie.indexOf('rb_ua=desktop')>=0;
 document.cookie='rb_ua='+(desktop?'mobile':'desktop')+'; Path=/; Max-Age='+(30*24*3600)+'; SameSite=Lax';
 statusEl.textContent=desktop?'📱 Mobile site mode — reloading…':'🖥️ Desktop site mode — reloading…';
 document.getElementById('uamode').textContent=desktop?'🖥️':'📱';
 if(activeTab&&activeTab.current)navigate(activeTab,activeTab.current,false);
};
if(document.cookie.indexOf('rb_ua=desktop')>=0)document.getElementById('uamode').textContent='📱';
document.getElementById('full').onclick=function(){
 try{if(document.fullscreenElement)document.exitFullscreen();else document.documentElement.requestFullscreen();}catch(e){}
};
try{var savedRegion=localStorage.getItem('rb_sregion');if(savedRegion)document.getElementById('sregion').value=savedRegion;}catch(e){}
document.getElementById('sregion').onchange=function(){
 var cc=this.value;
 try{localStorage.setItem('rb_sregion',cc);}catch(e){}
 document.cookie='rb_region='+cc+'; Path=/; Max-Age='+(30*24*3600)+'; SameSite=Lax';
 var preset=REGIONS[cc];
 statusEl.textContent=cc==='AUTO'?'🌍 Auto region on — country detected per site/search.':(preset.flag+' Region: '+preset.city+', '+preset.country+' ('+preset.timezone+') — reloading…');
 tabs.forEach(function(tab){if(!tab.current)showHome(tab,false);});
 if(activeTab&&activeTab.current)navigate(activeTab,activeTab.current,false);
};
document.getElementById('logout').onclick=function(){
 if(!confirm('Clear the remote session (including ERP sign-in cookies held by the proxy)?'))return;
 fetch('/logout',{method:'POST'}).then(function(){location.href='/';});
};
var zoom=1;try{zoom=parseFloat(sessionStorage.getItem('rb_zoom')||'1')||1;}catch(e){}
function sendZoom(){
 try{sessionStorage.setItem('rb_zoom',String(zoom));}catch(e){}
 if(activeTab){try{activeTab.iframe.contentWindow.postMessage({type:'rb-zoom',zoom:zoom},'*');}catch(e){}}
 statusEl.textContent='Page size: '+Math.round(zoom*100)+'% (Fit keeps the whole page on screen)';
}
document.getElementById('zin').onclick=function(){zoom=Math.min(2,Math.round((zoom+0.1)*10)/10);sendZoom();};
document.getElementById('zout').onclick=function(){zoom=Math.max(0.4,Math.round((zoom-0.1)*10)/10);sendZoom();};
document.getElementById('zfit').onclick=function(){zoom=1;sendZoom();if(activeTab){try{activeTab.iframe.contentWindow.postMessage({type:'rb-fit-now'},'*');}catch(e){}}};
window.addEventListener('message',function(e){
 if(!e.data)return;
 var tab=null;
 tabs.forEach(function(t){if(t.iframe.contentWindow===e.source)tab=t;});
 if(e.data.type==='rb-open-tab'&&e.data.url){activateTab(newTab(e.data.url));return;}
 if(!tab)return;
 if(e.data.type==='rb-auth-expired'){
  statusEl.textContent='⚠️ Session expired on that site — reload its home page and sign in again. Your unsaved form data is still on the page.';
  return;
 }
 if(e.data.type!=='rb-nav')return;
 if(e.data.url&&e.data.url!==tab.current){
  tab.current=e.data.url;
  if(tab===activeTab)addr.value=tab.current;
  if(tab.stack[tab.idx]!==tab.current){tab.stack=tab.stack.slice(0,tab.idx+1);tab.stack.push(tab.current);tab.idx++;}
 }
 if(e.data.title){tab.title=e.data.title;if(tab===activeTab)document.title=tab.title+' — Remote Browser';}
 renderTabs();
});
function tickStatus(){
 if(!regionData)return;
 try{
  var preset=regionPreset();var shown=preset?Object.assign({},regionData,preset):regionData;
  var t=new Intl.DateTimeFormat('en-US',{timeZone:shown.timezone||'America/Phoenix',hour:'2-digit',minute:'2-digit',second:'2-digit',timeZoneName:'short'}).format(new Date());
  regionText=(shown.flag||'🌐')+' '+[shown.city,shown.region,shown.country].filter(Boolean).join(', ')+' · '+t+' · IP '+regionData.ip+(selectedRegion()==='AUTO'?' · Auto region':'');
  if(activeTab&&!activeTab.current)statusEl.textContent=regionText;
 }catch(e){}
}
fetch('/api/region').then(function(r){return r.json();}).then(function(d){
 regionData=d.ok?d:{city:'Phoenix',region:'Arizona',country:'United States',timezone:'America/Phoenix',flag:'🇺🇸'};
 tickStatus();setInterval(tickStatus,1000);
 tabs.forEach(function(tab){if(!tab.current)showHome(tab,false);});
}).catch(function(){regionText='Browsing from your Hostinger server.';statusEl.textContent=regionText;});
activateTab(newTab());
addr.focus();
</script></body></html>`;
}

// ---------- server region ----------
let regionCache = null, regionAt = 0;
// Identity presented to sites in Remote Browser mode, matching the server
// location so timezone/language/geolocation agree with the server IP.
let serverIdentity = {
  city: 'Phoenix', region: 'Arizona', country: 'United States', countryCode: 'US',
  timezone: 'America/Phoenix', latitude: 33.4484, longitude: -112.074,
  locale: 'en-US', currency: 'USD'
};

// Region presets: virtual country identity (timezone/language/GPS/search
// region) applied automatically per selected/detected region. The exit IP
// remains the server's (Phoenix, US) unless a real proxy/VPS is added.
const REGION_PRESETS = {
  US:{country:'United States',city:'Phoenix',region:'Arizona',timezone:'America/Phoenix',locale:'en-US',latitude:33.4484,longitude:-112.074,currency:'USD',flag:'🇺🇸'},
  GB:{country:'United Kingdom',city:'London',region:'England',timezone:'Europe/London',locale:'en-GB',latitude:51.5074,longitude:-0.1278,currency:'GBP',flag:'🇬🇧'},
  PK:{country:'Pakistan',city:'Karachi',region:'Sindh',timezone:'Asia/Karachi',locale:'en-PK',latitude:24.8608,longitude:67.0011,currency:'PKR',flag:'🇵🇰'},
  AE:{country:'UAE',city:'Dubai',region:'Dubai',timezone:'Asia/Dubai',locale:'en-AE',latitude:25.2048,longitude:55.2708,currency:'AED',flag:'🇦🇪'},
  SA:{country:'Saudi Arabia',city:'Riyadh',region:'Riyadh',timezone:'Asia/Riyadh',locale:'en-SA',latitude:24.7136,longitude:46.6753,currency:'SAR',flag:'🇸🇦'},
  IN:{country:'India',city:'Mumbai',region:'Maharashtra',timezone:'Asia/Kolkata',locale:'en-IN',latitude:19.076,longitude:72.8777,currency:'INR',flag:'🇮🇳'},
  DE:{country:'Germany',city:'Berlin',region:'Berlin',timezone:'Europe/Berlin',locale:'de-DE',latitude:52.52,longitude:13.405,currency:'EUR',flag:'🇩🇪'},
  FR:{country:'France',city:'Paris',region:'Île-de-France',timezone:'Europe/Paris',locale:'fr-FR',latitude:48.8566,longitude:2.3522,currency:'EUR',flag:'🇫🇷'},
  NL:{country:'Netherlands',city:'Amsterdam',region:'North Holland',timezone:'Europe/Amsterdam',locale:'nl-NL',latitude:52.3676,longitude:4.9041,currency:'EUR',flag:'🇳🇱'},
  ES:{country:'Spain',city:'Madrid',region:'Madrid',timezone:'Europe/Madrid',locale:'es-ES',latitude:40.4168,longitude:-3.7038,currency:'EUR',flag:'🇪🇸'},
  IT:{country:'Italy',city:'Rome',region:'Lazio',timezone:'Europe/Rome',locale:'it-IT',latitude:41.9028,longitude:12.4964,currency:'EUR',flag:'🇮🇹'},
  TR:{country:'Türkiye',city:'Istanbul',region:'Istanbul',timezone:'Europe/Istanbul',locale:'tr-TR',latitude:41.0082,longitude:28.9784,currency:'TRY',flag:'🇹🇷'},
  JP:{country:'Japan',city:'Tokyo',region:'Tokyo',timezone:'Asia/Tokyo',locale:'ja-JP',latitude:35.6762,longitude:139.6503,currency:'JPY',flag:'🇯🇵'},
  KR:{country:'South Korea',city:'Seoul',region:'Seoul',timezone:'Asia/Seoul',locale:'ko-KR',latitude:37.5665,longitude:126.978,currency:'KRW',flag:'🇰🇷'},
  SG:{country:'Singapore',city:'Singapore',region:'Singapore',timezone:'Asia/Singapore',locale:'en-SG',latitude:1.3521,longitude:103.8198,currency:'SGD',flag:'🇸🇬'},
  AU:{country:'Australia',city:'Sydney',region:'New South Wales',timezone:'Australia/Sydney',locale:'en-AU',latitude:-33.8688,longitude:151.2093,currency:'AUD',flag:'🇦🇺'},
  CA:{country:'Canada',city:'Toronto',region:'Ontario',timezone:'America/Toronto',locale:'en-CA',latitude:43.6532,longitude:-79.3832,currency:'CAD',flag:'🇨🇦'},
  BR:{country:'Brazil',city:'São Paulo',region:'São Paulo',timezone:'America/Sao_Paulo',locale:'pt-BR',latitude:-23.5505,longitude:-46.6333,currency:'BRL',flag:'🇧🇷'},
  ZA:{country:'South Africa',city:'Johannesburg',region:'Gauteng',timezone:'Africa/Johannesburg',locale:'en-ZA',latitude:-26.2041,longitude:28.0473,currency:'ZAR',flag:'🇿🇦'},
  EG:{country:'Egypt',city:'Cairo',region:'Cairo',timezone:'Africa/Cairo',locale:'ar-EG',latitude:30.0444,longitude:31.2357,currency:'EGP',flag:'🇪🇬'}
};
const TLD_REGIONS = {uk:'GB',pk:'PK',ae:'AE',sa:'SA',in:'IN',de:'DE',fr:'FR',nl:'NL',es:'ES',it:'IT',tr:'TR',jp:'JP',kr:'KR',sg:'SG',au:'AU',ca:'CA',br:'BR',za:'ZA',eg:'EG',us:'US'};
function detectRegionCode(target) {
  try {
    const host = target.hostname.toLowerCase();
    const tld = host.split('.').pop();
    if (TLD_REGIONS[tld] && !['com','net','org'].includes(tld)) return TLD_REGIONS[tld];
    const q = (target.searchParams.get('q') || '') + ' ' + decodeURIComponent(target.pathname);
    if (/[\u0600-\u06FF]/.test(q)) return 'PK';
    if (/[\u0900-\u097F]/.test(q)) return 'IN';
    if (/[\u3040-\u30FF]/.test(q)) return 'JP';
    if (/[\uAC00-\uD7AF]/.test(q)) return 'KR';
    if (/\b(pakistan|karachi|lahore|islamabad|urdu)\b/i.test(q)) return 'PK';
    if (/\b(dubai|uae|emirates)\b/i.test(q)) return 'AE';
    if (/\b(london|uk|britain|england)\b/i.test(q)) return 'GB';
    if (/\b(india|mumbai|delhi)\b/i.test(q)) return 'IN';
  } catch (_) {}
  return null;
}
function resolveIdentity(req, target) {
  const chosen = (parseCookies(req).rb_region || 'AUTO').toUpperCase();
  if (REGION_PRESETS[chosen]) return { code: chosen, ...REGION_PRESETS[chosen] };
  const detected = target ? detectRegionCode(target) : null;
  if (detected && REGION_PRESETS[detected]) return { code: detected, ...REGION_PRESETS[detected] };
  return { code: 'US', ...serverIdentity };
}

function flagEmoji(code) {
  if (!code || code.length !== 2) return '🌐';
  return String.fromCodePoint(...[...code.toUpperCase()].map(c => 127397 + c.charCodeAt(0)));
}
async function getRegion() {
  if (regionCache && Date.now() - regionAt < 3600e3) return regionCache;
  const providers = [
    async () => { const d = await (await fetch('https://ipwho.is/', { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(6000) })).json();
      if (!d.ip) throw new Error('no ip');
      return { ok: true, ip: d.ip, city: d.city, region: d.region, country: d.country,
        countryCode: d.country_code, timezone: d.timezone && d.timezone.id,
        latitude: d.latitude, longitude: d.longitude,
        isp: d.connection && (d.connection.isp || d.connection.org),
        currency: d.currency && d.currency.code, callingCode: d.calling_code }; },
    async () => { const d = await (await fetch('http://ip-api.com/json/', { signal: AbortSignal.timeout(6000) })).json();
      if (!d.query) throw new Error('no ip');
      return { ok: true, ip: d.query, city: d.city, region: d.regionName, country: d.country,
        countryCode: d.countryCode, timezone: d.timezone, latitude: d.lat, longitude: d.lon,
        isp: d.isp || d.org }; },
    async () => { const d = await (await fetch('https://ipapi.co/json/', { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(6000) })).json();
      if (!d.ip) throw new Error('no ip');
      return { ok: true, ip: d.ip, city: d.city, region: d.region, country: d.country_name,
        countryCode: d.country_code, timezone: d.timezone, latitude: d.latitude,
        longitude: d.longitude, isp: d.org, currency: d.currency,
        callingCode: d.country_calling_code }; },
    async () => { const d = await (await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(6000) })).json();
      if (!d.ip) throw new Error('no ip'); return { ok: true, ip: d.ip, city: '', region: '', country: '' }; }
  ];
  try { regionCache = await Promise.any(providers.map(p => p())); } catch (_) {}
  regionAt = Date.now();
  if (regionCache && regionCache.ok && regionCache.timezone) {
    serverIdentity = { ...serverIdentity, ...Object.fromEntries(
      Object.entries(regionCache).filter(([, v]) => v !== undefined && v !== '')) };
    regionCache.flag = flagEmoji(regionCache.countryCode);
    regionCache.locale = serverIdentity.locale;
  }
  return regionCache || { ok: false };
}

// ---------- proxy ----------
const SKIP_REQ_HEADERS = new Set([
  'host', 'connection', 'content-length', 'cookie', 'origin', 'referer',
  'accept-encoding', 'upgrade', 'te', 'trailer', 'proxy-connection', 'transfer-encoding',
  'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip'
]);
function upstreamHeaders(req, sid, target, dedicated = false, identity = null) {
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) {
    const key = k.toLowerCase();
    if (SKIP_REQ_HEADERS.has(key) || key.startsWith('sec-') || key.startsWith('cf-')) continue;
    headers[k] = v; // includes Authorization, X-Requested-With,
    // RequestVerificationToken / X-CSRF-Token, Content-Type, Range, If-*
  }
  if (!headers['user-agent']) headers['user-agent'] = UA;
  if (!headers.accept) headers.accept = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8';
  if (!headers['accept-language']) headers['accept-language'] = 'en-US,en;q=0.9';
  if (!dedicated) {
    // Remote Browser mode: present the server country's language, and
    // honour the desktop/mobile toggle from the browser chrome.
    headers['accept-language'] = ((identity && identity.locale) || 'en-US') + ',en;q=0.9';
    if (parseCookies(req).rb_ua === 'desktop') headers['user-agent'] = UA;
  }
  // Referer/Origin as the ERP expects them (antiforgery + CSRF checks).
  let referer = target.origin + '/';
  try {
    const ref = new URL(req.headers.referer || '');
    const inner = ref.searchParams.get('url');
    if (inner) referer = inner;
  } catch (_) {}
  headers.referer = referer;
  if (req.headers.origin || !['GET', 'HEAD'].includes(req.method)) headers.origin = target.origin;
  const ck = mergedCookieHeader(req, sid, target, dedicated);
  if (ck) headers.cookie = ck;
  return headers;
}
const DROP_RES_HEADERS = new Set([
  'set-cookie', 'content-length', 'content-encoding', 'connection',
  'transfer-encoding', 'content-security-policy', 'x-frame-options',
  'strict-transport-security', 'clear-site-data', 'permissions-policy',
  'cross-origin-opener-policy', 'cross-origin-embedder-policy',
  'cross-origin-resource-policy', 'content-security-policy-report-only'
]);
function proxyError(req, res, status, title, message, target) {
  const ded = dedicatedOrigin(req);
  if (ded && target) {
    try { target = new URL(target.href.split(ded).join('https://' + requestHost(req))); } catch (_) {}
  }
  if (isAjax(req)) {
    return sendJson(res, status, { error: title, message, status },
      { 'X-RB-Proxy-Error': '1' });
  }
  return sendHtml(res, status, errorPage(status, title, message, target ? target.href : ''));
}
async function handleProxy(req, res, sid, targetRaw, opts = null) {
  const dedicated = !!(opts && opts.dedicatedOrigin);
  let target;
  try { target = new URL(targetRaw); }
  catch (_) { return proxyError(req, res, 400, 'Bad address', 'That URL could not be understood.', null); }
  target.hash = '';
  const identity = dedicated ? null : resolveIdentity(req, target);
  const rewriteOpts = dedicated
    ? { ...opts, dialogHelper: opts.dialogHelper !== false && target.origin === opts.dedicatedOrigin }
    : { identity };
  try { await assertPublicUrl(target); }
  catch (e) { return proxyError(req, res, 403, 'Blocked address', e.message, target); }

  let body = null;
  if (!['GET', 'HEAD'].includes(req.method)) {
    try { body = await readBody(req); }
    catch (e) { return proxyError(req, res, 413, 'Upload too large', e.message, target); }
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 60000);
  // Abort upstream only if the browser actually disconnects. (req 'close'
  // fires as soon as the request body is read, so it must not be used.)
  res.on('close', () => { if (!res.writableEnded) controller.abort(); });

  let upstream;
  try {
    upstream = await fetch(target.href, {
      method: req.method,
      headers: upstreamHeaders(req, sid, target, dedicated, identity),
      body: body && body.length ? body : undefined,
      redirect: 'manual',
      signal: controller.signal
    });
  } catch (e) {
    clearTimeout(timer);
    const msg = e.name === 'AbortError'
      ? 'The site took too long to respond (60s). It may be down, or the report/query is very heavy — try again.'
      : 'Could not reach the site from the Hostinger server: ' + e.message;
    return proxyError(req, res, 502, 'Could not load page', msg, target);
  }

  const setCookies = getSetCookies(upstream.headers);
  storeCookies(sid, target, setCookies);
  const clientCookies = browserSetCookies(req, sid, setCookies, target);
  const allClientCookies = [
    ...(res._rbSessionCookie ? [res._rbSessionCookie] : []),
    ...(res._rbExtraCookie ? [res._rbExtraCookie] : []),
    ...clientCookies
  ];
  const cookieExtra = allClientCookies.length ? { 'Set-Cookie': allClientCookies } : {};

  // Redirects: keep the browser inside the proxy, cookies already stored.
  if ([301, 302, 303, 307, 308].includes(upstream.status) && upstream.headers.get('location')) {
    clearTimeout(timer);
    let next;
    try { next = new URL(upstream.headers.get('location'), target.href); }
    catch (_) { next = null; }
    if (next && ['http:', 'https:'].includes(next.protocol)) {
      // AJAX callers (Select2/DataTables) must not silently receive the
      // login page HTML when the ERP session has expired.
      if (isAjax(req) && /\/(account\/)?login(\b|\/|\?|$)/i.test(next.pathname)) {
        return sendJson(res, 401,
          { error: 'Session expired', message: 'Your sign-in on that site has expired. Reload its home page and sign in again.', status: 401 },
          { 'X-RB-Auth-Expired': '1', ...cookieExtra });
      }
      if (dedicated && next.origin === opts.dedicatedOrigin) {
        return redirect(res, next.pathname + next.search + (next.hash || ''), upstream.status, cookieExtra);
      }
      return redirect(res, proxyUrl(next.href) + (next.hash || ''), upstream.status, cookieExtra);
    }
  }

  const ctype = upstream.headers.get('content-type') || 'application/octet-stream';
  const outHeaders = { 'X-Robots-Tag': 'noindex, nofollow', ...cookieExtra };
  upstream.headers.forEach((v, k) => {
    const key = k.toLowerCase();
    if (DROP_RES_HEADERS.has(key) || key === 'location' || key === 'cache-control') return;
    outHeaders[k] = v;
  });
  outHeaders['content-type'] = ctype;
  const isHtml = /text\/html|application\/xhtml/i.test(ctype);
  const isCss = /text\/css/i.test(ctype);
  const isJson = /json/i.test(ctype);
  const upstreamCache = upstream.headers.get('cache-control') || '';
  if (isHtml || isJson || /no-store|no-cache/i.test(upstreamCache)) {
    outHeaders['cache-control'] = 'private, no-store';
  } else if (upstreamCache) {
    outHeaders['cache-control'] = upstreamCache.replace(/\bpublic\b/gi, 'private');
  } else {
    outHeaders['cache-control'] = 'private, max-age=3600';
  }

  const status = upstream.status === 204 ? 200 : upstream.status;

  const isJs = /javascript|ecmascript/i.test(ctype);
  // HTML/CSS: buffer and rewrite. In dedicated mode JS/JSON are buffered
  // too, so any ERP-IP URLs inside them are hidden. Everything else
  // (PDF, images, downloads, media, SSE): stream straight through.
  if ((isHtml || isCss || (dedicated && (isJs || isJson))) && req.method !== 'HEAD') {
    let buf;
    try { buf = Buffer.from(await upstream.arrayBuffer()); }
    catch (e) {
      clearTimeout(timer);
      return proxyError(req, res, 502, 'Could not load page', 'The site stopped responding while loading: ' + e.message, target);
    }
    clearTimeout(timer);
    if (buf.length > MAX_REWRITE) {
      return proxyError(req, res, 413, 'Page too large', 'This page is larger than the proxy rewrite limit.', target);
    }
    let text;
    if (isHtml) text = rewriteHtml(buf.toString('utf8'), target.href, rewriteOpts);
    else if (isCss) text = rewriteCss(buf.toString('utf8'), target.href, rewriteOpts);
    else {
      text = buf.toString('utf8')
        .split(opts.dedicatedOrigin).join(opts.publicOrigin)
        .split(opts.dedicatedOrigin.replace(/\//g, '\\/')).join(opts.publicOrigin.replace(/\//g, '\\/'));
    }
    let payload = Buffer.from(text, 'utf8');
    outHeaders['content-type'] = isHtml ? 'text/html; charset=utf-8' : ctype;
    if (payload.length > 1024 && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
      payload = zlib.gzipSync(payload);
      outHeaders['content-encoding'] = 'gzip';
      outHeaders.vary = 'Accept-Encoding';
    }
    outHeaders['content-length'] = payload.length;
    res.writeHead(status, outHeaders);
    return res.end(payload);
  }

  // Streaming passthrough.
  res.writeHead(status, outHeaders);
  if (req.method === 'HEAD' || !upstream.body) { clearTimeout(timer); return res.end(); }
  const reader = upstream.body.getReader();
  let sent = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      sent += value.length;
      if (sent > MAX_STREAM) { controller.abort(); break; }
      if (!res.write(Buffer.from(value))) {
        await new Promise(resolve => res.once('drain', resolve));
      }
    }
  } catch (_) {
    // Client went away or upstream dropped; nothing sensitive to log.
  } finally {
    clearTimeout(timer);
    try { res.end(); } catch (_) {}
  }
}

// ---------- WebSocket tunnel (SignalR etc.) ----------
async function handleUpgrade(req, socket, head) {
  try {
    const u = new URL(req.url, 'http://localhost');
    if (u.pathname !== '/ws') { socket.destroy(); return; }
    const sid = sessionId(req) || crypto.randomBytes(18).toString('hex');
    if (REQUIRE_PASSWORD && (!state.passwordHash || !sid)) { socket.destroy(); return; }
    const target = new URL(u.searchParams.get('url') || '');
    if (!['ws:', 'wss:'].includes(target.protocol)) { socket.destroy(); return; }
    await assertPublicUrl(target);
    const secure = target.protocol === 'wss:';
    const port = Number(target.port) || (secure ? 443 : 80);
    const upstream = secure
      ? tls.connect({ host: target.hostname, port, servername: target.hostname })
      : net.connect({ host: target.hostname, port });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
    const onConnect = () => {
      const lines = [
        `GET ${target.pathname}${target.search} HTTP/1.1`,
        `Host: ${target.host}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Origin: ${target.protocol.replace('ws', 'http')}//${target.host}`
      ];
      for (const h of ['sec-websocket-key', 'sec-websocket-version', 'sec-websocket-protocol', 'sec-websocket-extensions', 'user-agent']) {
        if (req.headers[h]) lines.push(`${h}: ${req.headers[h]}`);
      }
      const httpTarget = new URL(target.href.replace(/^ws/, 'http'));
      const ck = mergedCookieHeader(req, sid, httpTarget, !!dedicatedOrigin(req));
      if (ck) lines.push(`Cookie: ${ck}`);
      upstream.write(lines.join('\r\n') + '\r\n\r\n');
      if (head && head.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    };
    if (secure) upstream.once('secureConnect', onConnect);
    else upstream.once('connect', onConnect);
  } catch (_) {
    socket.destroy();
  }
}

// ---------- server ----------
const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://localhost');
    let sid = sessionId(req);
    const dedicated = dedicatedOrigin(req);
    const publicOrigin = dedicated
      ? (isHttps(req) || !/^(localhost|127\.)/.test(requestHost(req)) && !requestHost(req).endsWith('.localhost')
          ? 'https://' : 'http://') + requestHost(req)
      : null;
    const dedicatedOpts = dedicated ? { dedicatedOrigin: dedicated, publicOrigin } : null;

    if (u.pathname === '/health') {
      return sendJson(res, 200, { ok: true, app: 'remote-browser', version: VERSION, mode: dedicated ? 'dedicated-erp' : 'browser', site: dedicated ? requestHost(req) : undefined, passwordRequired: REQUIRE_PASSWORD, setupDone: !REQUIRE_PASSWORD || !!state.passwordHash });
    }
    if (u.pathname === '/sw.js') {
      res.writeHead(200, {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Cache-Control': 'no-cache',
        'Service-Worker-Allowed': '/'
      });
      return res.end(swJs(dedicated || ''));
    }
    if (u.pathname === '/api/region') {
      return sendJson(res, 200, await getRegion());
    }
    if (u.pathname === '/api/selftest') {
      // Fixed-URL check proving outbound browsing from this server.
      try {
        const r = await fetch('https://example.com/', { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(15000) });
        const text = await r.text();
        const title = (text.match(/<title[^>]*>(.*?)<\/title>/i) || [])[1] || '';
        return sendJson(res, 200, { ok: r.ok, status: r.status, fetchedTitle: title.trim(), version: VERSION, region: await getRegion() });
      } catch (e) {
        return sendJson(res, 502, { ok: false, error: e.message });
      }
    }
    if (dedicated && !['/proxy', '/ws'].includes(u.pathname)) {
      // Dedicated ERP site: every path is the ERP's own path.
      sid = ensureSession(req, res, sid);
      const dhParam = u.searchParams.get('dialoghelper');
      if (dhParam === 'off' || dhParam === 'on') {
        res._rbExtraCookie = `rb_dialoghelper=${dhParam}; Path=/; SameSite=Lax; Max-Age=${30 * 24 * 3600}${isHttps(req) ? '; Secure' : ''}`;
        dedicatedOpts.dialogHelper = dhParam !== 'off';
        u.searchParams.delete('dialoghelper');
      } else if (parseCookies(req).rb_dialoghelper === 'off') {
        dedicatedOpts.dialogHelper = false;
      }
      if (rateLimited('proxy:' + sid, 1200, 60e3) || rateLimited('proxy-ip:' + clientIp(req), 2400, 60e3)) {
        return proxyError(req, res, 429, 'Slow down', 'Too many requests in one minute. Wait a few seconds and retry.', null);
      }
      return await handleProxy(req, res, sid, dedicated + u.pathname + u.search, dedicatedOpts);
    }
    if (!REQUIRE_PASSWORD && (u.pathname === '/setup' || u.pathname === '/login')) {
      return redirect(res, '/');
    }
    if (u.pathname === '/setup' && req.method === 'GET') {
      if (state.passwordHash) return redirect(res, sid ? '/' : '/login');
      return sendHtml(res, 200, authPage('setup'));
    }
    if (u.pathname === '/setup' && req.method === 'POST') {
      if (state.passwordHash) return redirect(res, '/login');
      if (rateLimited('setup:' + clientIp(req), 10, 15 * 60e3)) return sendHtml(res, 429, authPage('setup', 'Too many attempts. Wait a few minutes.'));
      const params = new URLSearchParams((await readBody(req, 10000)).toString());
      const pw = params.get('password') || '', confirm = params.get('confirm') || '';
      if (pw.length < 8) return sendHtml(res, 400, authPage('setup', 'Password must be at least 8 characters.'));
      if (pw !== confirm) return sendHtml(res, 400, authPage('setup', 'Passwords do not match.'));
      state.salt = crypto.randomBytes(16).toString('hex');
      state.passwordHash = hashPassword(pw, state.salt);
      saveState();
      makeSession(req, res);
      return redirect(res, '/');
    }
    if (u.pathname === '/login' && req.method === 'GET') {
      if (!state.passwordHash) return redirect(res, '/setup');
      if (sid) return redirect(res, '/');
      return sendHtml(res, 200, authPage('login'));
    }
    if (u.pathname === '/login' && req.method === 'POST') {
      if (rateLimited('login:' + clientIp(req), 10, 15 * 60e3)) return sendHtml(res, 429, authPage('login', 'Too many attempts. Wait a few minutes.'));
      const params = new URLSearchParams((await readBody(req, 10000)).toString());
      if (!checkPassword(params.get('password') || '')) return sendHtml(res, 401, authPage('login', 'Wrong password.'));
      makeSession(req, res);
      return redirect(res, '/');
    }
    if (u.pathname === '/logout' && req.method === 'POST') {
      // Clear the whole remote session: proxy cookie, server cookie jars,
      // and every site cookie passed through to this browser.
      const expire = [];
      if (sid) {
        jars.delete(sid);
        const names = browserCookieNames.get(sid) || new Set();
        for (const name of names) expire.push(`${name}=; Path=/; SameSite=Lax; Max-Age=0`);
        browserCookieNames.delete(sid);
        browserCookieOrigins.delete(sid);
      }
      // Fresh anonymous session so browsing continues with clean cookies.
      makeSession(req, res);
      expire.push(res._rbSessionCookie);
      res.writeHead(200, { 'Set-Cookie': expire, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      return res.end('{"ok":true}');
    }

    if (REQUIRE_PASSWORD) {
      if (!state.passwordHash) return redirect(res, '/setup');
      if (!sid) {
        if (u.pathname === '/proxy' && isAjax(req)) {
          return sendJson(res, 401, { error: 'Locked', message: 'Remote Browser is locked. Unlock it first.', status: 401 },
            { 'X-RB-Auth-Expired': '1' });
        }
        return redirect(res, '/login');
      }
    } else {
      // No password: give every visitor their own anonymous session so
      // site/ERP cookies stay separate per person.
      sid = ensureSession(req, res, sid);
    }

    if (u.pathname === '/') return sendHtml(res, 200, browserPage());
    if (u.pathname === '/proxy') {
      if (rateLimited('proxy:' + sid, 1200, 60e3) || rateLimited('proxy-ip:' + clientIp(req), 2400, 60e3)) {
        return proxyError(req, res, 429, 'Slow down', 'Too many requests in one minute. Wait a few seconds and retry.', null);
      }
      const target = u.searchParams.get('url');
      if (!target) return redirect(res, '/');
      return await handleProxy(req, res, sid, target, dedicatedOpts);
    }
    return sendHtml(res, 404, errorPage(404, 'Not found', 'That page does not exist in Remote Browser.', ''));
  } catch (e) {
    if (!res.headersSent) sendHtml(res, 500, errorPage(500, 'Error', e.message, ''));
    else { try { res.end(); } catch (_) {} }
  }
});
server.on('upgrade', handleUpgrade);
server.listen(PORT, () => console.log('Remote Browser v' + VERSION + ' listening on', PORT));
