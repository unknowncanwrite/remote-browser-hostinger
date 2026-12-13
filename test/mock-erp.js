'use strict';
/* Mock ASP.NET Core ERP for local proxy tests only. No real credentials. */
const http = require('http');
const PORT = Number(process.env.MOCK_PORT || 18080);
const LABEL = process.env.MOCK_LABEL || 'MOCK-8080';
const TOKEN = 'mock-antiforgery-token';
function cookies(req) {
  const out = {};
  for (const p of String(req.headers.cookie || '').split(';')) {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  }
  return out;
}
function body(req) {
  return new Promise(resolve => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });
}
function json(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  const ck = cookies(req);
  const authed = ck['.AspNetCore.Cookies'] === 'auth-' + LABEL;

  if (u.pathname === '/') {
    res.writeHead(302, { Location: '/Account/Login' });
    return res.end();
  }
  if (u.pathname === '/Account/Login' && req.method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'X-Frame-Options': 'SAMEORIGIN',
      'Set-Cookie': `.AspNetCore.Antiforgery.mock=${TOKEN}; path=/; samesite=strict; httponly`
    });
    return res.end(`<!doctype html><html><head><title>Login - ${LABEL}</title>
<link rel="stylesheet" href="/themes/login2/css/main.css">
<script src="/js/app.js"></script></head><body>
<form class="form-validate" method="post" autocomplete="off">
<input name="Username" type="text"><input name="Password" type="password">
<input name="__RequestVerificationToken" type="hidden" value="${TOKEN}">
<button type="submit">Sign in</button></form>
<script>localStorage.setItem('mock','1');</script>
</body></html>`);
  }
  if (u.pathname === '/Account/Login' && req.method === 'POST') {
    const params = new URLSearchParams((await body(req)).toString());
    const ok = ck['.AspNetCore.Antiforgery.mock'] === TOKEN &&
      params.get('__RequestVerificationToken') === TOKEN &&
      params.get('Username') === 'mockuser' && params.get('Password') === 'mockpass';
    if (!ok) { res.writeHead(400, { 'Content-Type': 'text/html' }); return res.end('<h1>Bad antiforgery/login</h1>'); }
    res.writeHead(302, {
      Location: '/Production/Create',
      'Set-Cookie': `.AspNetCore.Cookies=auth-${LABEL}; path=/; httponly`
    });
    return res.end();
  }
  if (u.pathname === '/themes/login2/css/main.css') {
    res.writeHead(200, { 'Content-Type': 'text/css' });
    return res.end('body{background:url(../img/bg.png)} .x{background:url(/img/logo.png)}');
  }
  if (u.pathname.startsWith('/img/') || u.pathname.includes('/img/')) {
    res.writeHead(200, { 'Content-Type': 'image/png' });
    return res.end(Buffer.from([0x89, 0x50, 0x4e, 0x47]));
  }
  if (u.pathname === '/echo-ua') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end((req.headers['user-agent'] || '') + '|' + (req.headers['accept-language'] || ''));
  }
  if (u.pathname === '/js/app.js') {
    res.writeHead(200, { 'Content-Type': 'application/javascript' });
    return res.end("window.__mockAjaxUrl='/Production/GetStations';");
  }

  // Everything below requires auth; AJAX gets a login redirect like ASP.NET.
  if (!authed) {
    res.writeHead(302, { Location: '/Account/Login?ReturnUrl=' + encodeURIComponent(u.pathname) });
    return res.end();
  }
  const ajaxOk = req.headers.requestverificationtoken === TOKEN &&
    String(req.headers['x-requested-with'] || '').toLowerCase() === 'xmlhttprequest';
  const select2 = {
    '/Production/GetStations': [{ id: 1, text: 'FLEEK STATION' }],
    '/Production/GetFloors': [{ id: 2, text: 'FLEEK DEPARTMENT' }],
    '/Production/GetItems': [{ id: 3, text: 'FLEEK MIX ITEMS' }],
    '/Production/GetGradingStations': [{ id: 134, text: '134' }],
    '/Sales/GetCustomers': [{ id: 4, text: 'Mock Customer' }]
  };
  if (select2[u.pathname]) {
    if (!ajaxOk) return json(res, 400, { error: 'missing antiforgery/x-requested-with header' });
    const term = (u.searchParams.get('term') || '').toLowerCase();
    return json(res, 200, { results: select2[u.pathname].filter(r => !term || r.text.toLowerCase().includes(term)) });
  }
  if (u.pathname === '/Production/Create') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'SAMEORIGIN' });
    const filler = '<p>Production create form filler text for gzip testing. </p>'.repeat(40);
    return res.end(`<!doctype html><html><head><title>Create Production - ${LABEL}</title>
<link rel="stylesheet" href="/themes/login2/css/main.css">
<script src="/js/app.js"></script></head><body>
<h1>Create Production ${LABEL}</h1>${filler}
<select id="station"></select><select id="floor"></select><select id="item"></select>
<a href="/Sales/Invoices?page=2&search=fleek#grid">Invoices</a>
<a href="http://127.0.0.1:${PORT}/Sales/GatePasses" target="_blank">Gate Passes</a>
<iframe src="/Production/Widget"></iframe>
<form method="post" action="Save" enctype="multipart/form-data">
<input name="__RequestVerificationToken" type="hidden" value="${TOKEN}">
<input name="Note" type="text"><input name="Attachment" type="file">
<button type="submit">Save</button></form>
<button onclick="if(confirm('Delete this record?')){alert('Deleted');}">Delete</button>
<script>
function loadSelect(id,url){
 var xhr=new XMLHttpRequest();xhr.open('GET',url,true);
 xhr.setRequestHeader('X-Requested-With','XMLHttpRequest');
 xhr.setRequestHeader('RequestVerificationToken','${TOKEN}');
 xhr.onload=function(){var d=JSON.parse(xhr.responseText);document.getElementById(id).innerHTML=d.results.map(function(r){return '<option value="'+r.id+'">'+r.text+'</option>';}).join('');};
 xhr.send();
}
loadSelect('station','GetStations?term=fleek');
loadSelect('floor','/Production/GetFloors');
fetch('/Production/GetItems',{headers:{'X-Requested-With':'XMLHttpRequest','RequestVerificationToken':'${TOKEN}'}});
</script></body></html>`);
  }
  if (u.pathname === '/Production/Widget') {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end('<html><body>Widget ' + LABEL + '</body></html>');
  }
  if (u.pathname === '/Production/Save' && req.method === 'POST') {
    const buf = await body(req);
    const text = buf.toString('latin1');
    if (!text.includes(TOKEN)) return json(res, 400, { error: 'missing token in multipart' });
    const filename = (text.match(/filename="([^"]+)"/) || [])[1] || '';
    return json(res, 200, { ok: true, filename, bytes: buf.length, note: text.includes('hello-note') });
  }
  if (u.pathname === '/Sales/Invoices/Data' && req.method === 'POST') {
    if (!ajaxOk) return json(res, 400, { error: 'missing headers' });
    const params = new URLSearchParams((await body(req)).toString());
    return json(res, 200, {
      draw: Number(params.get('draw') || 1), recordsTotal: 1, recordsFiltered: 1,
      data: [{ invoice: 'INV-1', customer: 'Mock Customer', search: params.get('search[value]') || '' }]
    });
  }
  if (u.pathname === '/Sales/Invoices' || u.pathname === '/Sales/GatePasses') {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end(`<html><head><title>${u.pathname} - ${LABEL}</title></head><body><h1>${u.pathname}</h1><p>page=${u.searchParams.get('page') || ''} search=${u.searchParams.get('search') || ''}</p></body></html>`);
  }
  if (u.pathname === '/Print/Invoice') {
    res.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Disposition': 'inline; filename="invoice.pdf"' });
    return res.end(Buffer.from('%PDF-1.4 mock invoice'));
  }
  if (u.pathname === '/media.bin') {
    const data = Buffer.alloc(1000, 65);
    const range = req.headers.range;
    if (range) {
      const m = range.match(/bytes=(\d+)-(\d*)/);
      const start = Number(m[1]), end = m[2] ? Number(m[2]) : 999;
      res.writeHead(206, { 'Content-Type': 'application/octet-stream', 'Content-Range': `bytes ${start}-${end}/1000`, 'Accept-Ranges': 'bytes' });
      return res.end(data.subarray(start, end + 1));
    }
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
    return res.end(data);
  }
  res.writeHead(404, { 'Content-Type': 'text/html' });
  res.end('<h1>Mock 404</h1>');
});
server.listen(PORT, () => console.log('mock erp', LABEL, PORT));
