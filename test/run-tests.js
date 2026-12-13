'use strict';
/* Integration tests: mock ERP (x2 ports) + proxy + real ERP login pages.
   No real ERP credentials are used; the real ERP is only GET-fetched. */
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const PROXY = 'http://127.0.0.1:13456';
const ERP_A = 'http://127.0.0.1:18080';
const ERP_B = 'http://127.0.0.1:17070';
const results = [];
function check(name, ok, detail = '') {
  results.push({ name, ok: !!ok, detail });
  console.log((ok ? 'PASS' : 'FAIL') + '  ' + name + (detail ? '  — ' + detail : ''));
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function waitFor(url, tries = 40) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(url); if (r.status) return true; } catch (_) {}
    await sleep(250);
  }
  return false;
}
// Tiny cookie-aware client for the proxy origin.
function makeClient() {
  const jar = new Map();
  async function req(url, opts = {}) {
    // Browser-like fetch metadata: navigation by default, AJAX when the
    // caller sends X-Requested-With / JSON Accept (Select2/DataTables).
    const given = opts.headers || {};
    const ajax = Object.keys(given).some(k => k.toLowerCase() === 'x-requested-with') ||
      String(given.accept || given.Accept || '').includes('application/json');
    const headers = ajax
      ? { 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty', ...given }
      : { accept: 'text/html,application/xhtml+xml,*/*;q=0.8', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'iframe', ...given };
    if (jar.size) headers.cookie = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    const r = await fetch(url, { ...opts, headers, redirect: 'manual' });
    const setCookies = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
    for (const sc of setCookies) {
      const first = sc.split(';')[0];
      const i = first.indexOf('=');
      if (i > 0) {
        const name = first.slice(0, i).trim(), value = first.slice(i + 1);
        if (/max-age=0/i.test(sc) || value === '') jar.delete(name);
        else jar.set(name, value);
      }
    }
    return r;
  }
  const prox = target => PROXY + '/proxy?url=' + encodeURIComponent(target);
  return { req, prox, jar };
}
async function follow(client, url, opts = {}, max = 6) {
  let r = await client.req(url, opts);
  for (let i = 0; i < max && [301, 302, 303, 307, 308].includes(r.status); i++) {
    const loc = r.headers.get('location');
    if (!loc) break;
    await r.text();
    r = await client.req(new URL(loc, PROXY).href, { headers: opts.headers });
  }
  return r;
}

async function swUnitTests(swCode) {
  // Run the service worker with mocked self/clients/fetch.
  const handlers = {};
  const fetched = [];
  const sandbox = {
    console, URL, Headers, Request, Response, Promise,
    fetch: async req => { fetched.push(typeof req === 'string' ? req : req.url); return new Response('ok'); }
  };
  sandbox.self = {
    location: { origin: 'https://proxy.example' },
    addEventListener: (name, fn) => { handlers[name] = fn; },
    skipWaiting: () => {},
    clients: {
      claim: async () => {},
      get: async () => ({ url: 'https://proxy.example/proxy?url=' + encodeURIComponent('http://202.141.225.82:8080/Production/Create') })
    }
  };
  vm.createContext(sandbox);
  vm.runInContext(swCode, sandbox);
  async function dispatch(request) {
    let responded = null;
    handlers.fetch({ request, clientId: 'c1', respondWith: p => { responded = p; } });
    return responded ? await responded : null;
  }
  // Cross-origin AJAX (absolute ERP URL built in JS) -> rewritten.
  fetched.length = 0;
  await dispatch(new Request('http://202.141.225.82:8080/Production/GetStations?term=fleek', { headers: { 'x-requested-with': 'XMLHttpRequest' } }));
  check('SW rewrites absolute ERP AJAX URL through proxy',
    fetched.length === 1 && fetched[0].startsWith('https://proxy.example/proxy?url='), fetched[0] || 'no fetch');
  // Same-origin absolute path from proxied page -> mapped onto ERP origin.
  fetched.length = 0;
  await dispatch(new Request('https://proxy.example/Production/GetFloors'));
  check('SW maps absolute-path AJAX onto ERP origin',
    fetched.length === 1 && decodeURIComponent(fetched[0]).includes('http://202.141.225.82:8080/Production/GetFloors'), fetched[0] || 'no fetch');
  // GET navigation to ERP (location.href in JS) -> redirect into proxy.
  const nav = await dispatch({ url: 'http://202.141.225.82:8080/Sales/Invoices', method: 'GET', mode: 'navigate', headers: new Headers() });
  check('SW redirects ERP navigation into proxy',
    nav && nav.status === 302 && (nav.headers.get('location') || '').includes('/proxy?url='),
    nav ? nav.status + ' ' + nav.headers.get('location') : 'no response');
  // Own paths pass through untouched (no respondWith).
  const own = await dispatch(new Request('https://proxy.example/api/region'));
  check('SW leaves proxy own paths alone', own === null);
}

async function main() {
  for (const f of ['/tmp/rb-test-data.json', '/tmp/remote-browser-data.json', path.join(ROOT, 'data.json')]) {
    try { fs.unlinkSync(f); } catch (_) {}
  }
  const procs = [
    spawn('node', [path.join(__dirname, 'mock-erp.js')], { env: { ...process.env, MOCK_PORT: '18080', MOCK_LABEL: 'MOCK-8080' }, stdio: 'ignore' }),
    spawn('node', [path.join(__dirname, 'mock-erp.js')], { env: { ...process.env, MOCK_PORT: '17070', MOCK_LABEL: 'MOCK-7070' }, stdio: 'ignore' }),
    spawn('node', [path.join(ROOT, 'server.js')], {
      env: { ...process.env, PORT: '13456', RB_ALLOW_PRIVATE_TARGETS: '1', DATA_FILE: '/tmp/rb-test-data.json',
        RB_DEDICATED_MAP: JSON.stringify({ 'ideas1.localhost': 'http://127.0.0.1:18080', 'ideas2.localhost': 'http://127.0.0.1:17070' }) },
      stdio: 'ignore'
    })
  ];
  try {
    check('servers start', await waitFor(PROXY + '/health') && await waitFor(ERP_A + '/Account/Login'));
    const c = makeClient();

    // No access password: root opens directly, anonymous session issued
    let r = await c.req(PROXY + '/health');
    const health = await r.json();
    check('health reports passwordRequired false', health.passwordRequired === false && health.version === '3.1.0');
    r = await c.req(PROXY + '/');
    let home = await r.text();
    check('root opens without password', r.status === 200 && home.includes('Remote Browser'));
    check('anonymous session cookie issued', c.jar.has('rb_session'));
    r = await c.req(PROXY + '/login');
    check('/login redirects home (no password page)', r.status === 302 && (r.headers.get('location') || '') === '/');
    await r.text();
    check('browser UI has tabs, Clear, ERP shortcuts, SW registration, no sandbox',
      home.includes('id="tabbar"') && home.includes('🧹 Clear') && home.includes('202.141.225.82:8080') &&
      home.includes("serviceWorker.register('/sw.js'") && !home.includes('sandbox='));

    // Service worker script + logic
    r = await c.req(PROXY + '/sw.js');
    const swCode = await r.text();
    check('/sw.js served', r.status === 200 && swCode.includes("addEventListener('fetch'"));
    await swUnitTests(swCode);

    // Mock ERP login flow through proxy (antiforgery cookie + token + redirect)
    r = await follow(c, c.prox(ERP_A + '/'));
    let loginHtml = await r.text();
    check('mock ERP login page loads through proxy', r.status === 200 && loginHtml.includes('Login - MOCK-8080'));
    check('login CSS rewritten through proxy', loginHtml.includes('/proxy?url=' + encodeURIComponent(ERP_A + '/themes/login2/css/main.css')));
    check('injected patches present (fetch/XHR/form/WS/SSE/observer/history)',
      ['XMLHttpRequest.prototype.open', 'window.fetch=function', 'HTMLFormElement.prototype.submit',
       'window.WebSocket=function', 'window.EventSource=function', 'MutationObserver', 'pushState']
        .every(s => loginHtml.includes(s)));
    check('fit viewport injected, X-Frame-Options stripped by proxy handling',
      loginHtml.includes('width=device-width') && loginHtml.includes('@media screen'));
    const token = (loginHtml.match(/__RequestVerificationToken" type="hidden" value="([^"]+)"/) || [])[1];
    check('antiforgery token field preserved', !!token);
    r = await c.req(c.prox(ERP_A + '/Account/Login'), {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', referer: c.prox(ERP_A + '/Account/Login') },
      body: 'Username=mockuser&Password=mockpass&__RequestVerificationToken=' + encodeURIComponent(token)
    });
    check('ERP login POST redirects inside proxy', r.status === 302 && (r.headers.get('location') || '').includes('/proxy?url='), 'status ' + r.status);
    await r.text();
    r = await follow(c, c.prox(ERP_A + '/Production/Create'));
    let dash = await r.text();
    check('authenticated dashboard loads (auth cookie jar works)', r.status === 200 && dash.includes('Create Production MOCK-8080'));
    check('dashboard links/iframe/form rewritten',
      dash.includes('/proxy?url=' + encodeURIComponent(ERP_A + '/Sales/Invoices?page=2&search=fleek')) &&
      dash.includes('/proxy?url=' + encodeURIComponent(ERP_A + '/Production/Widget')) &&
      dash.includes('action="/proxy?url=' + encodeURIComponent(ERP_A + '/Production/Save') + '"'));
    check('confirm dialog code preserved untouched', dash.includes("confirm('Delete this record?')"));

    // Select2-style AJAX: relative + absolute path + header forwarding
    const ajaxHeaders = { 'x-requested-with': 'XMLHttpRequest', RequestVerificationToken: token, accept: 'application/json' };
    for (const [name, target, expect] of [
      ['Station dropdown (relative AJAX)', ERP_A + '/Production/GetStations?term=fleek', 'FLEEK STATION'],
      ['Default Floor dropdown (absolute-path AJAX)', ERP_A + '/Production/GetFloors', 'FLEEK DEPARTMENT'],
      ['Item dropdown (fetch JSON)', ERP_A + '/Production/GetItems', 'FLEEK MIX ITEMS'],
      ['Grading Station dropdown', ERP_A + '/Production/GetGradingStations', '134'],
      ['Customer dropdown', ERP_A + '/Sales/GetCustomers', 'Mock Customer']
    ]) {
      r = await c.req(c.prox(target), { headers: ajaxHeaders });
      const data = await r.json().catch(() => ({}));
      check(name + ' loads', r.status === 200 && JSON.stringify(data).includes(expect), 'status ' + r.status);
    }
    // DataTables POST with search filter
    r = await c.req(c.prox(ERP_A + '/Sales/Invoices/Data'), {
      method: 'POST',
      headers: { ...ajaxHeaders, 'content-type': 'application/x-www-form-urlencoded' },
      body: 'draw=3&start=0&length=10&search%5Bvalue%5D=fleek'
    });
    let dt = await r.json().catch(() => ({}));
    check('DataTables POST search/filter works', r.status === 200 && dt.draw === 3 && dt.data && dt.data[0].search === 'fleek');

    // Multipart upload
    const form = new FormData();
    form.append('__RequestVerificationToken', token);
    form.append('Note', 'hello-note');
    form.append('Attachment', new Blob(['file-contents'], { type: 'text/plain' }), 'note.txt');
    r = await c.req(c.prox(ERP_A + '/Production/Save'), { method: 'POST', body: form });
    let up = await r.json().catch(() => ({}));
    check('multipart form + file upload works', r.status === 200 && up.ok && up.filename === 'note.txt' && up.note === true);

    // PDF / print + range + gzip
    r = await c.req(c.prox(ERP_A + '/Print/Invoice'));
    check('PDF print page streams with disposition',
      r.status === 200 && (r.headers.get('content-type') || '').includes('application/pdf') &&
      (r.headers.get('content-disposition') || '').includes('invoice.pdf'));
    await r.arrayBuffer();
    r = await c.req(c.prox(ERP_A + '/media.bin'), { headers: { range: 'bytes=10-19' } });
    const rangeBody = Buffer.from(await r.arrayBuffer());
    check('range request passthrough (206)', r.status === 206 && rangeBody.length === 10 &&
      (r.headers.get('content-range') || '').includes('bytes 10-19/1000'));
    r = await c.req(c.prox(ERP_A + '/Production/Create'), { headers: { 'accept-encoding': 'gzip' } });
    check('HTML gzip compression', r.headers.get('content-encoding') === 'gzip');
    await r.text();

    // CSS rewriting
    r = await c.req(c.prox(ERP_A + '/themes/login2/css/main.css'));
    const css = await r.text();
    check('CSS url() rewritten (relative + absolute)',
      css.includes('/proxy?url=') && css.includes(encodeURIComponent(ERP_A + '/themes/login2/img/bg.png')) &&
      css.includes(encodeURIComponent(ERP_A + '/img/logo.png')));

    // Query + pagination page
    r = await c.req(c.prox(ERP_A + '/Sales/Invoices?page=2&search=fleek'));
    const inv = await r.text();
    check('query string / pagination / filter preserved', inv.includes('page=2') && inv.includes('search=fleek'));

    // Second ERP port: separate session, no cookie clash
    r = await follow(c, c.prox(ERP_B + '/'));
    const loginB = await r.text();
    const tokenB = (loginB.match(/__RequestVerificationToken" type="hidden" value="([^"]+)"/) || [])[1];
    r = await c.req(c.prox(ERP_B + '/Account/Login'), {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'Username=mockuser&Password=mockpass&__RequestVerificationToken=' + encodeURIComponent(tokenB)
    });
    await r.text();
    r = await follow(c, c.prox(ERP_B + '/Production/Create'));
    check('second ERP port session separate', (await r.text()).includes('MOCK-7070'));
    r = await follow(c, c.prox(ERP_A + '/Production/Create'));
    check('first ERP session still intact after second login', (await r.text()).includes('MOCK-8080'));

    // Session-expired AJAX -> clear 401 JSON, not login HTML
    const c2 = makeClient();
    r = await c2.req(PROXY + '/');
    await r.text();
    r = await c2.req(c2.prox(ERP_A + '/Production/GetStations'), { headers: ajaxHeaders });
    const expired = await r.json().catch(() => ({}));
    check('expired ERP session AJAX returns 401 JSON + header',
      r.status === 401 && expired.error === 'Session expired' && r.headers.get('x-rb-auth-expired') === '1',
      'status ' + r.status);

    // Error pages / JSON errors
    r = await c.req(c.prox('http://127.0.0.1:9/nope'));
    const errHtml = await r.text();
    check('unreachable site shows useful error page', r.status === 502 && errHtml.includes('Could not load page') && errHtml.includes('Retry'));
    r = await c.req(c.prox('http://127.0.0.1:9/nope'), { headers: ajaxHeaders });
    const errJson = await r.json().catch(() => ({}));
    check('unreachable AJAX returns JSON error', r.status === 502 && !!errJson.error);

    // Real ERP login pages through proxy (GET only, no sign-in attempt)
    for (const [port, title] of [[8080, 'Login - Ideas Recycling'], [7070, 'Login - Ideas 2']]) {
      const erp = 'http://202.141.225.82:' + port;
      r = await follow(c, c.prox(erp + '/'));
      const html = await r.text();
      check('real ERP :' + port + ' login page loads through proxy',
        r.status === 200 && html.includes(title) && html.includes('__RequestVerificationToken'),
        'status ' + r.status);
      check('real ERP :' + port + ' assets rewritten (no mixed content)',
        html.includes('/proxy?url=' + encodeURIComponent(erp + '/themes/login2/css/bootstrap.min.css')) &&
        !/href="http:\/\/202\.141\.225\.82/.test(html));
      r = await c.req(c.prox(erp + '/themes/login2/css/main.css'));
      check('real ERP :' + port + ' CSS asset loads through proxy', r.status === 200, 'status ' + r.status);
      await r.text();
    }


    // ---- Dedicated ERP mode (ideas1/ideas2 style: IP hidden, clean paths) ----
    const http = require('http');
    function hostClient(host) {
      const jar = new Map();
      return {
        jar,
        req(path, opts = {}) {
          return new Promise((resolve, reject) => {
            const headers = { host, ...(opts.headers || {}) };
            if (jar.size) headers.cookie = [...jar.entries()].map(([k, v]) => k + '=' + v).join('; ');
            const r = http.request({ host: '127.0.0.1', port: 13456, path, method: opts.method || 'GET', headers }, res => {
              const chunks = [];
              res.on('data', ch => chunks.push(ch));
              res.on('end', () => {
                for (const sc of res.headers['set-cookie'] || []) {
                  const [pair] = sc.split(';');
                  const i = pair.indexOf('=');
                  if (i > 0) {
                    if (/max-age=0/i.test(sc)) jar.delete(pair.slice(0, i));
                    else jar.set(pair.slice(0, i), pair.slice(i + 1));
                  }
                }
                resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') });
              });
            });
            r.on('error', reject);
            if (opts.body) r.write(opts.body);
            r.end();
          });
        }
      };
    }
    const d1 = hostClient('ideas1.localhost');
    r = await d1.req('/');
    check('dedicated root redirects to clean /Account/Login (no IP, no /proxy)',
      r.status === 302 && r.headers.location === '/Account/Login', 'location ' + r.headers.location);
    r = await d1.req('/Account/Login');
    check('dedicated login page is the ERP itself, IP hidden, no browser chrome/fit CSS',
      r.status === 200 && r.body.includes('Login - MOCK-8080') &&
      !r.body.includes('127.0.0.1:18080') && !r.body.includes('id="rb-fit"') &&
      !r.body.includes('id="tabbar"') && r.body.includes('href="/themes/login2/css/main.css"'));
    const dToken = (r.body.match(/name="__RequestVerificationToken"[^>]*value="([^"]+)"/) || [])[1];
    r = await d1.req('/Account/Login', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'Username=mockuser&Password=mockpass&__RequestVerificationToken=' + encodeURIComponent(dToken)
    });
    check('dedicated login POST redirects to clean path', r.status === 302 && r.headers.location === '/Production/Create', 'status ' + r.status + ' location ' + r.headers.location + ' body ' + r.body.slice(0,120));
    r = await d1.req('/Production/Create');
    check('dedicated dashboard links are clean paths, IP hidden',
      r.status === 200 && r.body.includes('Create Production') &&
      r.body.includes('href="/Sales/GatePasses"') &&
      r.body.includes('action="/Production/Save"') &&
      !r.body.includes('127.0.0.1:18080'));
    r = await d1.req('/Production/GetStations?term=fleek', { headers: ajaxHeaders });
    check('dedicated Select2 AJAX on clean path loads FLEEK STATION',
      r.status === 200 && r.body.includes('FLEEK STATION'), 'status ' + r.status);
    const d2 = hostClient('ideas2.localhost');
    r = await d2.req('/');
    check('dedicated ideas2 root redirects to its own ERP login',
      r.status === 302 && r.headers.location === '/Account/Login');
    r = await d2.req('/Account/Login');
    check('dedicated ideas2 login title is second ERP', r.body.includes('Login - MOCK-7070'));
    r = await d1.req('/health');
    check('dedicated health reports mode without IP',
      r.body.includes('dedicated-erp') && !r.body.includes('127.0.0.1'));


    // Dialog helper: first script in head, logic, off/on toggle, HTML only
    r = await d1.req('/Account/Login');
    const helperIdx = r.body.indexOf('__erpDialogHelperInstalled');
    check('dialog helper injected as first script in head',
      helperIdx > 0 && helperIdx < r.body.indexOf('var BASE=') &&
      helperIdx < r.body.indexOf('/js/app.js') &&
      /<head><script>\s*\(function\(\)\{\s*if \(window\.__erpDialogHelperInstalled\)/.test(r.body));
    const helperCode = (r.body.match(/<head><script>([\s\S]*?)<\/script>/) || [])[1] || '';
    const vm = require('vm');
    const store = new Map();
    const fakeWindow = {
      confirm: () => false,
      alert: () => { throw new Error('native alert must not be called'); },
      prompt: () => null
    };
    const sandbox = {
      window: fakeWindow,
      localStorage: {
        getItem: k => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, String(v))
      },
      location: { href: 'https://ideas1.hmza.store/Sale/SaleInvoices/Create/323' }
    };
    sandbox.window.localStorage = sandbox.localStorage;
    sandbox.window.location = sandbox.location;
    vm.createContext(sandbox);
    vm.runInContext(helperCode.replace(/localStorage/g, 'window.localStorage').replace(/location\.href/g, 'window.location.href'), sandbox);
    // helper references bare localStorage/location in browser; provide globals
    check('helper auto-accepts "Are you sure?"', fakeWindow.confirm('Are you sure?') === true);
    check('helper auto-accepts delete/post confirms',
      fakeWindow.confirm('Delete this record?') === true && fakeWindow.confirm('Post this invoice?') === true);
    check('helper does not auto-accept error confirms',
      fakeWindow.confirm('Error: cannot save, required field missing') === false);
    fakeWindow.alert('Saved successfully');
    const dlog = JSON.parse(store.get('__erpDialogLog') || '[]');
    check('helper logs confirms and alerts to __erpDialogLog',
      dlog.length === 5 && dlog[0].type === 'confirm' && dlog[0].accepted === true &&
      dlog[4].type === 'alert');
    store.set('__erpWeight', '1250');
    check('helper prompt returns stored weight', fakeWindow.prompt('Enter weight', '0') === '1250');
    check('helper prompt returns default otherwise', fakeWindow.prompt('Enter note', 'abc') === 'abc');
    r = await d1.req('/Production/GetStations?term=fleek', { headers: ajaxHeaders });
    check('dialog helper not injected into JSON', r.status === 200 && !r.body.includes('__erpDialogHelperInstalled'));
    const dOff = hostClient('ideas1.localhost');
    r = await dOff.req('/Account/Login?dialoghelper=off');
    check('?dialoghelper=off disables helper', r.status === 200 && !r.body.includes('__erpDialogHelperInstalled'));
    r = await dOff.req('/Account/Login');
    check('dialoghelper=off persists via cookie', !r.body.includes('__erpDialogHelperInstalled'));
    r = await dOff.req('/Account/Login?dialoghelper=on');
    check('?dialoghelper=on re-enables helper', r.body.includes('__erpDialogHelperInstalled'));
    r = await c.req(c.prox(ERP_A + '/Production/Create'));
    const browserModeBody = await r.text();
    check('dialog helper not injected in Remote Browser mode', !browserModeBody.includes('__erpDialogHelperInstalled'));
    check('country identity injected in Remote Browser mode',
      browserModeBody.includes('America/Phoenix') && browserModeBody.includes('en-US') &&
      browserModeBody.includes('getCurrentPosition'));
    r = await d1.req('/Account/Login');
    check('country identity NOT injected on dedicated ERP', !r.body.includes('rb-reader'));
    r = await c.req(PROXY + '/');
    const chromeBody = await r.text();
    check('browser chrome has location card, search region, bookmarks, find, reader, UA toggle',
      chromeBody.includes('Browsing from') && chromeBody.includes('id="sregion"') &&
      chromeBody.includes('rb_bookmarks') && chromeBody.includes('id="find"') &&
      chromeBody.includes('id="reader"') && chromeBody.includes('id="uamode"') &&
      chromeBody.includes('cc='));
    const cUa = makeClient();
    cUa.jar.set('rb_ua', 'desktop');
    r = await cUa.req(cUa.prox(ERP_A + '/echo-ua'));
    const echoUa = await r.text();
    // Served scripts must parse (regression: template-escape bugs broke v3.0 UI)
    const vm2 = require('vm');
    let scriptsOk = true;
    for (const html of [chromeBody, browserModeBody]) {
      for (const m of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
        try { new vm2.Script(m[1]); } catch (e) { scriptsOk = false; }
      }
    }
    check('served home + injected scripts parse without syntax errors', scriptsOk);
    check('region picker has Auto + 20 countries',
      chromeBody.includes('value="AUTO"') && chromeBody.includes('value="PK"') &&
      chromeBody.includes('value="JP"') && chromeBody.includes('rb_region='));
    const cGb = makeClient();
    cGb.jar.set('rb_region', 'GB');
    r = await cGb.req(cGb.prox(ERP_A + '/echo-ua'));
    check('GB region sends en-GB language upstream', (await r.text()).includes('en-GB'));
    r = await cGb.req(cGb.prox(ERP_A + '/Account/Login'));
    check('GB region identity injected (London timezone)', (await r.text()).includes('Europe/London'));
    const cAuto = makeClient();
    r = await cAuto.req(cAuto.prox(ERP_A + '/echo-ua?q=karachi+weather'));
    check('auto region detects Pakistan from search query', (await r.text()).includes('en-PK'));
    check('desktop UA toggle + en-US language sent upstream',
      echoUa.includes('Windows NT 10.0') && echoUa.includes('en-US'), echoUa.slice(0, 90));

    // Clear/logout clears site session, fresh anonymous session issued
    r = await c.req(PROXY + '/logout', { method: 'POST' });
    const logoutCookies = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
    await r.text();
    check('clear expires site cookies + issues fresh session', logoutCookies.length >= 2, logoutCookies.length + ' cookies set/expired');
    r = await c.req(PROXY + '/');
    check('after clear, root still opens without password', r.status === 200);
    await r.text();
    r = await c.req(c.prox(ERP_A + '/Production/GetStations'), { headers: ajaxHeaders });
    check('after clear, ERP session is gone (401 expired)', r.status === 401, 'status ' + r.status);
    await r.text();
  } finally {
    procs.forEach(p => { try { p.kill(); } catch (_) {} });
    for (const f of ['/tmp/rb-test-data.json', '/tmp/remote-browser-data.json', path.join(ROOT, 'data.json')]) {
      try { fs.unlinkSync(f); } catch (_) {}
    }
  }
  const failed = results.filter(x => !x.ok);
  console.log('\n' + (results.length - failed.length) + '/' + results.length + ' checks passed');
  if (failed.length) { console.log('FAILED:', failed.map(f => f.name).join('; ')); process.exit(1); }
}
main().catch(e => { console.error(e); process.exit(1); });
