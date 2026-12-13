# Remote Browser v2 (Hostinger)

Server-side web browser (access password removed at the owner's request on 2026-12-12 — anyone with the link can use it; per-visitor anonymous sessions keep site/ERP cookies separate). Pages, AJAX, forms and
downloads are fetched by the Hostinger server, so sites (including the ERP
at `http://202.141.225.82:8080/` and `:7070/`) see the hosting server's
region/IP, and there is no mixed-content blocking even though the outer
page is HTTPS and the ERP is HTTP.

Live: https://remote.hmza.store/
Dedicated ERP sites (same code, host-based): https://ideas1.hmza.store/
opens ERP :8080 directly and https://ideas2.hmza.store/ opens ERP :7070
directly — clean paths in the address bar, ERP IP hidden, no browser chrome. (subdomain of hmza.store, since 2026-12-12;
the original https://rhythmic-mintcream-ibex-24.hostingersite.com/ also still works)

## What was fixed for the ERP (Select2 "The results could not be loaded.")

Root causes in v1 and their fixes:

1. **AJAX headers were dropped.** Only a few headers were forwarded, so
   ASP.NET Core antiforgery headers (`RequestVerificationToken`),
   `X-Requested-With`, `Authorization`, etc. never reached the ERP and its
   Select2/DataTables endpoints rejected the calls. v2 forwards all
   end-to-end request headers and rewrites `Origin`/`Referer` to the ERP's
   own origin (antiforgery/CSRF checks).
2. **Cookie handling was fragile.** v2 keeps a per-access-session cookie
   jar scoped per origin (so ERP :8080 and :7070 sessions don't clash),
   parses `Set-Cookie` even on runtimes without `Headers.getSetCookie()`,
   honours expiry, stores cookies before following redirects, and also
   passes cookies through to the browser (origin-tracked, so an ERP
   session cookie can never leak to another site) so `document.cookie`
   behaves normally.
3. **URLs built in JavaScript escaped the proxy.** v2 layers three
   mechanisms: HTML/CSS attribute rewriting, in-page patches
   (`fetch`, `XMLHttpRequest`, `sendBeacon`, `EventSource`, `WebSocket`,
   form `submit()`/`requestSubmit()`, `window.open`, `history.pushState`,
   a `MutationObserver` for dynamically added nodes), and a **service
   worker** (`/sw.js`) that rewrites any remaining absolute ERP URL or
   absolute-path request and redirects JS navigations back into the proxy.
   Patches are injected at the start of `<head>`, before page scripts run.
4. **Expired ERP sessions returned login HTML to AJAX callers**, which
   Select2 reports as "The results could not be loaded." v2 detects an
   AJAX redirect to a login page and returns `401` JSON with an
   `X-RB-Auth-Expired` header; the browser chrome shows a clear
   "session expired, sign in again" message without losing form data.

Also: POST forms incl. multipart uploads (20 MB), downloads/PDF/print
(streamed, `Content-Disposition` preserved, fit-CSS is screen-only),
range requests, gzip, static-asset caching, query strings, hash routes,
pagination/search/sort links, native `alert`/`confirm`/`prompt`
(no iframe sandbox), tabs (target=_blank / Ctrl-click / `window.open`
open new tabs), back/forward/reload/home per tab, fit/zoom (A−/A+/Fit),
mobile layout forwarding, useful HTML/JSON error pages, and a
**🔒 Lock** button that clears the proxy session, server cookie jars and
all site cookies passed to the browser.

Security: no access password (owner's choice; set `REQUIRE_PASSWORD = true`
in server.js to restore the scrypt password gate), SSRF protection
(private/localhost targets blocked), per-session and per-IP rate limits,
`noindex`. **Nothing is logged** — no passwords, ERP credentials,
cookies or form data, in code, logs, database or localStorage. ERP
credentials are never hardcoded or stored by this app; you sign in on
the ERP's own login page each session.

## Files

- `server.js` — the whole app (no dependencies, Node >= 18)
- `package.json` — `npm start` runs `node server.js`
- `test/mock-erp.js`, `test/run-tests.js` — local integration tests
  (mock ASP.NET-style ERP on two ports + real ERP login-page checks)
- `TEST_REPORT.md` — latest test results
- `deploy.py` — redeploy helper used with the Hostinger API connector

## Run locally

```bash
node server.js            # http://localhost:3000
npm test                  # 43 integration checks (mock ERP + real ERP login GETs)
```

Tests set `RB_ALLOW_PRIVATE_TARGETS=1` so the proxy may reach the mock
ERP on localhost. **Never set that variable in production.**

## Deploy to Hostinger

Already deployed. To redeploy after a change:

```bash
python3 deploy.py            # original temp domain
python3 deploy-subdomain.py  # remote.hmza.store
```

This zips `server.js` + `package.json`, uploads via the Hostinger API,
starts a Node build on the existing temp domain, and verifies the live
title. Manual equivalent: hPanel → Websites → the temp domain → Node.js
→ upload archive with `server.js` as entry file, Node 18+, no build
command, start command `node server.js`.

Note: a redeploy replaces the app directory. The access-password hash is
kept in `/tmp` first so it usually survives; if the site ever asks to
"set up" again after a deploy, set the password again immediately.

## Limits

- Some sites block datacenter/hosting IPs or show captchas.
- Very large downloads stream up to 200 MB; uploads up to 20 MB.
- WebSockets are tunnelled; heavy video/DRM sites may only partly work.

## Dialog auto-accept helper (dedicated ERP sites)

On ideas1/ideas2, HTML responses get a dialog helper as the first script
in `<head>`: `confirm()` messages matching create/save/delete/post/etc.
auto-accept (error/invalid/required messages do not), `alert()` is logged
and suppressed, and `prompt()` returns the stored `__erpWeight` for weight
prompts. Every dialog is logged to localStorage `__erpDialogLog` (last 100).
Disable per browser with `?dialoghelper=off` (cookie persists),
re-enable with `?dialoghelper=on`. HTML only — JSON/JS/CSS/PDF/downloads
are untouched.

## Remote Browser Pro (v3, remote.hmza.store only)

Real Chromium cannot run on Hostinger shared hosting (tested 2026-12-12:
bundled Chromium extracts but fails to launch — CloudLinux thread limits,
`pthread_create: Resource temporarily unavailable`). A true cloud browser
needs a VPS or a browser API service.

Instead v3 makes the proxy browser present the server country fully:
location card with live server clock/timezone/IP/ISP/coordinates/currency,
in-page identity (timezone, en-US language, GPS at server city),
search-region picker (US/UK/PK/UAE/IN/DE/JP/AU/CA), bookmarks, find in
page, reader mode, desktop/mobile UA toggle, fullscreen. Dedicated ERP
sites (ideas1/ideas2) are not changed by v3.

v3.1 fixes template-escape bugs that broke the v3.0 home UI/injected
scripts, and adds Auto + 20-country region support: per-region timezone,
language, GPS, currency and search results, auto-detected from site TLD
or search language/keywords. Exit IP remains Phoenix, US.
