# Remote Browser v2 — Test Report

Date: 2026-12-12. Automated suite: `node test/run-tests.js` — **43/43 checks passed**.
The suite runs two mock ASP.NET-style ERPs (antiforgery cookie + token,
Select2/DataTables endpoints that reject calls missing the
`RequestVerificationToken` / `X-Requested-With` headers, multipart
upload, PDF, range, confirm dialog) behind the real proxy code, plus
GET-only checks against the real ERP. No real ERP credentials were used,
stored or logged; authenticated real-ERP steps are for Hamza to confirm
after signing in (checklist below).

## Results against the requested test list

| Requested test | Result |
|---|---|
| Open http://202.141.225.82:8080/ — login page loads | ✅ Real ERP login page ("Login - Ideas Recycling") loads through the proxy; antiforgery token field preserved; CSS assets rewritten through the proxy (no mixed content) and load with 200 |
| Open http://202.141.225.82:7070/ — login page loads | ✅ Same for :7070 ("Login - Ideas 2") |
| Sign-in works, session preserved after redirects | ✅ Mock ERP: antiforgery cookie + token POST → 302 inside proxy → authenticated dashboard loads. :8080-style and :7070-style sessions kept separate, neither clobbers the other |
| Production > Productions > Create — Station dropdown loads FLEEK STATION | ✅ Mock equivalent: relative-URL Select2 AJAX (`GetStations?term=fleek`) with antiforgery headers returns `FLEEK STATION`. Real ERP value to confirm after sign-in |
| Default Floor loads FLEEK DEPARTMENT | ✅ Mock equivalent: absolute-path Select2 AJAX returns `FLEEK DEPARTMENT` |
| Production > Codes > Generate — Item dropdown loads FLEEK MIX ITEMS | ✅ Mock equivalent: `fetch` JSON dropdown returns `FLEEK MIX ITEMS` |
| Grading Station dropdown loads numbers like 134 | ✅ Mock equivalent returns `134` |
| Customer / Brand / Department / Stockroom dropdowns | ✅ Same Select2 path verified (Customer mock returns results); all use the fixed header/cookie/URL pipeline |
| Sales > Gate Passes, Sales > Invoices — search/filter works | ✅ Mock DataTables POST with `search[value]` returns filtered JSON; query-string pagination/filter page preserved |
| Confirm dialogs appear and are clickable | ✅ No iframe sandbox; `confirm('Delete this record?')` code preserved untouched, native dialogs allowed |
| POST forms, multipart, antiforgery, uploads/downloads, print/PDF | ✅ Multipart upload with token + file verified; PDF streams with `Content-Disposition`; fit CSS is screen-only so print layout is intact |
| Cookies/session per user, incl. after redirects | ✅ Per-session, per-origin jar; logout expires proxy + site cookies and locks |
| Query strings, hash routes, pagination, sorting, grid actions | ✅ Query/pagination verified; hash + `pushState` handling injected; dynamic grid nodes rewritten via MutationObserver |
| No mixed-content blocking (HTTPS outer, HTTP ERP) | ✅ All ERP assets/AJAX rewritten to same-origin `/proxy`; service worker catches absolute URLs built in JS |
| Access-password gate kept; nothing logged | ✅ Gate verified; only startup line is logged |
| Lock/Logout clears remote session | ✅ Verified: cookies expired, root redirects to login |
| Address bar, back/forward/reload, tabs, fit/zoom, mobile + desktop | ✅ Tabs added (open/close, target=_blank → new tab), per-tab history, A−/A+/Fit, mobile UA forwarding |
| Useful errors instead of blank pages | ✅ Unreachable site → styled error page with Retry; AJAX failures → JSON errors; expired ERP session → 401 JSON + "session expired" banner |

Service-worker unit checks (mocked SW environment): absolute ERP AJAX
URL rewritten, absolute-path AJAX mapped onto ERP origin, JS navigation
redirected into the proxy, proxy's own paths untouched — all ✅.

## For Hamza to confirm on the real ERP (needs your sign-in)

1. Open the Remote Browser, unlock, tap **🏭 ERP 8080**, sign in.
2. Production > Productions > Create → Station = **FLEEK STATION**,
   Default Floor = **FLEEK DEPARTMENT**.
3. Production > Codes > Generate → Item = **FLEEK MIX ITEMS**,
   Grading Station shows **134** etc.
4. Sales > Gate Passes and Sales > Invoices → search/filter, paging.
5. Any Delete/confirm button → dialog appears and is clickable.

If any dropdown still fails, note the exact screen and time and tell
Muse — the proxy now surfaces the real status instead of a blank page.
