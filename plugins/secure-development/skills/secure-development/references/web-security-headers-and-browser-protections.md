# Web Security Headers & Browser Protections

**When this matters** — Any time you serve HTML, JSON, or static assets to a browser; set or read cookies; configure a reverse proxy / CDN / framework response middleware; or expose an API consumed cross-origin. These response headers are the browser-enforced backstop behind XSS, CSRF, clickjacking, and data-exfiltration defenses.

## Threats

- **Cross-Site Scripting (XSS)** — CWE-79. Reflected/stored/DOM injection executes attacker JS. CSP with nonces/hashes is defense-in-depth; `unsafe-inline`/`unsafe-eval` neuter it.
- **Clickjacking / UI redress** — CWE-1021. Your page framed by an attacker to trick clicks. Mitigated by `frame-ancestors` / `X-Frame-Options`.
- **Cross-Site Request Forgery (CSRF)** — CWE-352. Authenticated browser auto-sends cookies on cross-site requests. `SameSite` cookies + anti-CSRF tokens.
- **CORS misconfiguration** — CWE-942 (overly permissive cross-domain). `Access-Control-Allow-Origin: *` with credentials, or reflecting arbitrary `Origin`, leaks authenticated data. OWASP API Top 10 2023 API8 (Security Misconfiguration).
- **Cookie theft / session hijacking** — CWE-1004 (missing HttpOnly), CWE-614 (missing Secure), CWE-384 (session fixation). XSS reads non-HttpOnly cookies; non-Secure cookies leak over HTTP.
- **Protocol downgrade / SSL stripping** — MITM forces HTTP. HSTS + preload.
- **Information leakage via Referer** — CWE-200. Full URLs (with tokens/PII in query strings) leak to third parties without `Referrer-Policy`.
- **Sensitive data cached** — CWE-525. Shared/back-button caching of authenticated responses exposes data on shared machines/proxies.
- **Supply-chain script tampering** — compromised CDN serves malicious JS. Subresource Integrity (SRI) pins a hash.
- **Cross-origin leaks (XS-Leaks / Spectre)** — side-channel inference across origins; mitigated by COOP/COEP/CORP isolation.
- **MIME sniffing** — CWE-430/CWE-79. Browser reinterprets a response as executable script. `X-Content-Type-Options: nosniff`.
- **Open redirect feeding token leakage** — CWE-601, often compounds with permissive CORS/referrer issues.
- **DOM-based XSS (source → sink)** — CWE-79. Client JS flows a *source* (`location.hash`/`search`, `document.referrer`, `postMessage` data, `window.name`) into a *sink* (`innerHTML`, `document.write`, `eval`, `Function`, `setAttribute('src')`, framework bypass APIs) — executes entirely in the browser, often invisible to server-side WAFs. CSP is containment, not prevention; Trusted Types + sanitization fix the root cause.
- **Prototype pollution** — CWE-1321. Merging untrusted JSON with `__proto__`/`constructor`/`prototype` keys into objects (unsafe deep-merge/set/clone) corrupts `Object.prototype`, silently flipping properties every downstream check relies on — auth bypass, client-side XSS gadgets, or server RCE.
- **`postMessage` origin/data flaws** — CWE-345/CWE-20. `message` listeners that skip `event.origin` validation, or pass message data straight to a sink, let any framing site drive the handler.
- **Reverse tabnabbing** — CWE-1022. `target="_blank"` links without `rel="noopener"` expose `window.opener`, letting the opened page redirect the parent tab to a phishing clone.
- **Sensitive data in client storage** — CWE-922. JWTs/refresh tokens/PII in `localStorage`/`sessionStorage` are readable by any XSS or malicious dependency; prefer `HttpOnly` cookies.

Maps to **OWASP Top 10 2021 A05 (Security Misconfiguration)**, **A03 (Injection)**, **A06 (Vulnerable & Outdated Components)**, **A08 (Software & Data Integrity Failures)**, **A07 (Identification & Authentication Failures)**; **OWASP Top 10 2025** consolidates these under **A02 (Security Misconfiguration)** and **A05 (Injection)**.

## Real-world incidents

- **Polyfill.io CDN supply-chain attack (disclosed by Sansec, 25 June 2024)** — after the `cdn.polyfill.io` domain was acquired by a Chinese firm, it served dynamically-generated malware redirecting mobile users to scam sites on 100,000+ sites that embedded the script *without Subresource Integrity*. SRI `integrity` hashes (this file's third-party-script defense) would have caused the browser to reject the tampered file. <https://sansec.io/research/polyfill-supply-chain-attack>
- **DoubleClickjacking (disclosed by Paulos Yibelo, Dec 2024)** — a double-click-timing UI-redress technique that bypasses the legacy clickjacking defenses `X-Frame-Options`, CSP `frame-ancestors`, and `SameSite` cookies, with PoCs hijacking web3 wallet approvals and OAuth consent — showing why high-value confirmation flows need interaction-hardening on top of frame-ancestors. <https://www.infosecurity-magazine.com/news/doubleclickjacking-attack-bypasses/>

## Secure defaults

- **Default-deny CSP.** Ship `default-src 'self'`; add per-directive allowlists. Use a per-response **nonce** (`script-src 'nonce-<random>'`) or **hash** for inline scripts. Never `unsafe-inline` or `unsafe-eval` in `script-src`. Add `object-src 'none'`, `base-uri 'none'` (or `'self'`), and `frame-ancestors 'none'`.
- **Nonces must be cryptographically random (≥128 bits), unique per response, never reused.** Generate server-side; never cache a nonce'd HTML page without varying the nonce.
- **Adopt `strict-dynamic`** for modern apps so trusted (nonced) scripts can load their dependencies without maintaining host allowlists. Keep a hash/host fallback for old browsers.
- **Enable Trusted Types** to kill DOM-XSS at the sink: `Content-Security-Policy: require-trusted-types-for 'script'; trusted-types <policy-names>`. Define named policies whose `createHTML` runs DOMPurify; raw strings then *throw* at `innerHTML`/`document.write` instead of executing.
- **Render untrusted data as text, never as HTML.** Use `textContent` / framework auto-escaping. If HTML is genuinely required, sanitize with **DOMPurify** (kept patched) — never feed raw user/markdown content to `innerHTML`/`dangerouslySetInnerHTML`/`v-html`/`bypassSecurityTrustHtml`.
- **Store tokens in `HttpOnly` cookies, not `localStorage`/`sessionStorage`.** Client storage is readable by any XSS or malicious dependency; treat it as untrusted for secrets.
- **`postMessage` listeners must validate `event.origin`** against an exact allowlist *and* parse/validate the payload before use. Never trust a `message` event by shape alone.
- **`target="_blank"` links carry `rel="noopener noreferrer"`** to block reverse tabnabbing and `Referer` leakage.
- **Prototype-pollution defenses:** reject `__proto__`/`constructor`/`prototype` keys when merging untrusted JSON; use `Object.create(null)` / `Map` for untrusted key maps; prefer maintained safe-merge utilities; `Object.freeze(Object.prototype)` where feasible.
- **CORS: never combine `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.** Validate the incoming `Origin` against an exact allowlist and echo back only matching origins. Add `Vary: Origin` whenever you reflect. Never reflect `Origin` unconditionally. Restrict `Allow-Methods`/`Allow-Headers` to what is used.
- **Cookies: set `HttpOnly`, `Secure`, and `SameSite=Lax` (or `Strict`) by default.** Use the `__Host-` prefix for session cookies (forces Secure, Path=/, no Domain → locks to exact host). Set `SameSite=None` only when genuinely needed for cross-site, and only with `Secure`. Scope `Path`/`Domain` as narrowly as possible.
- **HSTS on every HTTPS response:** `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`. Only add `preload` (and submit) once you are certain all subdomains are HTTPS-only — it is hard to undo.
- **Clickjacking: set `Content-Security-Policy: frame-ancestors 'none'`** (modern, granular). Keep `X-Frame-Options: DENY` as a legacy fallback. Use `frame-ancestors 'self' https://trusted.example` if framing is required.
- **`Referrer-Policy: strict-origin-when-cross-origin`** as baseline; use `no-referrer` for high-sensitivity pages. Never leak secrets in URLs.
- **`Permissions-Policy`** to disable unused powerful features, e.g. `geolocation=(), camera=(), microphone=(), payment=(), usb=()`.
- **`X-Content-Type-Options: nosniff`** always; serve correct `Content-Type`.
- **Subresource Integrity:** every third-party `<script>`/`<link>` from a CDN carries `integrity="sha384-…"` + `crossorigin="anonymous"`.
- **Cross-origin isolation:** `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` (or `same-site`). Add `Cross-Origin-Embedder-Policy: require-corp` only when you need `SharedArrayBuffer`/high-res timers (it breaks un-CORP'd embeds).
- **Sensitive responses are never cached:** `Cache-Control: no-store` (private, authenticated, or PII data). Avoid relying on `no-cache` alone for secrets.
- **Set headers centrally** (middleware / reverse proxy / framework helper), not ad-hoc per route, so coverage is complete and auditable. Test in **report-only** mode (`Content-Security-Policy-Report-Only`) before enforcing CSP.

## Patterns & anti-patterns

### CSP — nonces, not unsafe-inline (Express/helmet)

❌ Insecure — defeats CSP entirely:
```js
app.use(helmet.contentSecurityPolicy({
  directives: { scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'", "*"] }
}));
```
✅ Secure — per-request nonce + strict-dynamic:
```js
app.use((req, res, next) => {
  res.locals.nonce = crypto.randomBytes(16).toString("base64");
  next();
});
app.use((req, res, next) => helmet.contentSecurityPolicy({
  useDefaults: false,
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'", `'nonce-${res.locals.nonce}'`, "'strict-dynamic'"],
    objectSrc: ["'none'"],
    baseUri:   ["'none'"],
    frameAncestors: ["'none'"],
  },
})(req, res, next));
// template: <script nonce="<%= nonce %>"> ... </script>
```

### DOM XSS — sanitize/textContent, and enforce Trusted Types (CWE-79)

❌ Insecure — source flows straight into a sink:
```js
el.innerHTML = location.hash.slice(1);          // attacker controls #...
container.dangerouslySetInnerHTML = { __html: userBio }; // React, raw
```
✅ Secure — text by default, DOMPurify when HTML is required, Trusted Types as a hard backstop:
```js
el.textContent = value;                           // not parsed as HTML
const policy = trustedTypes.createPolicy("app", { createHTML: s => DOMPurify.sanitize(s) });
el.innerHTML = policy.createHTML(userBio);        // raw strings now throw
// React: dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }}
```

### Prototype pollution — block dangerous keys on untrusted merges (CWE-1321)

❌ Insecure — `__proto__` in the body corrupts every object:
```js
deepMerge(target, JSON.parse(req.body));          // {"__proto__":{"isAdmin":true}}
```
✅ Secure — reject magic keys, use null-prototype maps:
```js
const BAD = new Set(["__proto__", "constructor", "prototype"]);
for (const k of Object.keys(input)) if (BAD.has(k)) continue; // skip
const lookup = Object.create(null);               // no inherited props
// or use a maintained safe-merge; Object.freeze(Object.prototype) where feasible
```

### postMessage — validate origin before trusting data (CWE-345)

❌ Insecure — accepts messages from any frame:
```js
window.addEventListener("message", e => render(e.data)); // no origin check
```
✅ Secure:
```js
window.addEventListener("message", e => {
  if (e.origin !== "https://trusted.example.com") return;
  handle(JSON.parse(e.data));
});
```

### Reverse tabnabbing — rel=noopener on _blank links (CWE-1022)

❌ Insecure — opened page can redirect the opener via `window.opener`:
```html
<a href="https://partner.example" target="_blank">Partner</a>
```
✅ Secure:
```html
<a href="https://partner.example" target="_blank" rel="noopener noreferrer">Partner</a>
```

### CORS — validate Origin, don't reflect blindly

❌ Insecure — credentialed wildcard / blind reflection:
```js
res.setHeader("Access-Control-Allow-Origin", req.headers.origin); // reflects anything
res.setHeader("Access-Control-Allow-Credentials", "true");
// or: Access-Control-Allow-Origin: *  with credentials
```
✅ Secure — exact allowlist + Vary:
```js
const ALLOW = new Set(["https://app.example.com", "https://admin.example.com"]);
const origin = req.headers.origin;
if (origin && ALLOW.has(origin)) {
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
}
```

### Session cookies — __Host- prefix (Python/Flask & Django)

❌ Insecure:
```python
resp.set_cookie("session", token)  # no flags: sent over HTTP, readable by JS, CSRF-prone
```
✅ Secure (Flask):
```python
resp.set_cookie("__Host-session", token,
                httponly=True, secure=True, samesite="Lax", path="/")
# __Host- requires Secure, Path=/, and NO Domain attribute
```
✅ Secure (Django settings):
```python
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True
SECURE_HSTS_SECONDS = 63072000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
```

### Subresource Integrity for CDN assets

❌ Insecure — trusts CDN implicitly:
```html
<script src="https://cdn.example.com/lib.js"></script>
```
✅ Secure:
```html
<script src="https://cdn.example.com/lib@1.2.3/lib.js"
        integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w"
        crossorigin="anonymous"></script>
```

### Clickjacking — frame-ancestors over X-Frame-Options

❌ Insecure — typo'd/legacy-only, allows framing:
```
X-Frame-Options: ALLOW-FROM https://partner.com   # deprecated, ignored by Chrome
```
✅ Secure:
```
Content-Security-Policy: frame-ancestors 'self'
X-Frame-Options: SAMEORIGIN
```

### Cache-control for authenticated/sensitive responses (nginx)

❌ Insecure — account data lands in shared caches & browser history:
```nginx
location /api/account { proxy_pass http://app; }  # no cache headers
```
✅ Secure:
```nginx
location /api/account {
  proxy_pass http://app;
  add_header Cache-Control "no-store" always;
}
```

### Cross-origin isolation + nosniff (response headers)

✅ Secure baseline for an app origin:
```
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()
```

## Checklist

- [ ] CSP present with `default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors`; **no** `unsafe-inline`/`unsafe-eval` in `script-src`.
- [ ] Inline scripts use a fresh per-response nonce (or hash); nonce'd pages are not cached with a static nonce.
- [ ] `strict-dynamic` used where dynamic script loading is needed; tested in `-Report-Only` before enforcing.
- [ ] CORS uses an exact origin allowlist; no `*` + credentials; `Origin` never reflected unvalidated; `Vary: Origin` set; methods/headers minimized.
- [ ] Session/auth cookies are `HttpOnly`, `Secure`, `SameSite=Lax|Strict`, `__Host-` prefixed, narrowly scoped; `SameSite=None` only with `Secure` and a real cross-site need.
- [ ] HSTS `max-age` ≥ 1 year, `includeSubDomains`; `preload` only if every subdomain is HTTPS.
- [ ] Clickjacking: `frame-ancestors` set; `X-Frame-Options` fallback present.
- [ ] `Referrer-Policy` set; no secrets/PII in URLs/query strings.
- [ ] `Permissions-Policy` disables unused features.
- [ ] `X-Content-Type-Options: nosniff` and correct `Content-Type` on all responses.
- [ ] All third-party CDN scripts/styles have SRI `integrity` + `crossorigin`.
- [ ] COOP/CORP set; COEP only where isolation features are required.
- [ ] Authenticated/sensitive responses send `Cache-Control: no-store`.
- [ ] Untrusted data rendered via `textContent`/auto-escaping; HTML sinks sanitized with DOMPurify; **no** raw `innerHTML`/`dangerouslySetInnerHTML`/`v-html`/`bypassSecurityTrust*` on user input.
- [ ] Trusted Types enforced (`require-trusted-types-for 'script'`) on apps that manipulate the DOM, where feasible.
- [ ] Untrusted-JSON merges block `__proto__`/`constructor`/`prototype`; untrusted key maps use `Object.create(null)`/`Map`.
- [ ] `postMessage` listeners validate `event.origin` before using payloads.
- [ ] All `target="_blank"` links carry `rel="noopener"` (or `noopener noreferrer`).
- [ ] Tokens/secrets stored in `HttpOnly` cookies, **not** `localStorage`/`sessionStorage`.
- [ ] Headers applied centrally (middleware/proxy) and verified on real responses (curl -I / securityheaders scan), not just config.

## Tooling & CI checks

- **SAST / lint:** Semgrep (DOM-XSS taint, `no-unsanitized`), CodeQL (`js/xss-through-dom`, `js/prototype-pollution`), ESLint `eslint-plugin-no-unsanitized`, `eslint-plugin-security`, `react/no-danger`. Gate PRs and fail on findings.
- **Header / CSP analysis:** Google CSP Evaluator (or `csp-evaluator` CLI), Mozilla Observatory, securityheaders.com. Fail the pipeline if CSP is missing `strict-dynamic`/`object-src`/`base-uri`/`frame-ancestors` or contains `unsafe-inline`/`unsafe-eval`.
- **DAST:** OWASP ZAP, Burp Suite **DOM Invader** (source→sink tracing) for DOM-XSS, CORS/header audits; Nuclei header templates.
- **SRI / build:** generate `integrity` at build (webpack `subresource-integrity` / Vite-Rollup SRI plugin); fail if any third-party `<script>` lacks `integrity`.
- **SCA / supply chain:** Snyk, Dependabot/Renovate, `npm audit`, OSV-Scanner, Socket.dev — block known-vulnerable frontend deps and prototype-pollution advisories; Retire.js for outdated client libs.
- **Client-side monitoring (PCI-DSS v4.0.1 §6.4.3/§11.6.1):** script inventory + tamper detection on payment pages via CSP `report-to`/`report-uri` collectors, Feroot, Jscrambler, or equivalent.
- **CI assertions:** integration tests that assert response headers; CORS tests proving `Origin` reflection and credentialed wildcards are rejected; cookie tests asserting `Secure`/`HttpOnly`/`SameSite`/`__Host-`; a CSP report-only canary alerting on staging violations.

## Red flags to grep for

- `unsafe-inline`, `unsafe-eval`, `script-src .* \*` — broken CSP.
- `Access-Control-Allow-Origin: \*` together with `Access-Control-Allow-Credentials` — credentialed wildcard.
- `Allow-Origin.*req\.(headers\.)?origin` / `echo .*HTTP_ORIGIN` — unvalidated origin reflection.
- `set_cookie\(` / `res\.cookie\(` / `Set-Cookie` lacking `HttpOnly` / `Secure` / `SameSite`.
- `SameSite=None` without `Secure`; `samesite="none"`.
- `Domain=` on a `__Host-` cookie (invalid — silently dropped).
- `X-Frame-Options: ALLOW-FROM` (deprecated/ignored); missing `frame-ancestors`.
- `max-age=0` or absent `Strict-Transport-Security`.
- `<script src="//` or `https://cdn` without `integrity=`.
- `Cache-Control: public` / missing `no-store` on `/account`, `/api`, `/admin`, auth endpoints.
- `helmet()` disabled, `contentSecurityPolicy: false`, `crossOriginEmbedderPolicy: false` without justification.
- `Referrer-Policy: unsafe-url`; tokens in query strings (`?token=`, `?access_token=`, `?api_key=`).
- `dangerouslySetInnerHTML`, `innerHTML =`, `v-html`, `document.write(` — XSS sinks that make CSP your last line of defense.
- `bypassSecurityTrust(Html|Script|Url|ResourceUrl)`, `\$sce\.trustAs`, `insertAdjacentHTML`, `new Function(`, `eval(` — additional sinks that bypass framework escaping.
- Sinks fed directly by `location\.(hash|search|href)`, `document\.(referrer|URL)`, `window\.name`, or `postMessage` data — DOM-XSS source→sink flow.
- `__proto__`, `constructor\.prototype`, `prototype\[`, `deepmerge`, `_\.merge\(`, `extend\(true` on user-controlled input — prototype-pollution gadget.
- `addEventListener\(['"]message['"]` without a nearby `\.origin` check — unvalidated `postMessage` listener.
- `target=['"]_blank` without `rel=` — reverse-tabnabbing risk.
- `localStorage\.setItem\(.*(token|jwt|secret|password)`, `sessionStorage\.setItem\(.*token` — secrets in JS-readable storage.
- `require-trusted-types-for` absent on apps that touch the DOM — no Trusted Types backstop.
