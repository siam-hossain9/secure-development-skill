# Web Application Vulnerabilities (OWASP Top 10)

**When this matters** — Any code that accepts untrusted input (HTTP params, headers, bodies, file uploads, URLs, JSON, webhooks) and renders it, queries a datastore with it, executes it, or makes it cross a trust boundary. If you write a route handler, template, ORM call, shell-out, redirect, or auth check, this domain applies.

> **OWASP Top 10 2025 remapping.** CWE tags below cite the long-stable 2021 categories. In the 2025 release the categories renumber: Injection (incl. XSS) → **A05:2025**, SSRF folds into **A01:2025 Broken Access Control** (alongside Path Traversal and CSRF), and Insecure Deserialization stays under **A08:2025 Software or Data Integrity Failures**. The CWEs and the controls are unchanged — only the category numbers move.

## Threats — what actually goes wrong

- **XSS — Cross-Site Scripting (CWE-79).** Attacker-controlled data reflected into HTML/JS/attribute/URL context executes script in the victim's browser. *Reflected* (echoed from request), *stored* (persisted then served), *DOM-based* (client-side sink like `innerHTML`/`document.write` from `location.*`). Leads to session theft, account takeover, CSRF token exfiltration. OWASP A03:2021 Injection.
- **SQL Injection (CWE-89) / NoSQL Injection (CWE-943).** String-built queries let input alter query structure — auth bypass (`' OR '1'='1`), data exfiltration via UNION/boolean/time-based blind, RCE via stacked queries. NoSQL: operator injection (`{"$ne": null}`, `{"$where": "..."}`), JS injection in `$where`/`mapReduce`. A03:2021.
- **OS Command Injection (CWE-78).** Input passed to a shell concatenates attacker commands (`; rm -rf`, `$(...)`, backticks, `&&`, `|`). Also *argument injection* (CWE-88) where flags are injected even without a shell. A03:2021.
- **SSRF — Server-Side Request Forgery (CWE-918).** Server fetches an attacker-supplied URL, reaching internal services, cloud metadata (`169.254.169.254`, `metadata.google.internal`), `file://`, `gopher://`, localhost admin ports. A10:2021 (dedicated category). API A07:2023.
- **CSRF — Cross-Site Request Forgery (CWE-352).** State-changing request forged using the victim's ambient credentials (cookies). A01:2021 Broken Access Control.
- **IDOR / BOLA — Insecure Direct Object Reference / Broken Object-Level Authorization (CWE-639, CWE-285).** Request references another user's object (`/api/orders/123`) and the server returns/modifies it without checking ownership. A01:2021. **#1 in OWASP API Top 10 2023 (API1).**
- **Path Traversal (CWE-22).** `../`, absolute paths, or URL-encoded variants (`%2e%2e%2f`, `..%c0%af`) escape the intended directory to read/write arbitrary files. A01:2021. Related: *LFI/RFI* (CWE-98).
- **Unrestricted File Upload (CWE-434).** Uploading executable/malicious content (`.php`, `.jsp`, polyglot, SVG-with-script, `.html`) that is later served or executed. A04:2021 Insecure Design / A05.
- **Open Redirect (CWE-601).** Redirect target taken from input (`?next=`, `?url=`) sends users to attacker sites; aids phishing and OAuth token theft. A01:2021.
- **Insecure Deserialization (CWE-502).** Untrusted serialized data (Java, .NET `BinaryFormatter`, Python `pickle`, Ruby `Marshal`, PHP `unserialize`, YAML loaders) instantiates gadget chains → RCE. A08:2021 Software & Data Integrity Failures.
- **XXE — XML External Entity (CWE-611).** XML parser resolves external/parameter entities → file read, SSRF, DoS (billion laughs CWE-776). A05:2021 Security Misconfiguration.
- **SSTI — Server-Side Template Injection (CWE-1336 / CWE-94).** User input concatenated into a template (Jinja2, Twig, Freemarker, Velocity, ERB, Handlebars) is evaluated → sandbox escape → RCE. A03:2021.
- **Mass Assignment / Over-posting (CWE-915).** Binding request body directly to model lets attackers set protected fields (`isAdmin`, `role`, `balance`). API3:2023 (Broken Object Property Level Authorization, which merged the former API6:2019 Mass Assignment). A08:2021.
- **HTTP Request Smuggling / desync (CWE-444).** Behind a reverse proxy/CDN/load balancer, the front-end and back-end disagree on where one request ends — via ambiguous `Content-Length` + `Transfer-Encoding` (CL.TE / TE.CL) or non-identical `Transfer-Encoding` handling (TE.TE). Lets an attacker prepend bytes to the next user's request → cache poisoning, request hijacking/credential capture, and security-control (WAF/auth) bypass. A05:2021 Security Misconfiguration.
- **Web Cache Poisoning / Cache Deception (CWE-525, CWE-444).** *Poisoning*: an unkeyed input (e.g. `X-Forwarded-Host`, `X-Forwarded-Scheme`, an ignored header/param) influences a cached response, so a poisoned entry is served to every user. *Deception*: a CDN/cache stores an authenticated page because the path looks static (`/account/profile.css`, appended `;.js` / `?.css`), then serves one user's private data to others. A05:2021.
- **LDAP Injection (CWE-90) / XPath Injection (CWE-643).** Input concatenated into an LDAP search filter (`(uid=<input>)`) or an XPath query lets an attacker alter the filter logic — auth bypass via `*)(uid=*))(|(uid=*`, attribute enumeration, or full directory/document disclosure. Same root cause as SQLi (query built by string-building). A03:2021 Injection.

## Real-world incidents

- **MOVEit Transfer (CVE-2023-34362, May 2023)** — Cl0p exploited an unauthenticated SQL injection (CWE-89) in the MOVEit web frontend to deploy the LEMURLOOT webshell and exfiltrate data, ultimately hitting ~2,700 organizations and ~96 million individuals; the root cause this file prevents is string-built SQL instead of parameterized queries. https://en.wikipedia.org/wiki/2023_MOVEit_data_breach
- **Capital One (SSRF, 2019)** — an SSRF in a misconfigured WAF reached the AWS EC2 IMDSv1 metadata endpoint (`169.254.169.254`), stealing IAM role credentials and ~106 million applicant records ($80M fine); exactly the case this file's "validate the resolved IP + enforce IMDSv2" guidance addresses. https://www.huntress.com/threat-library/data-breach/capital-one-data-breach

## Secure defaults

- **Treat all input as hostile.** Validate on the server with allow-lists (type, length, format, range, enum). Client-side validation is UX only — never a control. Canonicalize/decode before validating, then reject — don't sanitize-and-retry.
- **Never build queries by string concatenation.** Use parameterized queries / prepared statements / bound parameters always. Use the ORM's parameter binding, never its raw-SQL escape hatches with interpolation. Allow-list any dynamic identifiers (table/column/`ORDER BY`).
- **Run the app on a least-privilege DB account.** Separate read/write roles, grant only the needed tables, and deny DDL and dangerous procs (`xp_cmdshell`, `COPY ... PROGRAM`, file-read functions) so a successful injection can't escalate to schema change or RCE.
- **Output-encode at the sink, context-aware.** Let the templating engine auto-escape (Jinja2 autoescape on, React's default text binding, Razor `@`). Encode for the exact context: HTML body, attribute, JS, URL, CSS. Don't rely on input sanitization alone for XSS.
- **Never pass input to a shell.** Avoid shells entirely; use array/exec APIs (`execFile`, `subprocess.run([...], shell=False)`) with a fixed binary and an argument vector. If a shell is unavoidable, allow-list and use the language's argument-escaping, never manual quoting.
- **Enforce object-level authorization on every request.** Check that the authenticated principal owns/may access the specific object — server-side, in the data query (`WHERE owner_id = :current_user`), not just route-level role checks. Use unguessable IDs (UUIDv4) as defense-in-depth, never as the only control.
- **CSRF: prefer `SameSite=Lax` (or `Strict`) cookies + per-session/synchronizer or double-submit tokens** on all state-changing requests. For token-auth APIs (Authorization header, not cookies) CSRF generally doesn't apply. Never make GET mutate state.
- **SSRF: allow-list destinations.** Restrict to known hosts/schemes (`https` only), resolve DNS then validate the resolved IP against deny-lists (RFC1918, loopback, link-local `169.254.0.0/16`, `::1`, `fc00::/7`), block redirects to new hosts, and disable unused URL schemes. Put outbound fetches behind an egress proxy where possible.
- **SSRF on cloud: harden the metadata service.** On AWS enforce **IMDSv2** (session-token required) with hop-limit 1, or block `169.254.169.254` at the network/egress policy; equivalent hardening on GCP/Azure. This neutralizes the highest-impact SSRF target (instance-credential theft) even if an app-layer check is bypassed.
- **LDAP/XPath: escape or parameterize the filter — never string-build it.** Use the directory API's filter-encoding (e.g. JNDI/`javax.naming` with bound search controls, OWASP ESAPI `encodeForLDAP`/`encodeForDN`) or pre-compiled XPath with variable binding (`XPathVariableResolver`). Allow-list attribute names; treat input as a value, never as filter syntax.
- **File paths: never concatenate user input into a path.** Resolve the canonical absolute path and assert it stays within the intended base dir. Use a generated server-side filename; treat the user filename as untrusted metadata only.
- **File uploads: validate by content not extension**, store outside the web root (or in object storage), serve via a handler with forced `Content-Disposition: attachment` + correct `Content-Type` + `X-Content-Type-Options: nosniff`, randomize names, cap size, and never grant execute permission.
- **Open redirect: don't redirect to raw input.** Use a server-side allow-list or relative-path-only redirects; reject absolute URLs and protocol-relative `//evil.com`.
- **Deserialization: never deserialize untrusted data into objects.** Use data-only formats (JSON/Protobuf) with a schema and **no polymorphic type resolution** (disable `TypeNameHandling.Auto`/`All`, retire `BinaryFormatter`); if you must, use safe loaders (`yaml.safe_load`, `json`), signed payloads, and type allow-lists. In Java, set a look-ahead allow-list via `ObjectInputFilter` (JEP 290). Never `pickle.loads`/`Marshal.load`/`unserialize`/`BinaryFormatter`/`ObjectInputStream.readObject` on external data. Watch hidden sinks: cache, session, and message-queue layers often deserialize transparently.
- **XML: disable DTDs and external entities** on every parser (`FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl`, `resolve_entities=False`, `XXE`-safe defaults). Prefer JSON over XML for new APIs.
- **Templates: never put user input into the template source.** Pass it as data/context variables to a precompiled template. Keep autoescaping on.
- **Mass assignment: bind to explicit allow-lists / DTOs.** Map only permitted fields; never `Model(**request.body)` or `update_attributes(params)` without `permit`/`strong params`/serializer field lists.
- **Sanitize required HTML on the right tier.** For rich text that must contain markup, sanitize with a maintained allow-list library — **DOMPurify** in the browser, **OWASP Java HTML Sanitizer** (or an equivalent server-side sanitizer) when assembling HTML on the server. Never roll your own regex stripper.
- **Set defense-in-depth headers:** a strict `Content-Security-Policy` (nonce/hash-based, no `unsafe-inline`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `HSTS`. CSP mitigates XSS impact but is not a substitute for encoding. Where supported, enable **Trusted Types** (`require-trusted-types-for 'script'`) to make DOM-XSS sinks (`innerHTML`, `eval`) reject raw strings by default.
- **Request smuggling: keep front-end and back-end HTTP parsing consistent.** Reject any request that carries both `Content-Length` and `Transfer-Encoding` (or a malformed/duplicated `Transfer-Encoding`); normalize at the edge and let only one framing through. Prefer HTTP/2 end-to-end (no downgrade to HTTP/1.1 between proxy and origin), and use the same hardened server/library on both tiers.
- **Cache poisoning/deception: cache only what is safe.** Include every request input that affects the response in the cache key (or strip unkeyed headers like `X-Forwarded-Host` before they reach the app); never cache authenticated/personalized responses (`Cache-Control: private, no-store` + `Vary`), and key on the normalized path so `;`/extension tricks can't make a dynamic page look static.
- **Pre-signed / object-storage URLs: short-lived and least-scope.** Bind each URL to a single method + exact object path, grant the minimum permission, set the shortest workable expiry, and never log or leak it (no query-string secrets in access logs, no `Referer` leakage) — treat a leaked pre-signed URL as a credential.

## Patterns & anti-patterns

**SQL injection — parameterize (Python / psycopg, Node / pg):**
```python
# ❌ string-built query
cur.execute(f"SELECT * FROM users WHERE email = '{email}'")
# ✅ bound parameters
cur.execute("SELECT * FROM users WHERE email = %s", (email,))
```
```js
// ❌ template literal into SQL
db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
// ✅ placeholder + values array
db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
```

**NoSQL injection (Mongo) — cast and reject operators:**
```js
// ❌ raw body lets {"password": {"$ne": null}} bypass auth
db.users.findOne({ user: req.body.user, password: req.body.password });
// ✅ coerce to string; never let objects through
db.users.findOne({ user: String(req.body.user), password: String(req.body.password) });
// also: disable $where, validate body with a schema (zod/joi)
```

**XSS — let the framework encode; avoid raw HTML sinks:**
```jsx
// ❌ React raw HTML sink
<div dangerouslySetInnerHTML={{ __html: userBio }} />
// ✅ default text binding auto-escapes
<div>{userBio}</div>
// if HTML is truly required: sanitize with DOMPurify and a strict allow-list
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />
```
```js
// ❌ DOM-based XSS sink
el.innerHTML = location.hash.slice(1);
// ✅ inert text assignment
el.textContent = decodeURIComponent(location.hash.slice(1));
```

**Command injection — no shell, use arg vectors:**
```python
# ❌ shell parses attacker metacharacters
os.system("convert " + filename + " out.png")
subprocess.run(f"ping {host}", shell=True)
# ✅ fixed binary + argument list, shell disabled
subprocess.run(["convert", filename, "out.png"], shell=False, check=True)
subprocess.run(["ping", "-c", "1", "--", host], shell=False)
```
```js
// ❌ exec spawns a shell
child_process.exec(`git clone ${repo}`);
// ✅ execFile: no shell, args are not re-parsed
child_process.execFile("git", ["clone", "--", repo]);
```

**SSRF — validate every resolved IP, then pin the connection:**
```python
# ❌ fetch whatever the user gives
requests.get(request.args["url"])
# ✅ scheme allow-list + check ALL resolved IPs (v4+v6) + pin to the validated IP
import ipaddress, socket
from urllib.parse import urlparse

BLOCKED_V4 = ["169.254.0.0/16"]          # cloud metadata (169.254.169.254) lives here
def _safe(ip):
    a = ipaddress.ip_address(ip)
    if a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast:
        return False
    if any(a in ipaddress.ip_network(n) for n in BLOCKED_V4):
        return False
    # IPv6 metadata / ULA / loopback: fd00::/8, fc00::/7, ::1 are covered by is_private/is_loopback
    return True

u = urlparse(url)
assert u.scheme == "https"
# resolve ALL records (A + AAAA, multi-record) and validate every one
addrs = {info[4][0] for info in socket.getaddrinfo(u.hostname, u.port or 443)}
assert addrs and all(_safe(ip) for ip in addrs)

# PIN the connection to a validated IP so the name is not re-resolved at connect time
pinned = next(iter(addrs))
requests.get(
    url.replace(u.hostname, pinned, 1),
    headers={"Host": u.hostname},        # keep the original Host for vhosts/TLS SNI
    allow_redirects=False, timeout=5,
)
# Note: DNS can rebind between check and connect — pin the IP, and prefer an egress allowlist/proxy.
```

**IDOR / BOLA — scope the query to the caller:**
```python
# ❌ trusts the ID, returns anyone's invoice
inv = Invoice.objects.get(id=request.GET["id"])
# ✅ ownership enforced in the query
inv = Invoice.objects.get(id=request.GET["id"], owner=request.user)  # 404 if not theirs
```

**Path traversal — confine to a base dir:**
```python
# ❌ ../../etc/passwd escapes the upload dir
open(os.path.join(BASE, request.args["name"]))
# ✅ canonicalize and assert containment
import os
base = os.path.realpath(BASE)
target = os.path.realpath(os.path.join(base, request.args["name"]))
if os.path.commonpath([base, target]) != base:
    abort(400)
open(target)
```

**Open redirect — allow-list / relative only:**
```js
// ❌ startsWith("/") && !startsWith("//") is bypassable: browsers normalize
//    backslashes, so "/\evil.com" and "/%5Cevil.com" pass yet navigate off-site
res.redirect(req.query.next);
// ✅ require a same-site relative path: no scheme, no host, single leading "/"
function safeNext(raw) {
  let next;
  try { next = decodeURIComponent(raw || "/"); } catch { return "/"; }
  // reject backslashes (browser-normalized to "/") and control chars
  if (/[\\\x00-\x1f\x7f]/.test(next)) return "/";
  // parse against a dummy base; reject if it resolves to another origin
  const u = new URL(next, "https://example.invalid");
  if (u.origin !== "https://example.invalid") return "/";       // empty scheme + host only
  if (!next.startsWith("/") || next.startsWith("//")) return "/";
  return u.pathname + u.search + u.hash;
}
res.redirect(safeNext(req.query.next));
// or compare the raw value against an explicit allow-list of known paths
```

**Insecure deserialization — data-only, safe loaders:**
```python
# ❌ pickle / unsafe yaml on untrusted bytes → RCE
data = pickle.loads(request.body)
cfg = yaml.load(request.body)
# ✅ JSON or yaml.safe_load with a validated schema
data = SchemaModel.model_validate_json(request.body)   # pydantic
cfg = yaml.safe_load(request.body)
```

**XXE — disable DTD/external entities:**
```python
# ❌ stdlib/lxml resolving entities
etree.parse(stream)  # lxml default resolves entities
# ✅ defusedxml, or harden the parser
from lxml import etree
parser = etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)
etree.parse(stream, parser)
```
```java
// ✅ Java: lock down the factory
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
f.setFeature("http://xml.org/sax/features/external-general-entities", false);
f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
f.setXIncludeAware(false);
f.setExpandEntityReferences(false);
```

**SSTI — render data, never compile user input:**
```python
# ❌ user string becomes template source → {{7*7}} / RCE
Template("Hello " + name).render()
flask.render_template_string("Hi " + name)
# ✅ static template, value passed as context
render_template("hello.html", name=name)   # autoescaped, never evaluated
```

**SSTI — when users LEGITIMATELY author templates, use a logic-less/sandboxed engine:** Some features genuinely need user-authored templates (email/notification templates, themes, report layouts). Do not hand these to a full-power engine. Pick a logic-less or sandboxed one — Mustache, Handlebars (no unsafe helpers registered), Liquid, or Jinja2's `SandboxedEnvironment` — and treat the sandbox as **defense-in-depth only** (engine sandbox escapes are found regularly), keeping the engine patched. The primary control is unchanged: user input must never become the template SOURCE on the main rendering path.
```python
# ❌ full Jinja2 environment compiling a user-authored template → sandbox-free RCE
Environment().from_string(user_template).render(order=order)
# ✅ sandboxed engine as defense-in-depth; user template still treated as untrusted, kept patched
from jinja2.sandbox import SandboxedEnvironment
SandboxedEnvironment().from_string(user_template).render(order=order)
# (Mustache / Liquid / Handlebars without unsafe helpers are logic-less alternatives)
```

**SSTI — Java SpEL/OGNL: never build expressions from input; use a read-only context:** Never concatenate input into a SpEL/OGNL expression. When expression evaluation is genuinely required, evaluate against a restricted, read-only context, and keep frameworks patched (Spring4Shell / OGNL-class RCEs).
```java
// ❌ user input parsed/evaluated, full context exposes T(java.lang.Runtime) etc.
Object v = new SpelExpressionParser().parseExpression(userInput)
              .getValue(new StandardEvaluationContext(root));
// ✅ never evaluate user input as an expression; if evaluation is required, restrict the context
EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
Object v = new SpelExpressionParser().parseExpression(TRUSTED_FIXED_EXPR)
              .getValue(ctx, root);   // no type references, no method invocation
```

**Mass assignment — explicit field allow-list:**
```python
# ❌ caller can set is_admin=true
user = User(**request.json)
# ✅ permit only safe fields (or use a DTO/serializer with explicit fields)
ALLOWED = {"name", "email", "bio"}
user = User(**{k: v for k, v in request.json.items() if k in ALLOWED})
```
```ruby
# ❌ Rails: trusts whole params hash
User.new(params[:user])
# ✅ strong parameters
User.new(params.require(:user).permit(:name, :email, :bio))
```

## Checklist

- [ ] Every DB query uses parameterized statements / bound params; no string interpolation of input into SQL or NoSQL filters; dynamic identifiers come from an allow-list.
- [ ] All output is context-aware encoded; framework autoescaping is on; no raw-HTML sinks (`dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `|safe`) without DOMPurify allow-list sanitization.
- [ ] No user input reaches a shell; external commands use `shell=False`/`execFile` with a fixed binary and argument vector; `--` separates options from data.
- [ ] Outbound/server-side fetches validate scheme + resolved IP against private/loopback/link-local ranges, disable redirects, and ideally use an egress allow-list.
- [ ] Every object access enforces ownership/authorization in the query for the authenticated principal (BOLA/IDOR); not relying on guessable-ID secrecy or route-level role checks alone.
- [ ] State-changing requests are protected by `SameSite` cookies + CSRF tokens (or are header-token APIs); no GET performs mutations.
- [ ] File-path operations canonicalize and assert containment within a base dir; no user-controlled absolute paths or `..`.
- [ ] Uploads validated by content type/magic bytes, size-capped, stored outside web root with random names, served with `nosniff` + `Content-Disposition: attachment`, never executable.
- [ ] Redirect targets are relative-only or allow-listed; protocol-relative `//` and absolute URLs rejected.
- [ ] No untrusted data is deserialized into objects (`pickle`, `Marshal`, `unserialize`, `BinaryFormatter`, `readObject`, unsafe YAML, `TypeNameHandling.Auto/All`); JSON/Protobuf + schema validation used instead; Java uses an `ObjectInputFilter` allow-list where serialization is unavoidable.
- [ ] LDAP/XPath filters are built with filter-encoding or bound variables, never string concatenation; attribute names allow-listed.
- [ ] App DB account is least-privilege (no DDL/`xp_cmdshell`, scoped tables, separate read/write roles); cloud metadata is hardened (IMDSv2 / `169.254.169.254` blocked at egress).
- [ ] All XML parsers disable DTDs/external entities (or use defused libraries).
- [ ] No user input is concatenated into template source; values pass as context to precompiled templates.
- [ ] Request-to-model binding uses explicit field allow-lists / DTOs / strong params; sensitive fields (`role`, `isAdmin`, `balance`) can't be set by clients.
- [ ] Strict CSP (nonce/hash, no `unsafe-inline`/`unsafe-eval`), `nosniff`, `HSTS`, `Referrer-Policy` are set as defense-in-depth.
- [ ] Errors don't leak stack traces, queries, or internal hostnames to clients.

## Red flags to grep for

- **SQL/NoSQL:** `execute(f"`, `execute("... " +`, `query(\`...${`, `.raw(`, `cursor.execute(... %`, string-format into `SELECT/INSERT/UPDATE/DELETE/WHERE`, `$where`, `$function`, `mapReduce`, `eval(` (Mongo), unsanitized `req.body` into a Mongo filter.
- **Command exec:** `os.system(`, `subprocess.*(... shell=True`, `exec(`, `child_process.exec(`, `popen(`, `Runtime.getRuntime().exec(`, `eval(`, `proc_open`, `` ` `` backticks, `passthru(`, `system(`.
- **XSS:** `dangerouslySetInnerHTML`, `.innerHTML`, `.outerHTML`, `document.write(`, `v-html`, `|safe`, `{{{ }}}` (Handlebars triple), `bypassSecurityTrust*` (Angular), `mark_safe(`, `Html.Raw(`, `insertAdjacentHTML`, `setHTMLUnsafe`.
- **SSRF:** `requests.get(` / `axios.get(` / `fetch(` / `http.get(` / `urllib.request.urlopen(` / `HttpClient` with a variable URL; `allow_redirects=True`; SVG/PDF renderers; webhook/`url=` params.
- **Path traversal:** `os.path.join(` with request data, `open(` / `readFile(` / `sendFile(` / `File(` with user input, `../`, `%2e%2e`, `path.resolve(req.`.
- **Deserialization:** `pickle.loads`, `yaml.load(` (without `Loader=SafeLoader`), `Marshal.load`, `unserialize(`, `BinaryFormatter`, `ObjectInputStream`, `readObject(`, `JsonConvert ... TypeNameHandling.All`, `cPickle`, `jsonpickle`.
- **XXE:** `XMLParser(` without `resolve_entities=False`, `DocumentBuilderFactory` / `SAXParser` / `XmlReader` without hardening, `etree.parse(` (lxml), `libxml_disable_entity_loader` absent, `noent=True`, `XMLReaderFactory`.
- **SSTI:** `render_template_string(` with request data, `Template(userInput)`, `Template(` with `+` / f-strings, `Jinja2 ... from_string`, `Twig ... createTemplate`, `Velocity.evaluate(`, `eval(` in template helpers, `new Function(`; **Java expr-eval:** `new SpelExpressionParser().parseExpression(userInput)`, `Ognl.getValue(userInput, ...)`, `StandardEvaluationContext` (prefer `SimpleEvaluationContext`).
- **Mass assignment:** `Model(**request`, `update_attributes(params`, `Object.assign(model, req.body)`, `permit!`, `setAttributes(request.getParameterMap`, `@ModelAttribute` without `@InitBinder` allow-list.
- **CSRF/redirect:** `csrf_exempt`, `@csrf.exempt`, `SameSite=None` without justification, `res.redirect(req.`, `sendRedirect(request.getParameter`, `window.location = ` from input; `startsWith("/")`/`!startsWith("//")` redirect guards (backslash-bypassable).
- **Request smuggling / caching:** a request reaching the app with both `Content-Length` and `Transfer-Encoding`, duplicated/obfuscated `Transfer-Encoding`, proxy↔origin downgrade to HTTP/1.1; app trusting `X-Forwarded-Host`/`X-Forwarded-Scheme`/`X-Forwarded-For`, `Cache-Control: public` on authenticated routes, cache keys missing `Vary` or unkeyed headers; pre-signed URLs with long/`expires=0` TTLs or secrets logged in query strings.
- **LDAP/XPath:** `(uid=" +` / `"(&(...)" +` filter concatenation, `new InitialDirContext`/`ctx.search(` with interpolated filters, `XPath.compile("..." + input` / `evaluate("..." +`, missing `encodeForLDAP`/`encodeForDN`/`XPathVariableResolver`.
- **Auth/IDOR:** `findById(req.params` without an owner filter, `get(id=` without `user=`, route handlers that read an ID and skip an ownership check.
- **Crypto/config tells nearby:** `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`, `DEBUG=True` in prod, hardcoded secrets — often co-located with the above.

## Tooling & CI checks

- **SAST (taint analysis) as a required PR gate.** Run **Semgrep** and/or **CodeQL** with taint rules covering injection, SSRF, XSS, path traversal, and deserialization; fail the build on findings. Add language-specific linters: **Bandit** (Python: `pickle`/`yaml.load`/`shell=True`), **Brakeman** (Rails), **gosec** (Go), and **eslint-plugin-security** / **eslint-plugin-no-unsanitized** (JS/TS).
- **DAST/IAST against staging.** Schedule **OWASP ZAP** or **StackHawk** (and **Burp Suite** for manual/Pro scans). Detect blind SSRF/XSS/deserialization with an out-of-band interaction server (**Burp Collaborator**, **interactsh**). DOM-XSS, blind SSRF, and second-order injection have higher SAST false-negative rates — cover them with DAST/IAST/OOB.
- **SCA for vulnerable gadgets/parsers.** Gate dependencies with **Snyk**, **Dependabot**, **OWASP Dependency-Check**, **Trivy**, or **Grype**; block known-vulnerable deserialization and XML/YAML parser libraries.
- **Secret scanning** (**Gitleaks**, **TruffleHog**) to catch credentials that a path-traversal or file-read bug could expose.
- **Cloud posture / IaC checks** (**Prowler**, **ScoutSuite**, AWS Config) asserting **IMDSv2-only** and egress restrictions, so SSRF can't reach the metadata service.
- **Block merges that weaken controls:** automated tests/policy that fail the build when CSRF protection or template autoescaping is disabled, or when required security headers (CSP/HSTS/`nosniff`) are missing.
- WAF/RASP (**ModSecurity + OWASP CRS**, Cloudflare) are compensating controls only — never the primary defense.
