# Language & Framework-Specific Pitfalls

**When this matters** — Any time you write or review server-side handlers, templates, deserialization, command/DB invocation, or client rendering in a specific stack. Each ecosystem ships footguns that are idiomatic-looking but unsafe by default; this is the per-stack lookup to catch them before they ship.

## Threats
- **Injection (CWE-89 SQLi, CWE-78 OS command, CWE-94 code injection)** — string-built queries, `shell=True`, `eval`/`exec`, template-string SQL.
- **NoSQL injection (CWE-943)** — operator injection (`$ne`/`$gt`/`$regex`/`$where`) and server-side JS when an attacker-controlled object is passed straight to `find()`/`match()`; `$where`/`mapReduce` reach RCE. Maps to OWASP A03:2021.
- **Server-Side Template Injection / SSTI (CWE-1336, CWE-94)** — user input rendered *as a template* by Jinja2/Twig/Freemarker/Velocity/Handlebars/Thymeleaf; sandbox escape → RCE.
- **LDAP (CWE-90) / XPath (CWE-643) / Expression-Language & OGNL (CWE-917) injection** — unescaped input in DN/search filters, XPath expressions, or SpEL/OGNL evaluation; auth bypass, directory/data disclosure, RCE.
- **CRLF / HTTP response splitting / header & log injection (CWE-93, CWE-113, CWE-117)** — unsanitized input concatenated into response headers, redirects, or log lines.
- **Insecure deserialization (CWE-502)** — Python `pickle`, PyYAML `yaml.load`, Java native `ObjectInputStream`/Jackson polymorphic typing, Ruby `Marshal`/unsafe YAML, .NET `BinaryFormatter`/`TypeNameHandling`. Leads to RCE.
- **Prototype pollution (CWE-1321)** — Node merge/clone/`Object.assign` over attacker JSON mutating `__proto__`; escalates to RCE or auth bypass.
- **XXE & XML attacks (CWE-611)** — Java SAX/DOM/Spring OXM, .NET `XmlDocument`, PHP `libxml` with external entities enabled.
- **Mass assignment / over-posting (CWE-915, OWASP API3:2023)** — Rails `permit!`, Spring data-binding to entities, Django `fields='__all__'`, EF model binding to domain objects.
- **XSS (CWE-79)** — `dangerouslySetInnerHTML`, Angular `bypassSecurityTrust*`, Vue `v-html`, `|safe`/`mark_safe`, `{{{ }}}`, Go `template.HTML`.
- **Type juggling & loose comparison (CWE-697)** — PHP `==`, `in_array` loose mode, `strcmp` on arrays.
- **Path traversal / file inclusion (CWE-22, CWE-98)** — PHP `include $_GET`, unvalidated `sendFile`/`os.path.join` with user input.
- **SSRF (CWE-918, OWASP API7:2023)** — server HTTP clients fetching user-supplied URLs without allowlist.
- **TLS verification disabled (CWE-295)** — `verify=False`, `rejectUnauthorized:false`, `InsecureSkipVerify:true`.
- **Regex/ReDoS (CWE-1333)** and **open redirect (CWE-601)** from naive URL/host handling.

## Secure defaults
- **Never concatenate untrusted data into SQL, shell, HTML, XML, or code.** Use parameterized queries / prepared statements / ORMs, argument-array exec, context-aware escaping, and never `eval`.
- **Default-deny deserialization of untrusted input.** Prefer JSON with a schema. If a binary/object format is unavoidable, restrict allowed types via allowlists; disable polymorphic type handling.
- **Disable XML external entities and DTDs explicitly** on every parser you instantiate — defaults are unsafe in Java and PHP.
- **Use explicit field allowlists for input binding** (strong params, DTOs, serializers) — never bind requests directly to ORM/domain entities.
- **Map dynamic SQL identifiers (table/column/ORDER BY/sort direction) to a fixed allowlist** — these cannot be parameterized; never bind them as strings (`{'name':'name','date':'created_at'}[sort]`, default-deny).
- **For NoSQL, cast/validate types and reject `$`-prefixed operator keys** from user input; disable server-side JS (`$where`/`mapReduce`); use an ODM with a strict schema (e.g. `express-mongo-sanitize`, Mongoose `sanitizeFilter`).
- **Never render user-controlled strings as a template or expression.** Pass data into a *pre-compiled* template as context only; keep autoescape on and run engines sandboxed.
- **Escape LDAP DN/filter and XPath metacharacters with a vetted library** (OWASP Encoder/ESAPI), or use parameterized directory/XML APIs.
- **Validate at the trust boundary with positive server-side allowlists** (type, length, range, format, canonical form) and fail closed — validation augments, never replaces, parameterization. Canonicalize/normalize *before* validating, and treat second-order/stored data and inter-service calls as hostile.
- **Keep framework auto-escaping ON; treat every "trust this HTML" API as a security exception** requiring a sanitizer (DOMPurify / OWASP Java HTML Sanitizer / Bleach) and review.
- **Spawn child processes without a shell** (`execFile`, `spawn` with arg array, `subprocess.run([...])` no `shell=True`).
- **Use strict/identity comparison** (`===`, `hash_equals`, constant-time compares for secrets).
- **Validate and allowlist all outbound URLs/hosts**; resolve & re-check IPs to block SSRF to link-local/metadata ranges.
- **Never disable TLS verification** outside a sandboxed test with a pinned local cert.
- **Pin dependencies, enable lockfiles, run SCA** (npm audit / pip-audit / OWASP Dependency-Check / `govulncheck`). Maps to OWASP A06:2021.

## Patterns & anti-patterns

### Node / JS / TypeScript
```js
// ❌ Command injection via shell string + SQLi via template literal
exec(`convert ${userFile} out.png`);                 // child_process.exec uses /bin/sh
db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);

// ✅ No shell; arg array; parameterized query
execFile('convert', [userFile, 'out.png']);
db.query('SELECT * FROM users WHERE id = $1', [req.params.id]);
```
```js
// ❌ eval / dynamic require / unsafe deep-merge → prototype pollution
const result = eval(req.body.formula);
_.merge({}, JSON.parse(req.body));                    // __proto__ keys mutate Object.prototype

// ✅ Reject dangerous keys at EVERY level — a top-level check misses nested a.__proto__.x via deep merge
const BAD = new Set(['__proto__', 'constructor', 'prototype']);
function safeMerge(target, src) {
  for (const key of Object.keys(src)) {
    if (BAD.has(key)) continue;                        // block at every recursion level
    if (src[key] && typeof src[key] === 'object') {
      target[key] = safeMerge(target[key] ?? Object.create(null), src[key]);
    } else {
      target[key] = src[key];
    }
  }
  return target;
}
const safe = safeMerge(Object.create(null), JSON.parse(req.body));
// Harden: node --disable-proto=delete, Object.freeze(Object.prototype), use a Map, or null-proto (Object.create(null)).
```

```js
// ❌ NoSQL operator injection — whole request object reaches the query
User.find(req.body);                                  // {"username":{"$ne":null}} → auth bypass; $where runs JS → RCE
// ✅ Cast/validate types, strip $-keys, keep ODM schema strict
User.find({ username: String(req.body.username) });   // + express-mongo-sanitize / Mongoose sanitizeFilter; $where disabled
```
- Express: set `helmet()`, disable `x-powered-by`, validate body with `zod`/`joi`, never reflect user input into `res.redirect` without an allowlist. Use `Object.freeze(Object.prototype)` / `--disable-proto=delete` for defense-in-depth.

### Python (Django / Flask)
```python
# ❌ RCE via pickle / yaml.load; SQLi via f-string; shell injection
data = pickle.loads(request.body)
cfg  = yaml.load(request.body)                        # full loader = arbitrary objects
cursor.execute(f"SELECT * FROM t WHERE name='{name}'")
subprocess.run(f"ping {host}", shell=True)

# ✅ JSON/safe_load; params; arg list
data = json.loads(request.body)
cfg  = yaml.safe_load(request.body)
cursor.execute("SELECT * FROM t WHERE name=%s", [name])
subprocess.run(["ping", "-c", "1", host])             # no shell=True
```
```python
# ❌ Django mass assignment + XSS
class FormView(ModelForm):
    class Meta: model = User; fields = '__all__'      # exposes is_staff, etc.
return mark_safe(user_bio)                             # bypasses autoescape

# ✅ Explicit fields; let templates autoescape (or bleach.clean)
    class Meta: model = User; fields = ['email', 'display_name']
return bleach.clean(user_bio, tags=ALLOWED, strip=True)
```
- Flask: never `render_template_string(user_input)` (SSTI → RCE). Keep `DEBUG=False` in prod. Set `SESSION_COOKIE_SECURE/HTTPONLY/SAMESITE`.

### Java / Spring
```java
// ❌ XXE (defaults parse external entities) + native deserialization
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
Object o = new ObjectInputStream(in).readObject();    // gadget-chain RCE

// ✅ Hardened parser; avoid native deser entirely
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
f.setFeature("http://xml.org/sax/features/external-general-entities", false);
f.setXIncludeAware(false); f.setExpandEntityReferences(false);
// Prefer JSON; if Jackson, never enable activateDefaultTyping / @JsonTypeInfo on untrusted data
```
```java
// ❌ Mass assignment — binding request straight to JPA entity
@PostMapping("/users") User create(@RequestBody User u) { return repo.save(u); }

// ✅ DTO with only client-settable fields, map explicitly
@PostMapping("/users") User create(@RequestBody @Valid UserCreateDto d) { ... }
```
- Use Spring Data JPA params / `@Query` with binds (never string-built JPQL). Spring Security: CSRF stays on for cookie-session apps; lock down `permitAll()`.

### Go
```go
// ❌ text/template into HTML (no escaping) + string-built SQL
t := texttemplate.Must(texttemplate.New("p").Parse("<h1>{{.}}</h1>"))
db.Query("SELECT * FROM u WHERE name = '" + name + "'")

// ✅ html/template auto-escapes by context; placeholders
t := htmltemplate.Must(htmltemplate.New("p").Parse("<h1>{{.}}</h1>"))
db.Query("SELECT * FROM u WHERE name = $1", name)
```
- Never wrap user data in `template.HTML`/`template.JS`/`template.URL` (defeats escaping). Use `exec.Command(name, args...)` not `sh -c`. `&tls.Config{InsecureSkipVerify:true}` is a finding.

### PHP / Laravel
```php
// ❌ Type juggling auth bypass + LFI/RFI + loose compare
if ($_GET['token'] == $secret) { ... }                // "0e123"==... magic-hash collisions
include $_GET['page'] . '.php';                        // ../../ or php://filter, http:// RFI
if (strcmp($a, $userArr) == 0) { ... }                 // strcmp(array) → NULL == 0 true

// ✅ Strict compare / hash_equals; whitelist includes
if (hash_equals($secret, (string)$_POST['token'])) { ... }
$pages = ['home'=>'home.php','about'=>'about.php'];
include $pages[$_GET['page']] ?? abort(404);
```
- Laravel: use Eloquent `$fillable` (not `$guarded=[]`), `{{ }}` not `{!! !!}`, query bindings via Eloquent/`DB::select(?,...)`. Set `php.ini allow_url_include=0`.

### Ruby on Rails
```ruby
# ❌ Mass assignment / SQLi via interpolation
User.new(params[:user])                  # or params.permit!
User.where("name = '#{params[:q]}'")

# ✅ Strong params + parameterized/hash conditions
User.new(params.require(:user).permit(:email, :name))
User.where("name = ?", params[:q])       # or .where(name: params[:q])
```
- Avoid `Marshal.load`, `YAML.load` (use `YAML.safe_load`), `send`/`constantize` on user input. Use `html_safe`/`raw` only on sanitized content.

### .NET / C#
```csharp
// ❌ BinaryFormatter (deprecated, RCE) + polymorphic JSON + string SQL
var o = new BinaryFormatter().Deserialize(stream);
JsonConvert.DeserializeObject(json, new JsonSerializerSettings{ TypeNameHandling = TypeNameHandling.All });
cmd.CommandText = $"SELECT * FROM U WHERE Name='{name}'";

// ✅ System.Text.Json (no type embedding) + parameters + EF
var dto = JsonSerializer.Deserialize<UserDto>(json);
cmd.CommandText = "SELECT * FROM U WHERE Name=@n"; cmd.Parameters.AddWithValue("@n", name);
```
- Use `[Bind]`/view models or `[ApiController]` DTOs to stop over-posting onto EF entities. Razor `@` auto-encodes; `Html.Raw` is the exception. Disable XXE: `XmlReaderSettings{ DtdProcessing = DtdProcessing.Prohibit }`.

### Frontend (React / Angular / Vue)
```jsx
// ❌ React XSS
<div dangerouslySetInnerHTML={{ __html: userHtml }} />
// ✅ Render as text, or sanitize first
<div>{userText}</div>
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userHtml) }} />
```
```ts
// ❌ Angular: bypassing the sanitizer, or assigning the DOM innerHTML API (raw XSS sink — NOT sanitized)
this.sanitizer.bypassSecurityTrustHtml(userHtml);
el.innerHTML = userHtml;                               // DOM property write skips Angular's DomSanitizer entirely
// ✅ Text → interpolation {{ value }} or el.textContent; HTML → template [innerHTML]="trusted" (runs through DomSanitizer)
//    Only bypassSecurityTrust* content you have already sanitized (e.g. DOMPurify). Never build URLs/HTML from raw input.
```
```vue
<!-- ❌ Vue --><div v-html="userHtml"></div>
<!-- ✅ -->    <div>{{ userText }}</div>  <!-- or v-html with DOMPurify.sanitize -->
```
- Never build `href`/`src` from raw input without `javascript:` scheme filtering. Ship a strict CSP (`script-src` no `unsafe-inline`/`unsafe-eval`). Avoid `eval`, `new Function`, `setTimeout("string")`.

## Checklist
- [ ] No string concatenation/interpolation into SQL, shell, HTML, XML, or code paths — all use params/escaping/arg arrays.
- [ ] No `eval`, `new Function`, `exec(shell)`, `shell=True`, `render_template_string`, or dynamic `require`/`include` on user input.
- [ ] Deserialization of untrusted data uses JSON + schema; `pickle`/`yaml.load`/`BinaryFormatter`/native `ObjectInputStream`/polymorphic Jackson/`TypeNameHandling` are absent or allowlisted.
- [ ] Every XML parser explicitly disables DTDs/external entities (Java, .NET, PHP `libxml`).
- [ ] Input binds to DTOs/strong-params/explicit serializer fields — never directly to ORM/domain entities; no `permit!`/`fields='__all__'`/`$guarded=[]`.
- [ ] Framework auto-escaping left ON; each `dangerouslySetInnerHTML`/`v-html`/`bypassSecurityTrust*`/`mark_safe`/`{!! !!}`/`template.HTML`/`Html.Raw` is sanitized and justified.
- [ ] PHP uses `===`/`hash_equals`; no loose `==` on secrets/tokens; file includes are allowlisted.
- [ ] Child processes spawned without a shell; arguments passed as arrays.
- [ ] Outbound URL fetches validated against an allowlist (SSRF); TLS verification never disabled.
- [ ] NoSQL queries reject `$`-operator keys / cast types; server-side JS (`$where`/`mapReduce`) disabled; ODM schema strict.
- [ ] No template/expression compiled from user input (SSTI); LDAP/XPath input escaped via a vetted library.
- [ ] Dynamic SQL identifiers (table/column/ORDER BY) resolved through a fixed allowlist, never bound as strings.
- [ ] No untrusted input concatenated into response headers, redirects, or log lines (CRLF/log injection).
- [ ] Strict CSP set; dependencies pinned and scanned (SCA) — OWASP A06:2021.

## Red flags to grep for
```
# Code/command/SQL injection
eval\(|new Function\(|child_process|exec\(|execSync|shell=True|os\.system|render_template_string
\$\{.*\}.*(SELECT|INSERT|UPDATE|DELETE)|f["'].*(SELECT|INSERT|UPDATE)|"\s*\+\s*.*WHERE
# Deserialization
pickle\.loads|yaml\.load\(|Marshal\.load|BinaryFormatter|ObjectInputStream|TypeNameHandling|enableDefaultTyping|activateDefaultTyping|@JsonTypeInfo
# XSS / template trust
dangerouslySetInnerHTML|v-html|bypassSecurityTrust|mark_safe|\|safe|\{!!|\{\{\{|template\.HTML|Html\.Raw|innerHTML\s*=
# Mass assignment
permit!|params\[:|fields\s*=\s*['"]__all__['"]|\$guarded\s*=\s*\[\]|\.save\(.*@RequestBody
# XXE (parsers without hardening)
DocumentBuilderFactory|SAXParserFactory|XmlReaderSettings|XMLReader|libxml_disable_entity_loader
# Type juggling / weak compare
==\s*\$_(GET|POST)|strcmp\(|in_array\(.*\)\s*(?!,\s*true)
# File inclusion / traversal
include\s*\$_|require\s*\$_|php://|allow_url_include|os\.path\.join\(.*request
# TLS / SSRF
verify=False|rejectUnauthorized:\s*false|InsecureSkipVerify|CURLOPT_SSL_VERIFYPEER.*0|requests\.get\(.*request
# NoSQL injection (operator / server-side JS)
\$where|\$ne|\$gt|\$regex|mapReduce\(|\.find\(\s*req\.(body|query|params)
# SSTI / Expression Language
render_template_string|from_string\(|new\s+Template\(|SpelExpressionParser|Ognl|freemarker|Velocity
# LDAP / XPath / CRLF & header injection
\(&\(uid=|XPathExpression|evaluate\(|setHeader\(.*\+|addHeader\(.*request|sendRedirect\(.*request
```

## Tooling & CI checks

- **SAST with taint/dataflow** (catch tainted-source → sink): Semgrep, CodeQL/GitHub code scanning, Snyk Code, SonarQube; language-specific — Bandit (Python), Brakeman (Rails), gosec (Go), `eslint-plugin-security`/`eslint-plugin-no-unsanitized` (JS), SpotBugs+FindSecBugs (Java).
- **DAST / injection probes** (staging): OWASP ZAP, Burp Suite (active scan + Collaborator for blind SSRF/XSS/deserialization), Nuclei; targeted `sqlmap` (SQLi), `commix` (command), NoSQLMap (NoSQL), `tplmap` (SSTI) smoke tests.
- **SCA** for vulnerable parsers/ODMs/gadget libs: Snyk Open Source, OWASP Dependency-Check, Dependabot, Trivy, Grype — block known-vulnerable deserialization/template/ODM packages.
- **CI gates**: run SAST taint analysis as a required PR gate that fails on injection-class findings (CWE-89/78/943/1336/917/502); deeper CodeQL nightly. Add lint rules banning `shell=True`, raw/concatenated queries, `eval`, and dynamic template construction; pre-commit hooks for the grep red-flags above. Block merges that disable CSRF or autoescaping. Enforce a no-new-criticals merge gate via policy-as-code.
