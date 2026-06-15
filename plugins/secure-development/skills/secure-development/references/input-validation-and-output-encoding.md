# Input Validation & Output Encoding

**When this matters** — Any code that accepts external bytes (HTTP params, headers, JSON/XML/YAML bodies, file uploads, CLI args, env vars, DB rows written by another service, message-queue payloads, LLM output) and later interprets, stores, renders, or forwards them into an interpreter (SQL, shell, HTML, JS, LDAP, OS path, template engine, regex). This is the single largest source of CWE Top 25 / OWASP A03:2021-Injection bugs.

## Threats
- **SQL injection** (CWE-89) — string-built queries; second-order injection where stored data is later concatenated into SQL.
- **OS command injection** (CWE-78) — user data reaching a shell; argument injection via leading `-`/`--` even without shell metachars.
- **Cross-site scripting** — reflected/stored/DOM (CWE-79); injecting into HTML body, attributes, JS, CSS, URL, or `srcdoc` contexts each needs a *different* encoding.
- **LDAP injection** (CWE-90), **XPath/XQuery injection** (CWE-643), **NoSQL/operator injection** (e.g. `$gt`, `$where` in Mongo), **expression/template injection (SSTI)** (CWE-1336), **log injection / forging** (CWE-117), **header/CRLF injection & response splitting** (CWE-93/113), **ORM/HQL/JPQL injection** (concatenation inside Hibernate/JPA/Sequelize builders bypasses ORM safety).
- **Expression Language / OGNL / SpEL injection** (CWE-917) — user input evaluated as a Spring SpEL/Struts OGNL/MVEL expression → RCE.
- **XML injection / XXE** (CWE-91/CWE-611) — untrusted XML parsed with DTD/external-entity processing enabled → file read, SSRF, billion-laughs DoS.
- **Generic improper neutralization** (CWE-74) and **code injection via `eval`** (CWE-94/CWE-95).
- **Path traversal** (CWE-22) and **open redirect** (CWE-601) from unvalidated paths/URLs.
- **Improper input validation** (CWE-20) as the umbrella; **integer overflow/wraparound** (CWE-190) and **type confusion / coercion** (CWE-843) from loose casts.
- **Unicode/canonicalization attacks** (CWE-176/CWE-180/CWE-21) — overlong UTF-8, NFC/NFKC collapse, homoglyphs, bidi/Trojan-Source (CVE-2021-42574), `NUL` truncation, double-decoding.
- **Mass assignment / over-posting** (CWE-915) — binding attacker-controlled fields to objects.
- **ReDoS** (CWE-1333) — catastrophic backtracking on attacker-supplied strings or attacker-supplied patterns.
- **Deserialization of untrusted data** (CWE-502) — accepting serialized objects as "input".
- **Unrestricted upload / content-type confusion** (CWE-434).

## Secure defaults
- **Validate-then-encode, never one or the other.** Validation rejects bad *input shape* at the trust boundary; output encoding neutralizes data for a *specific downstream interpreter* at the point of use. They defend different layers — do both. Encoding is not a substitute for parameterization.
- **Allowlist, not denylist.** Define what is permitted (charset, format, length, range, enum, type) and reject everything else. Denylists/blocklists of "bad chars" are bypassable and forbidden as a primary control.
- **Canonicalize once, then validate.** Decode/normalize to a single canonical form *before* validation, and never decode again afterward. For text, normalize Unicode to NFC (or NFKC for identifiers/usernames) before length checks and comparison. Reject input that fails to decode as valid UTF-8.
- **Validate against intended type via a parser, not a regex,** for structured values: parse dates/UUIDs/emails/URLs/IPs/numbers with the platform parser and use the parsed object, not the raw string.
- **Parameterize every query.** Use prepared statements / bound parameters for SQL, and the driver's parameterization for NoSQL/LDAP/XPath. Identifiers (table/column names, `ORDER BY`, `ASC/DESC`) cannot be parameterized — map them through a fixed allowlist.
- **Pass arguments as an argv array, never via a shell.** Avoid `shell=True` / `os.system` / `exec(.. + ..)`. If a shell is unavoidable, use the language's explicit quoting helper, and guard against argument injection by prefixing positional args with `--`.
- **Encode at the sink, context-aware.** HTML body → HTML-entity encode; HTML attribute → attribute-encode + always quote; JS data → JSON-serialize / JS-string-escape (or better, pass via `data-` attribute and read with `textContent`); URL component → percent-encode; CSS → CSS-escape. Let the framework auto-escape; do not disable it.
- **Enforce size and length limits everywhere** — request body cap, max field length, array/collection element counts, numeric ranges, upload size, JSON nesting depth. Apply limits *before* expensive processing (regex, parse, decompress) to bound resource use and ReDoS.
- **Use safe numeric handling.** Parse with explicit base, range-check after parse, use bounded/checked integer types or BigInt; reject `NaN`/`Infinity`/leading-zero/`+`/whitespace forms you do not intend to accept.
- **Bind only explicitly-allowed fields** (DTO / schema with `additionalProperties:false` / strong-typed input model). Never bind raw request bodies straight onto ORM entities.
- **Validate on the server.** Client-side validation is UX only and is assumed bypassed. Validate again at every service boundary (do not trust an upstream microservice's "already validated" data).
- **Treat LLM/tool output and inter-service data as untrusted input** subject to the same validate+encode rules.
- **Run interpreters with least privilege and bounded results.** Use a DB account with no DDL/admin rights scoped per service, and add `LIMIT` to queries so an injected predicate cannot dump or mutate the whole table; **fail closed** on validation/parse errors.
- **Disable dangerous interpreter features at the source.** For NoSQL, turn off server-side JS (`$where`/`mapReduce`) and reject `$`-prefixed keys/operators in user input (operator allowlist + a key sanitizer). For XML, disable DTDs and external/parameter entities (set the parser to non-validating, no `resolve-external-entities`). Never compile templates or expressions from user input — run template engines sandboxed with autoescape on.
- **Use WAF/RASP only as defense-in-depth.** Perimeter filtering and virtual patching are compensating controls and a stopgap for un-patchable legacy code — never a substitute for parameterization and allowlist validation.
- **Fix Unicode comparison/auth bypasses:** do casefold/normalize consistently on both sides; reject bidi control chars (U+202A–U+202E, U+2066–U+2069) and zero-width/invisible chars in identifiers, source, and security-sensitive fields.

## Patterns & anti-patterns

**SQL — parameterize (Python / psycopg)**
```python
# ❌ string interpolation → SQLi (CWE-89)
cur.execute(f"SELECT * FROM users WHERE email = '{email}' AND tenant = {tid}")

# ✅ bound parameters; driver handles quoting/typing
cur.execute("SELECT * FROM users WHERE email = %s AND tenant = %s", (email, tid))

# ✅ dynamic identifier (cannot be bound) → allowlist map
SORT = {"name": "name", "created": "created_at"}
col = SORT.get(req.sort, "created_at")   # never f-string user input here
cur.execute(f"SELECT * FROM users ORDER BY {col} ASC")
```

**SQL — Node/TS**
```js
// ❌ knex/raw concat
db.raw(`SELECT * FROM t WHERE id = ${req.query.id}`);
// ✅ placeholders
db.raw("SELECT * FROM t WHERE id = ?", [req.query.id]);
// ✅ ORM with bound params (Prisma is parameterized by default)
prisma.user.findMany({ where: { email } });
```

**OS command — no shell, argv array**
```python
# ❌ shell string → command & argument injection (CWE-78)
os.system("convert " + name + " out.png")
subprocess.run(f"git log {ref}", shell=True)

# ✅ argv list, no shell; validate ref against allowlist/format first
if not re.fullmatch(r"[0-9a-f]{7,40}", ref): raise ValueError
subprocess.run(["git", "log", "--", ref], shell=False, check=True)
# ✅ block option injection on user-controlled positionals
subprocess.run(["rm", "--", user_path])
```

**XSS — context-aware output (React / templates)**
```jsx
// ❌ raw HTML sink (CWE-79)
<div dangerouslySetInnerHTML={{ __html: userBio }} />
// ✅ default: JSX text node auto-escapes
<div>{userBio}</div>
// ✅ if HTML is required, sanitize with an allowlist sanitizer
import DOMPurify from "dompurify";
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />
```
```js
// ❌ DOM XSS sinks
el.innerHTML = location.hash; el.outerHTML = data; document.write(x);
new Function(input); setTimeout(userStr, 100);   // string→code
// ✅ inert sinks
el.textContent = data; el.setAttribute("href", safeUrl);
```
```python
# ❌ Jinja2 — autoescape off / |safe on user data → XSS / SSTI
Template(tpl_from_user).render()        # SSTI: never build templates from input
"{{ bio|safe }}"
# ✅ autoescape on (default in Flask .html), data passed as variables
render_template("p.html", bio=bio)      # bio is a value, not template source
```

**URL / redirect — parse and allowlist**
```js
// ❌ open redirect (CWE-601)
res.redirect(req.query.next);
// ✅ allow only same-origin relative paths or an allowlisted host
const u = new URL(req.query.next, BASE);
if (u.origin !== BASE) return res.redirect("/");
res.redirect(u.pathname + u.search);
```

**LDAP — escape per RFC 4515, or bind**
```java
// ❌ filter concatenation (CWE-90)
String f = "(uid=" + user + ")";
// ✅ escape assertion values
String f = "(uid=" + Filter.encodeValue(user) + ")";   // e.g. UnboundID/Spring LDAP
```

**NoSQL — reject operator objects**
```js
// ❌ {username: req.body.username} where body = {"$gt": ""} bypasses auth
users.findOne({ username: req.body.username, password: req.body.password });
// ✅ coerce to expected scalar type / validate schema first
const username = String(req.body.username);
if (typeof req.body.password !== "string") throw new BadRequest();
```

**XML — disable external entities (XXE)**
```java
// ❌ default parser resolves external entities (CWE-611): file read / SSRF
DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(input);
// ✅ disable DTDs and external entities before parsing
var f = DocumentBuilderFactory.newInstance();
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
f.setXIncludeAware(false); f.setExpandEntityReferences(false);
f.newDocumentBuilder().parse(input);
```

**Expression Language — never eval user input (CWE-917)**
```java
// ❌ user string parsed as a SpEL/OGNL expression → RCE
new SpelExpressionParser().parseExpression(userInput).getValue();
// ✅ treat as data; if a rule engine is required, use a sandboxed/allowlisted evaluator
```

**Type coercion / numeric**
```js
// ❌ NaN, "0x10", "  12 ", "1e3", overflow all slip through
const qty = parseInt(req.query.qty);            // parseInt("8mb")===8
// ✅ strict parse + range
const n = Number(req.query.qty);
if (!Number.isInteger(n) || n < 1 || n > 1000) throw new BadRequest();
```
```go
// ✅ Go: explicit base & bit-size bounds the value
n, err := strconv.ParseInt(s, 10, 32)
if err != nil || n < 1 || n > 1000 { http.Error(w, "bad", 400); return }
```

**Mass assignment**
```python
# ❌ binds is_admin, balance, etc. (CWE-915)
user = User(**request.json)
# ✅ explicit allowlist via schema (pydantic v2: forbid extras)
class UserIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=80)
    email: EmailStr
data = UserIn.model_validate(request.json)
```

**Canonicalize before validate (path traversal)**
```python
# ❌ check then use raw → "../" and %2e%2e bypass (CWE-22)
if "../" not in name: open(base + name)
# ✅ canonicalize, then confirm it stayed inside base
import os
full = os.path.realpath(os.path.join(base, name))
if os.path.commonpath([full, os.path.realpath(base)]) != os.path.realpath(base):
    raise ValueError("traversal")
```

**Archive extraction (Zip-Slip) — validate every entry's resolved path (CWE-22)**
```python
import os, zipfile
# ❌ Zip-Slip: a crafted entry name "../../etc/cron.d/x" escapes dest
with zipfile.ZipFile(upload) as z:
    z.extractall(dest)                      # also follows symlinks/abs paths
# ✅ resolve each entry under dest and confirm it stays inside before writing
base = os.path.realpath(dest)
with zipfile.ZipFile(upload) as z:
    for m in z.infolist():
        # reject absolute paths, "..", and symlinks (mode bit 0o120000)
        if (m.external_attr >> 16) & 0o170000 == 0o120000:
            raise ValueError("symlink entry")
        full = os.path.realpath(os.path.join(base, m.filename))
        if os.path.commonpath([full, base]) != base:
            raise ValueError("zip-slip")
        z.extract(m, dest)
```

**Decompression bomb (zip-bomb) — cap the OUTPUT, not just the upload (CWE-409)**
```python
# A ~1 MB zip can expand to many GB; checking the upload size is not enough.
MAX_TOTAL, MAX_FILES, MAX_RATIO = 500 * 1024**2, 10_000, 100
total = 0
with zipfile.ZipFile(upload) as z:
    infos = z.infolist()
    if len(infos) > MAX_FILES:                          # entry-count cap
        raise ValueError("too many entries")
    for m in infos:                                     # ✅ check declared sizes BEFORE extracting
        if m.compress_size and m.file_size / m.compress_size > MAX_RATIO:
            raise ValueError("suspicious compression ratio (zip-bomb)")
        total += m.file_size
        if total > MAX_TOTAL:
            raise ValueError("uncompressed size cap exceeded")
    # then extract with the path-validation above; also bound NESTING for recursive archives
```
> Files that are stored and later **re-served to other users** must be malware/AV-scanned on upload and served with a safe `Content-Type` (never sniffed — set `X-Content-Type-Options: nosniff`) and `Content-Disposition: attachment`, ideally from a **separate origin/sandbox domain** so any active content cannot run with your app's privileges.

**Unicode normalization**
```python
import unicodedata
# Normalize ONCE before length check & comparison; reject bidi/zero-width
s = unicodedata.normalize("NFC", raw)
if any(ord(c) in BIDI_AND_ZW for c in s): raise ValueError
if len(s) > 80: raise ValueError      # length after normalization
```

**ReDoS — bound or avoid pathological patterns**
```js
// ❌ catastrophic backtracking on attacker input
/^(\w+\s?)*$/.test(input);
// ✅ linear pattern + length cap, or RE2-backed engine
if (input.length > 256) throw new BadRequest();
/^\w+(?:\s\w+)*$/.test(input);
```

## Checklist
- [ ] Every external input has an explicit **allowlist** validation (type, format, length, range, enum) at the trust boundary, server-side.
- [ ] Input is **canonicalized/normalized once** (UTF-8 decode, Unicode NFC/NFKC, URL/percent decode) *before* validation; no post-validation decoding.
- [ ] All SQL/NoSQL/LDAP/XPath uses **parameterization**; dynamic identifiers go through a fixed allowlist map.
- [ ] No user data reaches a **shell**; subprocess calls use argv arrays with `shell=False`, and positionals are guarded against `-`/`--` argument injection.
- [ ] Output is **encoded at each sink for its exact context** (HTML/attr/JS/URL/CSS); framework auto-escaping is ON; no `|safe`/`dangerouslySetInnerHTML`/`innerHTML` on untrusted data without an allowlist sanitizer.
- [ ] HTML that must contain markup is run through an **allowlist sanitizer** (DOMPurify / OWASP Java HTML Sanitizer / Bleach-successor), not regex.
- [ ] **Redirects/URLs** validated via URL parser against same-origin or host allowlist.
- [ ] **Size/length/range/depth/count limits** enforced before heavy processing; upload size + content-type/magic-byte checks present.
- [ ] **Archive extraction** validates each entry's resolved canonical path stays inside the target dir (rejects `..`/absolute paths/symlinks) before writing — no blind `extractall`; uploads stored and re-served to others are **AV/malware-scanned** and served `nosniff` + `Content-Disposition: attachment` from a separate origin.
- [ ] **Numeric inputs** parsed strictly (explicit base), range-checked, overflow-safe; no silent coercion (`NaN`, `"$gt"`, truthy strings).
- [ ] Request bodies bound via **explicit DTO/schema with extra fields rejected** (no mass assignment).
- [ ] **Regexes** are linear / length-capped / RE2-backed; no user-supplied regex patterns.
- [ ] **Logs** neutralize CRLF and control chars; HTTP headers reject CR/LF (no response splitting).
- [ ] No raw user input in **templates as template source** (SSTI) or in `eval`/`Function`/SpEL/OGNL expression evaluators or deserializers.
- [ ] **NoSQL** server-side JS (`$where`/`mapReduce`) disabled; `$`-prefixed operator keys stripped/rejected in user input.
- [ ] **XML parsers** have DTD and external-entity resolution disabled (no XXE).
- [ ] DB/service accounts are **least-privilege** (no DDL/admin) and read queries carry a `LIMIT`; WAF/RASP treated as defense-in-depth, not the primary fix.
- [ ] Bidi/zero-width/homoglyph chars rejected in identifiers, filenames, and security-sensitive fields.

## Red flags to grep for
- **SQL/ORM:** `execute(f"`, `execute("..." +`, `db.raw(\``, `cursor.execute(... %` with `% (`, `"SELECT " +`, `String.format("...%s...sql")`, `createQuery("..." +`, `sequelize.query(` without `replacements`.
- **Command:** `shell=True`, `os.system(`, `subprocess.*Popen(.*shell=True`, `exec(`, `child_process.exec(`, `execSync(`, `Runtime.getRuntime().exec(`, backtick/`os/exec` with `sh -c`.
- **XSS/HTML:** `dangerouslySetInnerHTML`, `.innerHTML`, `.outerHTML`, `document.write(`, `v-html`, `|safe`, `{!! !!}` (Blade), `autoescape false`, `mark_safe(`, `Html.Raw(`, `bypassSecurityTrustHtml`, `srcdoc=`, `insertAdjacentHTML`.
- **Dynamic code/template:** `eval(`, `new Function(`, `setTimeout("` (string), `vm.runInThisContext`, `Template(` from variables, `render_template_string(`, `env.from_string(`, `pickle.loads(`, `yaml.load(` (without `SafeLoader`), `ObjectInputStream`, `Marshal.load`, `unserialize(`.
- **Expression/EL injection:** `SpelExpressionParser(`, `parseExpression(`, `Ognl.`, `OgnlUtil`, `MVEL.eval(`, `%{...}` (Struts), `${...}` evaluated from input.
- **NoSQL:** `$where`, `$ne`, `$gt`, `$regex`, `mapReduce(`, `.find(req.body`, `.find(req.query`, `JSON.parse(.*req.` flowing into a query, missing `mongo-sanitize`/`express-mongo-sanitize`.
- **XXE:** `DocumentBuilderFactory`/`SAXParserFactory`/`XMLInputFactory`/`etree.parse(` without disabling DTDs/external entities, `resolve_entities=True`.
- **Validation gaps:** `parseInt(`/`parseFloat(` without range check, `Number(` of body fields, `request.json` / `req.body` spread into models, `extra="allow"`, missing `additionalProperties:false`, `.*` / nested quantifiers `(...+)*` in regex.
- **Encoding/transport:** `verify=False`, `decodeURIComponent` then concat into HTML, `res.redirect(req.`, header values built from input, `+ "\r\n"` in headers, `.format()`/f-string into log lines with raw input.
- **Crypto-of-injection adjacent:** `String.raw`, `%2e%2e`, `..` handling, `os.path.join(base, user_input)` without `realpath`/`commonpath` check.
- **Archive/upload:** `extractall(`, `ZipFile`/`TarFile`/`tarfile.open(`, `os.path.join(dest, entry.name)` (archive entry names) without `realpath`/`commonpath` check, served uploads without AV scan or `Content-Disposition`/`nosniff`, `extractall(`/archive extraction with no cap on total uncompressed size, entry count, or compression ratio (zip-bomb, CWE-409).

## Tooling & CI checks

- **SAST with taint/dataflow** (catches tainted-source → injection-sink flows): Semgrep / CodeQL as a **required PR gate** failing on injection-class findings (CWE-89/78/943/90/917/1336); schedule deeper CodeQL taint analysis nightly. Language-specific: Bandit (Python), Brakeman (Rails), gosec (Go), FindSecBugs/SpotBugs (Java), ESLint security plugins (JS). Also Snyk Code, SonarQube, Checkmarx, Veracode, Coverity.
- **DAST / fuzzing** against staging: OWASP ZAP (baseline + active) and Burp; targeted injection fuzzers as smoke tests — `sqlmap` (SQLi), `NoSQLMap`/`nosqli` (NoSQL), `tplmap` (SSTI), `commix` (command injection), Nuclei templates.
- **SCA** to block known-vulnerable interpreters/ODMs: Snyk Open Source, OWASP Dependency-Check, Dependabot, Trivy, Grype (e.g. fail on outdated Mongoose/ORM with a known operator-injection fix).
- **Lint / policy-as-code rules** banning `shell=True`, raw/concatenated queries, `eval`, dynamic template construction, and `$where`; wire the grep red-flags above into pre-commit hooks. Require schema-validation presence at controllers. Merge gate: **no new critical injection alerts**.
- **Standards mapping:** OWASP A03:2021-Injection, ASVS V5 (Validation/Sanitization/Encoding), and the OWASP Injection / SQLi / OS Command / LDAP / Query-Parameterization Cheat Sheets; NIST SSDF (SP 800-218), NIST SP 800-53 SI-10, PCI-DSS v4.0 req 6.2.4. For LLM apps, OWASP LLM Top 10 (insecure output handling → SSTI/injection from model/tool output).

## Real-world incidents

- **MOVEit Transfer SQL injection (CVE-2023-34362, May 2023)** — Cl0p exploited an unauthenticated SQLi zero-day in Progress MOVEit Transfer to deploy the LEMURLOOT web shell and exfiltrate data from thousands of organizations; root cause was unparameterized, string-built SQL reachable from the internet — exactly what bound parameters prevent. <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a>
- **Mongoose ODM NoSQL injection (CVE-2024-53900 / CVE-2025-23061, 2024–2025)** — a `$where` operator passed through `populate()`'s `match` (and nested under `$or` to bypass the first fix) executed attacker JavaScript → RCE; fixed in Mongoose 8.9.5. Root cause: passing user-controlled objects into a query without rejecting `$`-operator keys or disabling server-side JS. <https://github.com/advisories/GHSA-vg7j-7cwx-8wgw>
- **llama-cpp-python Jinja2 SSTI (CVE-2024-34359, May 2024)** — a GGUF model's `chat_template` metadata was rendered in a sandbox-less Jinja2 environment, so a malicious model file achieved RCE; CVSS 9.7, fixed in 0.2.72. Root cause: compiling/rendering an untrusted template from input — treat model/tool output as hostile and never build templates from it. <https://github.com/abetlen/llama-cpp-python/security/advisories/GHSA-56xg-wfcc-g829>
