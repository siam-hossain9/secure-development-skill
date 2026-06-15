# Secure Code Reuse & Implementation

**When this matters** — Any time code is *written by combining existing pieces* rather than authored fresh: pasting from Stack Overflow/blogs/old docs, accepting AI/LLM completions, copy-pasting a security check from another file, wiring two services together, or porting logic across languages. The risk is not a new vulnerability class but the *silent reintroduction* of an old, fixed, or insecure pattern — and AI coding assistants make this the dominant way insecure code now enters codebases. Maps to CWE-1395 (dependency on vulnerable third-party component), CWE-494 (download/use of code without integrity check), CWE-489 (active debug code), CWE-1109 (use of same variable for multiple purposes), CWE-697 (incorrect comparison), CWE-843 (type confusion / type juggling), CWE-665 (improper initialization → insecure defaults), and CWE-1188 (insecure default initialization). Tie-ins: dependency-and-supply-chain-security.md (hallucinated/typosquatted packages), secure-sdlc-and-devsecops.md (review/scan gates), language-and-framework-pitfalls.md (the specific insecure idioms).

## Threats
- **Insecure copy-paste from the web** (CWE-1104/CWE-1395) — Stack Overflow/blog/old-answer snippets pasted verbatim carry outdated, insecure defaults: disabled TLS verification, MD5/SHA-1 password hashing, ECB mode, `eval`, string-concatenated SQL, `verify=False`, `rejectUnauthorized:false`, permissive CORS `*`. The code "works," so the anti-pattern ships. Studies repeatedly find a large share of copied security-relevant SO snippets are insecure.
- **AI/LLM-generated insecure code** (CWE-1395-adjacent) — models emit insecure defaults, skip input validation, and reproduce the same web-sourced anti-patterns from training data. Treat every completion as untrusted paste, not authored code.
- **Slopsquatting / hallucinated imports** (CWE-1395; see dependency-and-supply-chain-security.md) — the model invents a plausible but non-existent package/module name; an attacker pre-registers it on the public registry so the next `npm/pip install` pulls malware. Verify every imported package actually exists, is the canonical maintained one, and is pinned.
- **Secrets in generated/pasted code** (CWE-798/CWE-540; see secrets-management.md) — completions hardcode, echo, or log real-looking (sometimes real) keys; pasted config drags in credentials. The fastest-growing leak class.
- **Incorrect implementation of a security control** (CWE-697/CWE-863) — broken/partial auth checks, off-by-one or wrong-operator bounds (`<` vs `<=`, `||` vs `&&`), non-constant-time secret comparison, wrong crypto mode, IV/nonce reuse, missing-return after a check so execution falls through.
- **Reinventing crypto/auth** (CWE-327/CWE-1240) — hand-rolled token signing, homemade password hashing, custom "encryption" (XOR/base64). Almost always subtly broken; use vetted libraries.
- **Fail-open on error** (CWE-636/CWE-665) — `try { authorize() } catch { /* allow */ }`, defaulting `isAdmin` to `true`, returning `true` when a permission lookup throws. Errors must deny.
- **Second-order / stored injection** (CWE-79/CWE-89; see input-validation-and-output-encoding.md) — data validated/encoded for layer A is later read by layer B in a different context (DB → SQL, cache → HTML, log → log-injection) without re-encoding. Encoding/validation mismatch *between* layers.
- **Type confusion / type juggling across boundaries** (CWE-843) — loose equality (`==` in PHP/JS), JSON/YAML/serialization deserializing `"0e123"`, `true`, or arrays where a string was expected; a gateway parses a value one way, the backend another.
- **Inconsistent validation between gateway and backend** (CWE-436 interpretation conflict) — WAF/API-gateway normalizes/validates differently than the service behind it (path normalization, content-type, encoding), letting a payload that passes the edge reach a vulnerable backend (request smuggling, auth bypass).
- **Divergent duplicated logic** (CWE-1041/CWE-710) — a security check copy-pasted into N handlers; a fix lands in one copy and the others silently stay vulnerable. Drift is invisible until exploited.
- **Wrong tenant/user variable copy-paste** (CWE-1109/CWE-639) — duplicated handler still references the *previous* `userId`/`orgId`/`tenant`, granting cross-tenant access (IDOR). The classic copy-paste-and-forget-to-rename bug.
- **Dead / debug / commented-out code shipped to prod** (CWE-489/CWE-1109) — `DEBUG=True`, debug endpoints, verbose stack traces, profilers, `/__debug__`, disabled-"temporarily" checks. Commented-out security code that gets accidentally restored or signals intent.
- **Test backdoors & hardcoded test creds in prod** (CWE-489/CWE-798) — `if (user === 'test') skipAuth()`, magic bypass tokens, seeded admin accounts, `NODE_ENV`-gated shortcuts that ship enabled.

## Secure defaults
- **Read and understand every pasted/generated line before keeping it.** If you can't explain what a line does and why it's safe, delete it. Treat AI output and web snippets as *untrusted code review*, not as authored code.
- **Strip the anti-patterns on paste.** Re-enable TLS verification, replace MD5/SHA-1-for-passwords with Argon2id/bcrypt/scrypt, remove `eval`/`exec`, parameterize SQL, tighten CORS, delete `verify=False`/`rejectUnauthorized:false`.
- **Verify every imported package exists and is the real one** before adding it: check it on the official registry, confirm download counts/age/maintainer, and pin it. A package an AI suggested may be a slopsquat. (See dependency-and-supply-chain-security.md.)
- **Scan every generated diff for secrets and insecure defaults** *before* commit — same pre-commit secret scan + SAST you run on human code (see secrets-management.md, secure-sdlc-and-devsecops.md).
- **Never reinvent crypto, auth, session, or password handling.** Use vetted libraries (libsodium, the platform crypto stdlib used correctly, an OIDC/OAuth library, Argon2/bcrypt). See cryptography-and-data-protection.md and authentication.md.
- **Fail closed.** On any error in an auth/authz/validation path, deny. Initialize security flags to the *safe* value (`isAdmin = false`, `allowed = false`) and only ever flip them on an explicit positive check.
- **Use constant-time comparison** for secrets, tokens, MACs, and signatures (`crypto.timingSafeEqual`, `hmac.compare_digest`, `subtle.ConstantTimeCompare`). Never `==`/`===`/`strcmp` on a secret.
- **Centralize security checks in one place.** Auth, authz, input validation, and encoding live in shared middleware/decorators/policy modules — not copy-pasted per handler. One fix should cover every call site.
- **Validate consistently across layers and re-encode at every sink.** Don't trust that data was "already validated" upstream; re-encode for the *current* context (SQL/HTML/shell/URL/LDAP) at the point of use. Mismatch is second-order injection.
- **Use strict typing and strict equality across boundaries.** Strict comparison (`===`, typed deserialization with `extra=forbid`), schema-validate every deserialized payload, and assert types after parsing JSON/YAML/MsgPack.
- **Keep the gateway and backend validation in sync** — the backend must independently enforce every check the edge claims to make; never assume the WAF/gateway already cleaned the request.
- **Test the negative cases.** For every control, write tests that prove it *denies*: wrong user, expired token, tampered signature, error path, boundary value. A control with only happy-path tests is unverified.
- **No debug/test code in prod.** Gate debug strictly off by default, fail the build on `DEBUG=True`/debug endpoints/test backdoors, and never ship a credential or bypass that "only runs in tests."

## Patterns & anti-patterns

**Python — pasted TLS / hashing anti-patterns**
```python
# ❌ pasted from an old SO answer "to make it work"
requests.get(url, verify=False)                       # CWE-295 disabled TLS verify
hashed = hashlib.md5(password.encode()).hexdigest()   # CWE-327/916 weak password hash
cursor.execute(f"SELECT * FROM u WHERE id = {uid}")   # CWE-89 string-built SQL

# ✅ understand and fix on paste
requests.get(url)                                     # verification on by default
from argon2 import PasswordHasher
hashed = PasswordHasher().hash(password)              # memory-hard, salted
cursor.execute("SELECT * FROM u WHERE id = %s", (uid,))  # parameterized
```

**Constant-time comparison & fail-closed authz**
```python
# ❌ timing-leak compare; fails OPEN on error
def check(token, expected):
    if token == expected:        # CWE-697/208 non-constant-time
        return True
def authorize(user):
    try:
        return policy.allows(user)
    except Exception:
        return True              # CWE-636 fail-open: error => access granted

# ✅ constant-time; deny on error
import hmac
def check(token, expected):
    return hmac.compare_digest(token, expected)
def authorize(user):
    try:
        return policy.allows(user)
    except Exception:
        return False            # fail closed
```

**JavaScript — slopsquat & type juggling**
```js
// ❌ AI suggested this import — does the package even exist?
const sanitize = require("html-sanitizier");   // typo'd / hallucinated -> slopsquat
if (req.query.role == "admin") { /* ... */ }   // CWE-843 loose ==: "admin"==true tricks
// ❌ generated crypto with reused IV
const iv = Buffer.alloc(12, 0);                // CWE-323 static/zero nonce reused every call (GCM nonce reuse is catastrophic)

// ✅ verify the real package, pin it; strict equality; unique IV per message
const sanitizeHtml = require("sanitize-html"); // confirmed on npm, real maintainer, pinned
if (req.query.role === "admin") { /* ... */ }  // strict ===, typed
const iv = crypto.randomBytes(12);             // fresh nonce per encryption (GCM)
```

**Divergent duplicated check vs. centralized control**
```ts
// ❌ auth copy-pasted into each route; a later fix to one is missed in the others
app.get("/orders/:id", (req, res) => {
  if (!req.user) return res.sendStatus(401);          // copy 1
  const o = db.order(req.params.id);                  // BUG: no ownership check here
  res.json(o);                                        // IDOR
});

// ✅ one shared, tested policy used everywhere
app.get("/orders/:id", requireAuth, requireOwner("order"), (req, res) => {
  res.json(db.order(req.params.id));                  // ownership enforced centrally
});
```

**Copy-pasted handler with the wrong tenant variable**
```python
# ❌ duplicated from the user handler; still references the OLD identifier
def get_org_invoices(current_user, org_id):
    # forgot to scope to org_id — leaks across tenants (CWE-639/1109)
    return db.query("SELECT * FROM invoices WHERE user_id = %s", (current_user.id,))

# ✅ scope to the resource's tenant AND verify membership
def get_org_invoices(current_user, org_id):
    assert_member(current_user, org_id)              # negative-tested
    return db.query(
        "SELECT * FROM invoices WHERE org_id = %s", (org_id,))
```

**Second-order injection across layers**
```python
# ❌ value sanitized for HTML on input, then concatenated into SQL later
name = escape_html(request.form["name"])             # wrong context for the DB
db.execute(f"INSERT INTO audit (note) VALUES ('{name}')")   # CWE-89 stored/2nd-order
# later: cache.get("note") rendered raw into a page                 # CWE-79

# ✅ encode at each sink for THAT sink's context; never trust "already validated"
db.execute("INSERT INTO audit (note) VALUES (%s)", (request.form["name"],))  # param
# on render: html_escape(value)  # re-encode for HTML at output time
```

**Dead/debug code & test backdoors shipped to prod**
```python
# ❌ ships to prod
DEBUG = True                                         # CWE-489/1188 verbose errors, no CSRF
if username == "qa_admin":                           # CWE-798 hardcoded backdoor
    return login_as_admin()
# @app.route("/__debug/exec")  ... commented out but one uncomment from RCE

# ✅ environment-driven, default-safe; backdoor deleted, not commented
DEBUG = os.environ.get("APP_DEBUG", "false").lower() == "true"   # off by default
# test shortcuts live in tests, never in shipped code paths
```

## Checklist
- [ ] Every pasted/AI-generated block was read line-by-line; nothing kept that can't be explained.
- [ ] Anti-patterns stripped on paste: TLS verify on, no MD5/SHA-1 for passwords, no `eval`/`exec`, parameterized SQL, no permissive CORS/`verify=False`/`rejectUnauthorized:false`.
- [ ] Every imported package verified to exist, be canonical (not a slop/typosquat), and pinned (see dependency-and-supply-chain-security.md).
- [ ] Generated diffs secret-scanned and SAST-scanned before commit; no hardcoded/echoed/logged secrets (see secrets-management.md).
- [ ] No hand-rolled crypto/auth/session/password code; vetted libraries used correctly.
- [ ] All auth/authz/validation paths fail closed; security flags default to the safe value.
- [ ] Secret/token/MAC comparisons are constant-time.
- [ ] Security checks centralized (middleware/decorator/policy); no per-handler copies that can drift.
- [ ] Duplicated handlers reviewed for wrong-tenant/wrong-user variable; resource scoped to its owner/tenant.
- [ ] Re-encoding done at every sink for that sink's context; no reliance on "already validated upstream" (no second-order injection).
- [ ] Strict equality/typed deserialization across language/serialization boundaries; no type juggling.
- [ ] Gateway and backend enforce the same checks independently (no edge-only validation).
- [ ] Negative-case tests exist for each control (wrong user, expired/tampered token, error path, boundary value).
- [ ] No `DEBUG=True`, debug endpoints, profilers, verbose errors, test backdoors, or hardcoded test creds in shipped code; commented-out security code removed.

## Red flags to grep for
- Disabled TLS / cert checks: `verify\s*=\s*False`, `rejectUnauthorized\s*:\s*false`, `InsecureSkipVerify\s*:\s*true`, `CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*0`, `NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0`, `ssl._create_unverified_context`, `ServerCertificateValidationCallback`.
- Weak hashing for passwords/secrets: `hashlib\.(md5|sha1)`, `MessageDigest.getInstance\("(MD5|SHA-?1)"\)`, `createHash\(['"](md5|sha1)`, `password.*sha1`.
- Dangerous eval/exec/concat sinks: `\beval\(`, `\bexec\(`, `new Function\(`, `pickle.loads`, `yaml.load\(` (non-safe), `Runtime.getRuntime\(\).exec`, f-string/`+`/`%`/template-literal SQL near `execute`/`query`.
- Insecure comparison / type juggling: `==` on a secret/token var, PHP/JS loose `==`, `strcmp\(`-as-bool, `if\s*\(\s*\$?\w*(token|sig|hash|hmac)\w*\s*==`.
- Fail-open shapes: `catch\s*\([^)]*\)\s*{\s*return true`, `except.*:\s*return True`, `isAdmin\s*=\s*true` default, `allow(ed)?\s*=\s*true` initializer, `default:\s*return true` in an authz switch.
- Crypto misuse from paste: `ECB`, `iv\s*=\s*(0|new byte\[|Buffer.alloc)`, static/zero IV, `Math.random\(\)`/`random.random\(\)` for tokens/keys.
- Slopsquat / hallucinated imports: any newly added `import`/`require`/`from ... import` not present in the committed lockfile; near-miss names (`-sanitizier`, `crypto-js2`, `python-jwt` vs `pyjwt`).
- Debug/test backdoors: `DEBUG\s*=\s*True`, `app.run\(.*debug\s*=\s*True`, `FLASK_DEBUG=1`, `/__debug`, `/debug`, `console`, `pdb.set_trace`, `debugger;`, `skipAuth`, `bypass`, `test[_-]?(user|admin|token)`, `if.*NODE_ENV.*!==.*production` gating a security shortcut.
- Commented-out / dead security code: `// *(if|auth|verify|check|csrf)` , `# *(authorize|validate)` in comments; large commented blocks near auth.
- Copy-paste drift markers: `TODO`, `FIXME`, `HACK`, `temporarily`, `for now`, `remove before prod` near a security check; identical check bodies across files (dup detector).
- Permissive CORS/headers pasted in: `Access-Control-Allow-Origin.*\*` with credentials, `cors\(\)` with no options.

## Tooling & CI checks
- **SAST over human *and* generated code:** Semgrep (ship the curated `p/security-audit`, `p/owasp-top-ten`, plus rules for `verify=False`, weak hash, `eval`, fail-open, non-constant-time compare), CodeQL (taint tracking catches second-order injection and gateway/backend mismatches), SonarQube, Bandit (Python), gosec (Go), Brakeman (Rails), ESLint security plugins. Run them on the diff of every PR, including AI-authored ones.
- **Secret scanning on generated diffs:** gitleaks/trufflehog in pre-commit and CI; provider push protection (see secrets-management.md).
- **Dependency / slopsquat verification:** lockfile-enforced installs (`npm ci`, `pip --require-hashes`), `osv-scanner`, Socket.dev (flags newly-introduced, low-reputation, or non-existent-then-registered packages), minimum-release-age cooldown, and a CI gate that fails when an `import` references a package absent from the lockfile (see dependency-and-supply-chain-security.md).
- **Copy-paste / duplicate-code detection:** PMD-CPD, `jscpd`, SonarQube duplication — surface duplicated security checks before they drift; review each cluster for divergent fixes and wrong-variable copies.
- **Dead/debug-code & insecure-default linters:** Semgrep rules for `DEBUG=True`/debug routes, `eslint-plugin-no-only-tests`, framework "prod-readiness" checks (Django `manage.py check --deploy`, Rails `config.consider_all_requests_local`), and a build gate that fails on debug flags or known backdoor strings.
- **AI-code review gate:** require human review of AI-generated diffs with the same checklist above; never auto-merge model output. Wire SAST + secret scan + dependency-existence check as required status checks (see secure-sdlc-and-devsecops.md).
- **Negative-path test enforcement:** require tests that assert *denial* for auth/authz/validation controls; mutation testing (Stryker, `mutmut`, PIT) to confirm the control is actually exercised, not just present.
