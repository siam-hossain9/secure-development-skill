# API Security (OWASP API Top 10)

**When this matters** — Any time you expose or consume HTTP/RPC endpoints that carry object IDs, accept JSON/form bodies that bind to models, enforce authn/authz, or fan out to other services (REST, GraphQL, gRPC-web, webhooks, BFF/mobile backends). This is the dominant attack surface for SaaS, mobile, and microservice apps; reference OWASP API Security Top 10 (2023) and the broader OWASP Top 10 (2021).

## Threats

- **BOLA / IDOR (API1:2023, CWE-639/CWE-284)** — caller swaps `/orders/123` → `/orders/124` and reads/edits another tenant's object. The single most exploited API flaw. Includes nested IDs (`/users/{me}/cards/{otherUsersCard}`).
- **BFLA — Broken Function Level Authorization (API5:2023, CWE-285)** — a normal user calls an admin-only verb/route (`DELETE /users/{id}`, `POST /admin/...`) or a method the UI hides but the API still serves.
- **Broken authentication (API2:2023, CWE-287/CWE-798/CWE-307)** — guessable/missing token validation, JWT `alg:none` or `HS256`-with-public-key confusion, no expiry, credential stuffing, weak password reset/OTP, long-lived API keys in URLs.
- **Broken Object Property Level Authorization (API3:2023)** — merges two older items: **excessive data exposure** (API returns full object, client filters) and **mass assignment / CWE-915** (binding client JSON straight onto a model lets attacker set `role`, `isAdmin`, `accountId`, `balance`).
- **Unrestricted resource consumption (API4:2023, CWE-770/CWE-400)** — no rate limit, no body-size cap, no pagination cap, unbounded file upload, expensive GraphQL queries → DoS and cloud-cost blowup.
- **Security misconfiguration (API8:2023, CWE-16)** — verbose stack traces, debug endpoints, permissive CORS (`*` with credentials), missing security headers, default creds, unpatched frameworks, TRACE/OPTIONS enabled.
- **Improper inventory management / shadow & zombie APIs (API9:2023)** — undocumented `/v1` left running after `/v2` ships, `/beta`, `/internal` exposed publicly, staging hosts with prod data.
- **Unrestricted access to sensitive business flows (API6:2023)** — automation abuses legit endpoints (bulk buy/scalping, mass signup, comment spam) without per-flow throttling or bot defense.
- **SSRF (API7:2023, CWE-918)** — server fetches a user-supplied URL (webhook target, image/PDF import, "preview link", OAuth/OIDC discovery), letting attacker reach `169.254.169.254`, `localhost`, or internal services.
- **GraphQL-specific** — introspection enabled in prod (schema disclosure), deeply nested/cyclic queries, query batching/aliasing to bypass rate limits, field-level authz gaps, error verbosity.
- **Enumeration / pagination abuse (CWE-204/CWE-639)** — sequential IDs + scraping endpoints; user-existence oracles via login/reset/signup timing or message differences.
- **Webhook abuse (CWE-345/CWE-352)** — unsigned/unverified inbound webhooks let anyone forge events; replayed events; SSRF and credential theft via outbound webhooks.
- **Unsafe consumption of upstream APIs (API10:2023, CWE-20/CWE-200/CWE-319)** — blindly trusting data returned by a third-party/partner/internal upstream: no response validation, following the upstream's redirects, no timeouts/size caps, propagating its errors. A compromised or malicious upstream injects payloads (XSS/SQLi/SSRF) straight through your service to your DB/clients.

## Secure defaults

- **Authorize every object access against the authenticated principal — never trust an ID from the request.** Scope queries by owner/tenant: `WHERE id = ? AND org_id = :ctxOrg`. Default-deny.
- **Centralize authz in a policy layer, not scattered per-controller.** Use a PDP / policy-as-code (OPA/Rego, Cedar, OpenFGA/Zanzibar-style ReBAC, Casbin, Oso) so object- and field-level checks stay consistent as routes/verbs are added; back tenant isolation with DB row-level security where available.
- **Enforce function-level authz server-side on every route**, not by hiding UI. Centralize in middleware/policy (RBAC/ABAC), and assert it in tests for each role × route.
- **Derive identity only from a verified token/session**, never from a body/query field like `user_id`. Take the subject from the validated JWT/session, then look up authz.
- **Validate JWTs strictly**: pin `alg` to an allowlist (reject `none`), verify signature with the correct key, check `exp`, `nbf`, `iss`, `aud`. Prefer short-lived access tokens + rotating refresh tokens. Never accept `HS*` where you expect `RS*`/`ES*`.
- **Use allowlist (opt-in) serialization and binding.** Define explicit response DTOs/serializers and explicit writable-field lists. Never auto-bind request JSON onto ORM entities; never return raw entities.
- **Rate-limit and quota everything** by IP + authenticated key + business flow. Cap request body size, JSON depth, array lengths, page size (`limit ≤ 100`), and upload size. Return `429` with `Retry-After`.
- **Paginate with opaque cursors**, not raw sequential offsets/IDs. Use UUIDv4/ULID or random tokens for externally exposed identifiers.
- **Treat all server-side fetch targets as hostile**: allowlist host/scheme, resolve DNS and block private/link-local/loopback ranges (incl. IPv6 `::1`, `fc00::/7`, IPv4-mapped), disable redirects to new hosts, no `file://`/`gopher://`, set timeouts, fetch from an egress-restricted network. Block the cloud metadata IP (`169.254.169.254`) and require IMDSv2 so a stolen SSRF can't read instance credentials.
- **Validate data coming back FROM upstream APIs**: schema-check responses, cap response size + timeout, don't auto-follow their redirects, and never pass their output unsanitized into your DB, templates, or downstream calls (API10).
- **GraphQL by default**: disable introspection and field suggestions in prod, enforce max query depth + cost/complexity limits, cap or disable batching, apply authz at the resolver/field level, persisted-queries allowlist for first-party clients.
- **Sign and verify webhooks both directions**: verify HMAC signature + timestamp (reject stale) on inbound; sign outbound with a per-endpoint secret; deliver only to user-registered HTTPS URLs that passed SSRF checks.
- **Ship secure-by-default config**: no stack traces to clients, generic error bodies, strict CORS allowlist (never `*` with `Allow-Credentials: true`), security headers, TLS only, disable unused methods, remove debug/`graphiql`/swagger-write in prod.
- **Maintain an API inventory**: version explicitly, document every route (OpenAPI), deprecate + retire old versions, scan for shadow/undocumented endpoints, separate prod from non-prod data.
- **Log authz failures and anomalies** (per-principal 403/429 spikes), without logging secrets/tokens/PII.

## Patterns & anti-patterns

**BOLA — scope by owner, don't trust the ID (Node/Express + Prisma)**
```js
// ❌ returns any order by id — cross-tenant read
app.get('/orders/:id', auth, async (req, res) => {
  const order = await db.order.findUnique({ where: { id: req.params.id } });
  res.json(order);
});

// ✅ constrain to the caller's org; 404 (not 403) to avoid existence oracle
app.get('/orders/:id', auth, async (req, res) => {
  const order = await db.order.findFirst({
    where: { id: req.params.id, orgId: req.user.orgId },
  });
  if (!order) return res.sendStatus(404);
  res.json(toOrderDTO(order));
});
```

**Mass assignment — bind an allowlist, not the whole body (Python/FastAPI + Pydantic)**
```python
# ❌ attacker sends {"email": "...", "is_admin": true, "balance": 9999}
@app.patch("/users/{uid}")
def update(uid: int, body: dict, ctx=Depends(current_user)):
    user = repo.get(uid); user.__dict__.update(body); repo.save(user)

# ✅ explicit writable schema; identity & privileged fields never client-settable
class UserPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")   # reject unknown fields
    display_name: str | None = None
    email: EmailStr | None = None

@app.patch("/users/{uid}")
def update(uid: int, body: UserPatch, ctx=Depends(current_user)):
    if uid != ctx.id: raise HTTPException(404)
    repo.update(uid, body.model_dump(exclude_unset=True))
```

**Excessive data exposure — response DTO, not the raw record (TypeScript)**
```ts
// ❌ leaks passwordHash, mfaSecret, internalNotes to the client
return res.json(user);

// ✅ serialize only what the client may see
return res.json({ id: user.id, name: user.name, avatarUrl: user.avatarUrl });
```

**JWT validation — pin the algorithm (Node `jsonwebtoken`)**
```js
// ❌ accepts whatever alg the token claims → alg:none / key-confusion
jwt.verify(token, key);

// ✅ allowlist alg, audience, issuer; rejects forged none/HS256
jwt.verify(token, publicKey, {
  algorithms: ['RS256'], audience: 'api://orders', issuer: 'https://idp.example',
});
```

**SSRF — validate target, block private ranges (Python)**
```python
# ❌ fetches any URL the user supplies (webhook/preview/import)
resp = requests.get(user_url)

# ✅ scheme allowlist + resolve & reject internal IPs + no redirects + timeout
import ipaddress, socket
from urllib.parse import urlparse
def safe_fetch(user_url):
    u = urlparse(user_url)
    if u.scheme not in ("https",): raise ValueError("scheme")
    ip = ipaddress.ip_address(socket.gethostbyname(u.hostname))
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise ValueError("blocked ip")
    return requests.get(user_url, allow_redirects=False, timeout=5,
                        headers={"Host": u.hostname})
```
> Note: this has a TOCTOU gap (DNS rebinding). For high-risk fetchers, pin the resolved IP into the connection or route all egress through a vetting proxy.

**Inbound webhook — verify HMAC + timestamp (Stripe-style, Node)**
```js
// ❌ trusts the body as a real event
app.post('/webhooks/stripe', (req, res) => { handle(req.body); res.sendStatus(200); });

// ✅ verify signature over the RAW body, reject stale, constant-time compare
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), (req, res) => {
  try { stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], WH_SECRET); }
  catch { return res.sendStatus(400); }   // bad signature or >tolerance old
  handle(JSON.parse(req.body)); res.sendStatus(200);
});
```

**GraphQL — depth/cost limits + introspection off (Apollo Server)**
```js
// ❌ default server: introspection on, unbounded nesting, free batching
const server = new ApolloServer({ schema });

// ✅ disable introspection in prod, cap depth & cost, limit batch
const server = new ApolloServer({
  schema,
  introspection: process.env.NODE_ENV !== 'production',
  validationRules: [depthLimit(8), createComplexityLimitRule(1000)],
  formatError: (e) => ({ message: 'Bad request' }), // no internals leaked
});
// + reject array request bodies (batching) or cap to N at the transport layer
```

**Pagination — opaque cursor, capped limit (SQL/Node)**
```js
// ❌ OFFSET-based + uncapped → scraping + deep-offset DoS
db.query(`SELECT * FROM items ORDER BY id LIMIT ${req.query.limit} OFFSET ${req.query.offset}`);

// ✅ keyset cursor, hard cap, parameterized
const limit = Math.min(Number(req.query.limit) || 25, 100);
const after = decodeCursor(req.query.cursor); // -> last seen id
db.query('SELECT * FROM items WHERE id > $1 ORDER BY id LIMIT $2', [after, limit]);
```

**CORS — allowlist, never `*` with credentials (Express)**
```js
// ❌ reflects any origin AND sends credentials → any site can call as the user
app.use(cors({ origin: true, credentials: true }));

// ✅ explicit origin allowlist
const allowed = new Set(['https://app.example.com']);
app.use(cors({ origin: (o, cb) => cb(null, allowed.has(o)), credentials: true }));
```

## Checklist

- [ ] Every object-returning/mutating endpoint scopes by `owner_id`/`tenant_id` from the verified principal (BOLA).
- [ ] Every route enforces role/function authz server-side; tested per role (BFLA).
- [ ] Identity comes from a validated token/session — no `user_id`/`role`/`org` read from body or query.
- [ ] JWTs: alg allowlisted (no `none`), signature verified, `exp`/`aud`/`iss` checked, short TTL, refresh rotation.
- [ ] Requests bound via explicit writable allowlists; `extra=forbid`/`strict`; privileged fields rejected (mass assignment).
- [ ] Responses use explicit DTOs/serializers; no raw entities; no secrets/PII over-returned.
- [ ] Rate limits + quotas per IP, per key, and per business flow; `429` + `Retry-After`.
- [ ] Body size, JSON depth, array length, upload size, and page size all capped.
- [ ] External identifiers are opaque/random; pagination uses cursors, not raw offset/sequential IDs.
- [ ] All server-side fetches validate scheme/host, block private/loopback/link-local IPs (v4+v6), disable cross-host redirects, set timeouts, run on restricted egress (SSRF).
- [ ] GraphQL: introspection off in prod, depth + complexity limits, batching capped, field-level authz, generic errors.
- [ ] Inbound webhooks verify HMAC + timestamp with constant-time compare; outbound signed; targets SSRF-checked.
- [ ] CORS allowlisted; no `*` with credentials; security headers + TLS enforced; debug/swagger-write/graphiql off in prod.
- [ ] No stack traces/internal details in error responses; generic 4xx/5xx bodies.
- [ ] API inventory current: every route in OpenAPI, versions deprecated/retired, no shadow/zombie/internal endpoints exposed, non-prod separated from prod data.
- [ ] Authz failures and per-principal anomaly spikes logged (without secrets/PII).
- [ ] Authz enforced via a central policy layer (not scattered per-controller); cloud metadata IP blocked and IMDSv2 required.
- [ ] Responses from upstream/third-party APIs are schema-validated, size/time-capped, redirects not auto-followed, and output sanitized before reuse (API10).

## Red flags to grep for

- Direct ID lookups without owner scope: `findUnique({ where: { id`, `findById(req.param`, `get_object_or_404(Model, pk=`, `.objects.get(id=` — confirm a tenant/owner filter is present.
- Mass assignment: `update(req.body`, `Object.assign(`, `...req.body`, `User(**request`, `attrs.merge(`, `@ModelAttribute`, `BeanUtils.copyProperties`, `update_attributes`, `permit!` (blanket), `ActiveRecord` without `permit(`, Pydantic models missing `extra="forbid"`/`Config`.
- Excessive exposure: `res.json(user)`, `return entity`, `serialize(model)` without a DTO; `model_to_dict(`, `JsonResponse(...model`, DRF `fields = '__all__'`; `SELECT *`.
- Weak JWT/auth: `jwt.verify(` without `algorithms`, `algorithms: ['none']`, `verify=False`, `verify_signature=False`, `decode(token, options={"verify_signature": False})`, hardcoded `secret`/`api_key`/`Bearer ` literals.
- SSRF sinks: `requests.get(<var>)`, `axios.get(<var>)`, `fetch(userUrl`, `urllib.request.urlopen(`, `http.get(`, `curl_exec`, `file_get_contents($url`, `ImageIO/wkhtmltopdf/headless` on user URLs; look for `allow_redirects=True`/default, missing timeout, and any literal `169.254.169.254` access.
- Rate-limit/quota gaps: no `rateLimit`/`throttle`/`limiter` middleware; `limit`/`pageSize`/`per_page` taken from input without `Math.min`/cap; `express.json()` without `{ limit: ... }`; `OFFSET ${`.
- GraphQL risk: `introspection: true`, `ApolloServer({` without `validationRules`, `graphiql: true`, missing `depthLimit`/`costAnalysis`, array request bodies accepted (batching).
- CORS/config: `cors({ origin: true`, `Access-Control-Allow-Origin: *` with `Allow-Credentials`, `app.use(cors())`, `DEBUG = True`, `app.run(debug=True)`, `NODE_ENV` not `production`, `errors.stack` in responses.
- Webhook risk: webhook handler with no `hmac`/`createHmac`/`constructEvent`/`verify_signature`; `==` on signatures instead of `crypto.timingSafeEqual`/`hmac.compare_digest`; no timestamp/`tolerance` check.
- Enumeration: sequential/`AUTO_INCREMENT` IDs in public URLs; reset/login flows returning different messages/timing for "user not found" vs "wrong password".
- Unsafe upstream consumption: third-party/internal API responses fed straight into `db`/templates/SQL with no schema check; upstream client with `allow_redirects=True`/no timeout/no size cap; rethrowing the upstream's raw error body to the client.

## Tooling & CI checks

- **SAST / linters** — Semgrep (authz/BOLA, mass-assignment, SSRF, JWT rulesets), CodeQL, Snyk Code. Lint the API contract itself: Spectral and 42Crunch audit the OpenAPI/GraphQL spec for missing auth, absent rate limits, and response schemas that allow extra/sensitive properties.
- **DAST / API scanners** — OWASP ZAP, StackHawk (CI-native, ZAP-based), Akto (open-source, API discovery + 100+ tests), 42Crunch, Burp Suite with Autorize (IDOR/authz) and InQL (GraphQL).
- **Contract & fuzz testing** — Schemathesis and Dredd (property/fuzz from OpenAPI), RESTler (stateful API fuzzer); GraphQL recon: graphql-cop, clairvoyance, InQL.
- **SCA / secrets** — Snyk, Dependabot, Trivy for dependencies; gitleaks / trufflehog for keys and `Bearer` tokens.
- **Authz engines** — OPA, OpenFGA, Oso, Cedar, Casbin for centralized, testable object/field-level policy.
- **CI gates** — run SAST authz/mass-assignment/SSRF/JWT rules on every PR and fail on high severity. Add **authorization regression tests per role and per tenant — including `DELETE`/`PUT` verbs — asserting `403`/`404` on cross-object/cross-tenant access** (BOLA/BFLA are business-logic flaws scanners miss). Run DAST + contract fuzzing against a staging deploy and gate on new findings. Diff the live API surface against the approved OpenAPI inventory and block deploy on drift (shadow/zombie endpoints). Assert GraphQL introspection is disabled and depth/cost limits are present.
- **Standards to map against** — OWASP API Security Top 10 (2023), OWASP ASVS, OWASP Cheat Sheets (REST, GraphQL, Authorization, Mass Assignment, SSRF), JWT BCP (RFC 8725), NIST SP 800-204/800-228, and FAPI for financial-grade APIs.

## Real-world incidents

- **Optus (Sep 2022)** — an internet-exposed customer API required no authentication and used enumerable sequential customer IDs, letting an attacker script the exfiltration of ~9.8M records; the root cause is the missing object-level/endpoint authz + non-opaque IDs this file's "authorize every object access" and "opaque identifiers" defaults prevent. <https://en.wikipedia.org/wiki/2022_Optus_data_breach>
- **Dell partner-portal API (May 2024)** — no rate limiting let an attacker brute-force 7-digit service tags at ~5,000 req/min for weeks, scraping ~49M customer records undetected; maps to API4 unrestricted resource consumption + enumeration that per-key rate limits/quotas and abuse monitoring address. <https://www.bleepingcomputer.com/news/security/dell-api-abused-to-steal-49-million-customer-records-in-data-breach/>
- **Grafana BOLA (CVE-2024-1313, 2024)** — a low-privileged user in a different org could `DELETE /api/snapshots/` another org's snapshot using its non-secret view key (CVSS 6.5); a textbook BOLA on a DELETE verb that per-object, per-tenant authz checks on every request prevent. <https://unit42.paloaltonetworks.com/new-bola-vulnerability-grafana/>
