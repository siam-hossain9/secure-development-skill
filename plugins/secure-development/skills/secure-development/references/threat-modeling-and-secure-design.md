# Threat Modeling & Secure Design

**When this matters** — Engage this domain at the *start* of any feature that crosses a trust boundary: new endpoints/APIs, auth or session flows, file/upload handling, payment or PII processing, multi-tenant data, background jobs that run with elevated rights, integrations with third-party services, or anything that takes attacker-controlled input and acts on it. Threat modeling is a design-time activity — its highest leverage is *before* code exists, when fixing a flaw is a diagram edit, not a migration.

## Threats

What actually goes wrong when design-time security is skipped:

- **Missing/implicit trust boundaries** — treating client-supplied data (JWT claims, `X-Forwarded-For`, hidden form fields, prices, `isAdmin` flags) as trusted. Root cause behind most IDOR/BOLA and tampering bugs.
- **Spoofing / weak authentication** (STRIDE-S, CWE-287, CWE-290) — accepting unauthenticated callers on "internal" services, trusting source IP or `Origin` for authz.
- **Tampering** (STRIDE-T, CWE-345, CWE-565) — client controls server-side decisions: cart totals, role, tenant id, redirect targets, signed-but-unverified tokens.
- **Repudiation** (STRIDE-R, CWE-778) — no/insufficient audit logging of security-relevant actions; attacker actions can't be reconstructed.
- **Information disclosure** (STRIDE-I, CWE-200, CWE-209) — verbose errors/stack traces, over-broad API responses (mass returning all object fields), debug endpoints in prod.
- **Denial of service** (STRIDE-D, CWE-400, CWE-770) — unbounded input, no rate limits, no resource quotas, zip bombs, regex catastrophic backtracking (CWE-1333), pagination without caps.
- **Elevation of privilege** (STRIDE-E, CWE-269, CWE-862, CWE-863) — broken object/function-level authorization (OWASP API Top 10 2023 API1/API5), confused-deputy via SSRF (CWE-918), over-privileged service accounts.
- **Excessive attack surface** — every exposed port, parameter, file type, feature flag, admin panel, and dependency is an entry point. Unused surface = unmanaged risk.
- **Insecure defaults / fail-open** (CWE-636, CWE-1188) — default passwords, permissive CORS (`*`), `permit_all` fallbacks, an `except: pass` that swallows an auth failure and continues.
- **Large blast radius** — one compromised credential/pod/key can reach the whole DB, all tenants, or production secrets because of flat networks, shared admin creds, and long-lived broad tokens.
- **Insecure Design as a class** — OWASP Top 10 2021 **A04:2021 Insecure Design**: flaws that no amount of perfect implementation can fix because the design itself is wrong (e.g., a password-reset flow with no rate limit, business logic that trusts the client).
- **Abuse of business logic** — flows used as designed but for malicious ends: coupon stacking, race conditions on balance checks (TOCTOU, CWE-367), inventory exhaustion, free-tier abuse.
- **Broken object-property-level authorization** (API3:2023) — **mass assignment** (CWE-915): binding the whole request body to a model lets clients set `isAdmin`/`role`/`balance`/`tenant_id`; and **excessive data exposure** (CWE-213): returning every field and filtering only in the UI.
- **Idempotency / replay failures** (CWE-837 improper enforcement of a single unique action, CWE-294 capture-replay) — retried or replayed payment/order/webhook requests processed more than once → double-charge, duplicate orders, double-credit. Webhooks accepted without signature + timestamp window + replay nonce.
- **Workflow / state-machine bypass** (CWE-841) — endpoints built as independent stateless steps with no server-side state machine, so a later step is reachable without the prerequisite (skip payment, skip 2FA); single-use tokens/coupons reused past TTL.
- **Automated-threat abuse** (OWASP OAT) — credential stuffing (OAT-008), carding (OAT-001), scalping/denial-of-inventory (OAT-005/OAT-021), fake-account creation (OAT-019), scraping. Valid, authenticated requests at machine speed; evade WAF signatures.

## Secure defaults

- **Define trust boundaries explicitly.** Draw the data-flow diagram; mark where data crosses from lower to higher trust (browser→API, API→DB, service→service). Validate, authenticate, and authorize at *every* crossing — never "once at the edge."
- **Treat all external input as hostile** until validated against an allowlist at the boundary it enters. This includes data from your own front-end, other internal services, queues, and config files.
- **Authorize on the server, per request, per object.** Derive identity from the verified session/token, never from a client-supplied id, role, or tenant field. Check that *this principal* may act on *this specific resource* (object-level authz) for *this operation* (function-level authz) and on *this field* (object-property-level authz — allowlist writable/readable fields, never blanket model binding).
- **Centralize authorization decisions.** Put policy in one place — a policy decision point (PDP)/middleware (RBAC for the baseline, ABAC per NIST SP 800-162 for context-driven rules, ReBAC/Zanzibar for sharing graphs) enforced at policy enforcement points close to data — so a check can't be forgotten on a new or non-GET endpoint. Default-secure the route table: guard applied globally, public routes opt out explicitly.
- **Scope every data-layer query by tenant, and back it with Row-Level Security.** Add `AND tenant_id = ?` (derived server-side) to every query, and enforce database RLS (PostgreSQL/SQL Server) as an independent backstop so a missed app-layer filter still can't cross tenants.
- **Make money/limit/workflow logic atomic and idempotent.** Recompute every price/total/discount server-side from authoritative data — never trust client-sent values. Do all check-and-act on shared state in a single atomic statement, row lock (`SELECT … FOR UPDATE`), or optimistic version check — never read-then-write under concurrency. Require a client-supplied `Idempotency-Key` on state-changing/payment endpoints, persisted on a UNIQUE constraint *before* side effects with a TTL; enforce uniqueness/non-negative limits in the database, not only in code.
- **Rate-limit and replay-protect sensitive flows.** Throttle per authenticated user *and* per action (not just per IP), with stricter limits on auth/OTP/reset/checkout and cost budgets on expensive AI/report calls. Model multi-step flows as an explicit server-side state machine and verify the prerequisite state on every transition. Sign webhooks (HMAC + timestamp window + replay nonce/dedup) and add anti-automation (MFA, device/risk scoring) as defense-in-depth — never CAPTCHA alone.
- **Fail closed.** On any error, timeout, or unexpected state in a security decision, deny. The default branch of an authz check is `deny`. Never `catch → allow`.
- **Least privilege everywhere.** Each service, token, DB user, IAM role, and container gets the minimum scope needed and nothing more. Prefer scoped, short-lived credentials over long-lived broad ones.
- **Secure by default.** Ship with the safe option on: deny-by-default network/CORS/firewall, no default credentials, encryption on, debug off, registration/admin features gated.
- **Defense in depth.** Assume each control can fail; layer independent controls (input validation + parameterized queries + least-priv DB user + WAF + monitoring). No single bypass should be game over.
- **Minimize attack surface.** Disable/remove unused endpoints, params, ports, HTTP methods, file types, features, and dependencies. Every added capability needs a threat-model justification.
- **Minimize blast radius.** Segment networks and tenants; isolate secrets per environment; scope tokens narrowly; use separate credentials per service so one leak ≠ total compromise. Design for compromise containment, not just prevention.
- **Make security decisions auditable.** Log who/what/when/outcome for authn, authz denials, privilege changes, and sensitive data access — to tamper-resistant storage, without logging secrets/PII in cleartext.
- **Gather security requirements alongside functional ones.** For each feature ask: what data classes touch it, who is authorized, what must never happen (security invariants), what regulations apply (PCI/HIPAA/GDPR).
- **Write abuse cases, not just use cases.** For each user story add "...and how could an attacker abuse this?" Then add a control or test for it.
- **Threat-model at the right time:** during design of any new trust-boundary-crossing feature; when changing authn/authz, crypto, or data classification; when adding a new external integration or data store; after a security incident in a similar area. Keep it lightweight and iterative — a 30-minute STRIDE pass on a whiteboard beats a 50-page document nobody reads.

## Patterns & anti-patterns

### Trust the verified identity, not client-supplied ids (BOLA / IDOR — API1:2023)

```python
# ❌ Authorizes nothing: any user reads any invoice by guessing ids (CWE-639)
@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int):
    return db.invoices.get(invoice_id)

# ✅ Scope every query to the authenticated principal; deny if not owned
@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, user: User = Depends(current_user)):
    inv = db.invoices.get_for_owner(invoice_id, owner_id=user.id)
    if inv is None:
        raise HTTPException(404)   # 404 (not 403) avoids leaking existence
    return inv
```

### Fail closed, never fail open

```python
# ❌ Exception in the authz path falls through to allow (CWE-636)
def can_edit(user, doc):
    try:
        return policy.check(user, doc)
    except Exception:
        return True   # "be lenient" — catastrophic default

# ✅ Any failure denies; the error is logged for investigation
def can_edit(user, doc):
    try:
        return policy.check(user, doc)
    except Exception:
        log.exception("authz check failed for %s/%s", user.id, doc.id)
        return False
```

### Never trust client-side values for server-side decisions (tampering)

```js
// ❌ Price and role come from the request body — attacker sets their own
app.post("/checkout", (req, res) => {
  const total = req.body.cartTotal;      // client-controlled
  charge(req.body.userId, total);        // and so is the user id
});

// ✅ Recompute trusted values server-side from authoritative data
app.post("/checkout", requireAuth, async (req, res) => {
  const userId = req.user.id;                         // from verified session
  const cart   = await getServerCart(userId);         // server is source of truth
  const total  = cart.items.reduce((s, i) => s + i.priceCents * i.qty, 0);
  await charge(userId, total);
});
```

### Default-deny authorization (function-level — API5:2023)

```java
// ❌ Allow-by-default; forget one matcher and an admin route is public
http.authorizeHttpRequests(a -> a
    .requestMatchers("/admin/**").hasRole("ADMIN")
    .anyRequest().permitAll());            // dangerous fallthrough

// ✅ Deny-by-default; new endpoints are locked until explicitly opened
http.authorizeHttpRequests(a -> a
    .requestMatchers("/public/**").permitAll()
    .requestMatchers("/admin/**").hasRole("ADMIN")
    .anyRequest().authenticated());        // anything unmatched is denied
```

### Least privilege for service credentials / IAM (minimize blast radius)

```hcl
# ❌ Wildcard policy: a leaked key owns the whole account
resource "aws_iam_role_policy" "app" {
  policy = jsonencode({ Statement = [{
    Effect = "Allow", Action = "*", Resource = "*" }] })
}

# ✅ Scope to the exact actions and resource the service needs
resource "aws_iam_role_policy" "app" {
  policy = jsonencode({ Statement = [{
    Effect   = "Allow",
    Action   = ["s3:GetObject", "s3:PutObject"],
    Resource = "arn:aws:s3:::app-uploads/${data.aws_caller_identity.current.account_id}/*" }] })
}
```

### Bound resource usage (DoS — CWE-770)

```python
# ❌ Unbounded: one request can OOM the box or hang on a huge page
items = db.query(filter=req.args)            # no limit
body  = request.body.read()                  # no size cap

# ✅ Enforce caps and pagination by default
limit = min(int(req.args.get("limit", 50)), 100)
items = db.query(filter=req.args, limit=limit, offset=offset)
body  = request.body.read(MAX_BODY_BYTES + 1)
if len(body) > MAX_BODY_BYTES:
    raise HTTPException(413)
```

### Allowlist writable fields (mass assignment — API3:2023, CWE-915)

```js
// ❌ Whole body bound to the model — client sets role/isAdmin/balance
await User.update(req.body, { where: { id: req.user.id } });

// ✅ Pick only fields the user may set; never bind role/tenant/balance
const allowed = (({ name, email }) => ({ name, email }))(req.body);
await User.update(allowed, { where: { id: req.user.id } });
```

### Make check-and-act atomic (race / TOCTOU — CWE-362/367)

```sql
-- ❌ Read-then-write: two concurrent requests both pass the check
SELECT uses_left FROM coupons WHERE id = :id;   -- both read 1
UPDATE coupons SET uses_left = uses_left - 1 WHERE id = :id;  -- both redeem

-- ✅ Single conditional statement; 0 rows affected = limit already reached
UPDATE coupons SET uses_left = uses_left - 1 WHERE id = :id AND uses_left > 0;
-- stock: UPDATE products SET stock = stock - :q WHERE id = :id AND stock >= :q;
-- or take a row lock: SELECT ... FOR UPDATE inside a transaction.
```

### Idempotent state changes (replay — CWE-837/294)

```sql
-- ✅ Insert the key on a UNIQUE constraint BEFORE side effects.
-- Duplicate key → return the stored response; differing params → reject.
INSERT INTO idempotency (key, req_hash, response) VALUES (:key, :hash, NULL);
-- then charge; on conflict, replay the persisted response (TTL ~24h).
```

### Backstop tenant isolation at the data layer (Row-Level Security)

```sql
-- ✅ App scopes by tenant AND the DB enforces it independently
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_iso ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::uuid);
-- tenant_id is set from the verified session, never from req.body.tenant_id
```

### Don't leak internals in errors (information disclosure — CWE-209)

```js
// ❌ Stack trace and SQL to the client; great recon for an attacker
catch (e) { res.status(500).send(e.stack); }

// ✅ Opaque message to client, full detail to internal logs with a trace id
catch (e) {
  const ref = randomUUID();
  logger.error({ ref, err: e });
  res.status(500).json({ error: "internal_error", ref });
}
```

## Checklist

- [ ] Data-flow diagram drawn; **trust boundaries** marked; every crossing has validation + authn + authz.
- [ ] Ran a **STRIDE** pass per element (Spoofing, Tampering, Repudiation, Info disclosure, DoS, Elevation) and recorded mitigations or accepted risks.
- [ ] **Abuse cases** written for each major user story; each has a control and/or test.
- [ ] **Security requirements** captured: data classification, who's authorized, security invariants ("X must never happen"), applicable regs (PCI/HIPAA/GDPR/SOC2).
- [ ] **Authorization** is server-side, per-request, object-level, function-level *and* property-level (writable/readable fields allowlisted — no mass assignment); identity derived only from verified session/token; decisions centralized in a PDP/middleware, not copy-pasted per handler.
- [ ] **Multi-tenant** queries scoped by tenant *and* backed by database Row-Level Security; tenant derived server-side.
- [ ] **Concurrency-safe**: every check-and-act on money/limits/stock is atomic (conditional UPDATE, `FOR UPDATE`, or version check); uniqueness/non-negative limits enforced by DB constraints; parallel-request abuse tested.
- [ ] **Idempotency**: state-changing/payment endpoints require an `Idempotency-Key` persisted before side effects with a TTL; webhooks verified (HMAC + timestamp + replay nonce).
- [ ] **Abuse controls**: per-user-and-action rate limits on auth/OTP/checkout; server-side state machine validates step prerequisites; anti-automation beyond CAPTCHA on sensitive flows.
- [ ] All security decisions **fail closed**; default branch is deny; no `catch → allow`.
- [ ] **Secure defaults** verified: deny-by-default CORS/network, no default creds, TLS on, debug/verbose errors off in prod, admin/registration gated.
- [ ] **Least privilege** applied to DB users, service accounts, IAM roles, tokens, and container capabilities; credentials short-lived and scoped.
- [ ] **Attack surface** reviewed: unused endpoints/params/ports/methods/features/deps removed or disabled.
- [ ] **Blast radius** considered: network/tenant segmentation, per-service & per-env secrets, scoped tokens — single compromise is contained.
- [ ] **Defense in depth**: at least two independent controls protect each high-value asset.
- [ ] **Resource limits**: body size, pagination caps, rate limits, timeouts, and quotas on every external entry point.
- [ ] **Auditability**: authn/authz/privilege/sensitive-data events logged to tamper-resistant store without secrets/PII in cleartext.
- [ ] Threat model is **revisited** when authz/crypto/data-classification/integrations change.

## Red flags to grep for

Presence of these warrants a second look during design/review:

- **Trusting client input for decisions:** `req.body.role`, `req.body.userId`, `req.body.isAdmin`, `params[:price]`, `request.form["amount"]`, `hidden` fields used for authz/pricing, `X-Forwarded-For` used for authz, `Origin` / `Referer` trusted for access control.
- **Direct object access without scoping:** `findById(`, `.get(id)`, `Model.objects.get(pk=`, `WHERE id = ` with no owner/tenant predicate.
- **Fail-open patterns:** `except: pass`, `catch (e) {}`, `return true` / `allow` inside a `catch`, `rescue => nil`, `|| true`, `default: allow`, `permitAll()`, `.anyRequest().permitAll()`.
- **Insecure defaults / disabled controls:** `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `Access-Control-Allow-Origin: *`, `cors({ origin: "*" })`, `DEBUG = True`, `csrf_exempt`, `@csrf.exempt`, `AllowAnyOrigin`, default/empty passwords, `0.0.0.0` binds on internal services.
- **Over-privilege:** `Action: "*"`, `Resource: "*"`, `GRANT ALL`, `--privileged`, `runAsRoot`, `securityContext` absent, `sudo`, wildcard scopes in OAuth.
- **Unbounded resources (DoS):** queries without `limit`/`LIMIT`, `read()` with no size cap, missing rate limiter, no request timeout, user-supplied regex, `while True` over external input.
- **Info disclosure:** `e.stack`, `printStackTrace`, `traceback.format_exc()` sent in responses, returning full ORM objects (`return user` / `to_json()` with no field allowlist), `console.log`/`print` of tokens/secrets.
- **SSRF / confused deputy:** `requests.get(url)` / `fetch(userUrl)` / `urllib.urlopen(` where the URL is user-controlled and not allowlisted.
- **Missing authz layer entirely:** routes/handlers with no `@requires_auth` / `requireAuth` / `[Authorize]` / middleware guard; "internal" services with no authentication.
- **Mass assignment:** `Object.assign(model, req.body)`, `...req.body`, `.update(req.body)` / `.save(req.body)`, Rails `.update(params)` / `permit!`, Spring `@ModelAttribute` / `BeanUtils.copyProperties` with no field allowlist.
- **Missing tenant scope:** `SELECT … WHERE id = ?` with no `AND tenant_id`; tables with no `ENABLE ROW LEVEL SECURITY`; `req.body.tenant_id` / `req.body.orgId` used as the authz fact.
- **Race / TOCTOU smells:** `find`/`findOne`/`find_by` immediately followed by `.save`/`.update`/`.decrement` with no surrounding `transaction` / `FOR UPDATE` / `with_for_update` / `@Transactional` / `@Version` / `@Lock`; `if balance >= …`/`if usesLeft > 0` then write.
- **Idempotency / replay gaps:** payment/charge/transfer/webhook handlers with no `Idempotency-Key` / `idempotency_key` / `dedupe` / unique index; webhook handlers with no `verify` / `hmac` / `signature` / `timestamp`; single-use `token.used = true` without an atomic `WHERE used = false`.
- **Client-trusted money/quantity:** `price`/`amount`/`total`/`discount`/`currency`/`qty` read from `req.body`/`req.query`/`params`; hidden form fields `name="price"`; negative/huge numeric inputs used in money math without `>= 0` / `MAX` / integer checks.
- **Weak anti-automation:** auth/OTP/signup/checkout routes with no `rateLimit` / `limiter` / `throttle`; rate limits keyed by IP only (not user+action); CAPTCHA/`robots.txt` as the sole bot defense.

## Tooling & CI checks

Authorization and business-logic flaws are logic bugs with no payload — they evade WAFs and signature scanners. Combine static rules, multi-user dynamic tests, and design review.

- **SAST (PR gate):** Semgrep (incl. Pro/AI rules for IDOR, missing-authz, mass assignment, `Object.assign(…req.body)`, DB writes inside read-then-write) and CodeQL (taint from request id → data access). Fail the build on CWE-862/863/639/915 findings.
- **Multi-user / authz DAST (against staging):** Burp Suite + **Autorize**/AuthMatrix or OWASP ZAP replays each request as a low-/no-privilege user to assert User A can't reach User B's or another tenant's objects (BOLA/BFLA gate).
- **Race / concurrency testing:** Burp Repeater "send group in parallel" / single-packet attack and **Turbo Intruder** for high-concurrency; in CI, fire N parallel requests at limit/redeem/checkout/withdraw endpoints and assert the limit holds and an idempotency key yields exactly one side effect.
- **Policy-as-code & IAM:** Open Policy Agent/conftest, AWS Cedar, OpenFGA/SpiceDB assertions checked into version control with tests; Checkov / tfsec / Prowler / IAM Access Analyzer to block wildcard or public-resource IAM policies.
- **Contract/abuse tests:** tamper price/quantity/discount in the request and expect a 4xx or a server-corrected total; assert money columns have non-negative DB constraints and idempotency keys have UNIQUE constraints (migration check).
- **CI gates & ownership:** require negative-authz tests (403/404 for cross-user/cross-tenant) with a coverage gate; load-test rate limits (k6/JMeter) asserting 429 after thresholds; require security review (CODEOWNERS) on changes to auth middleware, policies, or new endpoints. No scanner reliably catches logic intent — **threat modeling and abuse-case review remain the primary control.**
