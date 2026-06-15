# Business Logic & Abuse Security

**When this matters** — Any flow where money, inventory, quotas, credits, entitlements, or multi-step state change hands: checkout, payments, refunds, transfers, coupons/loyalty, signup bonuses, booking/reservations, voting/limits, and any "submit" that can be retried. These flaws pass every injection and authz check because the request is well-formed and the caller is authorized — the *logic* is what's exploitable. Reference OWASP WSTG "Business Logic Testing" (WSTG-BUSL-01..09), OWASP ASVS V11 (Business Logic), and OWASP API Security Top 10 2023 **API6: Unrestricted Access to Sensitive Business Flows**.

## Threats

- **Business logic errors (CWE-840)** — the app does exactly what the code says, but the rules let an attacker reach an unintended/profitable state (free goods, negative charges, infinite bonuses). No payload is "malicious"; the sequence/values are.
- **Workflow / state-machine bypass (CWE-841 Improper Enforcement of Behavioral Workflow)** — skipping or reordering steps: pay → ship without the pay step, "verify email" skipped, KYC bypassed, reaching `POST /checkout/confirm` without a valid cart, jumping to step 4 by forging a `step` field or hidden state.
- **TOCTOU / check-then-act races (CWE-367, CWE-362)** — gap between *checking* balance/inventory/quota and *acting* on it. Concurrent requests both pass the check, then both decrement → oversell, overdraft, double-spend, coupon reused N times.
- **Double-submit / double-charge / double-fulfilment** — client retries (impatient user, network retry, mobile reconnect, webhook redelivery) cause the same intent to execute twice. Distinct from a race: same caller, repeated request.
- **Replay (CWE-294, CWE-345)** — a captured valid request or signed message (payment callback, webhook, signed URL, API call) is re-sent to repeat its effect.
- **Parameter/price/quantity tampering (CWE-20, CWE-1284, CWE-602)** — client sends `price`, `total`, `discount`, `currency`, `shipping=0`, `qty=-1`, or `qty=99999999`; server trusts it. Negative quantity → negative total → refund/credit. Client-side enforcement only (CWE-602).
- **Authorization-key abuse via business identifiers (CWE-639)** — swapping `accountId`/`couponId`/`giftCardId` you don't own inside an otherwise-valid flow.
- **Mass assignment / object-state manipulation (CWE-915, CWE-472)** — binding the raw request body onto a domain/ORM object (`Object.assign(order, req.body)`, Rails `update(params)`, Spring data-binding) lets the client overwrite fields it should never control: `status`, `isPaid`, `balance`, `price`, `role`, `ownerId`. The flow is valid; the *fields written* are the attack.
- **Single-use artifact / lifetime abuse (CWE-837)** — reusing a single-use token, OTP, magic link, coupon, or signed URL more than once, or honoring it past its TTL, because it is not invalidated atomically on first use.
- **Unrestricted resource consumption (CWE-770, API4:2023)** — flooding an expensive operation (report generation, search, file/image processing, LLM/AI token spend, fan-out queries) with no per-caller quota or cost budget → cloud-bill blow-up and DoS. Distinct from API6 frequency abuse: one request can be expensive.
- **GraphQL/batch action multiplication** — using query aliasing or batched mutations to invoke the same rate-limited or single-use action many times in one HTTP request, sidestepping per-request throttles.
- **Data-oracle / observable discrepancy (CWE-203)** — timing or response differences (error text, status code, latency) leak whether a coupon, username, account, or gift-card number is valid, enabling enumeration/carding without ever "breaking in".
- **Coupon/discount/loyalty stacking & abuse** — combining non-combinable promos, applying one coupon many times across split orders, self-referral loops, gift-card balance race, point/cashback farming.
- **Refund / chargeback / return abuse** — refunding more than captured, refunding twice, refund to a different instrument, returning store credit while also keeping goods, currency mismatch on refund.
- **Interaction-frequency abuse (CWE-799, CWE-770, API6:2023)** — automating a *legitimate* flow at scale: bulk signups for bonuses, inventory hoarding/scalping, mass coupon redemption, comment/review spam, vote stuffing.

## Real-world incidents

- **alf.io promo-code overrun (CVE-2024-45300, 2024)** — a TOCTOU gap between checking a discount code's usage count and enforcing the limit let concurrent ("last-byte synchronized") reservation requests redeem a single-use coupon many times (CWE-362); fixed in 2.0-M5. Exactly the atomic-cap / unique-constraint pattern this file teaches. https://github.com/alfio-event/alf.io/security/advisories/GHSA-67jg-m6f3-473g
- **23andMe credential stuffing (Oct 2023)** — attackers reused passwords leaked from unrelated breaches to log into ~14,000 accounts, then scraped DNA-Relatives data of ~6.9M users; led to a $30M (revised to $50M) settlement. Automation abuse of a legitimate auth flow (API6 / OWASP OAT credential stuffing) defended by per-account throttling, breached-password checks, and MFA. https://www.bankinfosecurity.com/23andme-to-pay-30m-for-credential-stuffing-hack-settlement-a-26357

## Secure defaults

- **Make money/inventory mutations idempotent.** Require a client-supplied `Idempotency-Key` (UUID) on every non-GET that creates a charge, order, transfer, or fulfilment. Persist key → response; on replay return the *stored* result, never re-execute. Scope keys per principal; bind to a request fingerprint so the same key + different body is rejected. (Stripe/PayPal model.)
- **Recompute every economically significant value server-side.** Price, tax, shipping, discount, total, points, and currency come from your catalog/pricing engine keyed by product ID + quantity — **never** from the request body. The client may send *what* (SKU, qty, chosen coupon code) but never *how much*.
- **Validate quantities as bounded positive integers.** Reject `<= 0`, non-integers, and absurd upper bounds; cap per-line and per-order. Treat money as integer minor units (cents) or `Decimal` — never floats. Pin/allowlist currency; never let the client pick the settlement currency for an existing order.
- **Enforce state transitions server-side from persisted state.** Model an explicit state machine; the next legal step is derived from the stored record, not from a client-sent `step`/`status`/`stage`/hidden field. Reject any transition not allowed from the current persisted state. Re-validate prerequisites (paid? in stock? verified?) at the point of action.
- **Do check-and-act atomically — never check then act.** Prefer a single conditional write over read-modify-write:
  - **Atomic conditional decrement**: `UPDATE ... SET qty = qty - :n WHERE id=:id AND qty >= :n`; treat `rowcount == 0` as "insufficient".
  - **Optimistic locking**: a `version` column, `UPDATE ... WHERE id=:id AND version=:v`; `rowcount==0` → reload & retry (bounded) or 409.
  - **Pessimistic locking**: `SELECT ... FOR UPDATE` inside a transaction when you must read-decide-write multiple rows.
  - **Unique constraints**: a DB unique index is the ultimate guard against duplicates (one redemption per (user,coupon), one order per idempotency key, one signup per email).
- **Add replay protection to signed/state-changing requests.** Require a nonce + timestamp inside the signed payload; reject timestamps outside a small window (e.g. ±5 min) and reject already-seen nonces (store with TTL ≥ window). Verify webhook signatures over the *raw* body with constant-time compare and a freshness check.
- **Enforce promo rules server-side and atomically.** One coupon per order unless explicitly combinable; check eligibility, expiry, min-spend, per-user and global redemption caps; increment redemption count via atomic/conditional update guarded by a unique `(user_id, coupon_id)` row.
- **Bound refunds to reality.** `refundable = captured - already_refunded`; reject refunds exceeding it; make refunds idempotent and track refunded total atomically; refund only to the original instrument; match original currency.
- **Allow-list writable fields; never bind the raw body.** Map an explicit DTO or use strong-params/`permit(:shipping_address)` so the client can only set fields it owns. `status`, `isPaid`, `balance`, `price`, `role`, and `ownerId` are server-set, never client-bound (CWE-915).
- **Invalidate single-use artifacts atomically on use.** `UPDATE tokens SET used=true WHERE id=:id AND used=false` and require exactly 1 row affected; enforce TTL/expiry at the DB and reject expired artifacts; never trust a client claim that a token is fresh (CWE-837).
- **Quota and budget expensive operations, not just frequency.** Put per-caller concurrency caps, request/response size limits, and cost budgets (token/compute) on report, search, export, and LLM/AI endpoints; reject or queue past the budget (CWE-770, API4:2023). Count GraphQL aliases/batched mutations toward the limit so one request can't multiply a throttled action.
- **Avoid data oracles.** Return generic, identical responses (and constant-time comparisons) for "valid vs. invalid" coupon/account/username/gift-card checks; rate-limit and alert on sequential enumeration so timing/error differences don't leak validity (CWE-203).
- **Throttle sensitive business flows, not just endpoints (API6).** Rate/velocity limits per principal *and* per device/IP/payment-instrument; add bot defense, step-up, and anomaly detection on signup-bonus, checkout, redemption, and transfer flows.
- **Defend auth flows against automation.** Throttle login/OTP/reset per account+action (not only per IP); check new/changed passwords against a breached-password corpus (e.g. an HIBP k-anonymity range lookup); require MFA/step-up and device/risk scoring on high-value flows. CAPTCHA/proof-of-work is defense-in-depth, never the only layer (OWASP OAT credential stuffing/cracking).
- **Prefer DB atomicity to distributed locks.** If you must lock across processes, use a lock with a TTL **and a fencing token** (monotonic), and have the protected resource reject stale tokens — a lock alone does not survive GC pauses/clock skew (Redlock caveat).
- **Fail closed and reconcile.** On ambiguity (timeout mid-charge, lost response) never silently re-run; resolve via the idempotency key. Run a reconciliation/audit job comparing ledger vs. fulfilment to catch logic drift.

## Patterns & anti-patterns

**Idempotency-key handler — claim atomically, replay the stored response (Node/Express + Postgres)**
```js
// ❌ retry (network blip, double-click, webhook redelivery) charges twice
app.post('/charge', auth, async (req, res) => {
  const charge = await psp.charge(req.user.id, req.body.amountCents); // re-runs on every retry
  res.json(charge);
});

// ✅ unique key claims the operation; concurrent/repeat calls converge on one result
// table: idempotency(key TEXT, principal TEXT, req_hash TEXT, status TEXT,
//                    response JSONB, created_at TIMESTAMPTZ, PRIMARY KEY(principal,key))
app.post('/charge', auth, async (req, res) => {
  const key = req.get('Idempotency-Key');
  if (!key) return res.status(400).json({ error: 'Idempotency-Key required' });
  const reqHash = sha256(canonicalJson(req.body)); // bind key to payload
  // atomic claim: insert succeeds only for the first caller
  const claim = await db.query(
    `INSERT INTO idempotency(principal,key,req_hash,status) VALUES($1,$2,$3,'in_progress')
     ON CONFLICT (principal,key) DO NOTHING RETURNING id`,
    [req.user.id, key, reqHash]);
  if (claim.rowCount === 0) {
    const prior = await db.query(
      `SELECT req_hash,status,response FROM idempotency WHERE principal=$1 AND key=$2`,
      [req.user.id, key]);
    if (prior.rows[0].req_hash !== reqHash) return res.sendStatus(422); // key reused w/ new body
    if (prior.rows[0].status !== 'completed') return res.sendStatus(409); // still running
    return res.json(prior.rows[0].response);                              // replay result
  }
  const charge = await psp.charge(req.user.id, req.body.amountCents);
  await db.query(`UPDATE idempotency SET status='completed', response=$3
                  WHERE principal=$1 AND key=$2`, [req.user.id, key, charge]);
  res.json(charge);
});
```

**Price/quantity — recompute, don't trust the client (TypeScript)**
```ts
// ❌ client controls money; qty=-2 yields a credit, price=1 buys a laptop for a cent
const total = body.items.reduce((s, i) => s + i.price * i.qty, 0) - body.discount;

// ✅ qty is a bounded positive int; price/discount come from the server, money is integer cents
function lineTotal(item: { sku: string; qty: number }): number {
  if (!Number.isInteger(item.qty) || item.qty < 1 || item.qty > 100)
    throw new BadRequest('qty');
  const product = catalog.mustGet(item.sku);          // server-side price source of truth
  return product.priceCents * item.qty;               // ignore any client-sent price
}
const subtotal = body.items.reduce((s, i) => s + lineTotal(i), 0);
const discount = coupon ? applyCoupon(coupon, subtotal, user) : 0; // validated server-side
const total = subtotal - discount + taxFor(subtotal) + shippingFor(body.address);
```

**Mass assignment — allow-list writable fields, never bind the raw body (TypeScript)**
```ts
// ❌ client can set anything on the order: status, isPaid, price, ownerId, role
Object.assign(order, req.body); await order.save();        // CWE-915

// ✅ only the fields the caller owns are copied; everything economic stays server-set
const { shippingAddress, giftMessage } = req.body;          // explicit allow-list
order.shippingAddress = validateAddress(shippingAddress);
order.giftMessage = sanitize(giftMessage);
// status / isPaid / price / ownerId are NEVER taken from the body
await order.save();
```

**Single-use token — invalidate atomically on first use (SQL)**
```sql
-- ❌ read 'used' then update: two parallel requests both see used=false, both proceed
SELECT used FROM tokens WHERE id = :id;                     -- app checks !used ...
UPDATE tokens SET used = true WHERE id = :id;               -- ... race window (CWE-837)

-- ✅ consume conditionally; require exactly 1 row affected, else reject as spent/expired
UPDATE tokens SET used = true
WHERE id = :id AND used = false AND expires_at > now();     -- rowcount 0 -> spent or expired
```

**State machine — derive the next step from persisted state (Python)**
```python
# ❌ trusts a client-sent step/status; attacker POSTs status="shipped" without paying
order.status = request.json["status"]; db.save(order)

# ✅ only allow transitions legal from the *stored* state, with prerequisites re-checked
ALLOWED = {"cart": {"pending_payment"}, "pending_payment": {"paid"},
           "paid": {"shipped"}, "shipped": {"delivered"}}
def transition(order, target):
    if target not in ALLOWED.get(order.status, set()):
        raise Conflict(f"illegal {order.status} -> {target}")
    if target == "shipped" and not order.is_fully_paid():   # re-validate precondition
        raise Conflict("not paid")
    order.status = target                                    # server owns the state
```

**Atomic inventory decrement — no TOCTOU oversell (SQL)**
```sql
-- ❌ check-then-act: two concurrent buyers both pass the SELECT, both decrement -> oversold
SELECT qty FROM inventory WHERE sku = :sku;          -- app checks qty >= n ...
UPDATE inventory SET qty = qty - :n WHERE sku = :sku; -- ... then writes (race window)

-- ✅ single conditional write; rowcount == 0 means insufficient stock
UPDATE inventory SET qty = qty - :n
WHERE sku = :sku AND qty >= :n;                       -- guard in the WHERE
-- if @@ROWCOUNT / cursor.rowcount == 0 -> reject as out of stock
```

**Optimistic lock — version column prevents lost updates / double-spend (Java/JPA-style)**
```java
// ❌ read-modify-write: concurrent transfers both read balance=100, both withdraw 100
Account a = repo.findById(id);
a.setBalance(a.getBalance() - amount);   // last write wins; balance can go negative
repo.save(a);

// ✅ conditional update on version; 0 rows updated -> someone else won, retry or 409
int updated = jdbc.update(
  "UPDATE account SET balance = balance - ?, version = version + 1 " +
  "WHERE id = ? AND version = ? AND balance >= ?",
  amount, id, expectedVersion, amount);
if (updated == 0) throw new OptimisticLockOrInsufficientFunds(); // reload & bounded retry
```

**Coupon redemption — unique constraint + atomic cap (SQL)**
```sql
-- ❌ SELECT count(...) then INSERT; concurrent redeems blow past per-user / global limits
-- ✅ uniqueness makes a second redemption by the same user impossible (race-proof)
CREATE UNIQUE INDEX uq_redeem ON coupon_redemption (user_id, coupon_id);
INSERT INTO coupon_redemption (user_id, coupon_id) VALUES (:u, :c); -- dup -> constraint error
-- and cap global uses atomically:
UPDATE coupon SET uses = uses + 1
WHERE id = :c AND uses < max_uses AND now() < expires_at; -- rowcount 0 -> exhausted/expired
```

**Webhook/signed request — verify signature + reject replays (Node)**
```js
// ❌ accepts the event; an attacker replays a captured "payment.succeeded" to re-credit
handle(req.body);

// ✅ raw-body HMAC, freshness window, single-use nonce/event id
const ts = Number(req.get('X-Timestamp'));
if (Math.abs(Date.now()/1000 - ts) > 300) return res.sendStatus(400);     // stale -> replay
const expected = hmacSha256(SECRET, `${ts}.${req.rawBody}`);
if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(req.get('X-Sig'))))
  return res.sendStatus(400);
if (!(await nonces.add(req.get('X-Event-Id'), { ttl: 600 }))) return res.sendStatus(200); // seen
handle(JSON.parse(req.rawBody));
```

## Checklist

- [ ] Every charge/order/transfer/fulfilment endpoint requires an `Idempotency-Key`; retries return the stored response and never re-execute (CWE-840).
- [ ] Idempotency keys are scoped per principal, bound to a request fingerprint (same key + different body → 422), and claimed via an atomic insert / unique constraint.
- [ ] Prices, taxes, shipping, discounts, totals, and points are recomputed server-side from the catalog; no money value is read from the request body.
- [ ] Quantities validated as bounded positive integers; negatives/zero/absurd values rejected; money is integer minor units or `Decimal`, never float; currency is server-pinned/allowlisted.
- [ ] Multi-step flows enforce a server-side state machine from persisted state; client-sent `step`/`status`/`stage`/hidden fields are ignored; preconditions re-checked at the action (CWE-841).
- [ ] No check-then-act on balance/inventory/quota: atomic conditional `UPDATE ... WHERE`, optimistic `version`, `SELECT ... FOR UPDATE`, or unique constraints (CWE-367/CWE-362).
- [ ] Inventory/credit decrements use a guarded conditional write; `rowcount == 0` is handled as insufficient, not ignored.
- [ ] Unique indexes back all "once only" rules (one redemption per user/coupon, one order per key, one signup per email).
- [ ] Coupon/loyalty rules (combinability, expiry, min-spend, per-user & global caps) enforced server-side and incremented atomically.
- [ ] Request bodies are mapped through an allow-list/DTO; `status`/`isPaid`/`balance`/`price`/`role`/`ownerId` are never client-bound (CWE-915).
- [ ] Single-use tokens/OTPs/links/coupons are consumed via a conditional `WHERE used=false AND expires_at>now()` requiring 1 row affected; expired artifacts rejected (CWE-837).
- [ ] Expensive operations (report/export/search/AI) have per-caller quotas, size limits, and cost budgets; GraphQL aliases/batched mutations count toward limits (CWE-770, API4:2023).
- [ ] Validity checks (coupon/account/username/gift-card) return generic, constant-time responses; sequential enumeration is rate-limited and alerted (CWE-203).
- [ ] Auth/OTP/reset throttled per account+action; new passwords checked against a breached-password corpus; MFA/step-up on high-value flows (OWASP OAT).
- [ ] Refunds bounded to `captured - already_refunded`, idempotent, original-instrument and same-currency; refunded total tracked atomically.
- [ ] Signed/state-changing requests and webhooks carry a timestamp + single-use nonce/event-id; stale or replayed requests rejected; signatures verified over raw body with constant-time compare (CWE-294/CWE-345).
- [ ] Distributed locks (if used) have TTL + fencing tokens; the resource rejects stale tokens; DB atomicity preferred over locks.
- [ ] Sensitive business flows (signup bonus, checkout, redemption, transfer) are velocity-limited per principal *and* device/IP/instrument with bot defense (API6:2023, CWE-799).
- [ ] A reconciliation/audit job compares ledger vs. fulfilment to detect logic drift; anomalous flow rates are logged and alerted.

## Red flags to grep for

- Trusting client money/qty: request fields named `price`, `amount`, `total`, `discount`, `cost`, `currency`, `points`, `shipping` read on writes; `i.price * i.qty` from body; `parseFloat`/`Number(req.body.price)`; money in `float`/`double`.
- Missing quantity bounds: `qty`/`quantity`/`count` used without `Number.isInteger`/`> 0`/upper cap; `* -1`, no `min`/`max` validation.
- Check-then-act races: a `SELECT ... balance`/`qty`/`count(*)` followed by a separate `UPDATE`/`INSERT`; `if (stock >= n) { ... decrement }`; `findById(...); save(...)` without a version/conditional `WHERE`.
- Missing atomic guards: `UPDATE` decrements lacking `AND qty >= :n` / `AND version = :v`; ORM `save()` with no `@Version`/`optimisticLock`; no `SELECT ... FOR UPDATE` around multi-row money moves.
- No idempotency: charge/order/payment handlers with no `Idempotency-Key`/`idempotencyKey`/`X-Idempotency`/`requestId`; PSP calls (`stripe.charges`, `psp.charge`, `transfer(`) directly in a retriable handler.
- Client-driven workflow: assignments like `order.status = req.body.status`, `state = request.params['step']`, hidden form fields `step`/`stage`/`nextStep`/`completed`, trusting `referer`/`returnUrl` for step order.
- Replay gaps: webhook/callback handlers with no `hmac`/`constructEvent`/`timingSafeEqual`, no timestamp/nonce check, `==` on signatures, missing `X-Timestamp`/`tolerance`/`nonce`/`jti` handling.
- Coupon/refund abuse: `count` then `insert` for redemptions; refund paths without `captured - refunded` clamp; no unique index on `(user_id, coupon_id)`; `applyCoupon` looping over a `coupons[]` array (stacking).
- Distributed-lock smells: `redis.set(..., 'NX')` / `SETNX` / Redlock without a fencing token; `lock()` with no TTL; in-process `Lock`/`synchronized` guarding multi-instance state.
- Frequency abuse: signup-bonus / referral / checkout routes with no `rateLimit`/`throttle`/velocity check per user+device+instrument.
- Mass assignment: `Object.assign(\w+, req.body)`, `...req.body`, `update_attributes`, `.update(params)`, `permit!`, `BeanUtils.copyProperties`, `@ModelAttribute` writing a domain object; any bind that could set `status`/`isPaid`/`balance`/`price`/`role`/`ownerId`.
- Single-use artifact gaps: `token.used = true`/`token.save()` with no atomic `WHERE used=false`; OTP/magic-link/coupon checks with no `expires_at`/TTL; reusing a `jti`/link without invalidation.
- Resource-consumption gaps: report/export/search/AI endpoints with no per-user quota, `maxCost`/`budget`, `concurrency`/size cap; GraphQL servers with no alias/batch/depth/complexity limit (`aliases`, `batch`, `depthLimit`, `costAnalysis`).
- Data oracles: branchy validity checks returning different messages/status (`"no such user"` vs `"wrong password"`, `"invalid coupon"` vs `"expired"`); `==` on secret/coupon/card lookups; no throttle on enumeration loops.
- Weak bot/auth defense: login/OTP/reset without `mfa`/`captcha`/`turnstile`/device check; password set/change paths with no breached-password (`pwned`/`hibp`) check; throttles keyed only by IP.

## Tooling & CI checks

No scanner reliably finds business-logic flaws — they use the app exactly as built, so they evade SAST/DAST/WAF. Threat modeling and abuse-case review are the primary "tool"; tooling below catches *enabling* patterns and regressions.

- **Race/abuse testing (dynamic):** Burp Repeater "send group in parallel" / single-packet attack and Turbo Intruder for high-concurrency limit-overrun; OWASP ZAP; `race-the-web` / `requests-racer` for parallel-request races. Fire N parallel requests at redeem/checkout/withdraw/limit endpoints and assert the cap holds.
- **API / stateful fuzzing:** Schemathesis or RESTler (stateful sequences surface workflow/step-skip bugs); Akto / StackHawk for API tests (BOLA, rate-limit); Postman/k6/JMeter for concurrency and load.
- **SAST/linters (enabling patterns, not intent):** Semgrep custom rules for `Object.assign(...req.body)` mass assignment, client-trusted price/amount, and DB writes inside read-then-write without a transaction/lock; CodeQL; Snyk Code. Run in PR gates and fail on high severity.
- **Rate-limit / quota infra:** nginx `limit_req`, Envoy/Istio rate limiting, Kong/Apigee/AWS API Gateway throttles, Redis `redis-cell`, `bucket4j`, `express-rate-limit`.
- **Bot / anti-fraud (runtime, maps to OWASP OAT):** Cloudflare Bot Management/Turnstile, DataDome, HUMAN, Akamai Bot Manager, AWS WAF Bot Control, Arkose, reCAPTCHA Enterprise/hCaptcha; HIBP Pwned Passwords (k-anonymity) for credential-stuffing defense; Sift / Signifyd / Stripe Radar for fraud scoring.

**CI gates**

- [ ] Concurrency regression tests: fire N parallel requests at limit/redeem/checkout/withdraw and assert no overrun; assert one idempotency key yields exactly one side effect.
- [ ] Tamper contract tests: send manipulated `price`/`qty`/`discount`/`status` and expect a 4xx or server-corrected total (proves server-side recomputation + allow-listing).
- [ ] Lint/schema gate: every payment/state-changing endpoint requires and enforces an `Idempotency-Key`; money columns carry non-negative `CHECK`; UNIQUE constraints exist for idempotency keys and `(user, coupon)` limits.
- [ ] Webhook tests gate on signature + timestamp window + replay/nonce rejection.
- [ ] Staging load test (k6/JMeter) asserts `429` past thresholds on auth/OTP/checkout.
