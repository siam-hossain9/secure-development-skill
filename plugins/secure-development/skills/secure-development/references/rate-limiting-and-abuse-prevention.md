# Rate Limiting & Abuse Prevention

**When this matters** — Any internet-reachable endpoint that costs money, sends messages, mutates state, authenticates, or returns enumerable data: login/OTP/reset, signup/trial creation, search/list APIs, checkout/inventory, email/SMS senders, password-reset, webhooks, and expensive compute (LLM calls, image/PDF rendering, GraphQL). Maps to OWASP API4:2023 (Unrestricted Resource Consumption), API6:2023 (Unrestricted Access to Sensitive Business Flows), and OWASP Top 10 A04:2021 (Insecure Design).

## Threats
- **Credential stuffing / password spraying (CWE-307, OWASP API2:2023, OAT-008 / OAT-007 Credential Cracking)** — replaying breached creds or one common password across many accounts; defeated by per-account *and* per-IP limits + anti-automation + a breached-password block, not just one global limit.
- **Brute force on OTP/reset/2FA (CWE-307, CWE-799)** — a 6-digit OTP is guessable in ~1M tries; without a tight per-target attempt cap it falls fast.
- **Resource exhaustion / DoS (CWE-770 unrestricted allocation, CWE-400 uncontrolled resource consumption)** — no rate limit, no body-size/pagination/complexity cap → CPU, DB, and cloud-bill blowup.
- **OTP/SMS pumping & toll fraud (a.k.a. "SMS traffic pumping", IRSF)** — attacker scripts your "send SMS code" endpoint against premium-rate number ranges they profit from; each request costs you real money. Mitigate with per-phone/per-IP/per-account velocity caps, destination-country allowlists, and number reputation.
- **Signup / free-trial / promo abuse (OWASP API6:2023, OAT-019 Account Creation)** — mass account creation to farm free credits, referral bonuses, or trials; disposable email + residential-proxy rotation evade naive IP limits.
- **Carding / card-testing (OAT-001 Carding, OAT-010 Card Cracking, CWE-799)** — bots fire stolen card numbers (or brute-force CVV/expiry) at your payment/auth/donation endpoint to find live cards; symptoms are a flood of small-value auths with high decline rates and many distinct PANs from few principals. Mitigate with per-principal/per-IP/per-BIN velocity caps, decline-ratio circuit-breakers, a low/$0-auth challenge gate, and bot management — before the request reaches the payment processor (declines still cost gateway fees).
- **GraphQL batching / alias multiplication (OWASP API4:2023)** — a single HTTP request carries an array of operations or repeats a mutation under many aliases, so one "request" performs N actions and slips past per-request rate limits. Cap operations-per-request, disable/limit query batching, and meter by resolved-operation cost (not HTTP request count).
- **Scalping / inventory hoarding (OWASP API6:2023, OAT-005 Scalping, OAT-021 Denial of Inventory, CWE-837 one-time-per-entity not enforced)** — bots add scarce stock to carts faster than humans (or hold it in carts to deny it to others); needs per-flow + per-account limits, queueing, cart-hold TTLs, and bot defense, not just per-IP.
- **Scraping / data harvesting** — automated pagination through listings/profiles; couple rate limits with cursor pagination and bot detection.
- **Enumeration (CWE-204 observable response discrepancy, CWE-639)** — sequential IDs or user-existence oracles walked under the radar; rate limiting reduces but does not fix — also remove the oracle.
- **Distributed / "low-and-slow" attacks** — many IPs each staying just under a per-IP limit; per-IP alone is insufficient — layer per-account, per-flow, and global limits + reputation.
- **Limiter bypass via spoofed `X-Forwarded-For`** — if you trust the leftmost/attacker-controlled `X-Forwarded-For`, the attacker resets their own bucket every request, nullifying IP limits entirely.

## Secure defaults
- **Pick the algorithm deliberately.** *Token bucket* (allows bursts up to bucket size, refills at steady rate — best general-purpose default for APIs). *Leaky bucket* (smooths output to a fixed rate, queues/drops overflow — good for protecting a downstream with fixed throughput). *Fixed window* (cheapest, but allows a 2× burst across the window boundary — avoid for security-critical limits). *Sliding-window log* (exact, stores every timestamp — accurate but memory-heavy). *Sliding-window counter* (weighted blend of current+previous window — near-exact, cheap — preferred when fixed-window edge bursts are unacceptable).
- **Limit on the strongest stable identity available, in this order:** authenticated user/account ID → API key/client ID → verified device/session → IP. **Prefer account/API-key over IP** because IPs are shared (CGNAT, corporate egress, mobile carriers) and trivially rotated (proxies, botnets). Use IP only as a *coarse* secondary layer, never the sole key for auth-protected flows.
- **Never trust the client IP blindly.** `X-Forwarded-For` and `X-Real-IP` are attacker-controlled request headers unless your own proxy set them. Configure a **trusted-proxy count / trusted-proxy CIDR list** and take the **leftmost address that you did not add** (the rightmost-untrusted hop). With *N* trusted proxies, the real client is `XFF[len-N]` — not `XFF[0]`. Strip/overwrite these headers at your edge so internal services can't be fooled.
- **Apply layered limits, not one.** Global (protect infra) + per-IP (coarse) + per-account/key (the real control) + per-endpoint (expensive routes get tighter caps) + per-business-flow (e.g. "≤3 OTP sends per phone per hour", "≤N checkouts per account per minute"). Tighten security-sensitive endpoints (login, OTP, reset, signup, payment) far below general API limits.
- **Use a shared/distributed counter so limits hold across all instances.** In-memory counters reset on deploy and let an attacker get `N × instances` requests. Use Redis (atomic Lua script or `INCR`+`EXPIRE`) or a managed limiter (e.g. an API gateway, Envoy ratelimit, Cloudflare/WAF rules). Make the increment+check **atomic** to avoid race-condition overcounting/undercounting.
- **Fail closed on security-sensitive endpoints when the limiter backend is down.** If Redis is unreachable, login/OTP/payment/reset should **deny (or fall back to a strict local cap)** — failing open turns an outage into an unlimited-brute-force window. Non-sensitive read endpoints may fail open for availability; decide per-endpoint and make it explicit, with alerting on backend failure.
- **Return `429 Too Many Requests` with a `Retry-After` header** (seconds or HTTP-date). Optionally expose `RateLimit`/`RateLimit-Policy` (IETF draft) headers for *legitimate first-party clients*. **Do not** return limit details on auth/enumeration-sensitive endpoints where they help an attacker calibrate (keep responses uniform; see enumeration note).
- **Add anti-automation defenses layered behind rate limits**, escalating by risk signal: CAPTCHA/Cloudflare Turnstile/hCaptcha/reCAPTCHA Enterprise (invisible first, challenge on suspicion), proof-of-work (cheap server-side, costs the bot CPU), device fingerprinting, IP reputation / ASN checks (block datacenter/hosting ASNs and known-proxy ranges for signup/OTP), and **velocity checks** (too many distinct accounts per device, too many cards per account, impossible geo-velocity). Treat CAPTCHA and `robots.txt` as *one layer*, never the sole bot defense — residential proxies, headless browsers, and AI solvers bypass them; lean on behavioral/device risk scoring and MFA for high-value flows.
- **Block known-breached credentials** on signup/login/password-change (CWE-307 supporting control): check the candidate password against a breached-password corpus via a k-anonymity API (e.g. Have I Been Pwned Pwned Passwords — send only a SHA-1 prefix, never the full hash/password) so credential-stuffing reuse fails even when the rate limit is evaded across distributed IPs.
- **Throttle the abuse class, not just the request rate.** OTP/SMS: cap per phone number + per account + per IP, allowlist destination countries, use a sending-number reputation/fraud service, and add a cooldown + escalating delay. Signup: block disposable-email domains, require email/phone verification before granting credits, reputation-gate the IP/ASN. Scalping: per-account purchase quotas, waiting-room/queue, hold-then-confirm inventory.
- **Cap the cost dimensions too**, not only request count: body size, JSON depth, array length, page size (`limit ≤ 100`), upload size, GraphQL depth/complexity, and concurrent in-flight requests per principal. For GraphQL specifically, **cap operations-per-request and limit/disable query batching and field aliasing**, and meter limits by resolved-operation cost — otherwise one HTTP request runs N aliased mutations under a per-request limit.
- **Apply limits before expensive work** (before DB hits, before sending SMS, before LLM/3rd-party calls) and as early in the stack as possible (edge/gateway/WAF first, app-layer second). Edge limits stop volumetric floods that never reach your app.

## Patterns & anti-patterns

### Correct client-IP extraction behind a proxy
```js
// ❌ INSECURE: trusts the whole, attacker-supplied XFF chain → IP limit is bypassable
const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim(); // leftmost = spoofable!

// ❌ INSECURE (Express): blanket trust of every hop
app.set('trust proxy', true);

// ✅ SECURE (Express): trust ONLY the proxies you operate (count or CIDR),
// then req.ip is the rightmost-untrusted (real client) address.
app.set('trust proxy', 1);                 // exactly 1 hop you control (your LB)
// or: app.set('trust proxy', ['10.0.0.0/8', '172.16.0.0/12']); // your proxy CIDRs
const ip = req.ip;                         // now safe to key limits on
```
```python
# ✅ SECURE (Python/Flask behind 1 known proxy): use ProxyFix with explicit hop count.
from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # 1 = trusted hops
client_ip = request.remote_addr   # resolved from the trusted hop, not raw XFF[0]
```
> Rule: with `N` trusted proxy hops, the client is `XFF[len - N]`. Trusting `XFF[0]` (leftmost) or `trust proxy: true` lets anyone forge their key. Strip inbound `X-Forwarded-For`/`X-Real-IP`/`Forwarded` at the edge before re-setting them.

### Distributed token bucket in Redis (atomic Lua — no race)
```lua
-- KEYS[1]=bucket key  ARGV: now_ms, rate_per_sec, burst(capacity), cost
local now=tonumber(ARGV[1]); local rate=tonumber(ARGV[2])
local cap=tonumber(ARGV[3]); local cost=tonumber(ARGV[4])
local b=redis.call('HMGET',KEYS[1],'t','ts')
local tokens=tonumber(b[1]); local ts=tonumber(b[2])
if tokens==nil then tokens=cap; ts=now end
tokens=math.min(cap, tokens+(now-ts)/1000*rate)   -- refill since last seen
local allowed=0
if tokens>=cost then allowed=1; tokens=tokens-cost end
redis.call('HMSET',KEYS[1],'t',tokens,'ts',now)
redis.call('PEXPIRE',KEYS[1], math.ceil(cap/rate*1000)+1000)  -- self-cleaning
return {allowed, math.floor(tokens)}               -- {0|1, remaining}
```
```js
// ✅ Atomic check + fail-CLOSED for sensitive routes
async function allow(key, {rate, burst, cost = 1}) {
  try {
    const [ok, remaining] = await redis.eval(BUCKET_LUA, 1, key, Date.now(), rate, burst, cost);
    return { ok: ok === 1, remaining };
  } catch (e) {
    log.error('ratelimit backend down', e);
    return { ok: false, remaining: 0 };   // FAIL CLOSED on login/OTP/payment
  }
}
```
> Use a single atomic Lua script (or `INCR`+`EXPIRE` for a counter). **Never** read-then-write in two round-trips — concurrent requests race and overshoot the limit.

### Layered limits on a sensitive flow (OTP send)
```js
// ❌ INSECURE: one global per-IP limit; attacker rotates IPs and pumps SMS → toll fraud
if (!await allow(`ip:${ip}`, { rate: 5, burst: 10 })) return res.sendStatus(429);
await sms.send(phone, code);

// ✅ SECURE: stack independent buckets; ALL must pass; check before the costly send
const checks = await Promise.all([
  allow(`otp:ip:${ip}`,        { rate: 5/3600, burst: 5  }),   // ~5/hr per IP
  allow(`otp:phone:${phone}`,  { rate: 1/300, burst: 3   }),   // 3 per phone / cooldown
  allow(`otp:acct:${userId}`,  { rate: 1/120, burst: 5   }),   // per account
  allow(`otp:global`,          { rate: 50,    burst: 200 }),   // infra backstop
]);
if (checks.some(c => !c.ok)) return res.status(429).set('Retry-After', '60').end();
if (!destinationCountryAllowed(phone)) return res.sendStatus(403);  // block IRSF ranges
await sms.send(phone, code);
```

### 429 response — Retry-After, no enumeration leak
```js
// ❌ INSECURE: message leaks account state + exact policy → aids attacker calibration
res.status(429).json({ error: `Account ${email} locked after 5 tries; resets in 873s` });

// ✅ SECURE: generic body, machine-readable Retry-After, identical for valid/invalid targets
res.set('Retry-After', '60')              // seconds (or HTTP-date)
   .status(429)
   .json({ error: 'Too many requests. Try again later.' });
```

### Fixed window vs sliding-window counter
```text
❌ Fixed window: limit 100/min. At 00:00:59 send 100, at 00:01:00 send 100
   → 200 requests in ~1s across the boundary. Bad for brute-force/abuse caps.
✅ Sliding-window counter: weight = prevWindowCount*(overlap fraction) + curWindowCount.
   Smooths the boundary burst with O(1) memory. Use for security-critical limits.
✅ Sliding-window log: store each request timestamp in a sorted set, ZREMRANGEBYSCORE old,
   ZCARD to count. Exact, but O(requests) memory — reserve for low-volume sensitive ops.
```

## Checklist
- [ ] Limits keyed on authenticated account/API-key first; IP used only as a coarse secondary layer.
- [ ] Client IP derived via an explicit trusted-proxy count/CIDR (rightmost-untrusted hop) — never raw `XFF[0]` / `trust proxy: true`.
- [ ] Inbound `X-Forwarded-For`/`X-Real-IP`/`Forwarded` stripped or overwritten at the edge.
- [ ] Counter state shared across instances (Redis/gateway/WAF); increment+check is atomic (Lua/`INCR`), not read-then-write.
- [ ] Algorithm chosen on purpose; no fixed-window for brute-force/OTP/payment caps (boundary burst).
- [ ] Layered limits in place: global + per-IP + per-account + per-endpoint + per-business-flow.
- [ ] Security-sensitive endpoints (login, OTP, reset, signup, payment) fail **closed** when the limiter backend is unavailable; backend failures alert.
- [ ] Limits enforced *before* expensive work (DB, SMS/email send, 3rd-party/LLM calls) and at the edge/gateway where possible.
- [ ] OTP/SMS endpoints: per-phone + per-IP + per-account velocity caps, destination-country allowlist, number-reputation/fraud check, cooldown (anti toll-fraud / IRSF).
- [ ] Signup/trial: disposable-email block, verification before granting credits, IP/ASN reputation, device/velocity checks (anti free-tier abuse).
- [ ] Scarce-inventory flows: per-account purchase quota, queue/waiting-room, bot defense (anti-scalping).
- [ ] Anti-automation layered by risk: Turnstile/hCaptcha/reCAPTCHA, proof-of-work, fingerprinting, IP reputation, velocity checks — escalating, not always-on, and never CAPTCHA/`robots.txt` as the sole defense.
- [ ] Login/signup/password-change reject known-breached passwords (HIBP k-anonymity or equivalent) as a credential-stuffing backstop.
- [ ] Payment/auth/donation endpoints have carding defenses: per-principal/per-IP/per-BIN velocity caps + decline-ratio circuit-breaker (anti card-testing).
- [ ] GraphQL endpoints cap operations-per-request and limit batching/aliasing; limits metered by operation cost, not HTTP request count.
- [ ] `429` returned with `Retry-After`; cost dimensions capped (body size, page size, JSON depth, GraphQL complexity, concurrency).
- [ ] Rate-limit responses leak no account state or exact policy on auth/enumeration-sensitive paths (uniform responses).
- [ ] Limit events and 429/lockout spikes per principal are logged + monitored for distributed/low-and-slow patterns (without logging secrets/PII).

## Red flags to grep for
- Spoofable IP keys: `x-forwarded-for'].split(',')[0]`, `X-Forwarded-For[0]`, `request.headers.get('x-forwarded-for')` used directly, `trust proxy', true`, `app.set('trust proxy', true)`, `ProxyFix(` without explicit `x_for=`, `HttpServletRequest.getHeader("X-Forwarded-For")` as the client IP.
- No shared state: `new Map()`/`{}`/`lru-cache`/`MemoryStore` as a rate-limit store; `express-rate-limit` without a `store:` (Redis) in multi-instance deploys.
- Fail-open backends: `try { redis... } catch { return next() }` / `catch { allow = true }` around limiter checks on auth/payment routes.
- Missing limits on sensitive flows: `sms.send(`, `twilio`, `sendVerificationCode`, `messages.create(`, `/otp`, `/login`, `/reset`, `/signup`, `/checkout` handlers with no `limiter`/`throttle`/`rateLimit`/`Bucket4j`/`slowapi`/`Ratelimit` nearby.
- Race-prone counters: `GET` then `SET`/`INCR` on a limit key in separate calls (not atomic / no Lua / no `MULTI`).
- Fixed-window only: `INCR key` + `EXPIRE 60` with no sliding logic on a brute-force-sensitive endpoint.
- IP-only limiting on auth: limit keyed solely on `ip`/`remoteAddr` for `/login`,`/otp`,`/reset` (defeated by proxy rotation; needs per-account layer).
- Enumeration/limit leak: 429 bodies containing the email/username, exact attempt counts, or precise reset times; differing 429 vs 200 timing for existing vs non-existing accounts.
- Missing cost caps: `express.json()` without `{ limit }`, `limit`/`per_page`/`pageSize` from input without `Math.min(...)`, GraphQL server with no `depthLimit`/`costAnalysis`.
- No `Retry-After`: 429 responses set without `res.set('Retry-After', ...)` / `Retry-After` header absent.
- GraphQL multiplication: a GraphQL route accepting an operations array / batched queries with no operations-per-request cap, no `aliasLimit`/batch limit, and a limiter keyed on HTTP request count.
- Carding-exposed payment routes: `/charge`,`/pay`,`/donate`,`/authorize`,`createPaymentMethod`,`paymentIntents.create(`,`charges.create(` handlers with no per-principal/per-BIN velocity or decline-ratio guard.
- Bot defense missing on abuse-prone flows: `/signup`,`/login`,`/checkout` handlers with no `captcha`/`turnstile`/`recaptcha`/`hcaptcha`/`mfa`/risk-score call.
- No breached-password check: signup/password-set paths with no `pwnedpasswords`/`hibp`/breached-password lookup.

## Tooling & CI checks

- **Rate-limit / quota infra** — enforce at the gateway *and* app: nginx `limit_req`, Envoy/Istio rate limiting, Kong/Apigee/AWS API Gateway throttles, AWS WAF rate rules, Redis (`redis-cell`), `bucket4j` (JVM), `express-rate-limit` + a Redis store (Node), `slowapi` (FastAPI). Edge first, app second.
- **Bot management / anti-automation (maps to OWASP OAT)** — Cloudflare Bot Management/Turnstile, AWS WAF Bot Control, DataDome, HUMAN, Akamai Bot Manager, Kasada, Arkose, reCAPTCHA Enterprise/hCaptcha. Credential-stuffing backstop: Have I Been Pwned Pwned Passwords (k-anonymity).
- **Fraud / abuse scoring (runtime)** — Sift, Signifyd, Stripe Radar, or an in-house rules engine for velocity, decline-ratio, and impossible-geo signals on signup/checkout/payment.
- **Abuse/load testing** — k6 / JMeter / Locust to assert `429` fires after the threshold on auth/OTP/checkout in staging; Burp/Turbo Intruder or `race-the-web` to probe limiter bypass under concurrency.
- **CI gates** — (1) a **concurrency regression test** that fires N parallel requests at limit/OTP/checkout endpoints and asserts the cap holds (no `N × instances` overrun, no boundary-burst); (2) a **load test** asserting `429` after the configured threshold; (3) **Semgrep/CodeQL** rules flagging spoofable IP keys (`XFF[0]`, `trust proxy: true`), in-memory limiter stores in multi-instance deploys, and fail-open `catch` blocks around limiter checks on auth/payment routes; fail the build on high severity.
- **Detection / monitoring** — SIEM rules alerting on `429`/`403` spikes per principal, velocity anomalies, and sequential enumeration; dashboard limiter-backend failures so a fail-closed outage is visible.
- *Note:* no scanner reliably detects abuse/business-flow gaps — threat modeling the abuse cases and per-flow limit/anti-automation review remain the primary control.
