# Authentication

**When this matters** — Any code that verifies *who* a user is: login/registration forms, password reset, session/cookie/token issuance, JWT signing/verification, OAuth2/OIDC clients & servers, MFA/passkey enrollment, magic links, API-key issuance, and "forgot password" flows. If you are minting or validating a credential or a session, this domain applies.

## Threats
- **Offline password cracking** — fast/unsalted hashes (MD5, SHA-1, SHA-256) cracked at billions/sec after a DB breach. CWE-916 (use of password hash with insufficient computational effort), CWE-759 (no salt), CWE-760 (predictable salt).
- **Credential stuffing & password spraying** — attackers replay breached username/password pairs or try one common password across many accounts. CWE-307 (improper restriction of excessive auth attempts). OWASP A07:2021 Identification & Authentication Failures.
- **Brute force / no lockout / no rate limit** — unlimited guesses against login, OTP, or reset-token endpoints.
- **Username/account enumeration** — differing responses, status codes, or timing between "user exists" and "user not found" on login, registration, and reset. CWE-203 (observable discrepancy).
- **Session fixation** — app keeps the pre-login session ID after authentication, letting an attacker who planted it ride the session. CWE-384.
- **Session hijacking** — non-`HttpOnly`/non-`Secure` cookies, tokens in URLs/localStorage, no rotation. CWE-614, CWE-1004.
- **JWT forgery** — `alg:none`, algorithm confusion (RS256 verified as HS256 with the public key as HMAC secret), weak/guessable HMAC secret, missing `exp`/`aud`/`iss` validation. CWE-347 (improper verification of cryptographic signature).
- **OAuth/OIDC attacks** — missing/weak `state` (CSRF), missing PKCE (authz-code interception), open `redirect_uri` (token/code theft), implicit-flow token leakage, mix-up attacks, audience confusion. OWASP API3:2023 (BOLA-adjacent) / API2:2023 Broken Authentication.
- **Insecure recovery** — guessable/long-lived reset tokens, reset link that doesn't expire or invalidate sessions, security questions, OTP delivered but not bound to the request.
- **MFA bypass** — fallback to password-only, OTP reuse, no rate limit on OTP, MFA fatigue/push bombing, recovery-code leakage, or **MFA enforced only on the primary login while alternate/legacy endpoints** (mobile API, SSO, password reset, basic-auth) skip it. CWE-287, CWE-308 (single-factor where multi is required).
- **Weak/predictable session IDs** — low-entropy or sequential identifiers, or session ID exposed in the URL/query string (referer leakage, shoulder-surfing, logs). CWE-330/331 (insufficiently random values), CWE-598 (use of GET with sensitive data).
- **Reset host-header poisoning** — reset link built from the inbound `Host`/`X-Forwarded-Host` header, letting an attacker swap in a domain they control and harvest the token. CWE-640.
- **Hardcoded / default credentials** — CWE-798, CWE-1392.
- **Timing side channels** — non-constant-time comparison of secrets/tokens. CWE-208.

## Real-world incidents
- **Okta Customer Identity Cloud credential stuffing (April 2024)** — Okta saw a large spike in credential-stuffing attacks (starting ~Apr 15, 2024) against its cross-origin authentication feature, replaying breached username/password pairs via proxies/TOR — the exact ATO vector that per-account rate-limiting, lockout, and breached-password screening defend against. https://www.bleepingcomputer.com/news/security/okta-warns-of-credential-stuffing-attacks-targeting-its-cors-feature/
- **JWT algorithm confusion in cjwt (CVE-2024-54150, 2024)** — the `cjwt` library chose the verification method from the token's own `alg` header without distinguishing HMAC from RSA/EC, letting an attacker sign forged tokens with the server's public key used as an HMAC secret — prevented by pinning an explicit algorithm allowlist server-side. https://pentesterlab.com/blog/another-jwt-algorithm-confusion-cve-2024-54150
- **authentik OAuth2 redirect_uri bypass (CVE-2024-52289, 2024)** — redirect URIs were matched by regex and, with none configured, the first received `redirect_uri` was used unescaped, so `fooaexample.com` matched `foo.example.com` and enabled account takeover via stolen authorization codes — prevented by exact-string `redirect_uri` matching (no regex/wildcards). Fixed in 2024.10.3 / 2024.8.5. https://github.com/goauthentik/authentik/security/advisories/GHSA-3q5w-6m3x-64gj

## Secure defaults
- **Don't hand-roll auth.** Use a vetted, maintained library or a managed IdP/CIAM (OIDC provider) for password storage, token verification, session handling, and recovery flows — re-implementing these is the dominant root cause of auth defects.
- **Hash passwords with a memory-hard KDF.** Prefer **Argon2id** (e.g. ~19 MiB+/ t=2 / p=1 as a floor, tune up). Acceptable alternatives: **scrypt**, or **bcrypt** (cost ≥ 10–12; remember bcrypt's 72-byte input cap — pre-hash with SHA-256 then base64 if inputs may be longer). For FIPS contexts: **PBKDF2-HMAC-SHA-256** with ≥ 600,000 iterations.
- **Never** use MD5, SHA-1, SHA-2/SHA-3 *alone*, or any unsalted/fast hash for passwords. Never encrypt passwords reversibly.
- **Salt is per-password and random** (the KDF does this for you — don't roll your own). Optionally add a **pepper**: a secret key kept in a KMS/HSM/env-not-in-DB, applied via HMAC or as Argon2 "secret" so a DB-only breach is insufficient.
- **Follow NIST SP 800-63B**: minimum length 8 (recommend ≥ 12), allow up to ≥ 64 chars, allow all Unicode + spaces, **no composition rules**, **no periodic forced rotation**, and **screen new passwords against breached-password lists** (e.g. HIBP k-anonymity range API).
- **Rate-limit and lock out**: throttle per-account and per-IP/device with exponential backoff; temporary lockout after N failures; CAPTCHA/proof-of-work after anomalies. Apply the same limits to login, MFA, reset, and registration. **Never key throttling on IP alone** — proxies and botnets defeat it; key on the account (plus IP/device as a secondary signal).
- **Enforce MFA on *every* entry point**, not just the primary login: mobile/API auth, SSO, legacy/basic-auth, and password reset must all require the same factors. Audit alternate endpoints for MFA bypass.
- **Step-up / re-authenticate for sensitive actions** — email/password/MFA-factor changes, payment changes, and admin operations should require a fresh authentication or a recently-verified session, even when already logged in.
- **Defense against push fatigue**: prefer number-matching / challenge-response push over plain approve/deny, cap pending prompts, and rate-limit push issuance.
- **Risk-based / adaptive auth** where feasible: factor in new device, impossible-travel, and IP/proxy/TOR reputation to trigger step-up or block; log and alert on auth anomalies (failure spikes, new-device, MFA resets).
- **Prevent enumeration**: return identical generic messages and HTTP status for "bad user" vs "bad password"; send password-reset and verification emails the same way whether or not the account exists; equalize response timing.
- **Offer MFA; prefer phishing-resistant factors**: **WebAuthn/passkeys (FIDO2)** > **TOTP (RFC 6238)** > SMS/email OTP (last resort). Bind OTP to the session, single-use, ≤ 30–90 s validity, rate-limited, and provide one-time recovery codes (hashed at rest).
- **Sessions**: use the framework's server-side session or signed/encrypted cookies. Cookies must be `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`), host-scoped, with `__Host-` prefix where possible. **Regenerate the session ID on login and on privilege change** (kills fixation). Enforce **idle timeout** (e.g. 15–30 min for sensitive apps) and **absolute timeout** (e.g. 8–12 h). Invalidate server-side on logout, password change, and reset.
- **JWTs**: pin the algorithm in the verifier allowlist (never trust the token's `alg`; reject `none`); use strong secrets (≥ 256-bit random for HS256) or asymmetric keys (RS/ES/EdDSA); always set & verify `exp`, `iat`, `nbf`, `iss`, `aud`. Keep access tokens short-lived (≤ 15 min) + rotating refresh tokens with reuse detection. **Don't put JWTs in `localStorage`** — prefer `HttpOnly` cookies or in-memory. Maintain a revocation/`jti` denylist for logout where needed.
- **OAuth2/OIDC clients**: use **Authorization Code + PKCE (S256)** for every client type (SPA, mobile, server) — implicit and ROPC flows are deprecated. Generate a cryptographically random `state` and verify it; validate `nonce` for OIDC. **Strictly match `redirect_uri` against an exact allowlist** (no wildcards, no prefix/substring matches — per RFC 9700, OAuth 2.0 Security BCP). Validate ID-token signature, `iss`, `aud`, `exp`. Where supported, bind tokens to the client with **sender-constrained tokens (DPoP or mTLS)** so a stolen bearer token can't be replayed; request **least-privilege scopes**.
- **Session IDs are opaque, high-entropy (≥ 128-bit CSPRNG)**, never sequential/predictable, and **never carried in the URL/query string** (use cookies only — URLs leak via referer, history, and logs).
- **Build reset/verification links from a trusted, configured base URL**, never from the inbound `Host`/`X-Forwarded-Host` header (prevents host-header poisoning of reset emails).
- **Magic links / reset tokens**: ≥ 128 bits of CSPRNG entropy, single-use, short TTL (≤ 15 min for reset, ≤ 60 min for magic login), stored **hashed** in the DB, invalidated after use, sent over HTTPS, and never logged. On password change/reset, invalidate all existing sessions.
- **Constant-time compare** all secret/token/HMAC comparisons (`hmac.compare_digest`, `crypto.timingSafeEqual`, `subtle.ConstantTimeCompare`).
- **No hardcoded/default credentials.** Load secrets from a vault/KMS/env; rotate on suspected compromise.

## Patterns & anti-patterns

### Password hashing (Python)
```python
# ❌ INSECURE: fast hash, no salt — crackable in seconds after a breach
import hashlib
pw_hash = hashlib.sha256(password.encode()).hexdigest()

# ✅ SECURE: Argon2id with per-password salt (handled internally)
from argon2 import PasswordHasher
ph = PasswordHasher(time_cost=2, memory_cost=19_456, parallelism=1)  # tune to hardware
pw_hash = ph.hash(password)                 # store this string (salt + params embedded)
from argon2.exceptions import VerifyMismatchError
try:
    ph.verify(pw_hash, password)            # raises on mismatch (constant-time)
except VerifyMismatchError:
    return False                            # ❌ wrong password → DENY (fail closed)
if ph.check_needs_rehash(pw_hash):          # upgrade params transparently on login
    pw_hash = ph.hash(password)
return True                                 # ✅ only reached on successful verify
```

### Password hashing (Node.js)
```js
// ❌ INSECURE
const crypto = require('crypto');
const hash = crypto.createHash('md5').update(password).digest('hex');

// ✅ SECURE: argon2id (or bcrypt with cost>=12)
const argon2 = require('argon2');
const hash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
const ok   = await argon2.verify(hash, password); // constant-time internally
```

### Enumeration-safe login & reset
```python
# ❌ INSECURE: leaks which step failed → account enumeration
user = db.get_user(email)
if not user:
    return "No account with that email", 404
if not verify(user.hash, password):
    return "Wrong password", 401

# ✅ SECURE: uniform response + dummy verify to equalize timing
user = db.get_user(email)
ok = verify(user.hash, password) if user else verify(DUMMY_HASH, password)
if not user or not ok:
    return "Invalid email or password", 401   # identical message/status/timing
```
```python
# Password reset: respond identically whether or not the email exists.
def request_reset(email):
    user = db.get_user(email)
    if user:
        token = secrets.token_urlsafe(32)              # 256-bit
        db.save_reset(user.id, sha256(token), ttl=900) # store HASH, 15-min TTL
        send_email(email, reset_link(token))
    return "If that account exists, a reset link has been sent."  # always
```

### JWT verification
```js
// ❌ INSECURE: trusts token's alg header, accepts 'none', no claim checks
jwt.verify(token, secret); // and secret = "secret"

// ✅ SECURE: pin algorithm, strong key, verify standard claims
jwt.verify(token, PUBLIC_KEY_OR_STRONG_SECRET, {
  algorithms: ['RS256'],          // explicit allowlist; reject 'none' & alg-confusion
  issuer: 'https://auth.example.com',
  audience: 'api://my-service',
  maxAge: '15m',
  clockTolerance: 5,
});
```
```python
# Python (PyJWT): same idea
jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"],
           audience="api://my-service", issuer="https://auth.example.com",
           options={"require": ["exp", "iat", "aud", "iss"]})
```

### Session fixation & cookie flags
```python
# ❌ INSECURE: same session id survives login; weak cookie
session['user_id'] = user.id

# ✅ SECURE (Flask): rotate id on auth, harden cookie
from flask import session
session.clear()
session.regenerate()              # or app config that rotates SID on login
session['user_id'] = user.id
# config:
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True,
                  SESSION_COOKIE_SAMESITE='Lax', PERMANENT_SESSION_LIFETIME=1800)
```
```
Set-Cookie: __Host-sid=...; Secure; HttpOnly; SameSite=Lax; Path=/   # no Domain → host-locked
```

### OAuth2 Authorization Code + PKCE
```js
// ❌ INSECURE: implicit flow, no state, wildcard redirect
// GET /authorize?response_type=token&redirect_uri=https://app.example.com/*

// ✅ SECURE: code flow + PKCE(S256) + state + exact redirect_uri
const verifier  = base64url(crypto.randomBytes(32));
const challenge = base64url(crypto.createHash('sha256').update(verifier).digest());
const state     = base64url(crypto.randomBytes(16));   // store in session
const url = `${AUTH}/authorize?response_type=code&client_id=${id}` +
            `&redirect_uri=${encodeURIComponent('https://app.example.com/cb')}` + // exact, registered
            `&scope=openid%20profile&state=${state}` +
            `&code_challenge=${challenge}&code_challenge_method=S256`;
// On callback: assert returned state === stored state, then exchange code + verifier.
```

### Constant-time token comparison
```python
# ❌ INSECURE: '==' short-circuits → timing oracle
if provided_token == stored_token: ...

# ✅ SECURE
import hmac
if hmac.compare_digest(provided_token, stored_token): ...
```

### TOTP verification with replay protection
```python
# ✅ SECURE: rate-limited, single-use, small window
import pyotp
totp = pyotp.TOTP(user.totp_secret)            # secret stored encrypted at rest
if rate_limited(user.id): abort(429)
if not totp.verify(code, valid_window=1):      # ±30s only
    record_failure(user.id); abort(401)
if used_recently(user.id, code): abort(401)    # prevent OTP replay
mark_used(user.id, code)
```

## Checklist
- [ ] Passwords hashed with Argon2id/scrypt/bcrypt (or PBKDF2-SHA256 ≥ 600k for FIPS); no MD5/SHA-x-alone, no reversible encryption.
- [ ] Per-password random salt (KDF-managed); pepper/secret stored outside the DB if used.
- [ ] New passwords screened against breach lists; NIST 800-63B length rules; no forced periodic rotation; no composition rules.
- [ ] Login, MFA, reset, and registration are rate-limited + have account lockout/backoff.
- [ ] No account enumeration: uniform messages, status codes, and timing across all auth/reset/registration paths.
- [ ] Session ID regenerated on login and privilege change (anti-fixation); destroyed on logout/password change.
- [ ] Cookies: `HttpOnly` + `Secure` + `SameSite` + `__Host-`/host-scoped; idle + absolute timeouts enforced server-side.
- [ ] JWT: algorithm allowlisted (no `none`/confusion), strong key/secret, `exp`+`aud`+`iss` verified, short-lived access + rotating refresh w/ reuse detection; not in `localStorage`.
- [ ] OAuth/OIDC: Auth Code + PKCE(S256), random `state` (+ `nonce`) verified, `redirect_uri` exact-match allowlist, ID-token validated.
- [ ] MFA available; phishing-resistant (passkey/WebAuthn) preferred; OTP single-use, rate-limited, time-boxed; recovery codes hashed.
- [ ] MFA enforced on ALL entry points (mobile/API, SSO, legacy/basic-auth, reset) — no bypass via alternate endpoints; push uses number-matching.
- [ ] Rate-limit/lockout keyed per-account (not IP-only); risk signals (new device, impossible-travel, proxy/TOR) trigger step-up where feasible.
- [ ] Step-up / re-authentication required for sensitive changes (credentials, MFA factors, payment, admin ops).
- [ ] Session IDs are ≥128-bit CSPRNG, opaque, and never placed in URLs/query strings.
- [ ] Reset/verification links built from a trusted configured base URL, not the inbound `Host`/`X-Forwarded-Host` header.
- [ ] Reset/magic-link tokens ≥ 128-bit CSPRNG, hashed at rest, single-use, short TTL, invalidate sessions on use; never logged.
- [ ] All secret/token/HMAC comparisons are constant-time.
- [ ] No hardcoded/default credentials; secrets from vault/KMS/env; TLS enforced (HSTS) for all auth traffic.
- [ ] Auth events (login success/failure, MFA, reset, lockout) logged without logging secrets/passwords/tokens.

## Red flags to grep for
- Weak hashing: `md5(`, `sha1(`, `sha256(` *applied to a password*, `hashlib.md5`, `MessageDigest.getInstance("MD5"|"SHA-1")`, `password.*digest`, `CryptoJS.MD5`.
- Encoding-as-hashing / reversible: `base64` of a password, `encrypt(password`, `AES`+`password` storing.
- JWT pitfalls: `alg.*none`, `algorithm: 'none'`, `verify(token, secret)` with no `algorithms:`, `jwt.decode(` without `verify`/`algorithms`, `verify=False`, `verify_signature: false`, hardcoded `secret = "secret"`/`"changeme"`.
- Token/secret compare: `token ==`, `secret ==`, `password ==`, `=== token`, `.equals(` on secrets (non-constant-time).
- OAuth: `response_type=token` (implicit), missing `code_challenge`, `state` absent, `redirect_uri` with `*`, `allowed_redirects = ['*']`, open-redirect off `next=`/`returnUrl=`.
- Cookies/sessions: `httponly=False`, `secure=False`, `SameSite=None` without justification, `samesite='none'`, JWT in `localStorage.setItem`/`sessionStorage`, no `regenerate`/`session.clear()` near login.
- Rate limit / lockout absence: login handler with no throttle/limiter import (`ratelimit`, `slowapi`, `express-rate-limit`, `Bucket4j`).
- Recovery: `token_urlsafe(8)`/short tokens, reset token stored in plaintext, security-question prompts, OTP with `valid_window` large or no single-use check.
- Hardcoded creds: `password = "..."`, `API_KEY = "..."`, `Authorization: Basic ` literals, default `admin/admin`.
- Enumeration tells: distinct `"user not found"` vs `"wrong password"` strings; differing HTTP statuses (404 vs 401) on login/reset.
- JWT alg confusion: `algorithms: ['HS256', 'RS256']` (mixed symmetric+asymmetric in one allowlist), `verify(...{ })` with empty options.
- Weak randomness for secrets/IDs/tokens: `Math.random(`, `new Random(`, `rand(`, `uuid` used as a session ID or reset token.
- Disabled TLS/cert checks in auth flows: `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `CURLOPT_SSL_VERIFY(PEER|HOST), 0`.
- Reset host poisoning: reset/verify URL composed from `request.headers['host']`/`X-Forwarded-Host`/`request.get_host()`.
- IP-only throttling or disabled controls: limiter keyed solely on `request.ip`/`X-Forwarded-For`; `mfa.*=.*false`, `lockout.*disabled`.

## Tooling & CI checks

- **SAST**: Semgrep (rulesets for JWT misuse, missing signature verification, weak hashing, hardcoded secrets), CodeQL, SonarQube, Snyk Code — block PRs on weak-hash, `alg:none`, missing JWT verification, and disabled-TLS findings.
- **Secret scanning**: Gitleaks, TruffleHog, detect-secrets, and GitHub push-protection in pre-commit + as a blocking CI gate to catch JWT signing keys, OAuth `client_secret`, and hardcoded passwords (CWE-798).
- **SCA**: Snyk / Dependabot / OWASP Dependency-Check / `npm|pip audit` — fail on vulnerable auth/JWT library versions (e.g. algorithm-confusion advisories).
- **DAST**: OWASP ZAP, Burp (with `jwt_tool` for alg-confusion/`none`), Nuclei templates — run auth/JWT/session/OAuth checks against staging.
- **Password posture**: Have I Been Pwned Pwned Passwords (breach screening at registration/change); use hashcat/john only in sanctioned pentests to validate hash strength.
- **Config/headers**: securityheaders.com, cookie-flag checkers; `tfsec`/`Checkov` for IaC auth/secret config.
- **Gating tests**: unit-test the password-hash params (Argon2id/bcrypt cost) and assert no fast hash; integration-test that cookies carry `HttpOnly`+`Secure`+`SameSite`, that the session ID regenerates on login, and that breached-password screening + rate-limit/lockout are active. Make all of the above required status checks.
