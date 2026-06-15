# Cryptography & Data Protection

**When this matters** — Any time code stores, transmits, hashes, signs, or compares secrets/PII (passwords, tokens, session IDs, payment data, health/biometric data), terminates or originates TLS, or reaches for a crypto/random primitive. If you're tempted to write `crypto.createCipher`, build your own token format, or compare secrets with `==`, stop and read this.

## Threats — what actually goes wrong
- **Roll-your-own crypto / misused primitives** — custom ciphers, ECB mode, CBC without authentication, hand-rolled MACs. CWE-327 (broken/risky algo), CWE-1240 (predictable algorithm).
- **Weak/obsolete algorithms** — MD5, SHA-1, DES, 3DES, RC4, RSA-1024, AES-ECB. CWE-327, CWE-326 (inadequate key strength).
- **Cleartext storage / transmission** — plaintext passwords, PII, secrets in logs or over HTTP. CWE-312 (cleartext storage), CWE-319 (cleartext transmission).
- **Improper certificate validation** — disabled verification, no hostname check, accepting expired/self-signed certs. CWE-295. (`verify=False`, `rejectUnauthorized:false`, `InsecureSkipVerify:true`.)
- **IV/nonce reuse with AEAD** — reusing a GCM nonce under the same key leaks the auth key and plaintext XOR. CWE-323 (nonce reuse), CWE-329 (predictable IV).
- **Weak randomness** — `Math.random()`, `rand()`, time-seeded PRNGs for tokens/keys/IVs/salts. CWE-338 (weak PRNG), CWE-330 (insufficient randomness), CWE-337 (predictable seed).
- **Fast hashing of passwords** — using SHA-256/MD5 (or unsalted hashes) for passwords enables GPU brute force. CWE-916 (weak password hash), CWE-759 (no salt), CWE-760 (predictable salt).
- **Timing side channels** — `==`/`memcmp` on secrets, MACs, tokens leaks bytes via response time. CWE-208, CWE-385.
- **Hardcoded / committed keys & secrets** — keys in source, config, container images, client bundles. CWE-798, CWE-321 (hardcoded crypto key).
- **Missing key rotation / no rotation path** — single long-lived key, no way to re-encrypt or revoke. Maps to OWASP A02:2021 Cryptographic Failures.
- **Padding-oracle & error-leak attacks** — distinguishable decrypt errors on CBC. CWE-209 (info exposure via error).
- **Encoding mistaken for encryption** — Base64/hex/URL-encoding treated as confidentiality. (Encoding is not a control.)
- **Over-collection / over-retention of PII** — storing data you don't need. OWASP A04:2021 (Insecure Design), privacy-by-design failures.
- **Algorithm downgrade / negotiation abuse** — accepting legacy TLS 1.0/1.1, export/`NULL` ciphers, or JWTs with `"alg":"none"` (or an attacker swapping RS256→HS256 to verify with the public key). CWE-757 (selection of less-secure algorithm during negotiation).
- **Trusting insecure library defaults** — a crypto library shipping a weak default (e.g., PBKDF2 defaulting to 1 iteration or SHA-1, deprecated mode) that you never override. CWE-327/CWE-916; a distinct root cause from writing weak code yourself.
- **Harvest-now-decrypt-later (post-quantum)** — adversaries archive today's TLS/encrypted long-lived data to decrypt once quantum-capable. Classical RSA/ECDH key-exchange is the exposed surface for data that must stay secret past ~2030.

Frameworks: **OWASP Top 10 A04:2025 (Cryptographic Failures, was A02:2021)**, **A04:2021 (Insecure Design)**; **OWASP API Top 10 2023 API3 (BOPLA)** for exposing sensitive fields; **OWASP ASVS V6/V9/V11**, **MASVS-CRYPTO** (mobile); **NIST SP 800-52r2** (TLS), **SP 800-57** (key mgmt), **SP 800-38D** (GCM), **SP 800-90A/B** (CSPRNG/entropy), **SP 800-131A** (algo transitions), **SP 800-63B** (password/secret storage), **FIPS 140-3** (validated modules), **FIPS 203/204/205** (ML-KEM/ML-DSA/SLH-DSA post-quantum). Compliance: **PCI-DSS v4.0** (req 3 store, req 4 transmit), **GDPR Art. 32**, **HIPAA Security Rule**, **ISO/IEC 27001 A.8/A.10**, **SOC 2 CC6**.

## Real-world incidents
- **LastPass 2022 vault breach (disclosed Dec 2022; cracking ongoing through 2025)** — attackers exfiltrated encrypted customer vault backups; legacy accounts were protected with as few as ~5,000 (or fewer) PBKDF2 iterations instead of the later 100,100, leaving weak master passwords crackable offline. Federal prosecutors later linked the stolen vaults to a ~$150M crypto heist. Root cause this file prevents: too-low KDF work factor / no rehash-on-upgrade for password-derived keys. https://krebsonsecurity.com/2025/03/feds-link-150m-cyberheist-to-2022-lastpass-hacks/
- **crypto-js PBKDF2 weak default (CVE-2023-46233, Oct 2023)** — crypto-js < 4.2.0 defaulted PBKDF2 to SHA-1 with a single iteration, making derived keys ~1.3 million times weaker than current standards and enabling password cracking / signature forgery. Root cause this file prevents: trusting insecure library defaults instead of pinning algorithm + iteration count. https://github.com/advisories/GHSA-xwcq-pm8m-c4vf
- **httpsig-rs HMAC timing attack (CVE-2025-59058, Sep 2025)** — httpsig-rs < 0.0.19 verified HS256 signatures with non-constant-time `Vec` equality (discarding the HMAC crate's constant-time wrapper), letting an attacker forge signatures via timing analysis. Root cause this file prevents: comparing MACs/signatures with non-constant-time equality. https://github.com/advisories/GHSA-q7pg-9pr4-mrp2

## Secure defaults
- **Use a vetted, high-level library; never implement crypto yourself.** Prefer **libsodium/NaCl** (`crypto_secretbox`, `crypto_box`, `crypto_pwhash`) or **Google Tink** (`AeadFactory`, keyset management, automatic key rotation). Use language stdlib only for well-trodden primitives.
- **Default symmetric cipher: AEAD only** — **AES-256-GCM** or **ChaCha20-Poly1305** (prefer ChaCha20 where AES-NI is absent). Never CBC/ECB/CTR without a separate authenticated MAC. Always verify the auth tag before using plaintext.
- **Never reuse a (key, nonce) pair.** Generate a fresh random 96-bit nonce per message from a CSPRNG, or use a monotonic counter you can prove is unique. Consider **XChaCha20-Poly1305** (192-bit nonce) when generating many random nonces. After ~2^32 messages on a 96-bit random nonce, rotate the key.
- **Randomness from a CSPRNG, always.** Node `crypto.randomBytes`/`webcrypto.getRandomValues`; Python `secrets`/`os.urandom`; Java `SecureRandom` (no seed); Go `crypto/rand`. Never `Math.random`, `random.random`, `java.util.Random`, `rand()`.
- **Passwords → slow, salted password hash.** Use **Argon2id** (preferred), or **scrypt**, or **bcrypt** (≤72 bytes), or PBKDF2-HMAC-SHA-256 (≥600k iters, only if FIPS-bound). Per-password random salt is built in. Never SHA-*/MD5 for passwords. Add a server-side **pepper** in a secret store when feasible. Reject **breached passwords** at registration/change via a k-anonymity range check (e.g. HIBP Pwned Passwords API — send only the first 5 chars of the SHA-1 prefix) plus rate limiting.
- **Never trust crypto-library defaults — set parameters explicitly.** Some libraries ship dangerous defaults (PBKDF2 = 1 iteration or SHA-1, CBC without a MAC, deprecated curves). Always pin algorithm, mode, iteration/cost, and key size in code; pin the library version and treat default changes as breaking.
- **Reject negotiation downgrades.** Disable TLS export/`NULL`/anonymous suites and protocols below 1.2. For JWTs/tokens, enforce a single expected algorithm server-side — never honor `"alg":"none"` and never let the token pick the algorithm (block RS256↔HS256 confusion).
- **Plan for post-quantum / keep crypto agile.** Isolate algorithm choices behind a thin interface so primitives can be swapped. For long-lived secrets and key exchange, adopt **hybrid** classical+PQC (e.g. X25519+ML-KEM) as platforms enable it, and maintain a crypto-asset inventory (**CBOM**, e.g. CycloneDX) for migration readiness.
- **Data integrity / dedup / fingerprints → SHA-256+ (or BLAKE2/BLAKE3).** Use HMAC-SHA-256 for keyed integrity. Never MD5/SHA-1 for security.
- **Constant-time compare for all secrets.** Node `crypto.timingSafeEqual`; Python `hmac.compare_digest`; Java `MessageDigest.isEqual`; Go `crypto/subtle.ConstantTimeCompare`; Ruby `Rack::Utils.secure_compare`/`OpenSSL.fixed_length_secure_compare`.
- **TLS 1.2 minimum, prefer TLS 1.3.** Disable SSLv3/TLS1.0/1.1. On 1.2 restrict to AEAD suites with forward secrecy (ECDHE). Validate certs AND hostname; never disable verification. Use HSTS (`max-age` ≥ 1 year, `includeSubDomains`, consider preload). Use **mTLS** for service-to-service / zero-trust internal traffic.
- **Encrypt in transit AND at rest.** In transit = TLS everywhere (including internal hops). At rest = disk/DB/field-level encryption via a **KMS** (AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault). Prefer **envelope encryption**: KMS-held KEK wraps per-record/per-tenant DEKs.
- **Keys live in a KMS/secret manager, never in code or VCS.** Separate keys per environment and per purpose (encryption ≠ signing). Enforce least-privilege IAM on key use. Enable automatic rotation; design schema with a `key_id`/key version column so re-encryption is incremental.
- **Classify and minimize PII.** Tag fields by sensitivity (public / internal / confidential / restricted-PII). Collect the minimum, retain for the minimum time, tokenize or hash identifiers where the raw value isn't needed, and redact secrets/PII from logs, errors, and analytics.
- **Encoding is not encryption.** Base64/hex/URL-encoding provide zero confidentiality — never use them as a security control.
- **Fail closed and uniformly.** Return generic decrypt/auth errors; never reveal padding/tag/HMAC failure specifics.

## Patterns & anti-patterns

### Symmetric encryption (Node.js)
```js
// ❌ deprecated API: key derived from password via MD5, no IV control, no auth tag
const cipher = crypto.createCipher('aes-256-cbc', password); // CWE-327/CWE-916

// ✅ AES-256-GCM (AEAD): random 96-bit IV per message, auth tag verified on decrypt
function encrypt(key /* 32 bytes from KMS */, plaintext, aad) {
  const iv = crypto.randomBytes(12);                       // unique per (key,msg)
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad) c.setAAD(aad);
  const ct = Buffer.concat([c.update(plaintext, 'utf8'), c.final()]);
  return { iv, ct, tag: c.getAuthTag() };                  // store all three
}
function decrypt(key, { iv, ct, tag }, aad) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  if (aad) d.setAAD(aad);
  d.setAuthTag(tag);                                       // throws if tampered
  return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
}
```
Even better: `libsodium` `crypto_secretbox_easy` (XSalsa20-Poly1305) hides nonce/tag plumbing, or Tink `Aead` for managed keysets + rotation.

### Password hashing (Python)
```python
# ❌ fast, unsalted hash — cracked at billions/sec on a GPU
import hashlib
pw_hash = hashlib.sha256(password.encode()).hexdigest()  # CWE-916/CWE-759

# ✅ Argon2id, per-password salt + tunable cost baked into the encoded hash
from argon2 import PasswordHasher                          # argon2-cffi
ph = PasswordHasher()                                      # sane OWASP defaults
stored = ph.hash(password)                                 # "$argon2id$v=19$m=...$..."
# verify (constant-time internally); rehash when params upgrade
try:
    ph.verify(stored, password)
    if ph.check_needs_rehash(stored):
        stored = ph.hash(password)
except argon2.exceptions.VerifyMismatchError:
    reject()
```

### CSPRNG for tokens (JavaScript / Python)
```js
const token = Math.random().toString(36).slice(2);         // ❌ predictable, ~52 bits, seedable
const token = crypto.randomBytes(32).toString('base64url'); // ✅ 256-bit CSPRNG token
```
```python
token = secrets.token_urlsafe(32)   # ✅  (not random.choice / random.random)
```

### Constant-time comparison (Python / Go)
```python
if user_token == stored_token:                 # ❌ early-exit leaks length+prefix (CWE-208)
if hmac.compare_digest(user_token, stored_token):  # ✅ constant-time
```
```go
if hmac.Equal(macA, macB) { ... }              // ✅ verify HMAC in constant time
if subtle.ConstantTimeCompare(a, b) == 1 { ... } // ✅ for tokens/secrets
```

### TLS client — don't disable verification
```python
requests.get(url, verify=False)                # ❌ MITM-able (CWE-295); silences warnings too
requests.get(url, verify="/etc/ssl/ca.pem")    # ✅ verify against trusted CA bundle (or default)
```
```go
tls.Config{InsecureSkipVerify: true}           // ❌ no cert/hostname check
tls.Config{MinVersion: tls.VersionTLS12,       // ✅ pins floor; verifies chain + ServerName
           ServerName: host}
```

### TLS server (Go) — set a sane floor and suites
```go
&tls.Config{
  MinVersion: tls.VersionTLS12,                 // TLS 1.3 negotiated when both support it
  CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
  CipherSuites: []uint16{                       // 1.2 fallback: AEAD + ECDHE (forward secrecy)
    tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
  },
}
```

### Envelope encryption with a KMS (concept, AWS)
```python
# ✅ KMS holds the KEK; ask for a per-record DEK, encrypt locally, store only the wrapped key
resp = kms.generate_data_key(KeyId=KEY_ARN, KeySpec="AES_256")
ct = aesgcm_encrypt(resp["Plaintext"], record)            # use plaintext DEK in-memory only
store(ciphertext=ct, wrapped_dek=resp["CiphertextBlob"], key_id=KEY_ARN, dek_version=1)
del resp["Plaintext"]                                     # zeroize ASAP; never persist the DEK
```
Rotation: rotate the KMS KEK on schedule; store `key_id`/`dek_version` so you can lazily re-encrypt records under the new key without a big-bang migration.

### PII minimization
```sql
-- ❌ storing raw SSN to "look up later"
ssn VARCHAR(11)                                  -- CWE-312 if cleartext
-- ✅ keep only what you need: a keyed lookup hash + last 4 for display
ssn_hmac  BYTEA,        -- HMAC-SHA256(ssn, server_pepper) for equality/search
ssn_last4 CHAR(4)       -- display only; raw SSN never persisted
```

## Checklist
- [ ] No custom crypto; using libsodium/Tink or stdlib well-known primitives only.
- [ ] All symmetric encryption is AEAD (AES-256-GCM or ChaCha20/XChaCha20-Poly1305); auth tag verified before use.
- [ ] Every (key, nonce) pair is unique; nonces from CSPRNG or proven-unique counter; key-rotation threshold defined.
- [ ] No MD5/SHA-1/DES/3DES/RC4/ECB/RSA-1024 anywhere security-relevant.
- [ ] Passwords use Argon2id/scrypt/bcrypt (or PBKDF2≥600k); per-user salt; rehash-on-upgrade path exists.
- [ ] Data integrity/fingerprints use SHA-256+/BLAKE2/HMAC — never MD5/SHA-1.
- [ ] All randomness for keys/IVs/salts/tokens comes from a CSPRNG; no `Math.random`/`random`/`rand`/unseeded `Random`.
- [ ] All secret/MAC/token comparisons are constant-time.
- [ ] TLS ≥1.2 (prefer 1.3); weak protocols/suites disabled; cert + hostname validation never disabled; HSTS set; mTLS for internal service traffic.
- [ ] Data encrypted both in transit and at rest; at-rest keys managed by a KMS with envelope encryption.
- [ ] No keys/secrets in source, config, images, or client bundles; keys per env+purpose; least-privilege IAM; rotation enabled and `key_id` recorded.
- [ ] PII classified, minimized, retention-bounded; secrets/PII redacted from logs, errors, traces, analytics.
- [ ] Decrypt/auth failures return generic errors (no padding/tag/HMAC oracle).
- [ ] No Base64/hex/encoding used as a confidentiality control.
- [ ] Crypto-library params (iterations/cost, mode, key size, curve) set explicitly; no reliance on defaults; library versions pinned.
- [ ] JWT/token algorithm fixed server-side; `alg:none` and RS256↔HS256 confusion rejected; no downgrade to legacy TLS/export ciphers.
- [ ] Breached-password check (HIBP k-anonymity) enforced on registration/change.
- [ ] Crypto inventory (CBOM) and a crypto-agility/PQC migration plan exist for long-lived secrets.
- [ ] CI runs secret scanning, SAST crypto rules, SCA, IaC, and TLS scans with merge gates (see Tooling & CI checks).

## Red flags to grep for
- **Weak algos / modes:** `MD5`, `SHA1`, `\bDES\b`, `RC4`, `Blowfish`, `aes-128-ecb`, `AES/ECB`, `aes-256-cbc`, `createCipher\(` (the keyless legacy API).
- **Weak randomness:** `Math\.random`, `random\.random\(`, `new Random\(`, `\brand\(\)`, `mt_rand`, `srand\(`.
- **Disabled TLS/cert validation:** `verify=False`, `rejectUnauthorized:\s*false`, `InsecureSkipVerify:\s*true`, `CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*0`, `NODE_TLS_REJECT_UNAUTHORIZED`, `ServerCertificateValidationCallback`, `allowAllHostnameVerifier`, `TrustManager` that returns no checks, `MinVersion.*(SSLv3|TLS10|TLS11)`, `ssl_version=.*TLSv1\b`, `ssl\._create_unverified_context`, `NSAllowsArbitraryLoads`, `ALLOW_ALL_HOSTNAME_VERIFIER`.
- **Algorithm downgrade / JWT:** `"alg"\s*:\s*"none"`, `alg.*none`, `verify\(.*algorithms\s*=\s*\[\s*\]`, `PKCS1|PKCS#?1.?v?1\.5`, export/NULL cipher strings.
- **Weak/predictable IDs:** `uuid1\(`, `uuid\.uuid1`, time-seeded or sequential token generation.
- **Unencrypted storage (IaC):** S3 bucket without SSE, `encryption.*=.*false`, RDS/EBS `storage_encrypted\s*=\s*false`, KMS `rotation.*false`, over-broad `kms:\*` key policy.
- **Non-constant-time secret compare:** `token ==`, `==.*hmac`, `==.*signature`, `secret\s*==`, `memcmp\(`, `\.equals\(.*[Tt]oken`.
- **Password hashing misuse:** `sha256(password`, `hashlib\.(md5|sha1|sha256)\(.*pass`, `digest.*password`, PBKDF2 with low iteration counts.
- **Hardcoded keys/secrets:** `AKIA[0-9A-Z]{16}`, `-----BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY-----`, `secret\s*=\s*["']`, `api[_-]?key\s*=\s*["']`, `password\s*=\s*["']`, `Authorization:\s*Bearer\s+[A-Za-z0-9._-]+`.
- **Nonce/IV smells:** `iv = (b?["']0|new byte\[\d+\])` (zero/constant IV), `iv =` reused across calls, hardcoded `nonce`.
- **Cleartext transport:** `http://` for APIs/auth, secrets/PII passed to `console.log`/`logger.*`/`print(`.

## Tooling & CI checks
- **SAST / crypto-misuse:** Semgrep (crypto + secrets rulesets), CodeQL, SonarQube, Snyk Code; **Bandit** (Python weak crypto/RNG), **gosec** (Go `InsecureSkipVerify`, weak rand, hardcoded creds), **find-sec-bugs** (Java), **Brakeman** (Ruby). Good at syntactic patterns (weak RNG, ECB, `InsecureSkipVerify`); weak at semantic flaws like nonce reuse — review those by hand.
- **Secret scanning:** Gitleaks, TruffleHog (verifies live credentials), GitGuardian, detect-secrets, GitHub Secret Scanning + **Push Protection**. Scan PR diffs *and* full history.
- **SCA (vulnerable crypto libs):** Snyk Open Source, Dependabot, OWASP Dependency-Check, Trivy, Grype — fail builds on known-bad crypto libraries.
- **TLS / transport testing:** Qualys SSL Labs, **testssl.sh**, sslyze, `nmap --script ssl-enum-ciphers`, Mozilla Observatory; `mkcert` for local dev certs (never trust-all).
- **Cloud / IaC posture:** Checkov, tfsec/Trivy, Prowler, ScoutSuite — detect unencrypted storage, disabled key rotation, public keys, over-broad KMS policies.
- **PQC / inventory:** CBOM tooling (CycloneDX) to inventory crypto assets for migration.
- **CI gates:** Run secret scanning with push-protection on every PR; gate merges on SAST crypto rules (weak RNG, weak hashes, ECB, `InsecureSkipVerify`, `==` on secrets); fail on SCA-flagged crypto libs; block unencrypted storage / disabled rotation via IaC scans; run a TLS scan against staging (fail on TLS < 1.2, weak ciphers, missing HSTS, expiring certs); enforce a banned-crypto-API lint rule and an approved-algorithm allowlist.
