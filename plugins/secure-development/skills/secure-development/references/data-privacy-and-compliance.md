# Data Privacy & Compliance

**When this matters** — Any feature that collects, stores, processes, transmits, logs, or shares data about an identifiable person (signup forms, analytics, payments, health/biometric data, location, device IDs, cookies, support tickets, ML training sets). Also triggers on data exports, account deletion, third-party SDKs/pixels, and cross-region replication.

> Engineering guidance only — not legal advice. When jurisdiction, lawful basis, or contracts are in question, escalate to counsel/DPO. Your job is to build systems that make compliance *possible and verifiable*.

## Threats
- **Over-collection / scope creep** — storing fields "just in case" with no purpose; violates data minimization & purpose limitation. Each extra field is breach blast-radius.
- **PII in logs / traces / analytics** — emails, tokens, SSNs, full card numbers leaking into stdout, APM, error trackers (Sentry), or LLM prompts. CWE-532 (Insertion of Sensitive Information into Log File).
- **Cleartext / weakly protected sensitive data** — CWE-311 (Missing Encryption), CWE-312 (Cleartext Storage), CWE-319 (Cleartext Transmission).
- **Undeletable data** — no way to honor erasure (RTBF); PII fanned out to caches, search indexes, backups, data warehouses, third parties with no deletion path.
- **Re-identification of "anonymized" data** — pseudonymized or weakly aggregated datasets joined back to identity. k-anonymity/l-diversity failures; CWE-202 (Exposure Through Discrepancy).
- **Consent bypass** — trackers/cookies firing before consent; pre-checked opt-in boxes; bundled consent; ignoring Global Privacy Control / Do-Not-Sell signals.
- **Unlawful cross-border transfer** — data silently replicated to a region without a transfer mechanism (SCCs, adequacy), often via a CDN/log sink/managed DB default region.
- **Uncontrolled third-party sharing** — sending PII to ad pixels, session-replay tools, or sub-processors with no DPA, no record, and no user disclosure.
- **Broken access on data-subject endpoints** — DSAR/export/delete APIs leaking *other* users' data. OWASP API Top 10 2023 API1 (BOLA), API3 (Broken Object Property Level Authorization). CWE-639.
- **Excessive data exposure in serializers** — returning the whole ORM/user object (password hash, SSN, internal flags, other users' fields) instead of a field allowlist. CWE-359 (Exposure of Private Personal Information), CWE-200; OWASP API3:2023 (BOPLA / excessive data exposure).
- **Soft-delete masquerading as erasure** — `is_deleted`/`deleted_at`/`acts_as_paranoid` flips a flag but the row, plus copies in backups, replicas, caches, search, queues, logs, and processors, all survive. CWE-212 (Improper Removal of Sensitive Information Before Storage or Transfer).
- **Production PII in dev/test/CI** — seeding lower environments, fixtures, demos, or CI snapshots with real personal data; multiplies breach surface and uncontrolled copies outside the inventory.
- **PII in ML training sets / LLM prompts** — training on raw identifiers (model memorization/leakage) or sending PII to external LLM/embedding APIs in prompts. OWASP LLM02:2025 (Sensitive Information Disclosure).
- **Missing breach detectability** — no audit trail to scope what PII was accessed/exfiltrated, making notification timelines (e.g. GDPR 72h) impossible to meet.

## Real-world incidents

- **TikTok / Irish DPC (€530M, 2 May 2025)** — Irish regulator fined TikTok for unlawful transfers of EEA user data to China (remote access by China-based staff without an effective transfer mechanism) plus failing to name China as a recipient — the cross-border-transfer and residency control this file enforces. https://www.dataprotection.ie/en/news-media/latest-news/irish-data-protection-commission-fines-tiktok-eu530-million-and-orders-corrective-measures-following
- **Sephora / California AG (US$1.2M, 24 Aug 2022)** — first public CCPA settlement: Sephora sold personal information without disclosure and ignored user-enabled Global Privacy Control opt-out signals — the consent/GPC and "don't sell without disclosure or honoring opt-out" defaults here. https://oag.ca.gov/news/press-releases/attorney-general-bonta-announces-settlement-sephora-part-ongoing-enforcement

## Secure defaults
- **Default to collecting nothing.** Add a field only when tied to a documented purpose. Prefer derived/transient over stored; prefer aggregate over row-level.
- **Classify every field at definition time.** Tag schema columns/DTOs as `public | internal | PII | sensitive-PII | PHI | PCI`. Drive encryption, logging, retention, and access from the tag.
- **Never log raw PII/secrets.** Redact or hash before logging. Allowlist fields into logs; do not blocklist.
- **Encrypt in transit (TLS 1.2+ everywhere) and at rest.** Field-level / application-layer encryption for sensitive-PII, PHI, and anything you would not want in a leaked backup.
- **Minimize PCI scope: do not store PANs.** Tokenize via the payment processor (Stripe/Braintree/Adyen). Never store CVV. Storing PANs pulls you into PCI-DSS SAQ-D — avoid it.
- **Make deletion a first-class operation.** Every PII store (DB, cache, search index, blob store, warehouse, queue, third party) must expose a delete path keyed by subject ID. Track them in a data inventory/RoPA.
- **Crypto-shred where hard deletion is impractical.** Encrypt per-subject (or per-tenant) data under a unique key in KMS/vault; on erasure, destroy the key so backups/replicas/immutable stores become unrecoverable without rewriting them.
- **Allowlist API responses with explicit DTOs/serializers.** Never serialize the raw entity (`res.json(user)`, `__all__`, `.toJSON()`). Map to a deny-by-default DTO that exposes only the required fields; project columns instead of `SELECT *`.
- **Never use production PII in dev/test/CI.** Use synthetic data (Faker) or robustly anonymized snapshots; scan fixtures/seeds for real PII.
- **Treat LLM/AI pipelines as a data export.** Minimize and scrub PII before training or prompting; require a DPA + approval before any PII reaches an external LLM/embedding endpoint; prefer pseudonymized/aggregate inputs.
- **Set a TTL/retention on every PII dataset.** Define max retention per purpose; enforce with automated jobs (DB TTL, lifecycle policies, scheduled purges). No "keep forever" defaults.
- **Capture consent as an event, not a boolean.** Store `{purpose, granted, version, policy_text_version, timestamp, source, ip/ua}`. Default state is "no consent." Re-prompt on policy version bump.
- **Block non-essential tags/cookies until consent.** Strictly-necessary cookies only by default; load analytics/ads/replay scripts *after* opt-in. Honor GPC / DNT as opt-out.
- **Pin and document data residency.** Choose explicit regions for DBs, queues, logs, backups, and CDNs. Know where every PII copy physically lives before shipping.
- **Gate every DSAR/export/delete endpoint on strong authZ.** Verify the requester owns the subject record; never trust a client-supplied user ID alone.
- **Maintain an audit log of access to sensitive data** (who, what, when, why) to enable breach scoping and notification.
- **Sign a DPA before sending PII to any third party**, record it as a sub-processor, and disclose in the privacy policy.

## Patterns & anti-patterns

### Data classification drives behavior (TypeScript)
```ts
// ❌ Flat schema, no idea what's sensitive, everything serialized everywhere
interface User { id: string; email: string; ssn: string; marketingOptIn: boolean }

// ✅ Classify at the type level; redact + serialize from the classification
const SENSITIVE = new Set(["email", "ssn", "dob", "phone"]);
function toLogSafe<T extends object>(u: T): Partial<T> {
  return Object.fromEntries(
    Object.entries(u).map(([k, v]) => [k, SENSITIVE.has(k) ? "[REDACTED]" : v]),
  ) as Partial<T>;
}
logger.info("user updated", toLogSafe(user)); // email/ssn never hit the log sink
```

### Don't leak PII into logs / error trackers (Python)
```python
# ❌ PII and tokens land in logs, APM, and Sentry breadcrumbs
logging.info("login for %s pw=%s token=%s", email, password, session_token)

# ✅ Structured, allowlisted, keyed-HMAC pseudonym (NOT a bare hash)
# An unsalted sha256(email) is trivially reversible (low entropy => enumeration / rainbow tables).
# Use a keyed HMAC with a server-side secret pepper so logs aren't reversible without the key.
logging.info("login", extra={"user_hash": hmac_sha256(PEPPER, email.lower()), "ok": True})
# Still personal data: pseudonymized (re-linkable via the pepper), not anonymized.
# Store PEPPER as a secret (KMS/vault), never log it, and rotate it carefully.
# And scrub at the boundary too:
sentry_sdk.init(send_default_pii=False, before_send=scrub_pii)
```

### Tokenize payments — never store the PAN (Node/Stripe)
```js
// ❌ Storing card data => full PCI-DSS SAQ-D scope + huge liability
await db.cards.insert({ userId, pan: req.body.cardNumber, cvv: req.body.cvv });

// ✅ Card never touches your server; you store an opaque token
const pm = req.body.paymentMethodId;            // created client-side via Stripe.js
const customer = await stripe.customers.create({ payment_method: pm });
await db.users.update(userId, { stripeCustomerId: customer.id }); // no PAN, no CVV
```

### Erasure that actually reaches every copy (Python)
```python
# ❌ "Deletes" the row only; PII survives in cache, search, warehouse, vendor
def delete_user(uid): db.users.delete(uid)

# ✅ Fan-out deletion across the data inventory, then verify
def erase_subject(uid: str):
    db.users.anonymize(uid)            # null PII or replace with tombstone
    cache.delete(f"user:{uid}")
    search_index.delete(uid)
    warehouse.enqueue_delete("users", uid)   # propagate to analytics store
    stripe.customers.delete(stripe_id(uid))  # third parties via their API
    audit.log("erasure", subject=uid, scope=["db","cache","search","warehouse","stripe"])
```

### Consent as a versioned event, gating tags (TS + DB)
```ts
// ❌ Single boolean, no version, no proof, no purpose
user.cookiesAccepted = true;

// ✅ Append-only consent record; load scripts only for granted purposes
await db.consents.insert({
  subjectId, purpose: "analytics", granted: true,
  policyVersion: "2026-02", source: "banner", ts: new Date(), ip, ua,
});
if (await hasConsent(subjectId, "analytics") && !globalPrivacyControl) loadAnalytics();
```

### Pseudonymize vs anonymize — know the difference (SQL)
```sql
-- ❌ "Anonymized" but email is just a reversible hash + rare DOB/zip => re-identifiable
SELECT md5(email) AS uid, dob, zip, diagnosis FROM patients;

-- ✅ Pseudonymized: keyed token, key stored separately (still personal data!)
SELECT hmac_sha256(email, :pepper) AS pseudo_id, diagnosis FROM patients;
-- ✅ Anonymized for release: generalize quasi-identifiers to enforce k-anonymity
SELECT age_bucket(dob) AS age, left(zip,3) AS zip3, diagnosis
FROM patients GROUP BY 1,2,3 HAVING count(*) >= 5;  -- suppress small cells
```
> Pseudonymization keeps data in scope of GDPR/CCPA (re-linkable via key). Only true anonymization (irreversible, non-re-identifiable) leaves scope. Don't claim "anonymized" for hashed PII.

### Authorize data-subject endpoints (Express)
```js
// ❌ BOLA: returns/deletes any user's data by id (OWASP API1:2023, CWE-639)
app.get("/api/export/:userId", (req, res) => res.json(exportUser(req.params.userId)));

// ✅ Bind the subject to the authenticated principal
app.get("/api/me/export", requireAuth, (req, res) => res.json(exportUser(req.user.id)));
```

### Allowlist response fields — don't serialize the whole entity (Express + DRF)

```js
// ❌ Excessive exposure: leaks password hash, internal flags, other fields (CWE-359, API3:2023)
app.get("/api/me", requireAuth, (req, res) => res.json(getUser(req.user.id)));
```

```python
# ❌ Serializer returns every column
class UserSerializer(ModelSerializer):
    class Meta: model = User; fields = "__all__"
# ✅ Explicit allowlist (deny-by-default); project only what's needed in the query too
class UserSerializer(ModelSerializer):
    class Meta: model = User; fields = ["id", "display_name", "email_masked"]
```

### Pin data residency / transfer awareness (IaC)
```hcl
# ❌ Implicit default region; logs+backups may cross borders silently
resource "aws_s3_bucket" "user_uploads" {}

# ✅ Pin region on the provider (S3 has no bucket-level "region" arg), lifecycle expiry for retention
provider "aws" { region = "eu-west-1" }                                 # EU data stays EU
resource "aws_s3_bucket" "user_uploads" {}
resource "aws_s3_bucket_lifecycle_configuration" "ttl" {
  rule { id = "purge-90d"; status = "Enabled"; expiration { days = 90 } }
}
# Document the transfer mechanism (SCCs/adequacy) if any vendor/region is non-EU.
```

## Checklist
- [ ] Every collected field maps to a documented purpose and a lawful basis; no "just in case" data.
- [ ] Schema fields are classified (`PII / sensitive-PII / PHI / PCI`) and the tag drives encryption + logging + retention.
- [ ] No raw PII, secrets, tokens, or card data in logs, error trackers, analytics events, or LLM prompts (allowlist verified).
- [ ] Sensitive data encrypted in transit (TLS 1.2+) and at rest; field-level encryption for sensitive-PII/PHI.
- [ ] No PANs/CVV stored; payments tokenized through the processor.
- [ ] A data inventory / RoPA lists every system holding PII, including caches, search, warehouse, backups, queues, and third parties.
- [ ] Erasure (RTBF) reaches every store in the inventory and is verifiable; backups have a documented expiry/exclusion approach.
- [ ] Access (DSAR) and portability exports are implemented in a machine-readable format and scoped to the authenticated subject.
- [ ] Retention/TTL defined per dataset and enforced by automated jobs/lifecycle policies.
- [ ] Consent stored as versioned events per purpose; non-essential cookies/tags blocked until opt-in; GPC/DNT honored.
- [ ] Data residency/region pinned for DB, logs, backups, CDN; cross-border transfers have a documented mechanism.
- [ ] Each third-party recipient has a signed DPA, is recorded as a sub-processor, and is disclosed in the privacy policy.
- [ ] Audit logging of sensitive-data access exists and is sufficient to scope a breach and meet notification deadlines (e.g. 72h).
- [ ] DSAR/export/delete endpoints tested for BOLA/IDOR (cannot access another subject's data).
- [ ] API responses use explicit DTO/serializer allowlists (no raw entity, no `__all__`, no `.toJSON()`); queries project columns, not `SELECT *`.
- [ ] Erasure is a hard delete or crypto-shred (not just a soft-delete flag); backup/replica/immutable-store strategy documented.
- [ ] No production PII in dev/test/staging/demo or CI fixtures/seeds; synthetic or anonymized data only.
- [ ] No raw PII sent to external LLM/embedding APIs or ML training sets without minimization, scrubbing, a DPA, and approval (OWASP LLM02:2025).

## Red flags to grep for
- Logging PII: `log.*(email|ssn|password|token|card|dob|phone)`, `console.log(req.body`, `print(.*user`, `send_default_pii=True`.
- Stored card data / weak crypto: `cardNumber`, `\bpan\b`, `cvv`, `md5(`, `sha1(`, `Math.random()` for IDs/tokens.
- Hardcoded / unrestricted data flows: `select *`, broad `SELECT \*` over PII tables, `*` field projections in exports.
- Consent/cookie issues: `setCookie`/`document.cookie` before consent check; analytics/pixel `<script>` (`googletagmanager`, `fbq(`, `gtag(`, `hotjar`, `fullstory`, `segment`) loaded unconditionally; `checked` on opt-in inputs by default.
- Missing authZ on subject endpoints: route params like `/:userId`, `/user/:id` on export/delete handlers; `req.params.userId` used in a query without an ownership check.
- Residency/transfer blind spots: cloud resources with no explicit `region`/`location`; default-region SDK clients; third-party API base URLs in a different jurisdiction.
- No retention: PII tables/buckets with no TTL, no lifecycle rule, no purge job; `// TODO: delete later`.
- Re-identification risk: `anonymized` / `anonymize` naming on a reversible hash; joins between an "anonymous" dataset and an identity table.
- Third-party leakage: PII in query strings to external domains; `Sentry`/`Datadog`/`LogRocket`/`mixpanel` init without scrubbing; sending full request bodies to webhooks.
- Excessive exposure: `res.json(user)`, `return user`, `fields = '__all__'`, `.toJSON()`, `__dict__`, `JsonConvert.SerializeObject(entity`, `serialize.*all`.
- Soft-delete instead of erasure: `is_deleted`, `deleted_at`, `acts_as_paranoid`, `paranoia`, `@SQLDelete`, `soft_?delete`.
- Sensitive field names to classify/encrypt/retain: `(ssn|social_security|passport|national_id|tax_id|dob|date_of_birth|iban|sort_code|driver_?licen[cs]e|biometric|fingerprint|medical|health|diagnosis|ethnicity|religion|sexual_orientation|geolocation)`.
- PII into AI/LLM: raw PII in prompts to `api.openai.com`/embedding endpoints; identifiers in training datasets; `fixtures`/`seeds`/`demo` files containing real emails/SSNs.

## Tooling & CI checks

- **PII discovery / DSPM / classification:** Microsoft Presidio (OSS detect + anonymize), AWS Macie, Google Cloud Sensitive Data Protection (Cloud DLP), Microsoft Purview, BigID, Nightfall. Data catalogs (OpenMetadata, DataHub, Apache Atlas) for lineage/auto-classification and ROPA.
- **SAST for privacy bugs:** Semgrep/CodeQL custom rules for PII-in-logs, full-entity serializers, `SELECT *`, and `fields='__all__'`. Run Presidio in CI to scan PR diffs, fixtures, and seed data and block real PII entering the repo.
- **Privacy ops / consent / DSAR:** OneTrust, Osano, Transcend, DataGrail, Ketch for consent (incl. GPC) and subject-request automation.
- **Anonymization / differential privacy:** ARX, Amnesia, Google Differential Privacy, OpenDP, Tumult Analytics for provable de-identification before data leaves the trust boundary.
- **Tokenization / crypto-shredding:** HashiCorp Vault transform, Piiano Vault, cloud KMS envelope encryption with per-subject keys.
- **CI gates:** require any new personal-data column to declare a lawful basis + retention period; block PRs adding a new third-party SDK/endpoint or non-approved cloud region without a DPA reference (data-egress/residency check); verify a TTL/lifecycle policy exists for every new datastore; trigger a DPIA/privacy review for high-risk processing (new data categories, profiling, special-category, large-scale).
