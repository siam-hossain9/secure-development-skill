# Email Security

**When this matters** — Any time your app *sends* mail (verification, password reset, magic links, receipts, alerts, contact forms) or builds a message from user-controlled fields, and whenever you own a sending domain. Spoofed mail from your domain phishes your users; CRLF injection turns your sender into a relay; tokens in links leak. This covers domain authentication (SPF/DKIM/DMARC/MTA-STS/BIMI), header/SMTP injection, relay abuse, and safe link/token delivery.

## Threats
- **Domain spoofing / phishing (CWE-290, authentication bypass by spoofing)** — without enforced SPF + DKIM + DMARC, anyone can send `From: you@yourdomain.com`. Attackers phish your users and harvest credentials. OWASP-adjacent to A07 (Identification & Authentication Failures); enables business email compromise (BEC).
- **DNS-layer mail trust failures (CWE-345, insufficient verification of data authenticity)** — SPF/DKIM/DMARC/MTA-STS all live in DNS, so a domain without DNSSEC (or behind a resolver vulnerable to cache poisoning) can have those records spoofed or stripped on the path to a receiver, silently defeating your authentication posture.
- **Email header / SMTP injection (CWE-93, CRLF injection)** — user-controlled fields (display name, subject, contact-form name/email, recipient list) containing `\r\n` let an attacker inject extra headers (`Bcc:`, `Reply-To:`), add recipients, or split the message into a forged body. Classic in PHP `mail()`, raw SMTP strings, and naive template concatenation.
- **Open relay / spam-sending vector (CWE-441, unintended proxy/intermediary)** — endpoints that accept an arbitrary `to` address or recipient list let attackers send mail *as you*, burning your domain reputation and getting you blocklisted. Also enables "email bombing" and using your reset/invite flow as a free spam cannon.
- **Token leakage via `Referer` (CWE-598, CWE-200)** — long-lived reset/verification tokens embedded in URLs leak to third parties through the `Referer` header (when the landing page loads external resources), browser history, proxy logs, and shared links. Account takeover.
- **Cleartext / downgrade SMTP** — opportunistic TLS (`STARTTLS`) can be stripped by an active MITM; without MTA-STS, mail to your domain can be silently downgraded or redirected.
- **Mail content injection / XSS in HTML email** — unsanitized user data rendered into HTML email runs in webmail or is used for spoofed content/links; open redirects in email links launder phishing through your trusted domain.
- **Malicious links/attachments** — executable or active-content attachments, mismatched display-text vs href, URL shorteners that hide destinations, look-alike domains.
- **DMARC report / forensic data exposure** — `ruf` forensic reports can contain message contents/PII; over-broad reporting addresses leak data.

## Real-world incidents
- **Google & Yahoo bulk-sender enforcement (effective Feb 1, 2024)** — both providers began *requiring* authenticated mail for bulk senders (~5,000+ messages/day to Gmail): aligned SPF **and** DKIM, a DMARC record, one-click `List-Unsubscribe`, and spam rates under 0.3%; unauthenticated bulk mail is now rejected, not just spam-foldered. This is the industry-wide driver for the SPF/DKIM/DMARC posture this file prescribes. https://support.google.com/a/answer/81126
- **BIND 9 DNS cache poisoning — CVE-2025-40778 (CVSS 8.6, disclosed Oct 22, 2025)** — recursive resolvers accepted unsolicited / out-of-bailiwick resource records, letting an off-path attacker inject forged DNS data; fixed in 9.18.41 / 9.20.15 / 9.21.14. Because SPF/DKIM/DMARC/MTA-STS all live in DNS, a poisonable resolver can spoof or strip those records in transit — the reason this file insists mail-DNS zones be DNSSEC-signed. https://kb.isc.org/docs/cve-2025-40778

## Secure defaults
- **Publish SPF, DKIM, and DMARC for every sending domain — and every domain you *don't* send from.** Parked/unused domains get an explicit "deny all" so they can't be spoofed.
- **SPF**: list only authorized senders; end with `-all` (hard fail), not `~all`/`?all`, once you're confident. Keep under the 10-DNS-lookup limit (flatten or trim `include:`).
- **DKIM**: sign all outbound mail with a ≥ 2048-bit RSA key (or Ed25519). Use a per-service **selector**, rotate keys periodically, and keep the private key in a secret store/KMS — never in the repo.
- **Meet bulk-sender requirements (Google/Yahoo/Microsoft).** Major mailbox providers now *require* authenticated mail for bulk senders (roughly ≥ 5,000 messages/day): aligned SPF **and** DKIM with a DMARC record, one-click `List-Unsubscribe` (RFC 8058 `mailto:`+`https:` honored within ~2 days) on marketing/bulk mail, and keeping spam complaints under ~0.3%. Unauthenticated bulk mail is now rejected, not just spam-foldered.
- **DMARC at enforcement**: deploy `p=none` only to *observe*, then move to `p=quarantine` and finally **`p=reject`**. Require **alignment** (`adkim`/`aspf`) — DMARC passes only when the SPF- or DKIM-validated domain matches the visible `From:` domain; prefer strict (`s`) for high-value domains. A passing SPF/DKIM on an unrelated domain does *not* satisfy DMARC.
- **MTA-STS + TLS-RPT**: publish an MTA-STS policy (`enforce` mode) so sending servers refuse to deliver to your MX over downgraded/unauthenticated TLS, and TLS-RPT (`_smtp._tls`) to receive failure reports. Consider DANE/TLSA if your DNS is DNSSEC-signed.
- **BIMI (optional, after `p=quarantine`/`reject`)**: publish a BIMI record pointing to an SVG Tiny PS logo; most inbox providers also require a **VMC** (Verified Mark Certificate). BIMI is a brand/trust signal, *not* a security control — it only works once DMARC is enforced.
- **Never string-concatenate headers.** Build messages with a vetted mail library's structured API (`email.message.EmailMessage`, Nodemailer, Go `net/mail`, JavaMail/`MimeMessage`, Symfony Mailer) and let it encode/fold headers.
- **Reject CR/LF in every user-supplied header value** (display name, subject, addresses) defensively, even with a "safe" library. Validate email addresses with a real parser, not a hand-rolled regex.
- **Keep the envelope sender and `From:` app-controlled.** Put the visitor's address in `Reply-To:` (validated), never in `From:` or the SMTP envelope — that's also what keeps SPF/DKIM/DMARC aligned for contact forms.
- **No arbitrary recipients.** Derive `to` from the authenticated user's stored, verified address; never from a request field. Require authentication to send, rate-limit per user/IP and per destination, and cap recipients per message.
- **Use short-TTL, single-use, hashed-at-rest tokens** for verification/reset/magic links (≥ 128-bit CSPRNG, ≤ 15 min for reset). On the landing page, immediately exchange the token for a session and 302-redirect to a token-free URL; set `Referrer-Policy: no-referrer` on those pages. Never log tokens. See `authentication.md`.
- **Link/attachment hygiene**: absolute `https://` links to your canonical domain only; no open redirects (`?next=`/`?url=`) reachable from email; no URL shorteners; sanitize/escape any user content rendered into HTML email; avoid sending executable attachments — prefer authenticated download links.
- **Scope DMARC reporting**: send `rua` aggregate reports to an address you control; be cautious with `ruf` forensic reports (may contain PII/message bodies) and authorize external report receivers correctly.

## Patterns & anti-patterns

**DNS records — SPF + DKIM + DMARC + MTA-STS + TLS-RPT + BIMI (zone file)**
```dns
; SPF — only these senders may use the domain; hard-fail everything else
example.com.            IN TXT "v=spf1 include:_spf.google.com include:sendgrid.net -all"

; DKIM — public key for selector "s1" (private key signs outbound mail)
s1._domainkey.example.com. IN TXT "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0B...AQAB"

; DMARC — enforce reject + strict alignment; aggregate reports only
_dmarc.example.com.     IN TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; "
                               "fo=1; rua=mailto:dmarc-rua@example.com; pct=100"

; MTA-STS — require authenticated TLS to the MX (policy file served over HTTPS)
_mta-sts.example.com.   IN TXT "v=STSv1; id=20260613T120000Z"
; (policy at https://mta-sts.example.com/.well-known/mta-sts.txt:
;   version: STSv1 / mode: enforce / mx: *.example.com / max_age: 604800)

; TLS-RPT — receive TLS delivery-failure reports
_smtp._tls.example.com. IN TXT "v=TLSRPTv1; rua=mailto:tls-rpt@example.com"

; BIMI — brand logo (ONLY meaningful once DMARC is at quarantine/reject; needs VMC)
default._bimi.example.com. IN TXT "v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"

; Parked/unused domain you never send from — deny all + reject
parked.example.            IN TXT "v=spf1 -all"
_dmarc.parked.example.     IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc-rua@example.com"
```

**Header/SMTP injection — never concatenate headers (Python)**
```python
# ❌ INSECURE: \r\n in `name` or `subject` injects Bcc/extra recipients & splits body (CWE-93)
raw = f"From: {name} <noreply@example.com>\r\nSubject: {subject}\r\n\r\n{body}"
smtp.sendmail("noreply@example.com", to_addr, raw)

# ✅ SECURE: structured EmailMessage; app-controlled From; user value only in Reply-To
import re
from email.message import EmailMessage
from email.headerregistry import Address

def no_crlf(v: str) -> str:
    if "\r" in v or "\n" in v:        # belt-and-suspenders even though the API also guards
        raise ValueError("header injection")
    return v

msg = EmailMessage()
msg["From"] = "noreply@example.com"                  # fixed, authenticated sender
msg["To"]   = validated_recipient                    # from the authed user's record, not input
msg["Reply-To"] = str(Address(addr_spec=validate_email(form_email)))  # parsed/validated
msg["Subject"]  = no_crlf(subject)
msg.set_content(body)                                # body is a payload, not a header
smtp.send_message(msg)
```

**Contact form — keep From aligned, validate the reply address (Node / Nodemailer)**
```js
// ❌ INSECURE: visitor address in From breaks SPF/DKIM/DMARC alignment; raw header string
await transport.sendMail({ raw:
  `From: ${form.name} <${form.email}>\r\nSubject: ${form.subject}\r\n\r\n${form.message}` });

// ✅ SECURE: From is your authenticated domain; visitor goes in replyTo; CRLF stripped
import isEmail from "validator/lib/isEmail.js";
const strip = (s) => String(s).replace(/[\r\n]+/g, " ").trim();
if (!isEmail(form.email)) throw new Error("invalid address");
await transport.sendMail({
  from:    "Contact Form <noreply@example.com>",   // DMARC-aligned, signed by DKIM
  to:      "support@example.com",                  // fixed internal inbox, never user input
  replyTo: form.email,                             // validated; lets staff reply to visitor
  subject: strip(form.subject),
  text:    form.message,                           // body, not a header
});
```

**No open relay — authenticated send to the user's own verified address (TypeScript)**
```ts
// ❌ INSECURE: attacker controls recipient list → spam relay, email bombing
app.post("/notify", (req, res) => sendMail({ to: req.body.recipients, ...req.body }));

// ✅ SECURE: auth required, recipient derived server-side, rate-limited, single recipient
app.post("/notify", auth, rateLimit({ windowMs: 60_000, max: 5 }), async (req, res) => {
  const user = await db.user.findFirst({ where: { id: req.user.id, emailVerified: true } });
  if (!user) return res.sendStatus(403);
  await sendMail({ from: "noreply@example.com", to: user.email, subject: "...", text: "..." });
  res.sendStatus(202);
});
```

**Reset link — short-TTL single-use token, no Referer leak (Python/Flask)**
```python
# ❌ INSECURE: long-lived token in URL, lands on a page that leaks it via Referer
link = f"https://example.com/reset?token={user.id}-{long_lived_jwt}"

# ✅ SECURE: 128-bit CSPRNG token, hashed at rest, 15-min TTL, single-use, then redirect away
import secrets, hashlib
token = secrets.token_urlsafe(32)
db.save_reset(user.id, hashlib.sha256(token.encode()).hexdigest(), ttl=900)  # store the HASH
send_email(user.email, f"https://example.com/reset/{token}")

@app.get("/reset/<token>")
def land(token):
    rec = db.consume_reset(hashlib.sha256(token.encode()).hexdigest())  # single-use + TTL check
    if not rec: abort(400)
    session["reset_uid"] = rec.user_id            # exchange token for session...
    resp = redirect("/reset/form")                # ...then 302 to a token-free URL
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp
```
> See `authentication.md` for token entropy, hashing, single-use, and session-invalidation rules; `web-security-headers-and-browser-protections.md` for `Referrer-Policy`.

## Tooling & CI checks
- **DMARC / record monitoring**: continuously ingest `rua` aggregate reports and watch for record drift with a DMARC analyzer (dmarcian, Red Sift OnDMARC, Valimail, Postmark DMARC). Validate live records with `dig`/MXToolbox or Google Admin Toolbox CheckMX.
- **Scheduled DNS-record CI job**: a recurring pipeline that re-checks SPF (`-all`, ≤ 10 lookups), a published DKIM selector key (≥ 2048-bit), DMARC, and MTA-STS/TLS-RPT for every sending and parked domain — **fail/alert on `p=none` left in prod, `+all`/`~all`, a missing `rua=`, or a vanished DKIM key**. Catches accidental DNS edits and expired/rotated-out selectors.
- **Mail-DNS scanners**: `checkdmarc` and `dmarc-cat` for SPF/DKIM/DMARC parsing; `internet.nl` / Hardenize / Mozilla Observatory for an external posture grade including STARTTLS, MTA-STS and DNSSEC.
- **SAST/secret rules** in CI to block the code red-flags below (header concatenation, raw-message sends, user input in `From:`/recipients) via Semgrep/CodeQL custom rules.
- **DNSSEC-sign the zone** that hosts your mail records so SPF/DKIM/DMARC/MTA-STS lookups themselves can't be spoofed (complements MTA-STS, which is HTTPS-anchored).
- Standards to map against: RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT), RFC 8058 (one-click unsubscribe), DNSSEC RFC 4033–4035, OWASP ASVS V9 (Communications) and MASVS-NETWORK for mobile clients.

## Checklist
- [ ] SPF published with `-all`; under 10 DNS lookups; lists only authorized senders.
- [ ] DKIM signing enabled, ≥ 2048-bit RSA (or Ed25519), per-service selector, private key in KMS/secret store, rotated.
- [ ] DMARC at `p=reject` (or `quarantine`) with `rua` reporting; alignment (`adkim`/`aspf`) understood, strict for high-value domains.
- [ ] MTA-STS in `enforce` mode + TLS-RPT configured; DANE/TLSA if DNSSEC-enabled.
- [ ] BIMI only after DMARC enforcement, with a VMC where required (treated as branding, not security).
- [ ] Parked/non-sending domains have `v=spf1 -all` and DMARC `p=reject`.
- [ ] All messages built via a vetted library's structured API; zero header string-concatenation.
- [ ] CR/LF rejected in every user-supplied header field (name, subject, addresses); addresses validated by a real parser.
- [ ] `From:`/envelope sender is app-controlled and DMARC-aligned; visitor address only in validated `Reply-To:`.
- [ ] Sending requires authentication; recipients derived server-side from verified user records — never request fields.
- [ ] Per-user/IP/destination rate limits and a recipients-per-message cap; no arbitrary recipient/Bcc injection.
- [ ] Verification/reset tokens: ≥ 128-bit CSPRNG, hashed at rest, single-use, short TTL, never logged.
- [ ] Landing pages exchange token → session then 302 to a token-free URL; `Referrer-Policy: no-referrer` set.
- [ ] Email links are absolute `https://` to the canonical domain; no open redirects; no URL shorteners.
- [ ] User content in HTML email is escaped/sanitized; no executable attachments (use authenticated download links).
- [ ] DMARC `ruf` forensic reporting scoped/limited for PII; report receivers authorized correctly.
- [ ] Bulk/marketing mail meets provider rules: aligned SPF+DKIM, one-click `List-Unsubscribe` (RFC 8058), spam complaints under ~0.3%.
- [ ] DMARC `rua` reports continuously monitored; a scheduled CI job re-validates SPF/DKIM/DMARC/MTA-STS records and alerts on drift or `p=none`.
- [ ] Mail-record DNS zone is DNSSEC-signed (so SPF/DKIM/DMARC lookups can't be spoofed in transit).

## Red flags to grep for
- Header concatenation / raw SMTP: `"From: " +`, `f"Subject: {`, `\r\nBcc:`, `\nCc:`, `headers .*+.*\$_`, `String.format("From:`, building a full message with `+`/template before `sendmail`/`SMTP`.
- PHP injection classics: `mail($to, $subject, $body, $headers)` with request data in `$headers`/5th arg; `mail(.*\$_(GET|POST|REQUEST)`; `additional_headers` from input.
- Library APIs bypassed: `sendmail(`, `smtplib` with a hand-built string, Nodemailer `{ raw: ` from user input, `transport.sendMail({ to: req.`.
- Missing CRLF/address validation: subject/name/`Reply-To` set directly from `req.body`/`$_POST`/`request.form` with no `replace(/[\r\n]/`/`strip`/parser; email checks via naive `/.+@.+/` regex.
- Open-relay shape: `to: req.body`, `recipients = request.`, loops sending to a user-supplied list, no `auth`/`rateLimit`/`@login_required` on a send endpoint.
- Token leakage: `?token=`/`?reset=`/`?code=` long-lived values in links; JWT in a GET reset link; tokens written to logs; landing page with no redirect and no `Referrer-Policy`.
- DNS/config tells: `v=spf1 .*~all`/`?all`/`+all`, `p=none` left in prod, `adkim`/`aspf` absent where strictness matters, DKIM key `p=` from a 1024-bit key, no `_mta-sts`/`_smtp._tls` records, BIMI present while DMARC is `p=none`. Also: `v=DMARC1` record with no `rua=` (nobody is watching), and a mail domain with no DNSSEC (`DS`/`RRSIG`) so its auth records can be spoofed.
- Bulk-sender gaps: marketing/bulk send paths with no `List-Unsubscribe`/`List-Unsubscribe-Post: List-Unsubscribe=One-Click` header; unauthenticated bulk send (no DKIM signer wired up) to a large recipient list.
- Link/content risk: `<a href="` built from unescaped user input in HTML email, redirect endpoints (`/redirect?url=`, `next=`) referenced in templates, attachment of `.exe`/`.scr`/`.js`/`.html`, URL-shortener domains in outbound mail.
