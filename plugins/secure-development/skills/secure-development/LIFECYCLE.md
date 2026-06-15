# Secure Build Lifecycle — From Scratch to Publish

Every software project — web app, mobile app, cloud service, ML system, OSS library — passes through roughly **9 phases** from empty repo to published artifact, and ~80% of that journey is identical across sectors. Security is **not a tenth phase**: you *overlay* it onto whatever SDLC you already run. NIST's Secure Software Development Framework (SSDF, SP 800-218) is explicitly **not a standalone lifecycle** — it is a set of practices to integrate into any model (Agile, DevOps, Waterfall), precisely because few SDLC models address security in detail ([SSDF project](https://csrc.nist.gov/projects/ssdf); [SP 800-218](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf)). This guide walks the 9 phases, says what a developer **does** at each, how to **prevent** the security failure that phase introduces (tagging the framework mapping inline), which **skill reference file** to open, and the **exit gate** that must pass before moving on. Sector-specific deltas and a phase→reference map follow.

## The 9 Phases

### 1. Plan & Design
- **Do** — Capture functional + security requirements; pick languages/frameworks; sketch architecture, trust boundaries, data flows, and authn/authz model; decide what data you'll hold and its sensitivity; threat-model before a line of code.
- **Prevent the failure** — *Insecure design shipped to prod* (OWASP A04). Design to meet security requirements and mitigate risk — secure by design (SSDF PW.1); do risk/threat modeling, attack modeling, and attack-surface mapping (SSDF PW.1.1; MS SDL #3 design review + threat modeling). Prefer proven, memory-safe languages and vetted frameworks/features over hand-rolled security (MS SDL #2). Define security standards, metrics, and governance up front (MS SDL #1); plan crypto standards (MS SDL #4); use OWASP SAMM to gauge governance maturity and OWASP ASVS to enumerate the verification requirements you'll later test against. Run a lightweight STRIDE pass on every trust boundary (auth, money, PII, file upload, external input).
- **Open** — `references/threat-modeling-and-secure-design.md`, `references/authentication.md`, `references/authorization-and-access-control.md`, `references/data-privacy-and-compliance.md`
- **Exit gate** — A recorded threat model (STRIDE-lite) exists for every trust boundary, with mitigations assigned; data-classification and authz model are written down before scaffolding.

### 2. Scaffold & Configure
- **Do** — `git init`, create the repo, pick CI (GitHub Actions/GitLab/Jenkins), set branch protections, add a base config, `.gitignore`/`.dockerignore`, editor/lint config, and the project skeleton.
- **Prevent the failure** — *Leaked secrets in VCS* and *insecure engineering environment*. Secure the engineering environment from day one (MS SDL #6): enable secret scanning + push protection (gitleaks/TruffleHog) pre-commit **and** in CI; protect `main` (required review, required checks, no force-push, dismiss stale approvals, admins included); require signed/verified commits. Default the CI token to `permissions: contents: read`. This is SSDF **PO** (Prepare the Organization) — toolchain, roles, and a secure dev environment — operationalized in the repo. Add `/.well-known/security.txt` (RFC 9116) to the plan.
- **Open** — `references/secure-sdlc-and-devsecops.md`, `references/secrets-management.md`
- **Exit gate** — Branch protection + secret scanning + push protection are live on the repo; CI token is read-only by default; no secret has ever been committed (history clean).

### 3. Add Dependencies
- **Do** — Add packages (npm/PyPI/Maven/Go/Cargo), pick base images, add GitHub Actions, generate/commit lockfiles.
- **Prevent the failure** — *Vulnerable, malicious, or confused dependencies* (OWASP A06 / 2025 A03 supply-chain). Acquire and maintain well-secured third-party components and verify them throughout their lifecycle: check for publicly known unfixed vulns, automate detection in the toolchain, and obtain provenance such as an SBOM via source/binary composition analysis (SSDF PW.4 / PW.4.4). Map your controls to **OWASP SCVS**'s 6 families — V1 Inventory, V2 SBOM, V3 Build Environment, V4 Package Management, V5 Component Analysis, V6 Pedigree & Provenance. Concretely: commit lockfiles and install frozen (`npm ci`, `--require-hashes`, `--locked`); pin Actions to full commit SHAs and base images by `@sha256:` digest; default `ignore-scripts`; enforce a 3–14 day minimum-release-age/cooldown; scope internal packages to defeat dependency confusion; verify a suggested package actually exists (anti-slopsquatting) before adding it.
- **Open** — `references/dependency-and-supply-chain-security.md`, `references/secure-code-reuse-and-implementation.md`
- **Exit gate** — Lockfile committed; SCA scanner passes (no unfixed HIGH/CRITICAL); every dep/Action/base image pinned to an immutable digest; cooldown/auto-merge guardrails configured.

### 4. Build Features
- **Do** — Write the application code: routes, handlers, business logic, UI, auth flows, file handling, background jobs.
- **Prevent the failure** — *Injection and known vuln classes merged* (OWASP A03). Produce well-secured software (SSDF **PW**): use proven security features/frameworks (MS SDL #2), validate all input and context-encode all output, parameterize queries, build authz checks into every handler, and follow language/framework hardening rules. Code against the **OWASP ASVS** verification requirements you scoped in Phase 1. Threat-model incrementally as new boundaries appear, not just quarterly.
- **Open** — `references/web-application-vulnerabilities.md`, `references/input-validation-and-output-encoding.md`, `references/language-and-framework-pitfalls.md`, `references/business-logic-and-abuse-security.md`, `references/web-security-headers-and-browser-protections.md`
- **Exit gate** — Each PR crossing a trust boundary has a security checklist + threat-model note; SAST runs on the PR and blocks new findings; no injection/authz gaps in changed code.

### 5. Data & Storage
- **Do** — Add the database/schema, ORM, caches, object storage, migrations; decide what's encrypted, what's logged, and retention.
- **Prevent the failure** — *Sensitive data exposure & broken data integrity*. Encrypt sensitive data at rest and in transit with vetted algorithms (MS SDL #4 crypto standards); parameterize every query; enforce row-level/tenant isolation in the data layer; keep secrets in a managed store injected at runtime, never in code/IaC/env; redact PII from logs; set retention/deletion per your data-classification and privacy obligations.
- **Open** — `references/database-security.md`, `references/cryptography-and-data-protection.md`, `references/data-privacy-and-compliance.md`, `references/secrets-management.md`, `references/logging-monitoring-and-error-handling.md`
- **Exit gate** — No plaintext secrets or PII in code/logs; encryption-at-rest + TLS enforced; tenant/row isolation verified on data-access paths; migrations reviewed for accidental exposure.

### 6. Wire APIs & Integrate
- **Do** — Build/consume APIs, webhooks, third-party integrations, message queues, real-time/WebSocket channels, and (increasingly) LLM/agent calls and MCP tools.
- **Prevent the failure** — *Broken access control, SSRF, and abuse at the edges* (OWASP A01/A10). AuthN + authZ on every endpoint and tool call (against the end user, in your code); validate/allowlist outbound URLs (SSRF guard, block metadata ranges); rate-limit per authenticated principal; verify webhook signatures; treat all external responses — including LLM output and tool results — as untrusted input. For LLM/agent features, keep instructions vs. data separated, expose only narrow typed tools, and require human-in-the-loop for irreversible actions.
- **Open** — `references/api-security.md`, `references/authorization-and-access-control.md`, `references/rate-limiting-and-abuse-prevention.md`, `references/realtime-and-websocket-security.md`, `references/ai-llm-application-security.md`, `references/email-security.md`
- **Exit gate** — Every endpoint/integration is authn'd + authz'd and rate-limited; SSRF guard and egress allowlist in place; webhook/signature verification tested; no shared admin creds wielded by an agent.

### 7. Test & Scan
- **Do** — Write unit/integration/e2e tests; run the security toolchain: SAST, SCA, secret scan, IaC/container scan, DAST against a deployed staging build.
- **Prevent the failure** — *Known classes and misconfigurations reaching prod*, and *gates that only warn*. Perform security testing (MS SDL #7); make every gate **block, don't warn** — new/critical findings fail the build, with baselined debt tracked separately. Run cheap fast checks on PR and deep/slow scans on merge and nightly (shift left, keep defense in depth). Re-run skippable local hooks server-side (CI is authoritative). Verify the **scanned artifact is the deployed artifact** (scan by digest).
- **Open** — `references/secure-sdlc-and-devsecops.md`, `references/logging-monitoring-and-error-handling.md`
- **Exit gate** — SAST + SCA + secret + IaC/container scans pass as **blocking** gates; DAST has run against staging; results are traceable to the commit SHA; no `continue-on-error`/`|| true` downgrades on security steps.

### 8. Harden & Package
- **Do** — Build the release artifact (container image, binary, package, APK/IPA); apply runtime hardening; generate SBOM + provenance; sign.
- **Prevent the failure** — *Build/CI compromise and artifact tampering* (SLSA threat model). Secure the software supply chain and the build (MS SDL #5/#6): use ephemeral, isolated runners; never run untrusted code (`pull_request_target` + checkout of head) with secrets; never interpolate untrusted `${{ github.event.* }}` into a `run:` step; scope OIDC trust to an exact `sub`. Generate build **provenance** — the SLSA on-ramp: **SLSA Build L1** = provenance exists; **L2** = build on dedicated hosted infrastructure with *signed* provenance (prevents post-build tampering); **L3** = hardened, isolated build platform (prevents tampering *during* the build). Harden the operational platform of the artifact itself (MS SDL #8): non-root, distroless/minimal, read-only rootfs, digest-pinned base.
- **Open** — `references/secure-sdlc-and-devsecops.md`, `references/dependency-and-supply-chain-security.md`, `references/infrastructure-cloud-and-container-security.md`
- **Exit gate** — SBOM (CycloneDX/SPDX) generated; signed provenance attestation produced (target **SLSA Build L2+**); artifact signed (cosign); build ran on an ephemeral/isolated runner with scoped OIDC.

### 9. Deploy, Publish & Operate
- **Do** — Publish to the registry/store/cloud; deploy to prod; turn on monitoring; run the disclosure + incident process; patch and re-release.
- **Prevent the failure** — *Tampered releases, undetected attacks, and unhandled vulns*. Provide a release-integrity verification mechanism — publish cryptographic hashes on a secured site and code-sign via an established CA (SSDF **PS.2**); consumers must verify signatures/provenance before deploy, pinned by digest. Securely archive each release plus its supporting provenance/SBOM (SSDF **PS.3**). Stand up security monitoring & response (MS SDL #9) and security training (MS SDL #10). Run the SSDF **RV** group (Respond to Vulnerabilities): publish `security.txt` (RFC 9116) so researchers can report, triage and remediate on an SLA, and feed root causes back into design. Continuously monitor the SBOM so a newly disclosed CVE re-flags shipped components.
- **Open** — `references/secure-sdlc-and-devsecops.md`, `references/infrastructure-cloud-and-container-security.md`, `references/logging-monitoring-and-error-handling.md`, `references/data-privacy-and-compliance.md`
- **Exit gate** — Release hashes published + artifact code-signed (PS.2); release + provenance/SBOM archived (PS.3); monitoring/alerting live; `security.txt` + disclosure SLA published; deploy verifies signature by digest before rollout.

## Framework Backbone

- **NIST SSDF — SP 800-218** — practices to integrate into *any* SDLC, in four groups: **PO** Prepare the Organization, **PS** Protect the Software, **PW** Produce Well-Secured Software, **RV** Respond to Vulnerabilities. Key tasks used above: **PW.1 / PW.1.1** (secure-by-design + risk/threat modeling), **PW.4 / PW.4.4** (well-secured third-party components verified across their lifecycle), **PS.2** (release-integrity verification — hashes + code signing), **PS.3** (securely archive each release + provenance). [https://csrc.nist.gov/projects/ssdf] · [https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf]
- **Microsoft SDL — 10 practices** — (1) security standards/metrics/governance; (2) proven security features/languages/frameworks; (3) design review + threat modeling; (4) cryptography standards; (5) secure the software supply chain; (6) secure the engineering environment; (7) security testing; (8) operational platform security; (9) security monitoring & response; (10) security training. [https://www.microsoft.com/en-us/securityengineering/sdl/practices]
- **SLSA — build/release/publish provenance** — generating build provenance is the on-ramp; **Build L1** provenance exists (may be unsigned/forgeable), **Build L2** dedicated hosted infra with *signed* provenance (prevents post-build tampering), **Build L3** hardened isolated build platform (prevents tampering during the build). [https://slsa.dev/] · [https://slsa.dev/spec/v1.2/]
- **OWASP SCVS — 6 control families** — V1 Inventory, V2 SBOM, V3 Build Environment, V4 Package Management, V5 Component Analysis, V6 Pedigree & Provenance. [https://scvs.owasp.org/]
- **NIST SP 800-218A** — augments the SSDF with AI/ML model-development practices (response to EO 14110, finalized July 2024). [https://csrc.nist.gov/projects/ssdf]
- **OWASP SAMM** — software-assurance maturity model for *governance* (how mature your security practices are). [https://owaspsamm.org/]
- **OWASP ASVS** — Application Security Verification Standard: the catalog of *verification requirements* to design and test against. [https://owasp.org/www-project-application-security-verification-standard/]
- **OWASP DSOMM** — DevSecOps Maturity Model: sequences and prioritizes *which* security controls to apply *when* (a matrix of dimensions/sub-dimensions/activities), because security is under-addressed in Agile/DevOps. [https://dsomm.owasp.org/]

> SAMM and ASVS URLs are the canonical OWASP project pages; the framework facts and IDs above are sourced from the cited findings — do not invent additional standard IDs.

## Sector-Specific Steps

These deltas are drawn from this skill's reference files (attributed to the skill, not to external sources).

| Sector | Distinctive extra steps | Publish target | Sector-critical skill reference files |
|---|---|---|---|
| **Web** | CSP/security headers, CSRF, session/cookie hardening, XSS/SQLi/SSRF defense, output encoding per sink | Web server / CDN / edge | `web-application-vulnerabilities.md`, `web-security-headers-and-browser-protections.md`, `input-validation-and-output-encoding.md`, `authentication.md` |
| **Mobile** | Keystore/Keychain storage (no secrets in bundle), TLS + SPKI pinning, App-Link/Universal-Link verification, lock down exported components & `FLAG_IMMUTABLE` PendingIntents, harden WebViews, scan decompiled APK/IPA for secrets, server-verified device attestation | App Store / Play Store | `mobile-application-security.md`, `cryptography-and-data-protection.md`, `secrets-management.md` |
| **Cloud-native & containers** | Least-privilege IAM (no `*`), scoped AssumeRole/OIDC trust, IaC scanning gate, IMDSv2, non-root/distroless/read-only containers, Pod Security `restricted` + default-deny NetworkPolicy, admission policy in enforce mode, patch runc/containerd/kubelet | Container registry / K8s / cloud | `infrastructure-cloud-and-container-security.md`, `secrets-management.md`, `secure-sdlc-and-devsecops.md` |
| **ML / AI / LLM** | Load weights from non-executable formats (`safetensors`, `weights_only=True`), pin model by commit SHA, model scanner gate (no unsafe pickle), separate instructions vs. data, narrow typed tools + per-user authz, egress allowlist, AIBOM, LLM red-team/eval gate; apply **SP 800-218A** AI practices over the SSDF | Model registry / inference endpoint / app | `ai-llm-application-security.md`, `dependency-and-supply-chain-security.md`, `input-validation-and-output-encoding.md` |
| **Data engineering** | Encryption at rest + in transit, parameterized queries, row-level/tenant isolation, PII redaction in logs + pipelines, retention/deletion per privacy law, secrets in a managed store | Warehouse / lake / pipeline | `database-security.md`, `cryptography-and-data-protection.md`, `data-privacy-and-compliance.md`, `logging-monitoring-and-error-handling.md` |
| **Supply-chain / OSS library** | Publish via OIDC/Trusted Publishing (no long-lived tokens) + 2FA, `npm publish --provenance`, generate SBOM + SLSA provenance, sign artifacts (cosign), reserve names to block typosquat/confusion, default `ignore-scripts`, vet maintainers | Public registry (npm/PyPI/etc.) | `dependency-and-supply-chain-security.md`, `secure-code-reuse-and-implementation.md`, `secure-sdlc-and-devsecops.md` |
| **IoT / embedded** | Authenticated/modern crypto with non-exportable keys, signed firmware + secure boot + signed OTA updates, no hardcoded device secrets, minimal attack surface, TLS to backend | Signed firmware image / OTA channel | `cryptography-and-data-protection.md`, `secrets-management.md`, `dependency-and-supply-chain-security.md` |
| **Backend API** | AuthN + per-request authz, rate limiting/abuse prevention, SSRF guard + egress allowlist, webhook signature verification, schema validation on all input, no sensitive data in error responses/logs | API gateway / service mesh / cloud | `api-security.md`, `authorization-and-access-control.md`, `rate-limiting-and-abuse-prevention.md`, `logging-monitoring-and-error-handling.md` |

## Phase → Reference Quick Map

| # | Phase | Open these skill reference files |
|---|---|---|
| 1 | Plan & Design | `threat-modeling-and-secure-design.md`, `authentication.md`, `authorization-and-access-control.md`, `data-privacy-and-compliance.md` |
| 2 | Scaffold & Configure | `secure-sdlc-and-devsecops.md`, `secrets-management.md` |
| 3 | Add Dependencies | `dependency-and-supply-chain-security.md`, `secure-code-reuse-and-implementation.md` |
| 4 | Build Features | `web-application-vulnerabilities.md`, `input-validation-and-output-encoding.md`, `language-and-framework-pitfalls.md`, `business-logic-and-abuse-security.md`, `web-security-headers-and-browser-protections.md` |
| 5 | Data & Storage | `database-security.md`, `cryptography-and-data-protection.md`, `data-privacy-and-compliance.md`, `secrets-management.md`, `logging-monitoring-and-error-handling.md` |
| 6 | Wire APIs & Integrate | `api-security.md`, `authorization-and-access-control.md`, `rate-limiting-and-abuse-prevention.md`, `realtime-and-websocket-security.md`, `ai-llm-application-security.md`, `email-security.md` |
| 7 | Test & Scan | `secure-sdlc-and-devsecops.md`, `logging-monitoring-and-error-handling.md` |
| 8 | Harden & Package | `secure-sdlc-and-devsecops.md`, `dependency-and-supply-chain-security.md`, `infrastructure-cloud-and-container-security.md` |
| 9 | Deploy, Publish & Operate | `secure-sdlc-and-devsecops.md`, `infrastructure-cloud-and-container-security.md`, `logging-monitoring-and-error-handling.md`, `data-privacy-and-compliance.md` |
