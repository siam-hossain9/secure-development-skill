# Secrets Management

**When this matters** — Any code that authenticates to a service or decrypts data: API keys, DB connection strings, OAuth client secrets, TLS private keys, JWT signing keys, webhook signing secrets, SSH keys, cloud IAM credentials, encryption keys. Triggered the moment you touch config files, `.env`, CI pipelines, IaC, Dockerfiles, or any `Authorization:` header.

## Threats
- **Hardcoded credentials** (CWE-798) — secrets in source, then leaked via repo clones, forks, npm/PyPI publishes, container layers, or stack traces. The #1 source of breaches.
- **Secrets committed to VCS** (CWE-540) — even after `git rm`, they live forever in history and on every clone/fork/CI cache. Public-repo keys are scraped and abused within minutes.
- **Insufficient credential expiration** (CWE-613) — long-lived static keys never rotated; one leak = indefinite access.
- **Cleartext storage / transmission** (CWE-312/319) — secrets in logs, error pages, browser localStorage, query strings, env dumps, crash reporters (Sentry), or APM traces.
- **Over-scoped tokens** (CWE-250/272) — a key with `admin:*` used for a read-only task; blast radius = everything. Maps to OWASP API Top 10 2023 API5 (BFLA) / API2 (Broken Auth).
- **Secrets in build artifacts** — baked into Docker `ENV`/`ARG`, embedded in frontend JS bundles, present in source maps, or in `docker history` layers.
- **CI/CD exfiltration** — malicious dependency or PR reads `env`/`secrets` context; `pull_request_target`, forked-PR workflows, or `printenv` leaking masked secrets to logs (supply-chain, OWASP Top 10 2021 A08).
- **Side-channel exposure** — secrets passed as CLI args visible in `ps`/`/proc/<pid>/cmdline`, in shell history, or readable from `/proc/<pid>/environ` by co-located processes.
- **Insecure defaults / shared secrets** — default passwords, secrets shared across dev/stage/prod so a non-prod leak compromises prod.
- **Hard-coded passwords & crypto keys** (CWE-259/CWE-321) — embedded login passwords or symmetric/signing keys; a single static value baked into every deployment, unrotatable without a code change.
- **Insufficiently protected credentials** (CWE-256/CWE-522) — passwords/tokens stored in plaintext or reversible/weak encoding (base64, ROT, app config), recoverable by anyone with read access.
- **Secrets in logs & debug output** (CWE-532/CWE-215) — `set -x`, verbose HTTP (`curl -v` dumping `Authorization`), full `env` dumps, or debug endpoints writing secrets into CI/app logs that are often world-readable.
- **AI-assistant–emitted secrets** — code completions from AI coding tools paste real-looking (sometimes real) keys, committed without review; the fastest-growing leak class. Maps to OWASP NHI Top 10 2025 **NHI2: Secret Leakage** and CICD-SEC-6 (Insufficient Credential Hygiene).

## Real-world incidents
- **tj-actions/changed-files supply-chain compromise (CVE-2025-30066, Mar 2025)** — an attacker retagged the popular GitHub Action's version tags to a malicious commit that scraped runner memory and dumped CI/CD secrets (AWS keys, GitHub PATs, npm tokens, private RSA keys) into publicly readable workflow logs across ~23,000 repos; root cause is unpinned floating tags + secrets reachable in CI logs, which SHA-pinning and OIDC prevent. https://www.wiz.io/blog/github-action-tj-actions-changed-files-supply-chain-attack-cve-2025-30066
- **Toyota T-Connect access-key leak (disclosed Oct 2022)** — a subcontractor published T-Connect source containing a hardcoded data-server access key to a public GitHub repo, exposed Dec 2017–Sept 2022 (~5 years), risking data of ~296,000 customers; root cause is a secret committed to VCS, which `.gitignore` + pre-commit/history scanning prevents. https://blog.gitguardian.com/toyota-accidently-exposed-a-secret-key-publicly-on-github-for-five-years/
- **Internet Archive Zendesk breach (Oct 2024)** — attackers reused exposed-but-unrotated API tokens (a GitLab token had earlier leaked source and a 31M-user DB) to reach the Zendesk support platform and 800K+ tickets; root cause is failure to rotate known-exposed credentials — exactly the "revoke/rotate first" gap this file's leak runbook closes. https://www.bleepingcomputer.com/news/security/internet-archive-breached-again-through-stolen-access-tokens/

## Secure defaults
- **Never hardcode a secret.** No literals in source, tests, fixtures, comments, READMEs, or commit messages. Treat any string that looks like a key as production-live.
- **Load secrets at runtime** from a secret manager or injected env vars — never from a file committed to the repo.
- **`.env` is local-dev only.** Add `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `id_rsa`, `credentials.json` to `.gitignore` *before* the first commit. Commit a `.env.example` with **empty** placeholder values only.
- **Prefer short-lived, dynamically-issued credentials** over static keys: OIDC federation (GitHub Actions → AWS/GCP/Azure with no stored key), Vault dynamic secrets, STS `AssumeRole`, workload identity. Target TTLs of minutes-to-hours.
- **Scope every token to least privilege** (NIST AC-6): minimum actions, minimum resources, minimum environment. Use fine-grained PATs, per-service IAM roles, and resource-scoped keys — never a root/org-admin token for app workloads.
- **Rotate on a schedule and on every suspected exposure.** Automate rotation (manager-driven) so it requires no code change. Keep rotation possible without downtime (dual-key/overlap support).
- **Use distinct secrets per environment** (dev/stage/prod) and per service. Never reuse.
- **Never log secrets.** Redact before logging; scrub from error reporters; keep secrets out of URLs/query strings and out of crash dumps.
- **Don't pass secrets as command-line arguments.** Use env vars, files (with restrictive perms `chmod 600`), or stdin.
- **Encrypt secrets at rest** (KMS-backed) and require TLS in transit. Keep encryption keys in a KMS/HSM, separate from the data they protect.
- **Scan for secrets in CI and pre-commit** (gitleaks / trufflehog) and block merges on findings. Enable provider-side push protection (GitHub Secret Scanning).
- **Keep secrets out of the frontend.** Anything shipped to a browser/mobile client is public — proxy third-party calls through a backend.
- **Pin third-party CI actions/dependencies to immutable commit SHAs**, not floating tags (`@v1`, `@main`). A retagged or compromised action runs with your pipeline's secret access; SHA pinning blocks silent malicious updates.
- **Encrypt secrets in IaC, never store plaintext.** Use SOPS/age, Sealed Secrets, or External Secrets Operator for Kubernetes; use an encrypted remote Terraform state backend (state holds plaintext secrets) and keep secrets out of `*.tfvars` committed to the repo.
- **Review AI-generated code for secrets** before commit — treat completions like untrusted paste; run the same pre-commit scan over them.

## Patterns & anti-patterns

**Node / TypeScript — config loading**
```ts
// ❌ hardcoded, ships in the bundle, lives in git history
const stripe = new Stripe("sk_live_51H...realkey...");

// ✅ injected at runtime; fail fast if absent; never default to a real value
const key = process.env.STRIPE_SECRET_KEY;
if (!key) throw new Error("STRIPE_SECRET_KEY is required");
const stripe = new Stripe(key);
```

**Frontend leak (Next.js / Vite)**
```ts
// ❌ NEXT_PUBLIC_/VITE_ prefixes are inlined into client JS — visible to everyone
const apiKey = process.env.NEXT_PUBLIC_OPENAI_KEY;  // exposed in browser bundle

// ✅ keep the secret server-side; call the provider from a route handler / API route
// app/api/chat/route.ts (server only) reads process.env.OPENAI_API_KEY
```

**Python — secret manager over env literal**
```python
# ❌ literal in source / committed config
DATABASE_URL = "postgres://admin:Sup3rSecret@db.prod:5432/app"

# ✅ fetch from a manager (cached), no plaintext on disk
import boto3, json
def get_secret(name: str) -> dict:
    sm = boto3.client("secretsmanager")
    return json.loads(sm.get_secret_value(SecretId=name)["SecretString"])
DATABASE_URL = get_secret("prod/app/db")["url"]
```

**AWS auth — static keys vs. role/OIDC**
```yaml
# ❌ long-lived IAM user keys stored as CI secrets
AWS_ACCESS_KEY_ID: AKIA...        # static, broad, rarely rotated
AWS_SECRET_ACCESS_KEY: wJalr...

# ✅ GitHub Actions → AWS via OIDC: no stored secret, short-lived STS creds
permissions:
  id-token: write          # required for OIDC
  contents: read
steps:
  - uses: aws-actions/configure-aws-credentials@v4
    with:
      role-to-assume: arn:aws:iam::123456789012:role/ci-deploy   # scoped role
      aws-region: us-east-1
```

**GitHub Actions — secret handling**
```yaml
# ❌ leaks the secret to logs; runs untrusted PR code with secret access
- run: echo "token=${{ secrets.API_TOKEN }}"     # printed to build log
on: [pull_request_target]                          # forked PRs can read secrets

# ✅ pass via env (masked), never echo; gate deploys to trusted refs/environments
- run: ./deploy.sh
  env:
    API_TOKEN: ${{ secrets.API_TOKEN }}
# use `environment:` protection rules + required reviewers for prod secrets
```

**Docker — no secrets in layers**
```dockerfile
# ❌ baked into the image; visible via `docker history` and to anyone who pulls it
ENV DB_PASSWORD=hunter2
ARG NPM_TOKEN=npm_xxx            # persists in layer metadata

# ✅ BuildKit secret mount — not stored in any layer
# syntax=docker/dockerfile:1
RUN --mount=type=secret,id=npm_token \
    NPM_TOKEN="$(cat /run/secrets/npm_token)" npm ci
# runtime secrets: inject via orchestrator (K8s Secret, ECS secrets, Vault sidecar)
```

**Vault — dynamic, short-lived DB creds**
```bash
# ❌ one static DB password shared by every app instance, never rotated

# ✅ Vault issues a unique credential per request with a short lease (auto-revoked)
vault read database/creds/app-readonly   # -> username/password, ttl=1h
```

**Kubernetes — avoid plaintext, prefer mounted/external**
```yaml
# ❌ Secret value is only base64 (NOT encryption) and often committed to git
data: { password: aHVudGVyMg== }

# ✅ pull from external store at runtime (External Secrets Operator / CSI driver),
#    enable etcd encryption-at-rest, and never commit the manifest with values
```

## Tooling & CI checks

- **Secret scanners (OSS):** `gitleaks` (fast pre-commit/CI diff scan), `trufflehog` (history scan + live credential verification to prioritize rotation), `detect-secrets` (baseline approach for legacy repos), `git-secrets`, `ggshield` (GitGuardian CLI). Prefer entropy/verification-based scanners over grep alone — grep misses encoded/novel secrets and over-flags placeholders.
- **Platform scanning + push protection:** GitHub Advanced Security secret scanning, GitLab Secret Detection — enable server-side push protection so commits with detected secrets are rejected before they enter history.
- **Container/registry & layer inspection:** `trivy`, `grype`, Docker Scout scan built images and pushed artifacts for embedded secrets; `dive` / `docker history` for manual layer inspection.
- **IaC / cloud posture:** `checkov`, `tfsec`, `kics`, `terrascan` flag plaintext secrets and over-privileged keys in Terraform/K8s; CSPM (e.g. Prowler) flags exposed/over-scoped cloud creds.
- **IaC secret encryption:** SOPS/age, Sealed Secrets, External Secrets Operator — keep ciphertext (not plaintext) in git.
- **Honeytokens / canary credentials:** plant decoy keys in repos/config; any use is a high-fidelity breach signal.
- **CI gate wiring:** run a scanner in pre-commit **and** as a PR-blocking CI step over the diff and full history of new branches; scan built images; fail the build if a tracked `.env`/`*.pem`/`*.tfvars` appears or `.gitignore` is missing secret patterns; mask all CI variables and restrict who can read job logs.

## Checklist
- [ ] No secret literals anywhere in source, tests, fixtures, comments, or docs (`gitleaks detect` clean).
- [ ] `.env`, `*.pem`, `*.key`, `*.p12`, `*credentials*` are in `.gitignore`; only `.env.example` with empty values is committed.
- [ ] Full git **history** scanned (`gitleaks detect --log-opts="--all"` / `trufflehog git`), not just the working tree.
- [ ] Secrets loaded from a manager or injected env at runtime; app fails fast when a required secret is missing.
- [ ] Distinct secrets per environment and per service; nothing shared between prod and non-prod.
- [ ] Every token is scoped to least privilege (actions + resources) and bound to one workload.
- [ ] Short-lived/dynamic credentials used where possible (OIDC, STS, Vault leases); static keys justified and inventoried.
- [ ] Documented rotation schedule + tested zero-downtime rotation path; KMS-backed encryption at rest.
- [ ] No secrets reach the browser/mobile bundle, source maps, logs, error trackers, or APM traces.
- [ ] Secrets never passed as CLI args; files holding secrets are `chmod 600`.
- [ ] CI: secret-scanning step blocks merges; push protection enabled; forked-PR workflows cannot read prod secrets; deploys gated by environment protection rules.
- [ ] No secrets in Docker `ENV`/`ARG`/layers; runtime injection via orchestrator or BuildKit `--mount=type=secret`.
- [ ] Third-party CI actions/dependencies pinned to immutable commit SHAs (not floating tags).
- [ ] IaC secrets encrypted (SOPS/Sealed Secrets/ESO); Terraform state in an encrypted backend; no secrets in committed `*.tfvars`.
- [ ] AI-assistant–generated code reviewed and secret-scanned before commit.
- [ ] Post-leak runbook exists (revoke → rotate → audit → purge history → monitor).

## Red flags to grep for
- Provider key shapes: `AKIA[0-9A-Z]{16}` (AWS), `sk_live_`, `rk_live_`, `xox[baprs]-` (Slack), `ghp_` / `gho_` / `ghs_` / `github_pat_`, `AIza[0-9A-Za-z_\-]{35}` (Google), `eyJ` (JWT/base64 header), `-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`.
- LLM/AI keys (fastest-growing leak class): `sk-[A-Za-z0-9]{20,}` (OpenAI), `sk-ant-` (Anthropic), `SK[0-9a-fA-F]{32}` (Twilio).
- Secret-file names: `.npmrc`, `.pypirc`, `.dockercfg`, `.aws/credentials`, `*.tfvars`, `*.pfx`, `service-account*.json` — flag if tracked by git.
- Log-leak vectors: `curl -v` / `-iv` (dumps `Authorization:` headers), `set -x`, full `env`/`printenv` dumps near secret usage.
- Assignment patterns: `(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key)\s*[:=]\s*["'][^"']+["']`.
- Connection strings with inline creds: `://[^:@/]+:[^@/]+@` (e.g. `postgres://user:pass@`, `mongodb+srv://`, `amqp://`, `redis://:pass@`).
- Frontend exposure: `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_` paired with `KEY`/`SECRET`/`TOKEN`.
- Dockerfile risks: `ENV .*\b(SECRET|TOKEN|PASSWORD|KEY)\b`, `ARG .*TOKEN`.
- CI risks: `pull_request_target`, `echo "${{ secrets.`, `printenv`, `env | `, `set -x` near secret usage, secrets interpolated into `run:` shell strings.
- Logging/leak risks: `console.log(...token`, `print(...secret`, `logger.*password`, secrets in URL query (`?api_key=`).
- Disabled protections: `.gitignore` missing `.env`; committed `.env`, `id_rsa`, `serviceAccount*.json`, `*.pfx`, `terraform.tfstate` (state holds plaintext secrets).
- Test/seed leaks: real-looking keys in `__fixtures__`, `seed.*`, `*.spec.*`, `docker-compose.yml` defaults.

## What to do after a leak
1. **Revoke first, investigate later.** Disable/delete the exposed credential at the provider immediately — assume it is already compromised and being used. Rotation alone is insufficient if the old key still works.
2. **Rotate** the secret and any credential derived from or co-located with it (shared passwords, dependent service keys).
3. **Assess blast radius.** Review provider access/audit logs (CloudTrail, GCP Audit Logs, etc.) for unauthorized use during the exposure window; check for new IAM users/keys, data egress, or resource changes.
4. **Purge from history if needed**, but only *after* revocation (purging does not un-leak — clones/forks/caches persist). Use `git filter-repo` or BFG, then force-push and rotate again. Notify forks; treat public exposure as permanent.
5. **Contain the incident** — invalidate active sessions/tokens issued with the key, and check for backdoors created with the stolen access.
6. **Notify** security/on-call and, where data was exposed, follow legal/compliance breach-notification obligations.
7. **Prevent recurrence** — add the pattern to secret-scanning, enable push protection, move the secret to a manager, and shorten its TTL/scope so the next leak is cheaper.
