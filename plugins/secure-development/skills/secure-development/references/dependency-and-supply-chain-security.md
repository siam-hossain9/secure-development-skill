# Dependency & Supply-Chain Security

**When this matters** — Any project that pulls third-party code (npm/PyPI/Maven/Go/Cargo/RubyGems), uses Docker base images, or runs a CI/CD pipeline that builds/publishes artifacts. The moment you add a `package.json`, `requirements.txt`, `Dockerfile`, or a release workflow, this domain is in scope. Maps to OWASP Top 10 2021 **A06: Vulnerable and Outdated Components** and **A08: Software and Data Integrity Failures** — broadened in the 2025 list to **A03: Software Supply Chain Failures**; OWASP CI/CD Top 10; OWASP **SCVS** (Software Component Verification Standard); **SLSA**; NIST **SSDF** (SP 800-218) and SP 800-204D; OpenSSF **S2C2F**. Regulatory drivers: US EO 14028 / OMB M-22-18 SSDF self-attestation and the EU **Cyber Resilience Act** (SBOM obligations).

## Threats
- **Known-vulnerable transitive deps** (CWE-1395, CWE-937) — your direct dep is fine, but a 5-levels-deep package has an RCE/prototype-pollution CVE. Most risk lives in transitive deps.
- **Dependency confusion / substitution** (CWE-427-adjacent) — a public registry package shadows your internal package name; resolver picks the higher public version and pulls attacker code. Famous 2021 PoC against major orgs.
- **Typosquatting / brandjacking** — `reqeusts`, `colourama`, `lodahs`, `crossenv`; installs run malicious `postinstall`.
- **Malicious maintainer / account takeover** — legit popular package gets a hijacked release (event-stream 2018, ua-parser-js 2021, xz-utils CVE-2024-3094 backdoor). Compromised npm tokens or phished 2FA.
- **Protestware / self-sabotage** — maintainer ships destructive code on a trigger (node-ipc 2022).
- **Self-propagating supply-chain worm** (CWE-506) — a poisoned `postinstall` harvests secrets/tokens (e.g. via TruffleHog-style scanning of the install environment), exfiltrates them, and uses stolen registry tokens to auto-republish itself into other packages the victim can publish — turning one compromise into registry-wide spread.
- **Slopsquatting / hallucinated package names** — AI coding assistants suggest a plausible but non-existent package name; attackers pre-register it on the public registry so the next `npm/pip install` of that name pulls malware. Always verify a suggested package actually exists and is the canonical one before adding it.
- **0-day malicious-publish window** — most malicious releases are caught and unpublished within hours, but floating ranges and blind auto-merge adopt them instantly. The exposure window is the first hours/days after a version is published.
- **Install-time code execution** (CWE-829) — `postinstall`/`preinstall` npm scripts, `setup.py`/PEP 517 build hooks run arbitrary code with your shell's privileges, exfiltrate env vars, SSH keys.
- **Lockfile tampering / poisoning** — PR modifies `package-lock.json` integrity hash or repoints a dep to a malicious tarball/git URL.
- **Compromised build pipeline** (CWE-506) — poisoned CI runner, malicious GitHub Action pinned to a mutable tag, leaked `NPM_TOKEN`/`PYPI_TOKEN` in logs. SolarWinds-class build injection.
- **Base image provenance** — `FROM node:latest` or an unverified Docker Hub image carries malware, cryptominers, or vulnerable OS packages; mutable tags change under you.
- **Unpinned / floating versions** — `^`, `~`, `*`, `latest`, `@main` re-resolve to attacker-controlled releases on the next install.
- **Confused build provenance** — no way to prove the published artifact came from your reviewed source (missing SLSA provenance / signatures).
- **Abandoned / unmaintained packages** — no patches for new CVEs; expanded attack surface from bloated dependency trees.

## Secure defaults
- **Commit a lockfile** (`package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`, `poetry.lock`/`uv.lock`, `Cargo.lock` for apps, `go.sum`, `Gemfile.lock`) and treat changes to it as security-relevant review.
- **Install from the lockfile, never re-resolve, in CI**: `npm ci` (not `npm install`), `pnpm install --frozen-lockfile`, `yarn install --immutable`, `pip install --require-hashes -r requirements.txt`, `poetry install --sync`, `uv sync --frozen`, `cargo build --locked`, `go mod download` with `GOFLAGS=-mod=readonly`.
- **Pin transitive deps with integrity hashes.** Lockfiles already store SHA-512 `integrity`/`hashes`; enable hash-checking mode for pip (`--require-hashes`, `pip-compile --generate-hashes`).
- **Run a vuln scanner on every PR and on a schedule.** Fail the build on high/critical: `npm audit --audit-level=high`, `pip-audit`, `osv-scanner -r .`, `govulncheck ./...`, `cargo audit`, `bundle audit`. Use **OSV.dev** as the cross-ecosystem source of truth. Enable **Dependabot** (or Renovate) security updates; Snyk/Trivy/Grype as add-ons.
- **Enforce a minimum-release-age / cooldown** so brand-new versions age 3–14 days before adoption — the single most effective defense against the 0-day malicious-publish window. Use npm/pnpm `minimumReleaseAge`, Yarn `npmMinimalAgeGate`, Bun's cooldown, or Socket/Renovate cooldown rules.
- **Don't blind-auto-merge dependency bumps.** Configure Dependabot/Renovate to group, add a cooldown, and require review — never auto-merge a fresh patch/minor (let alone a new major) the instant it publishes.
- **Verify signatures/provenance on the deps you consume**, not just the ones you publish: `npm audit signatures` (checks npm provenance/registry signatures), `cosign verify` on images, and SLSA-verifier on attested artifacts. Prefer packages that ship provenance attestations.
- **Continuously monitor your SBOM, not just generate it.** Feed each build's SBOM to a watch service (OWASP **Dependency-Track**, GUAC, or OSV) with purl identifiers so a newly disclosed CVE re-flags components already in your inventory and answers "are we affected?" instantly.
- **Block malicious packages at the proxy.** Front your installs with a registry firewall (Socket Firewall, JFrog Curation, Sonatype Repository/Nexus Firewall) that rejects known-malicious / typosquatted / dependency-confusion packages before they reach a developer or CI.
- **Default to NO install scripts.** npm: set `ignore-scripts=true` in `.npmrc` and explicitly allow-list trusted ones (or use pnpm's `onlyBuiltDependencies`). pip: prefer wheels; avoid building from sdist where possible.
- **Prevent dependency confusion**: scope internal packages (`@yourorg/pkg`), reserve those names on the public registry, pin the registry per scope in `.npmrc`/`pip.conf`, and configure your proxy (Artifactory/Verdaccio) to NOT fall through to public for internal scopes.
- **Pin GitHub Actions and CI images by full commit SHA**, not by tag (`uses: actions/checkout@<40-char-sha>`). Tags are mutable.
- **Pin base images by digest**: `FROM node:22.4.1-bookworm-slim@sha256:...`. Prefer minimal/distroless/slim images; prefer official or verified-publisher images; rebuild regularly to absorb OS CVEs.
- **Use OIDC / short-lived tokens for publishing**, never long-lived `NPM_TOKEN`/`PYPI_TOKEN` in repo secrets. PyPI/npm support **Trusted Publishing** (OIDC) — use it. Enable npm/PyPI 2FA and provenance.
- **Generate provenance & SBOM on release.** Use `npm publish --provenance` (Sigstore-backed), Syft/`cdxgen` to emit **CycloneDX** or **SPDX** SBOMs, and target **SLSA** build level 3. Sign artifacts/images with **cosign** (Sigstore keyless).
- **Minimize footprint.** Prefer the standard library or a small audited dep over a sprawling tree. Reject deps that add dozens of transitive packages for trivial functionality. Periodically prune with `depcheck`/`knip`/`deptry`.
- **Vet new deps before adding**: check maintenance, download trend, open CVEs, maintainer count, install scripts, and recency of last release. Tools: `npm view`, OpenSSF **Scorecard**, `socket`, deps.dev.
- **Set least-privilege CI permissions**: `permissions: contents: read` by default in GitHub Actions; grant write only to the job that needs it.
- **Verify checksums/signatures for out-of-band downloads** (curl|bash installers, release binaries) — never `curl ... | bash` without a pinned version and checksum.

## Patterns & anti-patterns

**Floating vs pinned versions (npm)**
```jsonc
// ❌ re-resolves to new (possibly hijacked) releases every install
{ "dependencies": { "left-pad": "^1.0.0", "express": "*" } }

// ✅ exact pins + committed lockfile; let Dependabot/Renovate bump deliberately
{ "dependencies": { "left-pad": "1.3.0", "express": "4.21.2" } }
```
```bash
# .npmrc
save-exact=true
ignore-scripts=true        # no postinstall RCE by default
audit-level=high
```

**CI install: resolve vs frozen**
```bash
# ❌ may upgrade deps not in the lockfile, masking tampering
npm install
pip install -r requirements.txt

# ✅ install exactly what was reviewed; fail if lockfile is stale
npm ci
pip install --require-hashes -r requirements.txt   # hashes via pip-compile --generate-hashes
```

**Dependency confusion (.npmrc scoping)**
```ini
# ❌ everything resolves from the public registry; internal names can be shadowed
registry=https://registry.npmjs.org/

# ✅ internal scope locked to private registry; public never consulted for it
@acme:registry=https://npm.acme.internal/
registry=https://registry.npmjs.org/
# also: publish a placeholder @acme/* on npmjs to reserve the name
```

**Docker base image provenance**
```dockerfile
# ❌ mutable tag, full distro, unknown provenance, runs as root
FROM node:latest
COPY . .
RUN npm install

# ✅ digest-pinned, minimal, scripts off, non-root, reproducible install
FROM node:22.4.1-bookworm-slim@sha256:<digest>
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts && npm cache clean --force
COPY . .
USER node
```

**GitHub Actions pinning + least privilege**
```yaml
# ❌ mutable tag + broad write token = supply-chain + token-leak risk
permissions: write-all
steps:
  - uses: actions/checkout@v4
  - uses: some/unknown-action@main

# ✅ SHA-pinned actions, read-only default, OIDC publish, no static token
permissions:
  contents: read
steps:
  - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11   # v4.1.1
  - uses: actions/setup-node@1e60f620b9541d16bece96c5465dc8ee9832be0b  # v4.0.3
  - run: npm ci --ignore-scripts
publish:
  permissions:
    contents: read
    id-token: write        # OIDC for npm provenance / PyPI Trusted Publishing
  steps:
    - run: npm publish --provenance --access public
```

**pip hashes & constraints**
```text
# ❌ unpinned, no hashes — sdist build hooks run arbitrary code, version drifts
requests
flask>=2

# ✅ pinned + hash-locked (generated by `pip-compile --generate-hashes`)
requests==2.32.3 \
    --hash=sha256:70761cfe03c773ceb22aa2f671b4757976145175cdfca038c02654d061d6dcc6
flask==3.0.3 \
    --hash=sha256:34e815dfaa43340d1d15a5c3a02b8476004037eb4840b34910caaa262999647e
```

**curl | bash installers**
```bash
# ❌ executes whatever the server returns, at HEAD, unverified
curl -fsSL https://example.com/install.sh | bash

# ✅ pin a version, download, verify checksum, then run
curl -fsSLo install.sh https://example.com/install-1.4.2.sh
echo "<known-sha256>  install.sh" | sha256sum -c -
bash install.sh
```

**Minimum-release-age / cooldown gate**
```ini
# .npmrc — age-gate fresh releases so a hijacked publish ages out before you install it
minimumReleaseAge=4320     # minutes (= 3 days); npm / pnpm
```
```jsonc
// renovate.json — cooldown + no blind auto-merge of brand-new versions
{
  "minimumReleaseAge": "5 days",
  "automerge": false,
  "internalChecksFilter": "strict"
}
// ✅ a release trojanized at publish time is usually unpublished before the gate elapses
```

**Verify provenance on consume (not just publish)**
```bash
# ❌ trust whatever the registry served
npm ci

# ✅ verify registry signatures + npm provenance attestations for installed deps
npm ci --ignore-scripts
npm audit signatures
# images: cosign verify --certificate-identity-regexp '...' \
#   --certificate-oidc-issuer https://token.actions.githubusercontent.com img@sha256:<digest>
```

**SBOM + image signing on release**
```bash
# ✅ generate a CycloneDX SBOM and keyless-sign the image
syft packages dir:. -o cyclonedx-json > sbom.cdx.json
cosign sign --yes ghcr.io/acme/app@sha256:<digest>
cosign attest --predicate sbom.cdx.json --type cyclonedx ghcr.io/acme/app@sha256:<digest>
# verify in deploy gate:
cosign verify --certificate-identity-regexp '...' --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' ghcr.io/acme/app@sha256:<digest>
```

## Real-world incidents
- **PyTorch `torchtriton` dependency confusion (Dec 25–30 2022)** — attacker published a `torchtriton` package on public PyPI; because pip prefers PyPI over the project's nightly index, `pip install` pulled the malicious one, which exfiltrated `/etc/passwd`, `~/.gitconfig`, and `~/.ssh` keys. Root cause this file prevents: public-registry fallback with no index priority / unreserved internal names. https://pytorch.org/blog/compromised-nightly-dependency/
- **npm `chalk`/`debug` "Qix" compromise (Sep 8 2025)** — maintainer phished via a fake npm 2FA-reset email (`npmjs.help`); 18 packages (~2.6B downloads/week) were trojanized with a browser crypto-clipper for ~2 hours. Root cause this file prevents: floating ranges + blind auto-merge adopting a release inside the 0-day publish window (mitigated by minimum-release-age/cooldown). https://www.wiz.io/blog/widespread-npm-supply-chain-attack-breaking-down-impact-scope-across-debug-chalk
- **Shai-Hulud npm worm (from Sep 15–16 2025)** — first self-propagating npm worm: a `postinstall` payload ran TruffleHog to harvest secrets, exfiltrated them to public GitHub repos, and republished itself into other packages via stolen npm tokens (500+ packages incl. `@ctrl/tinycolor`). Root cause this file prevents: install scripts run by default + long-lived registry tokens. https://unit42.paloaltonetworks.com/npm-supply-chain-attack/

## Tooling & CI checks
- **SCA / vuln scanning** — `osv-scanner`, Trivy, Grype, OWASP Dependency-Check, Snyk, `npm audit`/`pip-audit`/`govulncheck`/`cargo-audit`/`bundler-audit`; gate the PR and fail on high/critical with a known fix.
- **Malicious-package / behavioral scanning** — Socket, Phylum (Veracode), ReversingLabs, Sonatype/OSS Index, Aikido; catches install-script exfil, typosquats, and confusion that CVE scanners miss.
- **Registry firewall (proxy-level block)** — Socket Firewall, JFrog Curation, Sonatype Repository Firewall reject malicious/typosquat/confusion packages before download.
- **Lockfile hygiene** — `lockfile-lint` to enforce https-only, host/registry allowlist, and required integrity hashes; reject `http://` and `git+` tarball repointing.
- **SBOM + continuous monitoring** — generate with Syft/`cdxgen`/`cyclonedx-*` (or Microsoft `sbom-tool` for SPDX); upload to OWASP **Dependency-Track** / GUAC and fail on new critical findings.
- **Provenance / signing** — Sigstore `cosign` (Fulcio + Rekor), `slsa-github-generator`, GitHub artifact attestations, SLSA verifier; `npm audit signatures` and `cosign verify` as deploy gates.
- **Dependency health** — OpenSSF **Scorecard**, deps.dev, libraries.io to triage maintainer count, activity, and security posture before adoption.
- **Pin enforcement** — an allowed-actions allowlist + SHA pin-check for GitHub Actions, and a digest-pin check for base images, run in CI.

## Checklist
- [ ] Lockfile present, committed, and the source of truth; CI uses frozen/`ci`/`--locked` installs.
- [ ] Minimum-release-age / cooldown gate (3–14 days) on new dependency versions; no blind auto-merge of bumps.
- [ ] Signatures/provenance of consumed deps verified (`npm audit signatures`, `cosign verify`, SLSA verifier), not just on what you publish.
- [ ] SBOM continuously monitored (Dependency-Track/GUAC/OSV), so new CVEs re-flag existing inventory.
- [ ] Registry firewall / behavioral scanner (Socket/Phylum/Sonatype) in front of installs to block malicious & typosquatted packages.
- [ ] AI-suggested / unfamiliar package names verified to exist and be canonical before adding (anti-slopsquatting).
- [ ] Vuln scanner (osv-scanner / `npm audit` / `pip-audit` / `govulncheck` / `cargo audit`) runs on every PR and fails on high/critical.
- [ ] Dependabot or Renovate enabled for security + version updates.
- [ ] Install scripts disabled by default (`ignore-scripts`), allow-listed only where required.
- [ ] Internal packages scoped, name-reserved on public registry, and registry routing prevents public fall-through (no dependency confusion).
- [ ] All versions pinned (exact or hash-locked); no `*`, `latest`, `@main`, bare `^`/`~` on security-sensitive deps without a lockfile.
- [ ] GitHub Actions / CI steps pinned by full commit SHA; `permissions` default to read-only.
- [ ] Base images pinned by digest, minimal (slim/distroless), from official/verified publishers, run as non-root, rebuilt on a schedule.
- [ ] Publishing uses OIDC / Trusted Publishing or short-lived tokens; npm/PyPI 2FA on; no long-lived tokens in secrets/logs.
- [ ] SBOM (CycloneDX/SPDX) generated per release; artifacts/images signed (cosign/Sigstore); `npm publish --provenance` where applicable.
- [ ] New deps vetted (maintenance, maintainers, CVEs, install scripts, OpenSSF Scorecard) before adoption; tree pruned of unused/abandoned packages.
- [ ] Out-of-band downloads verified by pinned version + checksum/signature; no unpinned `curl | bash`.

## Red flags to grep for
- Version strings: `"*"`, `: latest`, `@latest`, `@main`, `@master`, leading `^`/`~` on direct deps, `git+https://`/`git+ssh://` deps, `file:` or `link:` deps pointing outside the repo, `http://` (non-TLS) registry/tarball URLs.
- Install-time execution: `"postinstall"`, `"preinstall"`, `"prepare"`, `"install"` in `package.json` scripts; `cmdclass`, `install_requires` with custom `build_ext`, `setup.py` with network/exec calls; `node-gyp` from unknown sources.
- Pipeline / install: `npm install` (in CI instead of `npm ci`), `pip install` without `--require-hashes`, `--ignore-scripts` absent, `cargo build` without `--locked`, `go build` without `-mod=readonly`.
- CI risk: `uses: .*@v?\d` or `@main`/`@master` (unpinned action tags), `permissions: write-all`, hardcoded `NPM_TOKEN`/`PYPI_TOKEN`/`_authToken=`, `pull_request_target` with checkout of untrusted code.
- Docker: `FROM .*:latest`, `FROM` without `@sha256:`, `ADD http`, `curl ... | bash`, `wget ... | sh`, `--no-check-certificate`, missing `USER` (runs as root).
- Registry config: `.npmrc`/`pip.conf` with a single public registry and no internal scope routing; `registry=http://`; `--extra-index-url` (pip public fallback enabling dependency confusion); `registry=https://registry\.npmjs\.org` inside an internal repo; `enable-pre-post-scripts=true`/`allow-scripts` re-enabling lifecycle scripts.
- Cooldown gaps: no `minimumReleaseAge`/`npmMinimalAgeGate`/cooldown configured; Dependabot/Renovate `automerge: true` on fresh bumps; `>=` open-ended ranges in `requirements.txt`/`pyproject.toml`/`package.json`.
- Weak integrity: `"integrity": "sha1-` (weak hash) in a lockfile; absence of any committed lockfile (`package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`/`poetry.lock`/`Cargo.lock`/`go.sum`).
- Worm / harvester indicators in deps: references to `trufflehog` or `shai-hulud`, `Buffer.from(<blob>, 'base64')`/`atob(`, `dns.lookup`/`net.connect`/`https.request` inside an install script, `process.env` dumps in a `postinstall`.
- Generic exfil patterns in deps: `child_process`, `eval(`, `Function(`, base64 blobs, `process.env` dumps, outbound `https.request` to unfamiliar hosts inside install scripts.
- Names that look almost right (typosquats): compare against the canonical spelling — `reqeusts`, `python3-dateutil`, `crossenv`, `electron-native-notify`, `colourama`.
