# Secure Development — a Claude skill

A **security playbook for building software correctly the first time.** Drop it into Claude
Code and Claude will automatically pull in focused, secure-by-design guidance whenever you
write, review, or design code that touches a trust boundary — *before* the vulnerability ships.

- **23 reference domains** — web, API, auth, authorization, crypto, secrets, **databases**,
  input/injection, supply chain, cloud/containers, CI/CD, **AI/LLM**, mobile, frontend, data
  privacy, logging, rate-limiting, business logic, email, realtime/WebSockets, **insecure code
  reuse (copy-paste / AI-generated)**, and per-stack pitfalls.
- **A phase-by-phase secure build lifecycle** (`LIFECYCLE.md`) — the 9 phases from *plan →
  publish → operate*, what to do at each, how to prevent the failure (mapped to NIST SSDF,
  Microsoft SDL, SLSA, OWASP), the exit gate, and sector-specific steps (mobile signing, ML
  model provenance, IoT secure-boot, OSS SLSA provenance).
- Every reference is self-contained: **Threats → Secure defaults → ❌/✅ code → Checklist →
  Red flags to grep for → Tooling & CI checks → Real-world incidents** (fact-checked, sourced).

Pure markdown, **zero dependencies.**

---

## Install

### Option A — Claude Code plugin (one command, recommended)

```text
/plugin marketplace add siam-hossain9/secure-development-skill
/plugin install secure-development@secure-dev-skills
```

The skill activates automatically on security-relevant work, or invoke it explicitly with
`/secure-development:secure-development`.

### Option B — Manual install (clone & copy)

```bash
git clone https://github.com/siam-hossain9/secure-development-skill.git
cp -r secure-development-skill/plugins/secure-development/skills/secure-development \
      ~/.claude/skills/
```

Then start a **fresh** Claude Code session. (On Windows PowerShell:
`Copy-Item -Recurse secure-development-skill\plugins\secure-development\skills\secure-development "$env:USERPROFILE\.claude\skills\"`)

### Option C — Per project (whole team, no per-person setup)

Commit the skill into your repo so everyone who clones it gets it automatically:

```bash
mkdir -p .claude/skills
cp -r /path/to/secure-development-skill/plugins/secure-development/skills/secure-development \
      .claude/skills/
```

---

## Verify it works

1. In a fresh Claude Code session, run `/secure-development:secure-development` — you should see
   the playbook (golden rules + routing table).
2. Or just ask something like *"add a login endpoint that queries Postgres"* or *"I copied this
   crypto snippet from Stack Overflow"* — Claude should pull in the matching references on its own.

---

## How it's used

Claude reads the skill's `description` to decide when to activate, then routes by:

1. **What you're building** — the routing table in `SKILL.md`
2. **Which bug class applies** — the 23 reference files
3. **Which build phase you're in** — `LIFECYCLE.md` (gated, start → publish)

Two questions catch most vulnerabilities (baked into the skill): *Is data being treated as
code?* (injection/XSS/SSTI/prompt injection) and *Am I trusting something the attacker
controls?* (authz, prices/roles from the request, JWT alg, LLM output as a decision).

## Provenance

Built and hardened against two deep-research passes (a 20-category study of real-world
developer security failures, and an 18-domain structured dataset). Secure defaults, controls,
detection tools, and CI checks were folded into every reference; real-world incidents were each
fact-checked and adversarially re-verified — unconfirmed or exaggerated claims were dropped. See
`plugins/secure-development/skills/secure-development/research/`.

## License

[MIT](LICENSE) — free to use, modify, and redistribute.
