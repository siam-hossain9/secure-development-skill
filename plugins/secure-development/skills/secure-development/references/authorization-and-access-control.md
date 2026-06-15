# Authorization & Access Control

**When this matters** — Any endpoint, RPC, GraphQL resolver, server action, job, or query that returns or mutates data tied to a user, tenant, role, or resource owner. Triggered the moment a request carries identity and asks to read/write something it might not own. (OWASP Top 10 2021 A01 Broken Access Control is the #1 risk; OWASP API Security Top 10 2023 ranks BOLA/API1, BFLA/API5, and BOPLA/API3 at the top.)

## Threats

- **IDOR / BOLA (Broken Object Level Authorization)** — CWE-639, CWE-284. `/api/orders/123` returns another user's order because only authentication, not ownership, is checked. OWASP API1:2023.
- **Vertical privilege escalation** — CWE-269. A normal user reaches admin-only functions (`/admin/*`, `role=admin` toggles, mass-assignable `isAdmin`). OWASP API5:2023 BFLA (Broken Function Level Authorization).
- **Horizontal privilege escalation** — same role, different victim. User A acts as User B by swapping an id, email, or tenant key.
- **Mass assignment / BOPLA** — CWE-915. Binding request bodies straight to models lets clients set `role`, `accountBalance`, `tenantId`, `verified`. OWASP API3:2023.
- **Missing function-level checks** — UI hides a button but the route is unguarded; attackers call it directly.
- **Multi-tenant data bleed** — queries omit the tenant predicate; one customer reads another's rows. CWE-653 (Improper Isolation or Compartmentalization).
- **Confused deputy** — CWE-441. A privileged component (service account, SSRF target, signed-URL minter, internal proxy) performs an action on behalf of a less-privileged caller without re-checking the caller's authority.
- **Insecure direct path/file access** — CWE-22 path traversal feeding authorization decisions; predictable resource ids (sequential ints) enabling enumeration.
- **JWT authorization flaws** — accepting `alg:none`, not validating `aud`/`iss`/`exp`, trusting client-supplied `scope`/`roles` claims that were never signed by your issuer, or never re-checking revocation. CWE-345, CWE-347.
- **Client-side-only enforcement** — CWE-602. Authorization done in the SPA/mobile app; the API is open.
- **Race / TOCTOU on authorization** — check then act with a gap; ownership transferred or revoked in between. CWE-367.
- **Insecure defaults / fail-open** — exceptions in the authz layer resolve to "allow"; new routes ship without a policy. CWE-276, CWE-280.
- **Excessive data exposure** — CWE-213. The *read* side of BOPLA: a serializer/GraphQL resolver returns fields the caller may not see (`ssn`, `internalNotes`, other users' nested objects), relying on the client to hide them. OWASP API3:2023.
- **Permissive CORS** — CWE-942. `Access-Control-Allow-Origin: *` (or reflected origin) combined with `Allow-Credentials: true` lets a malicious site make authenticated cross-origin calls and read the response.
- **Forgotten surfaces** — authz checked on `GET` but not on `PUT`/`DELETE`/method-swapped routes, or absent on bulk/export endpoints, GraphQL resolvers, gRPC methods, websockets, and object-storage/static paths. CWE-862.
- **Stale authorization** — a cached "allow" decision (or long-lived token/scope) is reused after the subject's role, membership, or ownership was revoked. CWE-613.
- **AI-agent / LLM excessive agency** — an agent, tool, or service account is granted broader data/action scope than the invoking user, so prompt-driven calls act with the agent's authority instead of the caller's. OWASP LLM Top 10 (Excessive Agency); a confused-deputy variant.

## Real-world incidents

- **McDonald's McHire / Paradox.ai (disclosed June 30, 2025)** — A default admin login (`123456`/`123456`) plus an IDOR on the `lead_id` parameter (`/api/lead/cem-xhr`) let researchers decrement the id to read ~64 million job applicants' PII and chat transcripts. The fix this file enforces: object-level ownership checks (don't trust a client-supplied id) and no default credentials. CWE-639. https://ian.sh/mcdonalds
- **Kia dealer portal (disclosed Sept 26, 2024; found June 11, 2024)** — Registering a dealer account yielded an access token to a backend API that, from a license plate → VIN lookup, returned owner PII and allowed remote commands (unlock/start/locate) and silently adding a second authorized user — missing object- and function-level authorization on the dealer API. https://www.bleepingcomputer.com/news/security/kia-dealer-portal-flaw-could-let-attackers-hack-millions-of-cars/

## Secure defaults

- **Enforce on the server, every time.** Treat the client (SPA, mobile, CLI) as untrusted. UI gating is UX, never a control.
- **Deny by default.** Every route/resolver/action requires an explicit allow. Unknown route or missing policy = 403. Wrap the framework so new endpoints fail closed, not open.
- **Check object-level ownership on every object access** — not just "is logged in." Verify `resource.owner_id == subject.id` (or membership/tenant) for read, write, and delete. Do it for each object in batch/list endpoints too.
- **Scope every query by the subject.** Filter in the WHERE clause (`WHERE tenant_id = :ctx AND owner_id = :user`) rather than fetch-then-check. Prefer this for list and detail endpoints alike; it prevents both IDOR and tenant bleed and avoids leaking existence.
- **Centralize policy.** One authorization layer/service (middleware, policy objects, a PDP like OPA/Cedar/OpenFGA, or framework policies) — not ad-hoc `if` scattered across controllers. Make the decision point explicit and testable.
- **Least privilege everywhere** — narrow DB grants, narrow IAM roles, narrow OAuth scopes, narrow service-account permissions. Short-lived credentials. Separate read/write roles.
- **Pick the model deliberately:**
  - **RBAC** — permissions via roles. Good for coarse, org-wide function gating (admin/editor/viewer). Check *permissions*, not role names, at the call site.
  - **ABAC** — decision from attributes (subject, resource, action, environment: department, clearance, time, IP). Use when access depends on data values, not just role.
  - **ReBAC** — decision from relationships in a graph (`user → editor → doc`, folder inheritance, group nesting). Use for sharing/collaboration (Google-Docs-style), org hierarchies. Tools: OpenFGA/Zanzibar, SpiceDB, Cedar.
  - Combine: RBAC for function-level + ABAC/ReBAC for object-level.
- **Never trust client-supplied identity or authority fields.** Derive `user_id`/`tenant_id`/`role` from the verified session or validated token server-side — never from a request body, query param, or header the client can set.
- **Allow-list bindable fields** (mass-assignment defense). Bind to explicit DTOs; never `Model(**request.json)` or `update(req.body)`.
- **Validate JWTs fully**: pin allowed `alg` (reject `none`), verify signature against the issuer's keys, check `exp`/`nbf`/`iat`, `iss`, and `aud`. Authorize on claims your issuer signed; re-check sensitive scopes server-side. Support revocation for high-value actions (short TTL + refresh, or a denylist/`jti`).
- **Defeat confused deputies**: a service acting for a user must carry and re-check the *user's* authority (downstream token / on-behalf-of flow), not its own elevated identity. Validate that signed URLs, callbacks, and internal endpoints encode and verify the original principal.
- **Re-check at the point of use** for TOCTOU-sensitive flows; use atomic conditional writes (`UPDATE ... WHERE owner_id = :user`) so the check and the mutation are one operation.
- **Use non-guessable identifiers** (UUIDv4/ULID) for external references to reduce enumeration — but treat this as defense in depth, *never* a substitute for ownership checks.
- **Return identical responses for "not found" and "forbidden."** Prefer a uniform `404` for both so attackers can't distinguish a resource that exists-but-is-denied from one that doesn't exist (avoids existence leaks via 403-vs-404 timing/status).
- **Allow-list readable fields too** (excessive-data-exposure defense). Serialize through explicit DTOs/serializers; never return whole entities or auto-expose every GraphQL field/nested resolver. Apply field-level authz where sensitive columns exist.
- **Restrict CORS.** Reflect only an allow-list of trusted origins; never combine `Allow-Origin: *` (or blind origin reflection) with `Allow-Credentials: true`. CORS is not an authorization control — the server check still applies.
- **Re-check after privilege changes.** Invalidate or re-evaluate authorization when role/membership/ownership changes; don't cache an "allow" decision or honor a long-lived token across a downgrade (short TTLs + server-side revocation).
- **Scope agents and service accounts to the invoking user.** AI agents, tools, and automations must act with the *caller's* permissions (delegated/on-behalf-of), not a broad standing identity; constrain tool/data reach to the minimum the task needs.
- **Log authorization denials and sensitive grants** with subject, object, action, decision — for detection and audit.
- **Verify with tests**: per-endpoint tests that User B cannot touch User A's object, that a viewer cannot perform editor actions, and that cross-tenant access returns 403/404.

## Patterns & anti-patterns

### IDOR / object ownership (Express + Prisma)

```js
// ❌ Authenticated but no ownership check — classic BOLA
app.get('/api/invoices/:id', requireAuth, async (req, res) => {
  const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } });
  res.json(inv); // returns ANY user's invoice
});

// ✅ Scope the query by the authenticated subject
app.get('/api/invoices/:id', requireAuth, async (req, res) => {
  const inv = await prisma.invoice.findFirst({
    where: { id: req.params.id, ownerId: req.user.id }, // ownership in WHERE
  });
  if (!inv) return res.sendStatus(404); // 404, don't reveal existence
  res.json(inv);
});
```

### Multi-tenant isolation (always filter by tenant)

```python
# ❌ Tenant id taken from the request — cross-tenant read
@app.get("/reports/{report_id}")
def get_report(report_id: str, tenant_id: str):       # client-supplied tenant
    return db.query(Report).filter(Report.id == report_id).first()

# ✅ Tenant from the verified session/token, enforced in the query
@app.get("/reports/{report_id}")
def get_report(report_id: str, ctx: AuthCtx = Depends(current_context)):
    report = (db.query(Report)
                .filter(Report.id == report_id, Report.tenant_id == ctx.tenant_id)
                .one_or_none())
    if report is None:
        raise HTTPException(404)
    return report
```
For Postgres, back this with **Row-Level Security** (`CREATE POLICY ... USING (tenant_id = current_setting('app.tenant')::uuid)`) so a missing predicate can't leak data.

### Vertical escalation / function-level (check permission, deny by default)

```java
// ❌ No function-level guard; UI just hides the link
@PostMapping("/admin/users/{id}/promote")
public void promote(@PathVariable Long id) { userSvc.makeAdmin(id); }

// ✅ Require an explicit permission; deny by default at the framework
@PreAuthorize("hasAuthority('user:promote')")   // permission, not role name
@PostMapping("/admin/users/{id}/promote")
public void promote(@PathVariable Long id) { userSvc.makeAdmin(id); }
```

### Mass assignment (allow-list fields)

```ruby
# ❌ Whole hash bound to the model — user can set role/balance
@user.update(params[:user])

# ✅ Strong params allow-list; privileged fields excluded
@user.update(params.require(:user).permit(:name, :email))   # NOT :role, :admin
```

```ts
// ❌ Spreading the request body into the entity
await repo.save({ ...req.body, id });

// ✅ Map only allowed fields from a validated DTO
const dto = UpdateProfileDto.parse(req.body);          // zod/io-ts schema
await repo.update(id, { displayName: dto.displayName, bio: dto.bio });
```

### JWT scope/claims validation

```js
// ❌ Decode without verify; trust client-sent role
const claims = jwt.decode(token);            // no signature check!
if (req.headers['x-role'] === 'admin') { /* ... */ }   // client-controlled

// ✅ Verify signature + standard claims, pin alg, authorize on signed claims
const claims = jwt.verify(token, publicKey, {
  algorithms: ['RS256'],                     // reject 'none' / alg confusion
  issuer: 'https://issuer.example.com',
  audience: 'api://orders',
});
if (!claims.scope?.split(' ').includes('orders:write')) return res.sendStatus(403);
```

### Confused deputy (carry the caller's authority)

```python
# ❌ Internal service uses its own admin creds for whatever the caller asks
def export_user_data(user_id):
    return s3_admin.get_object(Bucket="pii", Key=f"{user_id}.json")  # no caller check

# ✅ Re-authorize against the *requesting* principal before acting
def export_user_data(requestor: AuthCtx, user_id):
    if not policy.can(requestor, "export", resource=f"user:{user_id}"):
        raise Forbidden()
    return s3_admin.get_object(Bucket="pii", Key=f"{user_id}.json")
```

### Centralized policy (ReBAC example, OpenFGA/Cedar-style)

```ts
// ✅ One decision point; relationship/attribute check, not scattered ifs
const allowed = await authz.check({
  subject: `user:${ctx.userId}`,
  relation: 'can_edit',
  object: `document:${docId}`,
});
if (!allowed) return res.sendStatus(403);
```

### Atomic check-and-act (avoid TOCTOU)

```sql
-- ❌ SELECT to check owner, then UPDATE  → window for change/race
-- ✅ Single conditional write: authorization is part of the mutation
UPDATE documents SET status = 'archived'
WHERE id = :doc_id AND owner_id = :user_id;     -- 0 rows affected ⇒ 403/404
```

## Tooling & CI checks

- **Multi-user/multi-tenant DAST** is the highest-yield automated catch for BOLA/BFLA: replay each request as a low-priv and a no-priv user and assert User A can't reach User B's or another tenant's objects. Tools: **Burp Suite + Autorize / AuthMatrix**, **StackHawk** (CI-native business-logic/BOLA-BFLA), **OWASP ZAP** access-control scripts, API-security platforms (Akto, APIsec, Pynt). Needs valid sessions and seed traffic/specs.
- **SAST** for missing/incorrect authz and the IDOR taint shape (request id → data access): **Semgrep** (Pro/AI rules for IDOR & business-logic), **CodeQL**, Checkmarx, Snyk Code, SonarQube/Fortify (CWE-862/863/639). Expect false negatives on subtle CWE-863 — pair with human review.
- **IaC / cloud-IAM least privilege**: **Checkov**, **tfsec/Trivy**, **Prowler**, ScoutSuite, **AWS IAM Access Analyzer**, CSPM (Wiz/Prisma). Block wildcard (`*:*`, `Resource: "*"`) and public-resource policies.
- **Policy-as-code tests** as guardrails: **OPA/conftest**, **Cedar**, **OpenFGA/SpiceDB** validation — keep policies in version control with assertion tests.
- **CI gates**: fail the build on SAST CWE-862/863/639 findings; run authenticated multi-user DAST against staging on every PR; require negative-authz unit/integration tests (cross-user/cross-tenant → 403/404) behind a coverage gate; lint for unguarded routes / `AllowAny` / `permitAll` / mass-assignment patterns; require security review (CODEOWNERS) on changes to auth middleware, policies, or new endpoints.

## Checklist

- [ ] Every route/resolver/action has an explicit authorization decision; unguarded = denied (deny-by-default verified).
- [ ] Object-level ownership/membership checked on every read, update, delete — including items inside list/batch responses.
- [ ] Queries are scoped by `subject`/`tenant` in the WHERE clause (fetch-filtered, not fetch-then-check).
- [ ] `user_id`, `tenant_id`, `role`, `scope` are derived from the verified session/token — never from body/query/header.
- [ ] Multi-tenant tables enforce isolation at the data layer (RLS or mandatory tenant predicate) with tests for cross-tenant access.
- [ ] Function-level (admin/privileged) endpoints check a specific permission, not just authentication or a role string.
- [ ] Request binding uses allow-listed DTOs; no mass assignment of privileged fields (`role`, `isAdmin`, `balance`, `tenantId`).
- [ ] JWTs: signature verified, `alg` pinned (no `none`), `exp`/`nbf`/`iss`/`aud` validated; sensitive scopes re-checked server-side; revocation path exists.
- [ ] Service-to-service calls carry and re-check the original caller's authority (no confused-deputy escalation via service accounts/SSRF/signed URLs).
- [ ] DB grants, IAM roles, OAuth scopes, and service accounts follow least privilege; credentials short-lived.
- [ ] Authorization logic is centralized/testable (middleware, policy objects, or a PDP) — not duplicated ad-hoc.
- [ ] TOCTOU-sensitive mutations use atomic conditional writes / re-check at point of use.
- [ ] External object references are non-enumerable (UUID/ULID) as defense in depth.
- [ ] Responses don't leak existence: forbidden and not-found return the same status (uniform 404).
- [ ] Responses are field-allow-listed (DTO/serializer); no excessive data exposure or auto-exposed GraphQL fields/nested resolvers.
- [ ] Authz covers non-GET methods, bulk/export, GraphQL/gRPC/websocket, and static/object-storage paths — not just GET routes.
- [ ] CORS reflects only allow-listed origins; `Allow-Origin: *` is never paired with `Allow-Credentials: true`.
- [ ] Authorization is re-evaluated after role/membership/ownership changes; no stale cached "allow" or long-lived token honored across a downgrade.
- [ ] AI agents/automations and service accounts act with the caller's delegated permissions, scoped to the minimum needed.
- [ ] Negative tests exist: cross-user, cross-tenant, and role-downgrade attempts return 403/404.
- [ ] Authorization denials and privilege grants are logged with subject/object/action/decision.

## Red flags to grep for

- `jwt.decode(` / `verify=False` / `verifySignature: false` / `algorithms: ['none']` / `"alg": "none"` — unverified or downgraded tokens.
- `findUnique({ where: { id` / `findById(` / `get_object_or_404(Model, pk=` with no owner/tenant filter — likely IDOR.
- `req.body.role`, `params[:role]`, `request.json['tenant_id']`, `x-user-id` header reads — client-supplied authority.
- `Model(**request` / `update(req.body)` / `{ ...req.body }` / `Object.assign(entity, body)` / `.permit!` — mass assignment.
- `update(params[:user])` without `.permit(...)`; `@ModelAttribute` without `@InitBinder` allow-list.
- `@PermitAll`, `permitAll()`, `AllowAnonymous`, `authorize: false`, `// TODO: add auth`, `skip_before_action :authenticate` — disabled/absent guards.
- `permission_classes = [AllowAny]`, `@csrf_exempt`, `.anyRequest().permitAll()`, `SecurityRequirement` omitted on an endpoint — framework-level open routes.
- `Access-Control-Allow-Origin: *` (or reflected origin) together with `Access-Control-Allow-Credentials: true` — credentialed wildcard CORS.
- `is_admin`, `role == 'admin'`, `if user.role ===` hard-coded role checks (prefer permission checks); also `isAdmin` in DTOs.
- `WHERE id =` SQL/ORM filters lacking a `tenant_id`/`owner_id` clause; raw queries built from request ids.
- `current_setting` / RLS absent on multi-tenant tables; `SET ROLE` or `GRANT ALL`.
- `s3_admin`, `service_account`, `root`, `*:*` IAM, `Effect: Allow Resource: "*"` — over-broad privilege / confused-deputy risk.
- `catch { return true }` / default-allow branches / `else { allow }` in policy code — fail-open.
- Sequential integer ids in public URLs (`/users/1`, `/orders/1002`) — enumeration surface.
- Authorization checks living only in frontend code (`if (user.isAdmin)` in React/Vue with no matching server guard).
