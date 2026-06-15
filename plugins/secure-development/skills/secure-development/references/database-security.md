# Database Security

**When this matters** — Any service that talks to a datastore: relational (Postgres/MySQL/SQL Server/Oracle), document (MongoDB), key-value/cache (Redis/Memcached), search (Elasticsearch/OpenSearch), or managed cloud DBs. Triggered by connection strings, ORM/driver setup, IaC for DB instances, security groups, and migration scripts. This file owns the *database layer* — see **input-validation-and-output-encoding.md** for SQL/NoSQL injection, **cryptography-and-data-protection.md** for cipher/KMS choices, **authorization-and-access-control.md** for IDOR/BOLA/tenant logic, and **secrets-management.md** for storing the credentials.

## Threats
- **Public, unauthenticated datastore** (CWE-1188 insecure default config, OWASP A05) — DB bound to `0.0.0.0` and reachable from the internet with auth off; the classic mass-leak. Hits stores that ship insecure-by-default: MongoDB (pre-auth), Redis, Memcached, Elasticsearch, CouchDB.
- **Over-privileged app account** (CWE-269/CWE-250, OWASP A01) — app connects as `root`/`postgres`/`sa`/`dbo` with DDL, `GRANT`, `FILE`, or `xp_cmdshell`. An injection or app bug becomes full-server compromise instead of one row.
- **Plaintext / unverified transport** (CWE-319, OWASP A02) — DB traffic without TLS, or TLS with cert verification disabled (`sslmode=require`/`disable`, `tlsInsecure`, `rejectUnauthorized:false`) — sniffable and MITM-able on a shared network.
- **No encryption at rest** (CWE-311/CWE-312) — disk/snapshot/backup theft yields cleartext PII, secrets, tokens. TDE/KMS missing; most-sensitive fields not column-encrypted.
- **Cross-tenant / cross-user data leak** (CWE-639 IDOR / API1 BOLA, OWASP A01) — queries not scoped by tenant/owner id; one tenant reads another's rows. See authorization file.
- **SQL/NoSQL injection** (CWE-89/CWE-943, OWASP A03) — string-built queries, unsafe dynamic SQL, operator injection in Mongo. Full treatment in input-validation file; this file covers the privilege/blast-radius side.
- **Unbounded result / query DoS** (CWE-770/CWE-400) — no `LIMIT`, no statement timeout; one query mass-exfils a table or pins CPU.
- **Credentials in source / connection strings** (CWE-522/CWE-798) — `postgres://user:pass@host` in code, config, or git history. See secrets-management.
- **No audit trail** (CWE-778, OWASP A09) — DB-side access/DDL/privilege changes not logged; breach is invisible and unforensicable.
- **Insecure backups** (CWE-312/CWE-732) — unencrypted, world-readable, or public snapshots/S3 buckets; backups are a prime, often-forgotten exfil target. Restores never tested.
- **Excessive data retention** (OWASP A04/privacy) — keeping PII forever widens every breach's blast radius.

## Secure defaults
- **One least-privileged role per service.** App account has only `SELECT/INSERT/UPDATE/DELETE` on the tables it needs — **never** DDL, `GRANT`, superuser, `FILE`, `BACKUP`, or `xp_cmdshell`. Split read-only vs read-write roles; run reports/analytics on the read role.
- **Never the admin account for app traffic.** No `root`/`postgres`/`sa`/`admin`/`dbo`. Migrations run as a separate, privileged identity in a controlled job — not the app's runtime account.
- **Never expose a DB to the public internet.** Bind to `localhost`/private subnet; put it in a private subnet with no public IP; lock the security group/firewall to specific app SG/CIDRs on the DB port only. Never `0.0.0.0`/`::/0` on 5432/3306/27017/6379/9200/11211.
- **Require auth on every datastore — including the insecure-by-default ones.** MongoDB: `--auth` + SCRAM users (never run without). Redis: `requirepass` + ACL users + `protected-mode yes`; rename/disable `FLUSHALL`/`CONFIG`/`KEYS`. Elasticsearch/OpenSearch: enable security (`xpack.security.enabled: true`). Memcached: bind to localhost + SASL (it has no native auth). CouchDB: set admin, never leave "Admin Party".
- **TLS in transit with verification.** Postgres `sslmode=verify-full`; MySQL `--ssl-mode=VERIFY_IDENTITY`; Mongo `tls=true` (no `tlsInsecure`/`tlsAllowInvalidCertificates`); pin the CA. Prefer **mTLS** for service-to-DB. Never disable cert checks "to make it work."
- **Encryption at rest on by default** (TDE / cloud KMS-backed volume + snapshot encryption). Add **application/column-level encryption** for the most sensitive fields (SSNs, tokens, health/financial data) so a DB compromise or rogue DBA still can't read them — cipher choices in cryptography file.
- **Scope every query by tenant/owner id.** Use Postgres **Row-Level Security** (`FORCE ROW LEVEL SECURITY`) and/or always include `WHERE tenant_id = $current` from the *verified session*, never from client input. Defense in depth with the app-layer check.
- **Parameterize everything.** Bound parameters / prepared statements only; no string concatenation. Validate dynamic identifiers against an allowlist. Full detail in input-validation file.
- **Cap and time-bound queries.** Default `LIMIT` + pagination on list endpoints; set `statement_timeout`/`idle_in_transaction_session_timeout` (Postgres), `max_execution_time` (MySQL), `maxTimeMS` (Mongo).
- **Credentials in a secret manager, rotated.** Never in source/IaC plaintext/container `ENV`. Prefer short-lived dynamic creds (Vault DB engine, IAM auth for RDS/Cloud SQL). See secrets-management.
- **Enable DB audit logging** (pgaudit, MySQL audit, SQL Server Audit, Mongo auditing) for auth, DDL, privilege changes, and bulk reads; ship logs off-box.
- **Secure & test backups.** Encrypt backups with a KMS key, lock down access (private bucket, no public snapshots), and **periodically restore to prove they work**. An untested backup is not a backup.
- **Minimize & expire data.** Collect only what's needed; set retention/TTL and delete on schedule (see data-privacy-and-compliance.md).

## Patterns & anti-patterns

**Least-privilege role (PostgreSQL)**
```sql
-- ❌ app logs in as superuser; injection or bug = own the server (CWE-269)
-- DATABASE_URL=postgres://postgres:pw@db/app   (role 'postgres' = superuser)

-- ✅ dedicated role, table-scoped DML only, no DDL/superuser
CREATE ROLE app_rw LOGIN PASSWORD '...';                 -- from secret manager
GRANT CONNECT ON DATABASE app TO app_rw;
GRANT USAGE ON SCHEMA public TO app_rw;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_rw;
-- read replicas / reporting use a separate SELECT-only role
CREATE ROLE app_ro LOGIN PASSWORD '...';
GRANT SELECT ON ALL TABLES IN SCHEMA public TO app_ro;
-- migrations run as a different, privileged identity in CI, not at runtime
```

**TLS with verification (connection strings)**
```bash
# ❌ no TLS, or TLS without verifying the server cert (CWE-319) — MITM-able
postgres://u:p@db.internal/app?sslmode=disable
postgres://u:p@db.internal/app?sslmode=require          # encrypts but does NOT verify identity
mongodb://u:p@db/app?tls=true&tlsAllowInvalidCertificates=true

# ✅ verify the full chain + hostname against a pinned CA
postgres://u:p@db.internal/app?sslmode=verify-full&sslrootcert=/etc/ssl/rds-ca.pem
mongodb://u:p@db/app?tls=true&tlsCAFile=/etc/ssl/mongo-ca.pem
mysql ... --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/ssl/ca.pem
```

**Driver TLS flags (Node.js)**
```js
// ❌ disables cert verification at the driver — silent MITM
new Pool({ connectionString: url, ssl: { rejectUnauthorized: false } });

// ✅ verify against the CA bundle
new Pool({ connectionString: url, ssl: { ca: fs.readFileSync("/etc/ssl/rds-ca.pem"),
                                         rejectUnauthorized: true } });
```

**Don't expose the port (Terraform security group)**
```hcl
# ❌ Postgres open to the whole internet — the mass-leak setup (CWE-1188, A05)
ingress { from_port = 5432, to_port = 5432, protocol = "tcp",
          cidr_blocks = ["0.0.0.0/0"] }

# ✅ only the app's security group reaches the DB; no public IP on the instance
ingress { from_port = 5432, to_port = 5432, protocol = "tcp",
          security_groups = [aws_security_group.app.id] }
# resource "aws_db_instance" "db" { publicly_accessible = false  ... }
```

**Insecure-by-default datastore (MongoDB / Redis)**
```yaml
# ❌ MongoDB with no auth, bound to all interfaces -> anyone scanning the net reads it
#   mongod --bind_ip_all              (no --auth)
# ❌ Redis with no password, default bind -> RCE via CONFIG/module load is common
#   redis-server                      (no requirepass, protected-mode off)

# ✅ MongoDB: auth on, bound private; create SCRAM users with scoped roles
#   mongod --auth --bind_ip 127.0.0.1,10.0.1.5
# ✅ Redis: require a strong password (or ACL users), keep protected-mode, restrict cmds
#   requirepass <from-secret-manager>
#   protected-mode yes
#   bind 127.0.0.1 10.0.1.5
#   rename-command FLUSHALL ""        # disable destructive/abusable commands
```

**Tenant scoping + Row-Level Security (PostgreSQL)**
```sql
-- ❌ app trusts a tenant id from the request body -> cross-tenant read (CWE-639/BOLA)
--    SELECT * FROM invoices WHERE tenant_id = $req_body_tenant;

-- ✅ belt-and-suspenders: app filters by session tenant AND RLS enforces it in the DB
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;            -- applies even to table owner
CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::uuid);
-- per request: SET app.tenant_id = '<id from verified session/JWT, never client input>';
```

**Bound the result set (Python / SQLAlchemy + timeout)**
```python
# ❌ no LIMIT, no timeout -> one call mass-exfils or pins the DB (CWE-770/400)
rows = session.execute(text("SELECT * FROM events WHERE org_id = :o"), {"o": org})

# ✅ parameterized, capped, paginated, with a server-side statement timeout
session.execute(text("SET LOCAL statement_timeout = '5s'"))
rows = session.execute(
    text("SELECT * FROM events WHERE org_id = :o ORDER BY id LIMIT :lim OFFSET :off"),
    {"o": org, "lim": min(page_size, 100), "off": offset})
```

**Column-level encryption for the most sensitive fields**
```python
# ❌ SSN stored in cleartext; TDE alone doesn't protect against DB read access / rogue DBA
# INSERT INTO people (ssn) VALUES (:ssn)

# ✅ encrypt in the app with a KMS-wrapped DEK before it ever reaches the DB
ssn_ct = envelope_encrypt(ssn)          # see cryptography-and-data-protection.md
# store ciphertext; DB compromise or backup theft yields no readable SSNs
```

## Checklist
- [ ] App connects with a least-privileged, per-service role — no superuser/`root`/`sa`/`dbo`, no DDL/`GRANT`/`FILE`/`xp_cmdshell`.
- [ ] Separate read-only and read-write roles; migrations run as a distinct privileged identity, not the runtime account.
- [ ] DB is **not** reachable from the public internet: private subnet, no public IP, firewall/SG locked to app SG/CIDRs on the DB port only — never `0.0.0.0/0`.
- [ ] Auth is required on every datastore, including Mongo (`--auth`), Redis (`requirepass`/ACL + `protected-mode`), Elasticsearch (security on), Memcached (localhost+SASL), CouchDB (admin set).
- [ ] TLS in transit with full verification (`verify-full`/`VERIFY_IDENTITY`); no `disable`/`require`-without-verify, no `rejectUnauthorized:false`/`tlsInsecure`. mTLS where feasible.
- [ ] Encryption at rest (TDE/KMS volumes + snapshots) enabled; most-sensitive fields additionally column-encrypted in the app.
- [ ] Every query scoped by tenant/owner id from the verified session; RLS enabled where supported.
- [ ] All queries parameterized/prepared; dynamic identifiers allowlisted (see input-validation file).
- [ ] List queries have a `LIMIT`/pagination; `statement_timeout`/`maxTimeMS` set to bound DoS and mass-exfil.
- [ ] DB credentials in a secret manager (ideally short-lived/IAM/Vault dynamic), rotated; none in source, IaC plaintext, or container `ENV`.
- [ ] DB audit logging on (auth, DDL, privilege changes, bulk reads) and shipped off-box.
- [ ] Backups encrypted, access-controlled (no public snapshots/buckets), and **restore-tested** on a schedule.
- [ ] Data retention/TTL policy enforced; only necessary data collected and kept.

## Red flags to grep for
- Public exposure (IaC): `0.0.0.0/0`, `::/0`, `publicly_accessible\s*=\s*true`, `bind_ip_all`, `--bind_ip 0.0.0.0`, `bind 0.0.0.0` in redis.conf, `network.host: 0.0.0.0` (Elasticsearch).
- Disabled/weak transport: `sslmode=disable`, `sslmode=require` (no `verify`), `tlsInsecure`, `tlsAllowInvalidCertificates`, `tlsAllowInvalidHostnames`, `rejectUnauthorized:\s*false`, `--ssl-mode=DISABLED|PREFERRED`, `verify=False` (driver), `trustServerCertificate=true`.
- Missing auth: `--noauth`, `mongod` without `--auth`, redis.conf without `requirepass`, `protected-mode no`, `xpack.security.enabled:\s*false`, `Admin Party` (CouchDB), Memcached on a non-loopback bind.
- Over-privileged connections: `://(root|postgres|sa|admin|system)\b` in connection strings, `GRANT ALL`, `WITH GRANT OPTION`, `GRANT.*SUPERUSER`, `xp_cmdshell`, `LOAD_FILE`, `INTO OUTFILE`, `pg_read_file`, `CREATE ROLE.*SUPERUSER`.
- Inline credentials: `://[^:@/]+:[^@/]+@` (e.g. `postgres://u:pass@`, `mongodb+srv://u:pass@`, `redis://:pass@`); `password\s*=` in committed config/`*.tfvars`.
- Unbounded queries: `SELECT \*` on large tables without `LIMIT`; `.find({})`/`.find()` (Mongo) with no filter/limit; raw `find_all()`/`.all()` on user-facing lists; no `statement_timeout`/`maxTimeMS` anywhere.
- Tenant scoping gaps: `tenant_id` / `org_id` / `user_id` sourced from `req.body`/`req.query`/`params` rather than the session; queries with no tenant predicate.
- Injection shapes (cross-ref input-validation): string-built SQL (`"... WHERE x=" + v`, f-strings/`%`/`format()` in queries), `$where`, `eval`, unparameterized `$regex` in Mongo.
- Backup risks: `make_public`/`public-read` on snapshot/bucket APIs, unencrypted `pg_dump`/`mysqldump` artifacts written to shared paths.

## Tooling & CI checks
- **IaC scanners (exposure + encryption):** `checkov`, `tfsec`/Trivy config, `kics`, `terrascan` flag `0.0.0.0/0` DB ingress, `publicly_accessible = true`, missing storage/snapshot encryption, and unencrypted RDS/Cloud SQL. Gate Terraform/CloudFormation PRs on these.
- **Cloud posture (CSPM):** Prowler, ScoutSuite, cloud-native (AWS Security Hub / GCP SCC / Azure Defender) detect publicly reachable databases, public snapshots, unencrypted volumes, and over-broad security groups in running infra.
- **DB config/benchmark audit:** CIS Benchmarks for Postgres/MySQL/MongoDB/Redis/Elasticsearch; tools like `pgaudit`, mongo `db.runCommand({connectionStatus})`, `redis-cli ACL WHOAMI`/`CONFIG GET requirepass` to verify auth and least privilege in non-prod.
- **Exposure discovery:** verify externally with `nmap`/Shodan-style scans that DB ports are *not* internet-reachable; alert on any open 5432/3306/27017/6379/9200/11211.
- **SAST for injection & TLS flags:** `semgrep` (rulesets for string-built SQL, `rejectUnauthorized:false`, `sslmode=disable`), CodeQL queries for SQLi and disabled certificate validation. Block merges on findings.
- **Secret scanning:** `gitleaks`/`trufflehog` over diff and history to catch connection strings with inline creds (see secrets-management.md).
- **Migration review:** require human review on migrations that `GRANT`, create roles, or `ALTER ... SUPERUSER`; run migrations under a privileged CI identity, not the app role.
- **CI gate wiring:** fail the build on IaC findings (public DB / no encryption), SAST injection/TLS findings, and secret-scan hits; periodically run a restore-test job that proves the latest backup is recoverable and decrypts.

## Real-world incidents
- **Shanghai police database exposure (disclosed Jul 2022)** — roughly a billion Chinese residents' records (names, addresses, national IDs, phone numbers, case details) were exfiltrated from a police database; reporting attributed the exposure to a dashboard/database left accessible without proper authentication, illustrating the exposed-unauthenticated-datastore class at extreme scale. https://www.wsj.com/articles/data-of-1-billion-chinese-citizens-shared-online-claim-stokes-fears-of-leak-11657204176
- **MOVEit Transfer mass breach (CVE-2023-34362, May–Jun 2023)** — a SQL injection vulnerability in Progress MOVEit Transfer let the Cl0p group extract data directly from backend databases across thousands of organizations and tens of millions of individuals; underscores least-privilege DB accounts and parameterized queries (see input-validation-and-output-encoding.md) as the controls that bound such blast radius. https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a
