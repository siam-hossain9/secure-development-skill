# Infrastructure, Cloud & Container Security

**When this matters** — Any time you author IaC (Terraform/CloudFormation/Pulumi/CDK), Dockerfiles, Kubernetes manifests/Helm charts, CI/CD pipelines, or cloud SDK calls that create IAM roles, storage buckets, databases, networks, or compute. Also triggers whenever code fetches a user-supplied URL on a host with cloud metadata (SSRF-to-IMDS).

## Threats

- **Over-privileged IAM / wildcard policies** — `"Action": "*"`, `"Resource": "*"`, `*FullAccess` managed policies, or `iam:PassRole` with `*` enable privilege escalation and lateral movement (CWE-269, CWE-732). Maps to OWASP Top 10 2021 A01 (Broken Access Control) and A05 (Security Misconfiguration).
- **Public buckets / databases** — World-readable S3/GCS/Azure Blob, RDS/Elasticache/MongoDB/Elasticsearch/Redis bound to `0.0.0.0/0`. Classic data-leak vector (CWE-732, CWE-284).
- **Flat networks / permissive security groups** — `0.0.0.0/0` ingress on 22/3389/3306/5432/6379/9200/2379, no segmentation between tiers, default-allow egress enabling C2 and exfiltration (CWE-1327).
- **Secrets in plaintext** — Credentials in env vars baked into images, IaC variables, ECS task defs, Lambda env, ConfigMaps, or git. CWE-798 (hardcoded credentials), CWE-312 (cleartext storage).
- **Container breakout / over-privilege** — `--privileged`, root UID 0, mounted Docker socket (`/var/run/docker.sock`), `hostPath`/`hostNetwork`/`hostPID`, added `CAP_SYS_ADMIN`, writable rootfs. CWE-250, CWE-269.
- **Runtime escape via unpatched runc/containerd/kubelet** — even a well-configured container can break out to host root through runtime bugs (runc procfs symlink/mount-race and fd-leak classes, gitRepo-volume host RCE). Keep `runc`/`containerd`/`kubelet`/control-plane components patched; config hardening alone is not enough (CWE-693, CWE-552, CWE-668).
- **Over-broad AssumeRole trust** — a role trust policy with `"Principal": {"AWS": "*"}` (or a whole account) and no `ExternalId`/condition lets anyone assume the role — the confused-deputy / cross-account takeover vector (CWE-284, CWE-269). Distinct from action wildcards: this is *who* may assume, not *what* they may do.
- **Vulnerable / untrusted images** — Unpinned `:latest`, fat base images full of CVEs, images pulled without digest pinning or signature verification (supply-chain, CWE-1104).
- **SSRF → cloud metadata** — App fetches attacker URL → hits `169.254.169.254` → steals instance-role credentials. IMDSv1 has no defense (CWE-918). OWASP A10 2021.
- **Exposed management planes** — Kubernetes Dashboard, kubelet :10250, etcd :2379, Docker API :2375/2376, Redis, Kafka, Elasticsearch, Grafana/Prometheus, cloud consoles without auth/MFA. CWE-1188 (insecure defaults).
- **Public framework management/debug endpoints** — Application-framework admin/debug/metrics surfaces reachable from the internet leak secrets and config and can enable RCE. Spring Boot Actuator `/actuator/env`, `/heapdump`, `/threaddump`, `/mappings` (info/credential disclosure) and especially `/actuator/jolokia` plus gateway/`/actuator/refresh` endpoints (often RCE). Equivalents in other stacks: Django admin / `DEBUG` error pages, Rails `/rails/info`, `phpinfo()`, exposed Prometheus/Jolokia/metrics scrapers, and the Kubernetes Dashboard. CWE-200 (information exposure), CWE-16 (configuration).
- **Weak K8s posture** — No RBAC (or `cluster-admin` to default SA), default-allow NetworkPolicy, no Pod Security Standards, automounted SA tokens, secrets unencrypted at rest. OWASP K8s Top 10.
- **IaC drift / unscanned templates** — Misconfig shipped because no `tfsec`/`checkov`/`trivy config` gate in CI. Public exposure created in seconds, lives for months.
- **Subdomain takeover / dangling DNS** — Deprovisioning a bucket, cloud app, or SaaS endpoint *before* removing the `CNAME`/`ALIAS`/`NS` that points at it leaves a dangling record aimed at unclaimed infrastructure. An attacker registers that resource and serves content from your subdomain — enabling convincing phishing, cookie theft on the parent domain, and bypass of CSP/CORS/auth allowlists that trust `*.yourdomain.com` (CWE-350, "reliance on reverse DNS / externally-controlled resource").

## Real-world incidents

- **Capital One breach (disclosed Jul 2019)** — An SSRF bug in a WAF reached EC2 IMDSv1, retrieved credentials for the over-privileged `ISRM-WAF-Role`, and exfiltrated ~106M records from S3; ~$80M OCC fine. The canonical SSRF→IMDS→over-privileged-IAM→S3 chain that IMDSv2 + least-privilege roles + metadata-egress blocking prevent. https://krebsonsecurity.com/2019/08/what-we-can-learn-from-the-capital-one-hack/
- **IngressNightmare — CVE-2025-1974 (CVSS 9.8, disclosed Mar 2025, Wiz)** — Unauthenticated requests to the ingress-nginx admission webhook injected malicious NGINX config to achieve RCE in the controller pod, enabling read of all Secrets across namespaces and full cluster takeover; fixed in 1.12.1/1.11.5. Root cause: an exposed/over-privileged management plane reachable without auth. https://www.wiz.io/blog/ingress-nginx-kubernetes-vulnerabilities
- **runc breakout trio — CVE-2025-31133, CVE-2025-52565, CVE-2025-52881 (disclosed Nov 2025, SUSE)** — procfs symlink/mount-race writes let a container break out to host root regardless of pod hardening; fixed in runc 1.2.8/1.3.3/1.4.0-rc.3. Shows why config hardening alone is insufficient — the runtime must be patched (and user namespaces blunt the attack). https://www.cncf.io/blog/2025/11/28/runc-container-breakout-vulnerabilities-a-technical-overview/

## Secure defaults

- **IAM**: grant least privilege — enumerate exact actions and scope `Resource` to specific ARNs. Never `Action: "*"` or `Resource: "*"`. Prefer customer-managed policies over AWS-managed `*FullAccess`. Constrain `iam:PassRole` to named roles. Use roles/workload identity (IRSA, GKE Workload Identity, Managed Identity) and OIDC for CI — never long-lived access keys.
- **AssumeRole trust & guardrails**: lock role trust policies to specific principals; for cross-account, require an `ExternalId` and/or `aws:PrincipalOrgID`/`aws:SourceArn` conditions — never `"Principal": {"AWS": "*"}`. Apply preventive org guardrails (SCPs / GCP Org Policy / Azure Policy) that deny public buckets, `0.0.0.0/0`, IMDSv1, and wildcard IAM account-wide. Run IAM Access Analyzer to surface external-access and unused-access findings, and rotate/expire any remaining keys.
- **Storage**: enable account/project-level "block public access" and set it on every bucket. Default deny public ACLs and bucket policies. Encrypt at rest (SSE-KMS) and enforce `aws:SecureTransport` / TLS-only.
- **Databases**: never assign a public IP; place in private subnets; restrict security group ingress to the app tier's SG (not CIDR). Require TLS, rotate credentials, enable encryption at rest and audit logging.
- **Network**: default-deny ingress AND egress; open only required ports to specific source SGs/CIDRs. Segment by tier (public LB → app → data). Never `0.0.0.0/0` on SSH/RDP/admin/DB ports — use SSM Session Manager / IAP / bastion + MFA.
- **Secrets**: store in a secrets manager (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, Vault). Inject at runtime; reference by ARN/name. Never bake into images, commit to IaC, or put raw values in env. Enable rotation. Encrypt K8s Secrets at rest with a KMS provider and prefer external-secrets/CSI over plain Secret objects.
- **Containers**: run as non-root with a fixed UID; use minimal/distroless or `-slim`/`alpine` base; pin by digest (`@sha256:`); read-only root filesystem; `--cap-drop=ALL` and add back only what's needed; `no-new-privileges`; never mount the Docker socket; never `--privileged`. Multi-stage builds to drop build tools and secrets.
- **Image supply chain**: scan in CI (Trivy/Grype/Snyk) and fail on fixable HIGH/CRITICAL. Pull from a private registry; verify signatures (cosign/Sigstore) and enforce admission (Kyverno/Gatekeeper). Generate SBOMs (Syft) and build provenance/attestations (SLSA, in-toto). Add a `.dockerignore` so `.git`, secrets, and credentials never enter the build context, and re-scan stored images as new CVEs land.
- **Admission & runtime defense**: run policy-as-code admission (Kyverno / OPA Gatekeeper) in **enforce** mode — not audit/warn — to block privileged/hostPath/root/`:latest`/unsigned-image pods and require the hardened `securityContext`. Deploy a runtime detector (Falco / Tetragon / Tracee) for syscall/behavioral alerts, and apply seccomp/AppArmor/SELinux MAC profiles; consider user-namespace remap to de-privilege container root.
- **Kubernetes**: enable RBAC, no `cluster-admin` for workloads, disable `automountServiceAccountToken` unless needed; enforce Pod Security Standards `restricted`; apply default-deny NetworkPolicies then allow-list; set resource limits; keep API server private/authenticated. Encrypt etcd at rest with an external KMS provider (every Secret/token/TLS key lives there in plaintext by default); restrict the dangerous `escalate`/`bind`/`impersonate` verbs; use one dedicated minimal ServiceAccount per workload; never run kubelet with `anonymous-auth`/`--kubelet-insecure-tls` or the API server with `authorization-mode=AlwaysAllow`.
- **Framework management/debug endpoints**: expose ONLY what you need — set Spring `management.endpoints.web.exposure.include=health,info`, never `*`; bind management to a separate port (`management.server.port`) and/or put it behind authentication and a NetworkPolicy unreachable from the internet; disable `/heapdump`, `/env`, and `/jolokia` in prod. Apply the same principle everywhere: no debug/admin/metrics endpoint should be reachable unauthenticated from the public internet (`DEBUG = False` in prod Django, no public `/rails/info` or `phpinfo()`, scrape Prometheus/metrics only over an internal network).
- **IaC scanning**: run `tfsec`/`trivy config`/`checkov`/`terrascan` and Snyk IaC in CI as a blocking gate; review plan output; pin module/provider versions.
- **Metadata**: require IMDSv2 (`HttpTokens: required`, hop limit 1); for GCP send `Metadata-Flavor: Google` only server-side; block app egress to `169.254.169.254`/`fd00:ec2::254`.
- **DNS lifecycle**: tie DNS records to resource lifecycle — when deprovisioning a bucket/app/SaaS endpoint, **remove the `CNAME`/`ALIAS`/`NS` first, then release the backing resource**. Periodically scan for dangling DNS (e.g. `dnsReaper`, `subjack`, `nuclei` takeover templates) and avoid trusting `*.yourdomain.com` wildcards in CSP/CORS/auth allowlists.

## Patterns & anti-patterns

**IAM policy scope (Terraform)**
```hcl
# ❌ Wildcard everything — full admin to anyone assuming this role
statement { actions = ["*"], resources = ["*"] }

# ✅ Exact actions, scoped resources
statement {
  actions   = ["s3:GetObject", "s3:PutObject"]
  resources = ["arn:aws:s3:::app-uploads-prod/*"]
}
```

**S3 bucket exposure (Terraform)**
```hcl
# ❌ Public + unencrypted
resource "aws_s3_bucket_acl" "b" { acl = "public-read" }

# ✅ Block all public access + KMS encryption + TLS-only policy
resource "aws_s3_bucket_public_access_block" "b" {
  bucket                  = aws_s3_bucket.b.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_server_side_encryption_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" } }
}
```

**Security group ingress (Terraform)**
```hcl
# ❌ SSH and Postgres open to the internet
ingress { from_port = 22   to_port = 22   protocol = "tcp" cidr_blocks = ["0.0.0.0/0"] }
ingress { from_port = 5432 to_port = 5432 protocol = "tcp" cidr_blocks = ["0.0.0.0/0"] }

# ✅ DB reachable only from the app SG; no public SSH (use SSM)
ingress {
  from_port       = 5432
  to_port         = 5432
  protocol        = "tcp"
  security_groups = [aws_security_group.app.id]
}
```

**IMDSv2 enforcement (Terraform)**
```hcl
# ✅ Require token-based metadata; defeats SSRF credential theft
resource "aws_instance" "web" {
  metadata_options {
    http_tokens                 = "required"  # IMDSv2 only
    http_put_response_hop_limit = 1
    http_endpoint               = "enabled"
  }
}
```

**SSRF guard before fetching a user URL (Python)**
```python
# ❌ Fetches anything, including the metadata endpoint
requests.get(user_url)

# ❌ Subtly broken: validates ONE IPv4 result, then fetches by NAME → re-resolves
#    at connect time (DNS-rebinding / TOCTOU) and never checked AAAA/IPv6 at all.
ip = ipaddress.ip_address(socket.gethostbyname(host))   # IPv4-only, single record
if ip.is_private: raise ValueError("blocked")
requests.get(user_url, timeout=5)                       # connects to a freshly re-resolved IP

# ✅ Primary defense is IMDSv2 (token + hop-limit 1, see block above). For the fetch:
#    resolve ALL records (A + AAAA), validate EVERY one, then PIN the connection
#    to a validated IP so the name is not re-resolved at connect time.
import ipaddress, socket
from urllib.parse import urlparse
u = urlparse(user_url)
assert u.scheme == "https"
addrs = {info[4][0] for info in socket.getaddrinfo(u.hostname, u.port or 443)}  # v4 + v6
def _safe(a):
    ip = ipaddress.ip_address(a)
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast)   # blocks 169.254.169.254, fd00:ec2::254, ::1, ULA
assert addrs and all(_safe(a) for a in addrs)
pinned = next(iter(addrs))
requests.get(
    user_url.replace(u.hostname, pinned, 1),
    headers={"Host": u.hostname},                        # keep Host for vhost/TLS SNI
    allow_redirects=False, timeout=5,
)
# DNS can rebind between check and connect — pinning the IP is what closes the gap.
# See web-application-vulnerabilities.md SSRF for the full pin-the-IP pattern.
```

**Dockerfile hardening**
```dockerfile
# ❌ Root, mutable latest base, secret in env, full toolchain shipped
FROM node:latest
ENV API_KEY=sk_live_abc123
COPY . .
CMD ["node","server.js"]

# ✅ Multi-stage, distroless, non-root, digest-pinned, no secrets
FROM node:20-slim@sha256:<digest> AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .

FROM gcr.io/distroless/nodejs20-debian12@sha256:<digest>
WORKDIR /app
COPY --from=build /app /app
USER 10001              # non-root UID
CMD ["server.js"]       # secrets injected at runtime, not baked
```

**docker run / compose**
```yaml
# ❌ Privileged, docker socket mounted, runs as root
services:
  app:
    privileged: true
    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]

# ✅ Locked down
services:
  app:
    read_only: true
    user: "10001:10001"
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    tmpfs: ["/tmp"]
```

**Kubernetes pod securityContext**
```yaml
# ❌ Root, writable fs, all caps, host namespaces
spec:
  hostNetwork: true
  containers: [{ name: app, image: app:latest, securityContext: { privileged: true } }]

# ✅ restricted Pod Security Standard
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: app
      image: registry.internal/app@sha256:<digest>
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
      resources:
        limits: { cpu: "500m", memory: "256Mi" }
```

**Kubernetes RBAC + NetworkPolicy**
```yaml
# ❌ Binding cluster-admin to the default ServiceAccount
roleRef: { kind: ClusterRole, name: cluster-admin }

# ✅ Narrow Role
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
# ✅ Default-deny ingress; allow-list specific traffic afterward
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny }
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
```

## Checklist

- [ ] No `Action: "*"` / `Resource: "*"` / `*FullAccess`; `iam:PassRole` scoped; no long-lived keys (roles/OIDC/workload identity used).
- [ ] Block-public-access on at the account and bucket level; no public buckets, ACLs, or RDS/cache/search instances; encryption at rest enabled.
- [ ] Security groups: no `0.0.0.0/0` on 22/3389/3306/5432/6379/9200/27017/2379; ingress scoped to source SGs; default-deny egress; tiers segmented.
- [ ] Secrets in a managed secrets store, injected at runtime; none in images, env, ConfigMaps, IaC vars, or git; rotation enabled; K8s Secrets encrypted at rest.
- [ ] Containers: non-root fixed UID, minimal/distroless base, digest-pinned, read-only rootfs, `cap-drop ALL`, `no-new-privileges`, no Docker socket, not `--privileged`.
- [ ] Images scanned (Trivy/Grype) with build failing on fixable HIGH/CRITICAL; signatures verified; SBOM produced.
- [ ] K8s: RBAC least-privilege (no `cluster-admin` to workloads), `automountServiceAccountToken: false`, Pod Security `restricted`, default-deny NetworkPolicies, resource limits, private API server.
- [ ] IaC scanned with tfsec/checkov/trivy/terrascan as a blocking CI gate; modules/providers version-pinned.
- [ ] IMDSv2 required (hop limit 1); app egress to `169.254.169.254` blocked; SSRF input validated against private/link-local ranges with redirects disabled.
- [ ] No exposed management planes: Dashboard, kubelet :10250, etcd :2379, Docker API :2375/2376, Grafana/Prometheus, DB admin UIs — all authenticated and network-restricted.
- [ ] AssumeRole trust scoped to named principals (no `"Principal":{"AWS":"*"}`); cross-account requires `ExternalId`/org conditions; org guardrails (SCP/Org Policy/Azure Policy) and IAM Access Analyzer in place.
- [ ] runc/containerd/kubelet/control-plane patched on a cadence; etcd encrypted at rest with KMS; admission policy (Kyverno/Gatekeeper) runs in enforce mode, not audit; runtime detection (Falco/Tetragon) deployed.
- [ ] `.dockerignore` excludes `.git`/secrets from build context; images signed (cosign) and signatures verified at admission; SBOM/provenance generated.

## Red flags to grep for

- IAM/policy: `"Action": "*"`, `"Resource": "*"`, `"Effect": "Allow"` with `"Principal": "*"`, `"Principal": {"AWS": "*"}`, `AdministratorAccess`, `*FullAccess`, `iam:PassRole`, `sts:AssumeRole` with `*`, `NotAction`, cross-account trust with no `ExternalId`/`Condition`.
- Network/public: `0.0.0.0/0`, `::/0`, `cidr_blocks = ["0.0.0.0/0"]`, `public-read`, `public-read-write`, `acl = "public"`, `publicly_accessible = true`, `map_public_ip_on_launch = true`, `associate_public_ip_address = true`.
- Secrets: `AKIA[0-9A-Z]{16}`, `password =`, `secret`, `api_key`, `BEGIN RSA PRIVATE KEY`, `aws_secret_access_key`, `ENV API_KEY=`, `-----BEGIN`, base64 blobs in ConfigMaps.
- Containers: `--privileged`, `privileged: true`, `/var/run/docker.sock`, `hostNetwork: true`, `hostPID`, `hostIPC`, `hostPath`, `USER root` / `USER 0` / absence of `USER`, `FROM .*:latest`, `runAsUser: 0`, `allowPrivilegeEscalation: true`, `capabilities.add: ["SYS_ADMIN"]`, `add-cap`, `chmod 777`, `^ADD\s+http`, `curl .* | sh`, `--no-check-certificate`, `AWS_SECRET`/`API_KEY`/`PASSWORD` in `ENV`/`ARG`, missing `.dockerignore`.
- K8s RBAC: `cluster-admin`, `kind: ClusterRoleBinding` to `default` SA, `verbs: ["*"]`, `resources: ["*"]`, `apiGroups: ["*"]`, `automountServiceAccountToken: true`, verbs containing `escalate`/`bind`/`impersonate`.
- K8s control-plane flags: `anonymous-auth: true`, `--insecure-port`, `--kubelet-insecure-tls`, `authorization-mode=AlwaysAllow`, `--validate=false`, `insecureSkipTLSVerify: true`, etcd without `--client-cert-auth`; a repo with zero `NetworkPolicy` resources (flat allow-all network).
- Metadata/SSRF: `169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`, `http_tokens = "optional"`, `HttpTokens: optional`, `requests.get(` / `urllib.request.urlopen(` / `axios.get(` / `fetch(` on unvalidated URLs, `allow_redirects=True`; validating a hostname then fetching by name (re-resolves) instead of pinning the validated IP.
- Dangling DNS / subdomain takeover: `CNAME`/`ALIAS` to `*.s3.amazonaws.com`, `*.cloudfront.net`, `*.azurewebsites.net`, `*.github.io`, `*.herokuapp.com`, `*.netlify.app`, `*.fastly.net` and similar after the backing resource is gone; wildcard `*.yourdomain.com` entries in CSP/CORS/auth allowlists; releasing a bucket/app while its DNS record still resolves.
- TLS/verify off: `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `ssl_verify = false`.
- Exposed ports: `2375`, `2376`, `10250`, `2379`, `6379`, `9200`, `5601`, `8001` (kubectl proxy), `containerPort` bound to `0.0.0.0` for admin services.
- Framework management/debug endpoints: `management.endpoints.web.exposure.include=*` or `include: "*"`, `management.endpoint.*.enabled=true` for sensitive endpoints, `DEBUG = True` reachable in prod, publicly exposed `/actuator`, `/jolokia`, `/metrics`, `/rails/info`, `phpinfo(`.

## Tooling & CI checks

- **IaC / config scanning (PR-blocking)**: Checkov and Trivy `config` are the de-facto open-source choices (tfsec is maintenance-only — its checks were folded into Trivy; Terrascan was archived in 2025, migrate off). Alternatives: KICS, Snyk IaC. Run `terraform validate` + plan and gate on `terraform plan -detailed-exitcode` for drift.
- **Policy-as-code**: enforce org rules with OPA/Conftest or HashiCorp Sentinel in CI, and mirror them in-cluster with Kyverno/Gatekeeper so CI and runtime agree (deny public buckets, `0.0.0.0/0`, IMDSv1, wildcard IAM, privileged/`:latest`/unsigned pods).
- **Container & image**: Trivy/Grype for OS+language CVEs and SBOMs; Hadolint + Dockle to lint Dockerfiles (non-root `USER`, pinned base, no secrets); cosign to sign and verify at admission.
- **Kubernetes posture (CIS)**: kube-bench, kubescape, kube-linter, kubesec, Polaris against the cluster/manifests; kube-hunter for attack-path testing.
- **Cloud posture (CSPM/KSPM)**: Prowler, ScoutSuite, Steampipe+Powerpipe (CIS benchmarks), cloud-custodian (policy + auto-remediation) on a recurring schedule (≥weekly); commercial CNAPP (Wiz/Prisma/Orca/Defender for Cloud) for attack-path/identity analysis.
- **Secret & IAM analysis**: gitleaks/TruffleHog/detect-secrets as a pre-commit and pre-merge gate over IaC, Dockerfiles, and manifests; Cloudsplaining/policy_sentry/Parliament/PMapper and IAM Access Analyzer for least-privilege review.
- **Metadata & DNS lifecycle**: metabadger to enforce IMDSv2 fleet-wide; schedule subdomain-takeover scans (dnsReaper/subzy/Nuclei takeover templates, can-i-take-over-xyz fingerprints) against your DNS zone and alert on matches.
