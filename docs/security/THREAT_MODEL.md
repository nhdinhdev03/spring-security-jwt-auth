# THREAT_MODEL — Comprehensive 12-Group Enterprise Threat Model

- **System:** `spring-security-jwt-auth` (`Spring-Security-JWT` — Spring Boot 3.5.16, Spring Security 6, JJWT 0.12.7, JPA/Hibernate)
- **Date:** `2026-12-29`
- **Methodology:** Asset-Centric Attack Surface Analysis + STRIDE + OWASP API Security Top 10 + Supply Chain & Resilience Modeling
- **Verification Alignment:** Every threat maps explicitly to automated test IDs (`PT-01..PT-36`, `W1-*`, `W2-*`, `W3-*`, `W4-*`) and distinguishes verified controls from residual gaps honestly.

---

## 1. Critical Assets & Trust Boundaries

| Asset / Boundary | Confidentiality | Integrity | Availability | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **JWT Signing Keys (`JWT_SECRET`, `JWT_PREVIOUS_SECRET`)** | Critical | Critical | High | Forgery grants arbitrary identity/admin impersonation |
| **Account Credentials (`Accounts.password` BCrypt) & Refresh Digests (`refreshtoken.token` SHA-256)** | Critical | Critical | Critical | Primary identity store; compromise enables mass ATO |
| **Verification OTPs (`Verification.code`)** | High | High | Medium | Controls account activation & password reset |
| **Role Assignments (`roles`, `Accounts_Roles`)** | Medium | Critical | High | Enforces `ROLE_ADMIN` vs `ROLE_USER` boundary |
| **Build & CI/CD Pipeline (`pom.xml`, `mvnw`, `.github/workflows/*`)** | High | Critical | High | Compromise injects backdoors into release artifacts |
| **Encrypted Database Backups & Audit Logs (`SECURITY_AUDIT`)** | High | Critical | Critical | Last line of defense against ransomware & repudiation |

```mermaid
flowchart LR
    Internet["Untrusted Internet / Browser / API Clients"] -->|TLS 1.2+/1.3| Edge["Reverse Proxy / WAF"]
    Edge -->|Private Net| App["Spring Boot Auth Service (Non-Root authsvc)"]
    App -->|TLS + Least-Privilege DML| DB[("Private Subnet DB (SQL Server / PostgreSQL)")]
    App -->|STARTTLS| SMTP["External SMTP Provider"]
    App -->|Append-Only Forward| SIEM["Centralized WORM Audit Log / SIEM"]
    BackupJob["Isolated Backup Runner (auth_backup_ro)"] -->|Read-Only Snapshot| DB
    BackupJob -->|AES-256 + SHA-256 Write-Only Creds| Vault[("Immutable WORM / Object-Lock Backup Vault")]
    CI["GitHub Actions (SHA-Pinned 5-State Gate)"] -->|Build + SBOM + Scan| App
```

---

## 2. Detailed 12-Group Threat Catalog

> Every threat group below documents all **8 mandatory fields**: `Attack surface`, `Entry point`, `Required privilege`, `Potential impact`, `Existing protection`, `Missing protection`, `Mitigation`, and `Verification test`.

---

### Threat Group 01 — External Unauthenticated Attacker (Recon, Auth Bypass, Injection, Web/API Abuse)

- **Attack surface:** Public HTTP API surface (`/api/auth/*`, `/v3/api-docs/**`, `/actuator/health`, `/index.html`), HTTP headers, JSON deserialization, and CORS preflight endpoints.
- **Entry point:** Unauthenticated HTTPS requests from external networks sending malformed JWT headers, SQL/XSS payloads, spoofed `Origin` headers, oversized JSON bodies, or probing `/actuator/env`, `/swagger-ui`, and `/users/me`.
- **Required privilege:** None (Anonymous / External Internet).
- **Potential impact:** Unauthorized access to protected endpoints, account enumeration, SQL injection / data exfiltration, DOM-XSS token theft, clickjacking, or CPU/memory DoS via multi-KB BCrypt hashing or oversized JWT parsing.
- **Existing protection:** Stateless `SecurityFilterChain` denying all unlisted routes (`401`); strict `CORS` allowlist (no wildcard, blocks `Origin: null` and suffix spoofing); full security headers (`CSP`, `HSTS`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`); `application-prod.properties` hides `/index.html`, H2 console, Swagger, and Actuator beyond `/actuator/health`; parameterized Spring Data JPA queries; `@Size` payload bounds (`password <= 128`, `refreshToken <= 256`, `JWT <= 4096`); sanitized `GlobalExceptionHandler` omitting stacktraces; safe DOM `.textContent` rendering in `index.html`.
- **Missing protection:** External Layer-7 WAF / DDoS mitigation and TLS termination live outside the JVM repository (`NOT CONFIGURED` in local repo); single-node in-memory `RateLimitService` does not share IP counters across multiple replicas.
- **Mitigation:** Deploy behind a TLS 1.2+/1.3 reverse proxy/WAF with strict request size/rate limits, keep `SPRING_PROFILES_ACTIVE=prod` enforced via `ProductionSecurityValidator`, and back `RateLimitService` with Redis before horizontal scaling.
- **Verification test:** `PT-01`, `PT-13`, `PT-25`, `PT-26`, `PT-29`, `PT-30`, `PT-33`, `PT-34`, `PT-35`, `PT-36`, `W1-VAL-01`, `W1-HDR-01`, `W1-CORS-01`, `W1-EXP-01`.

---

### Threat Group 02 — Compromised Authenticated User (IDOR, BOLA, BOPLA, Horizontal/Vertical Abuse)

- **Attack surface:** Authenticated user endpoints (`/users/me`, `/api/auth/change-password`, `/api/auth/logout`) and administrative endpoints (`/api/auth/getAll`, `/api/auth/{email}`, `/api/accounts/**`, `/api/verifications/**`, `/api/account-roles/**`).
- **Entry point:** Valid `ROLE_USER` Bearer JWT submitting manipulated request bodies (e.g., `ChangePasswordRequest.id` targeting another user), path parameters, excessive pagination (`size=99999`), or probing admin/Actuator routes.
- **Required privilege:** Authenticated standard user (`ROLE_USER`).
- **Potential impact:** Horizontal account takeover (changing another user's password), unauthorized enumeration of other accounts, exposure of sensitive entity fields (`password` hash, live OTP `code`), or memory exhaustion via unbounded `findAll()`.
- **Existing protection:** Explicit anti-IDOR check in `AuthController#changePassword` returns `403 Forbidden` and logs `IDOR_ATTEMPT_BLOCKED` whenever `request.id != currentUser.id`; `@PreAuthorize("hasRole('ADMIN')")` protects all 5 admin APIs and `/actuator/**`; `@JsonIgnore` hides `Account.password` and `Verifications.code` (`maskedCode: "******"`); `MAX_ADMIN_PAGE_SIZE = 200` caps queries; password change/reset revokes all prior JWTs (`ug++`) and refresh tokens.
- **Missing protection:** No automated per-user behavioral anomaly scoring (e.g., impossible travel or rapid cross-endpoint 403 alerting) inside the JVM itself; requires external SIEM correlation rules on `SECURITY_AUDIT`.
- **Mitigation:** Forward `SECURITY_AUDIT` logs to SIEM with real-time alerts on `IDOR_ATTEMPT_BLOCKED` and `403` bursts, and enforce short Access JWT TTL (`15m` default) so compromised users lose access quickly upon account lock (`status=0`).
- **Verification test:** `PT-18`, `PT-19`, `PT-20`, `PT-31`, `PT-32`, `W1-AUTHZ-01`, `W3-AUDIT-01`.

---

### Threat Group 03 — Stolen JWT or Refresh Token (Replay, Forgery, Algorithm Confusion, Race Conditions)

- **Attack surface:** `AuthTokenFilter`, `JwtUtils`, `TokenStore`, `RefreshTokenService`, `POST /api/auth/refreshtoken`, `POST /api/auth/logout`, and browser client memory (`static/index.html`).
- **Entry point:** Attacker presenting a forged (`alg: none`, `HS512` downgrade, altered `sub`, missing `exp`, wrong `iss`/`aud`, `token_type="refresh"`), leaked, expired, or previously consumed Refresh Token — including parallel concurrent refresh requests.
- **Required privilege:** Possession of a stolen Access JWT, Refresh Token, or forged token string.
- **Potential impact:** Silent long-lived session hijacking, persistent access after victim password change/logout, or duplicate session minting via concurrent refresh race conditions.
- **Existing protection:** Strict `HS256` algorithm pinning (`Jwts.SIG.HS256`), `>= 256-bit` key enforcement, mandatory `jti`, `iss`, `aud`, `exp` (`30s` skew), `token_type="access"`, and monotonic user generation `ug`; dual-key zero-downtime rotation (`previousSigningKey`); 256-bit `SecureRandom` opaque refresh tokens stored as `SHA-256` digests; atomic conditional SQL rotation (`markRevokedIfActive`); replay detection marks the entire DB token family `revoked=true` and increments `ug` to immediately kill active Access JWTs; `403` errors never echo raw tokens; zero `localStorage`/`sessionStorage` token storage and zero `Set-Cookie` headers; logout purges all DB refresh tokens and bumps `ug`.
- **Missing protection:** `TokenStore` revocation maps (`revokedJtis`, `userTokenGenerations`) are in-memory (`ConcurrentHashMap`), so multi-node deployments would experience inconsistent revocation until Redis is integrated; refresh tokens are bearer artifacts without device/mTLS/DPoP sender-constraining.
- **Mitigation:** Migrate `TokenStore` to Redis with TTL matching `JWT_EXPIRATION_MS` prior to multi-replica deployment; trigger immediate `REFRESH_TOKEN_REUSE_DETECTED` SIEM paging; consider DPoP or client-bound token hardening for high-assurance tiers.
- **Verification test:** `PT-02`..`PT-21`, `W1-JWT-01`, `W1-JWT-02`, `W1-HDR-01`, `W3-AUDIT-01`.

---

### Threat Group 04 — Brute-Force & Credential Stuffing (Login & 6-Digit OTP Guessing)

- **Attack surface:** `POST /api/auth/signin`, `POST /api/auth/verify-account`, `PUT /api/auth/reset-password`, `PUT /api/auth/forgot-password`, `PUT /api/auth/regenerate-otp`.
- **Entry point:** High-frequency automated requests from single or distributed IPs (including forged `X-Forwarded-For` headers) attempting password guessing, credential stuffing, or 6-digit OTP exhaustion (`10^6` space).
- **Required privilege:** None (Unauthenticated; attacker knows or guesses target username/email).
- **Potential impact:** Unauthorized account takeover via password guessing or OTP reset hijack, email/SMS bombing, or denial of service via intentional account lockout (`status=0` corruption).
- **Existing protection:** `RateLimitFilter` enforces per-IP sliding-window limits (`10 req/min` OTP, `30 req/min` auth) and ignores untrusted `X-Forwarded-For` (`trust-forwarded-headers=false` default); 5 consecutive login failures trigger temporary 15-minute lockout (`429 Too Many Requests` + `Retry-After`) while preserving DB `Account.status=1`; password-first verification + startup dummy BCrypt equalizes timing and eliminates status/existence oracles; OTPs are 6-digit `SecureRandom`, purpose-bound (`VERIFY_ACCOUNT` vs `RESET_PASSWORD`), expire in 10 minutes, use constant-time `MessageDigest.isEqual`, and persistently track `attemptCount` (auto-deactivating `active=false` on failure #5).
- **Missing protection:** In-memory `RateLimitService` does not coordinate across multiple app instances; no distributed bot-management / CAPTCHA / ASN-reputation layer inside the Spring Boot app for large botnets rotating thousands of source IPs.
- **Mitigation:** Front public auth endpoints with edge WAF/bot rate-limiting, back `RateLimitService` with Redis for clustered deployments, and alert SIEM on `AUTH_LOGIN_FAILED`, `AUTH_LOGIN_LOCKED`, and `OTP_BRUTEFORCE_LOCKED` surges.
- **Verification test:** `PT-22`..`PT-28`, `W1-BRUTE-01`, `W1-BRUTE-02`, `W3-AUDIT-01`.

---

### Threat Group 05 — Vulnerable Maven Dependency (Known CVEs in Direct or Transitive JARs)

- **Attack surface:** `Spring-Security-JWT/pom.xml`, transitive dependency graph (Spring Boot, Spring Security, Tomcat, Jackson, Hibernate, JJWT, Springdoc/Swagger, MSSQL/H2 drivers), and packaged fat JAR.
- **Entry point:** Attacker exploits a known CVE (e.g., deserialization, HTTP request smuggling, JWT parser flaw, OpenAPI UI XSS, or Spring Security matcher bypass) in an outdated library shipped inside `target/spring-security-jwt-*.jar`.
- **Required privilege:** None to Low (depends on specific CVE reachability).
- **Potential impact:** Remote code execution (RCE), authentication bypass, denial of service, or sensitive data exposure across all deployed instances.
- **Existing protection:** Upgraded within non-major 3.x line to Spring Boot `3.5.16`, `springdoc-openapi-starter-webmvc-ui` `2.10.3`, and `io.jsonwebtoken` (`jjwt`) `0.12.7`; `maven-enforcer-plugin:3.6.2` enforces Java `>= 17`, Maven `>= 3.9.0`, release-only dependencies, and upper-bound convergence; `cyclonedx-maven-plugin:2.9.3` generates CycloneDX 1.6 SBOM (`target/bom.json`, `target/bom.xml`, tracked at `security-reports/sbom-cyclonedx.json`); `.github/workflows/security-gate.yml` runs Trivy vulnerability scanning on every push/PR with controlled exception tracking in `.security/approved-exceptions.json`.
- **Missing protection:** Local Windows workstation lacks `trivy` CLI binary (`BLOCKED` locally; executes in GitHub Actions CI); Spring Boot `4.x` major upgrade is intentionally deferred to preserve non-breaking 3.x API compatibility.
- **Mitigation:** Enable scheduled weekly CI Trivy + SBOM scans in GitHub Actions, enforce PR merge blocking on unapproved Critical/High CVEs, and plan a dedicated migration milestone when transitioning to Spring Boot 4.x.
- **Verification test:** `W2-DEP-01`, `W2-SBOM-01`, `W2-GHA-01`, `W2-INT-01`.

---

### Threat Group 06 — Malicious Dependency or Compromised Build Tool (Dependency Confusion, Typosquatting, Tampered Wrapper)

- **Attack surface:** Maven repository resolution (`pom.xml`), Maven Wrapper (`mvnw`, `mvnw.cmd`, `.mvn/wrapper/maven-wrapper.properties`), transitive plugin repositories, and local/CI artifact caches.
- **Entry point:** Attacker hijacks an HTTP repo (MITM), registers a typosquatted or higher-version internal artifact (dependency confusion), injects a SNAPSHOT artifact, or tampers with the Maven Wrapper distribution zip.
- **Required privilege:** Ability to publish to an untrusted repository, perform network MITM on plain HTTP, or submit a malicious PR modifying `pom.xml`/`maven-wrapper.properties`.
- **Potential impact:** Arbitrary code execution during `mvn compile`/`test` in CI or developer machines, exfiltration of CI secrets, or persistent trojan injected into production JAR.
- **Existing protection:** `<repositories>` and `<pluginRepositories>` locked strictly to HTTPS Maven Central (`https://repo.maven.apache.org/maven2`) with `<snapshots><enabled>false</enabled></snapshots>`; `maven-enforcer-plugin` enforces `requireReleaseDeps` and `requireUpperBoundDeps`; `maven-wrapper.properties` pins verified `distributionSha256Sum` for `apache-maven-3.9.9-bin.zip`; CycloneDX 1.6 SBOM records cryptographic hashes of every resolved component; JAR SHA-256 verification runs in CI.
- **Missing protection:** No artifact signing (Sigstore/Cosign/GPG provenance attestation) or private mirrored artifact proxy (Nexus/Artifactory quarantine) configured in this standalone repository.
- **Mitigation:** Require CODEOWNERS review on `pom.xml`, `.mvn/**`, and `.github/workflows/**`; enforce SBOM diff review on dependency PRs; adopt SLSA provenance / artifact signing and an internal Maven proxy in enterprise production.
- **Verification test:** `W2-DEP-01`, `W2-INT-01`, `W2-SBOM-01`.

---

### Threat Group 07 — Leaked GitHub Secrets (Working Tree, Frontend Presets, Git Commit History)

- **Attack surface:** Repository source files, `application*.properties`, `static/index.html`, `.gitignore`, Pull Request diffs, and historical Git commits (`git log --all -p`).
- **Entry point:** Anyone with repository read access (or public GitHub access) clones the repository and inspects current files or historical commits (`036bb5a`..`1df999b`) for SMTP passwords, JWT secrets, or DB passwords.
- **Required privilege:** Repository Read access (Public if repo is public).
- **Potential impact:** Unauthorized use of leaked Gmail SMTP App Password (`HIST-SEC-01`, masked `gnab********lvqj`) to send phishing/OTP spoofing emails; forging JWTs if legacy static signing keys (`HIST-SEC-02`, masked `bezKoder********5616`) were ever reused.
- **Existing protection:** Working tree (`HEAD`) contains zero hardcoded secrets (all sensitive config binds to `${ENV_VAR:}`); `static/index.html` purged static passwords in favor of browser `window.crypto.getRandomValues`; `.gitignore` excludes `.env*`, `*.pem`, `*.key`, `*.p12`, `*.jks`, `application-secret.properties`; `ProductionSecurityValidator` rejects blank/weak/default secrets at startup; automated regex secret scan runs on every Maven build (`W1-SEC-01`) and via portable scripts (`skills/security-engineering/scripts/secret-scan.*`); GitHub Actions runs `gitleaks/gitleaks-action` (`fetch-depth: 0`).
- **Missing protection:** Historical commits (`036bb5a`..`1df999b`) still exist in Git history (intentionally not force-rewritten); local `gitleaks` binary is not installed on Windows dev host (`BLOCKED` locally); manual revocation of `HIST-SEC-01` in Google Account Security cannot be verified programmatically from the repo.
- **Mitigation:** Repository owner MUST immediately revoke historical Gmail App Password `gnab********lvqj` in Google Account Security, never reuse historical JWT strings, enable GitHub Secret Scanning + Push Protection on the repo, and keep `gitleaks-action` mandatory in CI.
- **Verification test:** `W1-SEC-01`, `W1-SEC-02`, `PT-12`, `W2-GHA-01`, `W4-PORT-01`, `W4-PORT-02`.

---

### Threat Group 08 — Compromised CI/CD Pipeline (GitHub Actions Supply Chain, Fork PR Token Theft, Tag Hijacking)

- **Attack surface:** `.github/workflows/security-gate.yml`, `.github/workflows/deploy-pages.yml`, third-party GitHub Actions (`uses:`), runner filesystem/git credentials, and branch protection rules.
- **Entry point:** Attacker compromises a mutable third-party action tag (e.g., `@v4`), opens a malicious fork PR executing untrusted code with `pull_request_target` or overly broad `GITHUB_TOKEN` permissions, or bypasses failed security checks via unapproved exceptions.
- **Required privilege:** External contributor opening a Fork PR, or upstream compromise of a third-party GitHub Action repository.
- **Potential impact:** Exfiltration of repository secrets, silent injection of malicious commits/releases, poisoning of GitHub Pages deployment, or shipping vulnerable artifacts to production.
- **Existing protection:** Default top-level `permissions: {}` (zero implicit permissions); strict job-level least privilege (`contents: read`; `security-events: write` only on non-fork SAST job; `pages: write` / `id-token: write` isolated solely to `deploy-pages.yml`); `persist-credentials: false` on every `actions/checkout`; **100% 40-char immutable commit SHA pinning** across all `uses:` steps in both workflows; fork PR secret isolation; separate build/test/scan/SBOM jobs feeding an explicit `production-release-gate` job implementing the 5-state model (`PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, `EXCEPTION APPROVED`); controlled `.security/approved-exceptions.json` schema.
- **Missing protection:** GitHub branch protection rules, required status checks, and environment deployment reviewers are repository-settings controls outside Git file tracking and must be enforced by the repo owner in GitHub Settings.
- **Mitigation:** Enable branch protection on `main` requiring PR reviews, CODEOWNERS approval for `.github/workflows/**`, signed commits, and mandatory `production-release-gate` pass before merge.
- **Verification test:** `W2-GHA-01`, `W2-INT-01`, `W4-PORT-01`, `W4-PORT-04`.

---

### Threat Group 09 — Database Credential Exposure (Over-Privileged DB Login, Unencrypted JDBC, Credential Theft)

- **Attack surface:** Environment variables (`DB_URL`, `DB_USERNAME`, `DB_PASSWORD`), JDBC network traffic, database server logins/roles, and JPA schema settings (`spring.jpa.hibernate.ddl-auto`).
- **Entry point:** Attacker steals application runtime DB credentials (via SSRF, host compromise, or log/memory dump) or sniffs plaintext JDBC traffic on an internal network segment, then attempts `DROP TABLE`, `ALTER TABLE`, `TRUNCATE`, `CREATE USER`, or cross-database pivot.
- **Required privilege:** Compromise of application runtime environment/host or internal network MITM position.
- **Potential impact:** Total data destruction (`DROP`/`TRUNCATE`), unauthorized schema alteration, privilege escalation to `sysadmin`/`db_owner`, or plaintext capture of authentication queries and account metadata.
- **Existing protection:** `ProductionSecurityValidator` fails closed at startup if `DB_USERNAME` is blank or any privileged default (`sa`, `root`, `admin`, `administrator`, `dbo`, `postgres`), if `DB_PASSWORD` is empty, if `jdbc:h2:` is used in prod, or if `jdbc:sqlserver:` omits `encrypt=true`; `application-prod.properties` sets `spring.jpa.hibernate.ddl-auto=validate`; `scripts/security-ops/db-least-privilege.sql` provides parameterized SQL Server & PostgreSQL provisioning granting **only** `SELECT, INSERT, UPDATE, DELETE` on the 5 application tables (`Accounts`, `Accounts_Roles`, `roles`, `Verification`, `refreshtoken`) with explicit `DENY ALTER, DROP, TRUNCATE, CONTROL` and zero `sysadmin`/`db_owner`; passwords are BCrypt-hashed and refresh tokens are SHA-256-hashed at rest.
- **Missing protection:** `db-least-privilege.sql` is an operational provisioning template that must be executed by DBAs against the live production database; short-lived dynamic DB credentials (e.g., Vault / AWS IAM / Azure Managed Identity) are not yet wired into the sample Spring datasource config.
- **Mitigation:** Provision production DB exclusively with `scripts/security-ops/db-least-privilege.sql`, enforce TLS `encrypt=true;trustServerCertificate=false` (SQL Server) or `sslmode=verify-full` (PostgreSQL), isolate DB in a private subnet, and rotate runtime DB credentials on a 90-day schedule (or immediately on incident).
- **Verification test:** `W1-SEC-02`, `W3-DB-01`, `PT-14`.

---

### Threat Group 10 — Unauthorized Admin Access or Insider Admin Abuse

- **Attack surface:** Signup role assignment (`POST /api/auth/signup`), admin REST endpoints (`/api/auth/getAll`, `/api/auth/{email}`, `/api/accounts/**`, `/api/verifications/**`, `/api/account-roles/**`), Spring Boot Actuator (`/actuator/**`), and production configuration files.
- **Entry point:** Unprivileged user attempting vertical privilege escalation via signup payload `"role":["ADMIN"]`, direct admin endpoint calls, Actuator route probing, or a rogue/compromised admin extracting sensitive account/OTP data or modifying roles without audit trail.
- **Required privilege:** Anonymous/Standard User (`ROLE_USER`) attempting escalation, OR a compromised `ROLE_ADMIN` account.
- **Potential impact:** Creation of rogue administrator accounts, mass PII harvesting, live OTP interception (`Verifications.code`), unauthorized locking/unlocking of user accounts, or runtime secret inspection via `/actuator/env`.
- **Existing protection:** `AuthController#registerUser` blocks non-admin assignment of elevated roles (`403`) and logs `PRIVILEGE_ESCALATION_BLOCKED`; `@PreAuthorize("hasRole('ADMIN')")` protects all 5 admin APIs and `/actuator/**` (only `/actuator/health` with `show-details=never` is public); `Verifications.code` and `Account.password` are `@JsonIgnore`-redacted even for `ROLE_ADMIN` (`maskedCode: "******"`); admin listing enforces `MAX_ADMIN_PAGE_SIZE=200`; `SecurityAuditService` writes structured masked audit events.
- **Missing protection:** No MFA/WebAuthn step-up requirement specifically for `ROLE_ADMIN` login, and no dual-approval workflow for role grant mutations in `AccountRoleAPI`.
- **Mitigation:** Enforce MFA/hardware-key authentication and VPN/private-network IP allowlisting for `ROLE_ADMIN` sessions, emit dedicated SIEM alerts on every `ROLE_ADMIN` mutation or `PRIVILEGE_ESCALATION_BLOCKED` event, and review admin role memberships monthly.
- **Verification test:** `PT-31`, `PT-32`, `PT-36`, `W1-AUTHZ-01`, `W3-AUDIT-01`.

---

### Threat Group 11 — Ransomware on Application Host or Database Server

- **Attack surface:** Application Linux host filesystem (`/opt`, `/etc`, `/var/log`), database storage/tables, online backup staging paths, and backup vault credentials.
- **Entry point:** Attacker exploits a host OS vulnerability, compromised credential, or lateral foothold to deploy ransomware encrypting application binaries/configs, executing destructive DB commands (`DROP`/`TRUNCATE`/mass `UPDATE`), or deleting/encrypting backups to force extortion.
- **Required privilege:** OS user execution on app/DB host, or compromised DB/storage credentials with write/delete permissions.
- **Potential impact:** Complete service outage, permanent loss of user identity/role data, irreversible tampering of backups, and extended business disruption.
- **Existing protection:** Hardened non-root `scripts/security-ops/non-root-systemd.service` (`User=authsvc`, `ProtectSystem=strict`, `ReadOnlyPaths=/opt/spring-security-jwt-auth /etc/spring-security-jwt-auth`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `PrivateTmp=true`); least-privilege DB template (`db-least-privilege.sql`) denies `ALTER`/`DROP`/`TRUNCATE`/`CONTROL` and `BACKUP DATABASE`; `scripts/security-ops/encrypted-backup-and-verify.sh` implements AES-256 encryption (`PBKDF2 600,000 iterations`), `SHA-256` manifest integrity checks, separated write-only/immutable WORM handoff (`S3 Object Lock COMPLIANCE`), and isolated scratch-DB restore drills; `W3-BKP-01` cryptographically proves 1-byte ciphertext tamper detection (`AEADBadTagException` + SHA-256 mismatch) and clean-room restore verification.
- **Missing protection:** Live production immutable storage (S3 Object Lock / Azure Immutable Blob), offline HSM key escrow, and endpoint EDR/FIM agents exist in operational infrastructure outside this Git repository (`REQUIRES PROD INFRA`).
- **Mitigation:** Execute the 3-2-1-1-0 architecture in `RANSOMWARE_RECOVERY_PLAN.md`, enforce strict credential separation so neither app nor DB hosts hold delete rights on the backup vault, and run automated weekly clean-room restore drills.
- **Verification test:** `W3-DB-01`, `W3-BKP-01` (plus `encrypted-backup-and-verify.sh --dry-run` validation).

---

### Threat Group 12 — Lateral Movement (App Host -> DB Subnet -> Backup Vault -> CI/CD & Adjacent Services)

- **Attack surface:** Internal network paths between app tier, database tier, backup runner, SMTP relay, secret stores, and adjacent microservices trusting JWTs.
- **Entry point:** Following initial foothold on an application instance or compromised microservice, attacker pivots across flat networks, reuses JWTs across audiences/issuers, abuses host OS capabilities/metadata services, or harvests shared service credentials to move laterally to DB, backups, or other environments.
- **Required privilege:** Foothold on one compromised host, container, or peer microservice.
- **Potential impact:** Blast-radius expansion from a single auth node into production databases, immutable backups, sibling microservices, or CI/CD deployment pipelines.
- **Existing protection:** Strict JWT `iss` and `aud` validation prevents cross-service token replay from/to rogue microservices (`PT-08`, `PT-09`); `token_type="access"` blocks refresh/access confusion (`PT-10`); `non-root-systemd.service` enforces `PrivateUsers=true`, `PrivateDevices=true`, `ProtectKernel*`, `ProtectProc=invisible`, `RestrictNamespaces=true`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, and syscall filtering; `db-least-privilege.sql` scopes runtime DB access strictly to 5 tables in one database; `ProductionSecurityValidator` rejects shared admin accounts (`sa`, `root`, `postgres`); backup workflow enforces separated read-only DB and write-only vault credentials; `SecurityAuditService` produces structured masked telemetry without log injection (`\r`/`\n` stripped).
- **Missing protection:** Network micro-segmentation (VPC Security Groups / NACLs / mTLS service mesh) and cloud instance metadata (IMDSv2) restrictions are infrastructure-layer controls not directly provisioned by the Java codebase.
- **Mitigation:** Implement the 3-zone network segmentation in `INFRASTRUCTURE_HARDENING_CHECKLIST.md` (App Subnet, Private DB Subnet, Isolated Backup/Management Zone), block direct egress from App Subnet to Backup Vault and Internet (except allowlisted SMTP), enforce unique per-environment signing keys/DB users, and monitor cross-subnet connection attempts in VPC Flow Logs / SIEM.
- **Verification test:** `PT-08`, `PT-09`, `PT-10`, `W3-DB-01`, `W3-AUDIT-01`, `W2-GHA-01`.

---

## 3. Verification Traceability Summary

| Threat Group | Automated Verification Coverage | Operational / Infra Verification |
| :--- | :--- | :--- |
| 01. External Attacker | `PT-01`, `PT-13`, `PT-25..26`, `PT-29..30`, `PT-33..36`, `W1-VAL-01`, `W1-HDR-01`, `W1-CORS-01`, `W1-EXP-01` | Edge WAF/TLS & Prod Profile Checklist |
| 02. Compromised User | `PT-18..20`, `PT-31..32`, `W1-AUTHZ-01`, `W3-AUDIT-01` | SIEM Alerting on `IDOR_ATTEMPT_BLOCKED` |
| 03. Stolen JWT / Refresh Token | `PT-02..21`, `W1-JWT-01`, `W1-JWT-02`, `W1-HDR-01`, `W3-AUDIT-01` | Redis `TokenStore` for Multi-Replica Scale |
| 04. Brute-Force | `PT-22..28`, `W1-BRUTE-01`, `W1-BRUTE-02`, `W3-AUDIT-01` | Edge Bot Rate-Limit & Redis Buckets |
| 05. Vulnerable Maven Dependency | `W2-DEP-01`, `W2-SBOM-01`, `W2-GHA-01`, `W2-INT-01` | GitHub Actions Trivy + CycloneDX SBOM |
| 06. Malicious Dependency | `W2-DEP-01`, `W2-INT-01`, `W2-SBOM-01` | CODEOWNERS + Artifact Proxy / Signing |
| 07. Leaked GitHub Secrets | `W1-SEC-01`, `W1-SEC-02`, `PT-12`, `W2-GHA-01`, `W4-PORT-01..02` | Manual Revocation of `HIST-SEC-01` + GitHub Push Protection |
| 08. Compromised CI/CD | `W2-GHA-01`, `W2-INT-01`, `W4-PORT-01`, `W4-PORT-04` | GitHub Branch Protection & Required Checks |
| 09. DB Credential Exposure | `W1-SEC-02`, `W3-DB-01`, `PT-14` | Apply `db-least-privilege.sql` + Private Subnet TLS |
| 10. Unauthorized Admin | `PT-31`, `PT-32`, `PT-36`, `W1-AUTHZ-01`, `W3-AUDIT-01` | Admin MFA + VPN Allowlist + SIEM Audit |
| 11. Ransomware on App / DB | `W3-DB-01`, `W3-BKP-01` | `non-root-systemd.service` + `encrypted-backup-and-verify.sh` + WORM Vault |
| 12. Lateral Movement | `PT-08..10`, `W3-DB-01`, `W3-AUDIT-01`, `W2-GHA-01` | 3-Zone VPC Segmentation + Egress Firewall |
