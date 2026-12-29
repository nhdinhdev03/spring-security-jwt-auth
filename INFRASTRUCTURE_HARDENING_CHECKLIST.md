# INFRASTRUCTURE_HARDENING_CHECKLIST — Production Runtime, Network, DB & Backup Controls

- **Target Service:** `spring-security-jwt-auth` (`Spring-Security-JWT`)
- **Date:** `2026-12-29`
- **Scope:** Production Linux Runtime, Network Segmentation, Port Minimization, Database Least Privilege, End-to-End TLS, and Immutable Backup Infrastructure.
- **Operational Safety Note:** No host firewall, OS service, or live production server was modified from this workspace. All host/DB/backup artifacts are delivered as safe, parameterized operational templates under `scripts/security-ops/` and validated via isolated automated tests (`W1-SEC-02`, `W3-DB-01`, `W3-BKP-01`, `W3-AUDIT-01`).

---

## 1. Non-Root Application Runtime Hardening

Reference template: `scripts/security-ops/non-root-systemd.service`

| Check ID | Control Requirement | Implementation / Enforcement | Status |
| :--- | :--- | :--- | :---: |
| `INF-RUN-01` | Run JVM strictly as dedicated non-root system user (`authsvc`) with `/usr/sbin/nologin` shell | `User=authsvc`, `Group=authsvc`, `UMask=0077` in `non-root-systemd.service` | **TEMPLATE READY** |
| `INF-RUN-02` | Block privilege escalation & strip all Linux kernel capabilities | `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, `RestrictSUIDSGID=true` | **TEMPLATE READY** |
| `INF-RUN-03` | Immutable application binary & config directory (ransomware/tamper containment) | `ProtectSystem=strict`, `ReadOnlyPaths=/opt/spring-security-jwt-auth /etc/spring-security-jwt-auth`, `app.jar` owned by `root:authsvc` (`0440`) | **TEMPLATE READY** |
| `INF-RUN-04` | Isolate `/tmp`, `/home`, devices, namespaces, and kernel/proc interfaces | `PrivateTmp=true`, `ProtectHome=true`, `PrivateDevices=true`, `PrivateUsers=true`, `ProtectProc=invisible`, `RestrictNamespaces=true` | **TEMPLATE READY** |
| `INF-RUN-05` | Restrict address families and syscalls to minimal JVM runtime profile | `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `SystemCallFilter=@system-service`, denies `@mount @reboot @module @raw-io @debug` | **TEMPLATE READY** |
| `INF-RUN-06` | Force fail-closed production Spring profile (`SPRING_PROFILES_ACTIVE=prod`) | `Environment="SPRING_PROFILES_ACTIVE=prod"` + `ProductionSecurityValidator` startup abort on insecure defaults | **PASS** (`W1-SEC-02`, `W3-DB-01`) |
| `INF-RUN-07` | Inject secrets strictly via `0640 root:authsvc` env file or external Secret Manager | `EnvironmentFile=/etc/spring-security-jwt-auth/authsvc.env` (never committed to Git; `.gitignore` blocks `.env*`) | **PASS** (`W1-SEC-01`) |

---

## 2. Network Isolation (App / DB / Backup 3-Zone Segmentation)

```mermaid
flowchart TB
    subgraph DMZ["Zone 1: Edge / DMZ Subnet (Public Ingress)"]
        LB["TLS 1.3 Reverse Proxy / WAF (:443 only)"]
    end

    subgraph AppNet["Zone 2: Private Application Subnet (No Public IP)"]
        App["spring-security-jwt-auth (:8081 HTTP/mTLS internal)"]
    end

    subgraph DBNet["Zone 3: Isolated Private Database Subnet (Zero Internet Route)"]
        DB[("SQL Server :1433 / PostgreSQL :5432")]
    end

    subgraph BackupNet["Zone 4: Isolated Backup & Immutable Vault Plane"]
        Runner["Hardened Backup Runner (auth_backup_ro)"]
        Vault[("WORM / S3 Object Lock COMPLIANCE Vault")]
        Scratch[("Isolated Clean-Room Scratch DB")]
    end

    LB -->|"TCP 8081 (Allowlist LB SG only)"| App
    App -->|"TLS JDBC (Allowlist App SG only)"| DB
    Runner -->|"TLS Read-Only Snapshot (Allowlist Backup SG only)"| DB
    Runner -->|"HTTPS Write-Only IAM Role"| Vault
    Runner -->|"Scratch Restore Drill"| Scratch
```

| Check ID | Control Requirement | Mandatory Network Policy | Status |
| :--- | :--- | :--- | :---: |
| `INF-NET-01` | Separate App, Database, and Backup workloads into distinct subnets/VLANs | Zero shared flat network; explicit Security Groups / Firewall rules between tiers | **REQUIRES PROD INFRA** |
| `INF-NET-02` | Private Database Subnet with zero public IP and zero Internet Gateway route | DB accepts inbound connections **only** from App Subnet SG (`auth_app_svc`) and Backup Runner SG (`auth_backup_ro`) | **REQUIRES PROD INFRA** |
| `INF-NET-03` | App Subnet has zero credentials and zero network route to Backup Vault | Prevents a compromised application host from deleting, encrypting, or enumerating backups | **REQUIRES PROD INFRA** |
| `INF-NET-04` | Strict egress filtering from App Subnet | Allow outbound **only** to Private DB port, allowlisted SMTP relay (`587/STARTTLS`), and SIEM log collector; deny arbitrary internet egress | **REQUIRES PROD INFRA** |
| `INF-NET-05` | Trusted proxy header handling (`X-Forwarded-For`) | Keep `TRUST_FORWARDED_HEADERS=false` unless app port `8081` is strictly unreachable except from the trusted reverse proxy that overwrites `X-Forwarded-For` | **PASS** (`PT-28`) |

---

## 3. Port & Attack-Surface Minimization

| Check ID | Port / Surface | Required Production Posture | Verification |
| :--- | :--- | :--- | :--- |
| `INF-PRT-01` | Public Edge (`443/TCP`) | Only public ingress port; HTTP `80/TCP` redirects permanently (`301`) to HTTPS `443` | Edge Proxy Config |
| `INF-PRT-02` | App Port (`8081/TCP`) | Bind to private interface / loopback behind reverse proxy; **never** expose directly to the public internet | `non-root-systemd.service` |
| `INF-PRT-03` | DB Port (`1433/TCP` or `5432/TCP`) | Private DB subnet only; blocked at perimeter firewall | VPC SG / Firewall |
| `INF-PRT-04` | Dev UI, Swagger & H2 Console | Disabled in `application-prod.properties` (`spring.h2.console.enabled=false`, `springdoc.swagger-ui.enabled=false`, `/index.html` removed from `public-paths`) | **PASS** (`W1-EXP-01`) |
| `INF-PRT-05` | Spring Boot Actuator | Only `/actuator/health` (`show-details=never`) exposed publicly; `/actuator/**` requires `ROLE_ADMIN` and should be blocked at public reverse proxy | **PASS** (`PT-36`) |
| `INF-PRT-06` | SSH / Host Administration | Disable password SSH; use Bastion/SSM Session Manager with MFA & short-lived certificates; disable unused OS daemons | **REQUIRES PROD INFRA** |

---

## 4. Database Least Privilege & Schema Integrity

Reference template: `scripts/security-ops/db-least-privilege.sql`

| Check ID | Control Requirement | Implementation / Enforcement | Status |
| :--- | :--- | :--- | :---: |
| `INF-DB-01` | Block privileged/default DB users (`sa`, `root`, `admin`, `administrator`, `dbo`, `postgres`) | `ProductionSecurityValidator` aborts startup (`IllegalStateException`) if any privileged DB user is configured in `prod` | **PASS** (`W1-SEC-02`, `W3-DB-01`) |
| `INF-DB-02` | Grant runtime DB user (`auth_app_svc`) ONLY `SELECT, INSERT, UPDATE, DELETE` on the 5 app tables | Scoped explicitly to `Accounts`, `Accounts_Roles`, `roles`, `Verification`, `refreshtoken` in `db-least-privilege.sql`; proven live in isolated H2 test | **PASS** (`W3-DB-01`) |
| `INF-DB-03` | Explicitly `DENY ALTER, DROP, TRUNCATE, CONTROL` (zero `sysadmin` / `db_owner` / `SUPERUSER`) | Enforced via T-SQL `DENY` / PostgreSQL `REVOKE` + non-owner role; proven via `SQLException` on `DROP TABLE` / `ALTER TABLE` / `CREATE USER` | **PASS** (`W3-DB-01`) |
| `INF-DB-04` | Disable Hibernate auto-DDL mutation in production | `application-prod.properties` enforces `spring.jpa.hibernate.ddl-auto=validate`; run schema migrations via a separate DBA/migration principal | **PASS** (`W1-EXP-01`) |
| `INF-DB-05` | Separate runtime, migration, and read-only backup DB principals | `auth_app_svc` (DML only), `auth_migrator` (deployment window only), `auth_backup_ro` (read-only snapshot only) | **TEMPLATE READY** |
| `INF-DB-06` | Bound connection pools & DB query timeouts | HikariCP `max=20`, `open-in-view=false`, PostgreSQL `statement_timeout=10s`, `idle_in_transaction_session_timeout=30s` | **PASS** (`application.properties` + `db-least-privilege.sql`) |

---

## 5. End-to-End TLS 1.2+ / 1.3 Encryption in Transit & At Rest

| Check ID | Channel / Storage Layer | Mandatory Cryptographic Standard | Status |
| :--- | :--- | :--- | :---: |
| `INF-TLS-01` | Client <-> Edge Reverse Proxy | TLS `1.3` preferred (minimum TLS `1.2` with AEAD ciphers only: `TLS_AES_256_GCM_SHA384`, `ECDHE-*-AES256-GCM`); disable SSLv3, TLS 1.0, TLS 1.1 | **REQUIRES PROD INFRA** |
| `INF-TLS-02` | HTTP HSTS Enforcement | `Strict-Transport-Security: max-age=31536000; includeSubDomains` emitted by `WebSecurityConfig` | **PASS** (`PT-36`, `W1-HDR-01`) |
| `INF-TLS-03` | Application <-> Database (JDBC) | SQL Server `encrypt=true;trustServerCertificate=false` (enforced by `ProductionSecurityValidator`); PostgreSQL `sslmode=verify-full` | **PASS** (`W1-SEC-02`, `W3-DB-01`) |
| `INF-TLS-04` | Application <-> SMTP Relay | `mail.smtp.auth=true`, `mail.smtp.starttls.enable=true` (add `starttls.required=true` & `ssl.checkserveridentity=true` for strict prod SMTP) | **PASS** (`application.properties`) |
| `INF-TLS-05` | Build & Dependency Resolution | Maven `<repositories>` and `<pluginRepositories>` strictly HTTPS Maven Central (`https://repo.maven.apache.org/maven2`) | **PASS** (`W2-DEP-01`) |
| `INF-TLS-06` | Data-at-Rest Encryption | DB Transparent Data Encryption (TDE) / KMS encrypted volumes + BCrypt(10) password hashes + SHA-256 refresh token digests + AES-256 encrypted backups | **PASS (App/Backup)** / **REQUIRES PROD INFRA (TDE)** |

---

## 6. Immutable Backups, Audit Logging & Monitoring

| Check ID | Control Requirement | Implementation / Enforcement | Status |
| :--- | :--- | :--- | :---: |
| `INF-BKP-01` | Encrypted backup pipeline (`AES-256` + `SHA-256` manifest) | `scripts/security-ops/encrypted-backup-and-verify.sh` (`openssl enc -aes-256-cbc -pbkdf2 -iter 600000` + `.manifest.json`); AEAD tamper detection proven in `W3-BKP-01` | **PASS** (`W3-BKP-01`, `--dry-run`) |
| `INF-BKP-02` | Immutable WORM storage with write-only upload credentials | S3 Object Lock (`COMPLIANCE` mode, >= 35d retention) or Azure Immutable Blob; upload principal denied `DeleteObject` / `PutObjectRetention` | **TEMPLATE READY** |
| `INF-BKP-03` | Automated clean-room scratch-DB restore drill (`0` unverified backups) | Stage 5 of `encrypted-backup-and-verify.sh` + JUnit H2 clean-room verification in `W3-BKP-01` | **PASS** (`W3-BKP-01`) |
| `INF-LOG-01` | Structured masked `SECURITY_AUDIT` logging with zero raw secrets | `SecurityAuditService` strips `\r`/`\n`/`"`, masks principals, never logs passwords/JWTs/refresh tokens | **PASS** (`W3-AUDIT-01`) |
| `INF-LOG-02` | Remote append-only SIEM log shipping (log deletion strictly forbidden) | Ship `journald` / `SECURITY_AUDIT` stream off-host immediately to WORM SIEM; alert on shipping interruption | **REQUIRES PROD INFRA** |

---

## 7. Pre-Production Infrastructure Sign-Off Gate

Before switching production traffic to `spring-security-jwt-auth`, operations must confirm:
1. `scripts/security-ops/db-least-privilege.sql` executed and post-provisioning audit query confirms `0` admin/DDL permissions for `auth_app_svc`.
2. `scripts/security-ops/non-root-systemd.service` verified via `systemd-analyze security spring-security-jwt-auth.service` (target exposure score `<= 2.0 SAFE`).
3. `scripts/security-ops/encrypted-backup-and-verify.sh` tested end-to-end against production immutable vault + isolated scratch DB with `0` integrity errors.
4. `SPRING_PROFILES_ACTIVE=prod` boots cleanly past `ProductionSecurityValidator` with fresh 256-bit `JWT_SECRET`, dedicated least-privilege `DB_USERNAME`, TLS `DB_URL`, and revoked historical Gmail App Password (`HIST-SEC-01`).
