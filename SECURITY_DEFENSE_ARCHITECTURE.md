# SECURITY_DEFENSE_ARCHITECTURE — 4-Wave Defense-in-Depth Synthesis

- **Project:** `spring-security-jwt-auth` (`Spring-Security-JWT`)
- **Date:** `2026-12-29`
- **Target Stack:** Java `17` · Spring Boot `3.5.16` · Spring Security `6` · JJWT `0.12.7` · Springdoc OpenAPI `2.10.3` · JPA/Hibernate (H2 Dev / SQL Server & PostgreSQL Prod)
- **Architectural Principles:** Defense in Depth · Least Privilege · Fail-Closed Defaults · Zero Trust · Evidence-Backed Verification Only

---

## 1. Layered Defense-in-Depth Architecture (Waves 1–4)

```mermaid
flowchart TB
    subgraph L1["Layer 1 — Edge, Transport & HTTP Browser Defense (Wave 1 & 3)"]
        TLS["TLS 1.2+/1.3 + HSTS (max-age=31536000; includeSubDomains)"]
        CORS["Strict Non-Wildcard CORS Allowlist (Blocks null & Suffix Spoofing)"]
        HDR["CSP + X-Frame-Options: DENY + nosniff + Referrer-Policy + Permissions-Policy + no-store"]
        RLF["RateLimitFilter (IP Sliding Window: 10/m OTP, 30/m Auth; Untrusted XFF Ignored)"]
    end

    subgraph L2["Layer 2 — Identity, Token & Authorization Controls (Wave 1)"]
        JWT["JwtUtils (Pinned HS256, >=256-bit Key, iss/aud/jti/exp/token_type='access'/ug, Dual-Key Rotation)"]
        RTS["RefreshTokenService (256-bit CSPRNG, SHA-256 at Rest, Atomic Rotation, Family Replay Revocation)"]
        OTP["OTP & Login Defense (5-Attempt Persistent Cap, 10m TTL, Purpose Isolation, 15m Lockout, Dummy BCrypt)"]
        RBAC["@PreAuthorize('hasRole(ADMIN)') + Anti-IDOR /change-password (403) + BOPLA @JsonIgnore + Page Cap 200"]
        VAL["ProductionSecurityValidator (Fail-Closed Startup Guard for Prod Profile)"]
    end

    subgraph L3["Layer 3 — Data Persistence, Host & Ransomware Resilience (Wave 3)"]
        DBLP["DB Least Privilege (db-least-privilege.sql: DML-Only on 5 Tables, DENY ALTER/DROP/TRUNCATE/CONTROL)"]
        SYS["Non-Root systemd Runtime (User=authsvc, ProtectSystem=strict, NoNewPrivileges, Cap-Stripped)"]
        BKP["3-2-1-1-0 Encrypted Immutable Backups (AES-256 + SHA-256 Manifest + Write-Only Vault + Clean-Room Restore)"]
        AUD["SECURITY_AUDIT Masked Structured Telemetry + 11-Signal / 8-Phase Incident Response Playbook"]
    end

    subgraph L4["Layer 4 — Software Supply Chain & CI/CD Release Gate (Wave 2)"]
        MVN["Spring Boot 3.5.16 + JJWT 0.12.7 + Maven Enforcer + HTTPS-Only Central + Wrapper SHA-256"]
        SBOM["CycloneDX 1.6 SBOM (target/bom.json + security-reports/sbom-cyclonedx.json) + JAR SHA-256"]
        GHA["SHA-Pinned GitHub Actions (permissions: {}, Gitleaks, Trivy, CodeQL, 5-State Release Gate)"]
        EXC["Controlled Exceptions Ledger (.security/approved-exceptions.json)"]
    end

    subgraph L5["Layer 5 — Reusable Cross-Stack Governance Framework (Wave 4)"]
        SKL["skills/security-engineering v2.0.0 (12-Step Workflow + 6 Lazy-Loaded Stack Adapters)"]
        SCR["Cross-Platform Verification Scripts (.ps1 & .sh with --dry-run & Mandatory Exclusion Reasons)"]
    end

    L1 --> L2 --> L3
    L4 -.->|"Governs Build & Release"| L2
    L4 -.->|"Governs Artifacts"| L3
    L5 -.->|"Audits & Gates Polyglot Repos"| L4
```

---

## 2. Wave-by-Wave Security Capability Synthesis

### Wave 1 — Application Security, Secrets Hygiene & Fail-Closed Production Guard
- **Cryptographic Token Lifecycle:** Single-parse `AuthTokenFilter` + `JwtUtils` enforcing pinned `HS256`, `>= 256-bit` signing secret, mandatory `jti`, `iss`, `aud`, `exp` (`30s` clock skew), `token_type="access"`, monotonic user generation `ug`, `4096`-char DoS cap, and zero-downtime `previous-secret` key rotation.
- **Refresh Family Compromise Detection:** `RefreshTokenService` hashes 256-bit opaque refresh tokens with `SHA-256`, rotates atomically via conditional SQL (`markRevokedIfActive`), and on any replay of a consumed token marks the **entire account/family token chain `revoked=true`** and bumps `ug` in `TokenStore` to terminate active Access JWTs immediately.
- **Brute-Force, OTP & Anti-Enumeration:** `RateLimitFilter` + `RateLimitService` enforce per-IP sliding windows (ignoring untrusted `X-Forwarded-For` by default) and 15-minute temporary login lockouts (`429` + `Retry-After`) without corrupting DB `Account.status=1`. Password-first validation + startup dummy BCrypt equalize timing and eliminate account/status oracles. OTPs enforce 10-minute expiration, purpose separation (`VERIFY_ACCOUNT` vs `RESET_PASSWORD`), constant-time `MessageDigest.isEqual`, and persistent 5-attempt deactivation.
- **Authorization, Input Bounds & Frontend Hygiene:** `@PreAuthorize("hasRole('ADMIN')")` across all 5 admin APIs and `/actuator/**`; explicit `403` + `IDOR_ATTEMPT_BLOCKED` on cross-account `/change-password`; `@JsonIgnore` redacting `Account.password` and `Verifications.code` (`maskedCode: "******"`); `@Size(max=128)` BCrypt CPU-DoS cap; cookie-less Bearer auth (`0` `Set-Cookie` headers); static test passwords purged from `static/index.html` in favor of browser CSPRNG (`window.crypto.getRandomValues`) with safe DOM `.textContent` rendering.
- **Fail-Closed Startup:** `ProductionSecurityValidator` (`@Profile({"prod", "production"})`) aborts startup (`IllegalStateException`) if H2 is configured, SQL Server lacks `encrypt=true`, `DB_USERNAME` is a privileged account (`sa`, `root`, `admin`, `administrator`, `dbo`, `postgres`), `DB_PASSWORD` or `JWT_SECRET` is blank/weak, `allow-ephemeral-secret` or `otp-expose-in-dev` is `true`, `CORS_ALLOWED_ORIGINS` contains `*`, or `MAIL_HOST` is blank when verification is enabled.

### Wave 2 — Software Supply Chain, SBOM & SHA-Pinned 5-State CI/CD Gate
- **Dependency & Build Hardening (`Spring-Security-JWT/pom.xml`):** Upgraded within stable non-major 3.x line to Spring Boot `3.5.16`, `springdoc-openapi-starter-webmvc-ui` `2.10.3`, and `io.jsonwebtoken` (`jjwt`) `0.12.7`. Locked `<repositories>` and `<pluginRepositories>` strictly to HTTPS Maven Central (`snapshots=false`). Added `maven-enforcer-plugin:3.6.2` (`requireJavaVersion`, `requireMavenVersion`, `requireReleaseDeps`, `requireUpperBoundDeps`) and pinned `distributionSha256Sum` in `Spring-Security-JWT/.mvn/wrapper/maven-wrapper.properties`.
- **SBOM & Artifact Integrity:** Added `cyclonedx-maven-plugin:2.9.3` generating CycloneDX `1.6` SBOM (`target/bom.json`, `target/bom.xml`, tracked at `security-reports/sbom-cyclonedx.json`) alongside JAR `SHA-256` verification.
- **Hardened GitHub Actions (`.github/workflows/security-gate.yml` & `.github/workflows/deploy-pages.yml`):** Default `permissions: {}`, strict minimal job-level permissions, `persist-credentials: false`, fork PR secret isolation, **100% 40-char commit SHA pinning** on all `uses:` steps, Gitleaks (`fetch-depth: 0`), Trivy, CodeQL, container check (`NOT CONFIGURED` when no `Dockerfile`), controlled exceptions in `.security/approved-exceptions.json`, and a unified 5-state `production-release-gate` (`PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, `EXCEPTION APPROVED`).

### Wave 3 — Threat Modeling, Infrastructure/Ransomware Resilience & Incident Response
- **12-Group Threat Model (`THREAT_MODEL.md`):** Maps all 12 threat classes (External Attacker through Lateral Movement) using 8 mandatory fields per threat with full test ID traceability.
- **Safe Parameterized Ops Templates (`scripts/security-ops/`):**
  - `db-least-privilege.sql`: SQL Server & PostgreSQL templates granting strictly `SELECT, INSERT, UPDATE, DELETE` on the 5 app tables (`Accounts`, `Accounts_Roles`, `roles`, `Verification`, `refreshtoken`) with explicit `DENY ALTER, DROP, TRUNCATE, CONTROL` and zero `sysadmin`/`db_owner`.
  - `encrypted-backup-and-verify.sh`: Safe Bash pipeline (`--dry-run` verified) implementing DB snapshot -> `AES-256` encryption (`PBKDF2 600,000 iterations`) -> `SHA-256` manifest -> write-only immutable vault handoff -> isolated scratch-DB clean-room restore drill.
  - `non-root-systemd.service`: Hardened Linux `systemd` unit running as non-root `User=authsvc` (`NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, `CapabilityBoundingSet=`).
- **Operational Playbooks (`INFRASTRUCTURE_HARDENING_CHECKLIST.md`, `RANSOMWARE_RECOVERY_PLAN.md`, `INCIDENT_RESPONSE_PLAYBOOK.md`):** 3-zone network isolation, 3-2-1-1-0 immutable backups with write-separated credentials, RPO/RTO targets (`<= 15m` / `<= 60m`), 11-signal anomaly detection matrix, 8-phase IR lifecycle (**log deletion strictly forbidden**), and emergency 4-domain secret rotation runbook (JWT, DB, SMTP, GitHub tokens).
- **Masked Audit Telemetry & Resilience Tests (`Wave3ResilienceVerificationTest`):** Proves least-privilege DB DML-only vs `DROP TABLE` `SQLException` (`W3-DB-01`), `AES-256-GCM` 1-byte tamper detection (`AEADBadTagException`) + clean-room H2 restore integrity (`W3-BKP-01`), and `SECURITY_AUDIT` masked logging + `JwtUtils.rotateSigningKey` dual-key & emergency rotation (`W3-AUDIT-01`).

### Wave 4 — Reusable Layered Security Engineering Framework v2.0.0 & Interactive Showcase
- **Decoupled Portable Skill (`skills/security-engineering/`):** Universal 12-step audit/remediation/gating workflow with context-aware lazy loading across 6 stack adapters (`java-spring-boot`, `nodejs-express-nestjs`, `react`, `sqlserver-postgresql`, `docker`, `github-actions`), root `security.config.yml`, and paired PowerShell (`.ps1`) + Bash (`.sh`) verification scripts with zero repository coupling (`Wave4PortabilityVerificationTest`: `W4-PORT-01..W4-PORT-04`).
- **Interactive Security Verification Lab (`docs/index.html`):** Client-side Web Crypto (`SubtleCrypto` HMAC-SHA256) JWT & Refresh Family Revocation simulator + live backend HTTP probe published via SHA-pinned GitHub Pages workflow.

---

## 3. Complete 61-Test Automated Verification Map

| Test Suite Class | Wave / Layer | Test IDs | Test Count | Focus |
| :--- | :--- | :--- | :---: | :--- |
| `SecurityPenetrationTest` | Baseline + Wave 1/2 | `PT-01` .. `PT-36` | `36` | JWT forgery/claims/rotation, refresh replay/race, OTP/login brute-force, RBAC, BOPLA, SQLi, XSS, CORS, Headers, Actuator |
| `Wave1AppSecVerificationTest` | Wave 1 (AppSec & Secrets) | `W1-SEC-01..02`, `W1-JWT-01..02`, `W1-BRUTE-01..02`, `W1-AUTHZ-01`, `W1-VAL-01`, `W1-HDR-01`, `W1-CORS-01`, `W1-EXP-01` | `11` | Secret scan, prod fail-fast, DB family revocation, logout purge, lockout recovery, DB OTP counter, anti-IDOR, input caps, zero cookies, CORS edge cases |
| `Wave2SupplyChainVerificationTest` | Wave 2 (Supply Chain) | `W2-DEP-01`, `W2-GHA-01`, `W2-SBOM-01`, `W2-INT-01` | `4` | `pom.xml` enforcer/HTTPS rules, `security-gate.yml` SHA pinning/permissions/5-state gate, CycloneDX SBOM structure/hashes, wrapper SHA-256 & exceptions JSON |
| `Wave3ResilienceVerificationTest` | Wave 3 (Resilience & IR) | `W3-DB-01`, `W3-BKP-01`, `W3-AUDIT-01` | `3` | Prod DB validator + H2 least-privilege DML vs `DROP TABLE` block, AES-256-GCM + SHA-256 tamper & H2 restore integrity, `SECURITY_AUDIT` masking + JWT key rotation |
| `Wave4PortabilityVerificationTest` | Wave 4 (Portability) | `W4-PORT-01` .. `W4-PORT-04` | `4` | Repo stack detection, synthetic Node/React fixture, no-DB/no-Auth `NOT_CONFIGURED` fixture, PowerShell + Bash cross-platform & zero-coupling check |
| `AuthIntegrationTest` | E2E Integration | Integration (`2`) | `2` | Full auth lifecycle + signup privilege escalation block + OpenAPI contract |
| `DemoApplicationTests` | Context Wiring | Context (`1`) | `1` | Spring Boot 3.5.16 application context startup & bean wiring |
| **TOTAL** | **Full 4-Wave Program** | **7 Test Suites** | **`61`** | **See `SECURITY_TEST_RESULTS.md` for exact verified Surefire timings** |
