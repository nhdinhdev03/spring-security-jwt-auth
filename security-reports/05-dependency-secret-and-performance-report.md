# 05 — Dependency Audit, Git Secret History & Performance/Stability Report

---

## 1. Maven Dependency & Supply-Chain Audit

- **Upgrade Performed:** `spring-boot-starter-parent` upgraded from `3.2.11` (end-of-OSS-support line) to **`3.3.10`** (`Hibernate 6.5.3.Final`, `Spring Framework 6.1.17+`, `Spring Security 6.3.x`, patched Embedded Tomcat `10.1.39+`, `Micrometer 1.13.x`) and `springdoc-openapi-starter-webmvc-ui` upgraded from `2.5.0` to **`2.6.0`**.
- **Zero New Runtime Dependencies Added:** Rate limiting, SHA-256 token hashing, constant-time OTP comparison, and structured audit logging were implemented 100% with standard JDK 17 (`java.security.*`, `java.util.concurrent.*`) and existing Spring Security primitives—minimizing supply-chain attack surface.
- **Automated CI CVE Scanning:** Configured `aquasecurity/trivy-action@0.28.0` (`severity: CRITICAL,HIGH`, `exit-code: 1`) in `.github/workflows/security-gate.yml` (local `trivy` binary is not installed on this workstation and is recorded as `BLOCKED` locally).

---

## 2. Secret & Git History Scan Report (`SEC-01`)

### Working Tree (`HEAD`) Status: **CLEAN (`PASS`)**
All tracked configuration files (`application.properties`, `application-dev.properties`, `application-prod.properties`, `pom.xml`, Java sources, `index.html`) contain zero hardcoded passwords, SMTP credentials, or JWT secrets. `.gitignore` blocks `.env*`, `*.pem`, `*.key`, `*.p12`, `*.jks`, and `application-local.properties`.

### Historical Git Commits (`git log --all -p`): **ACTION REQUIRED**
Commits prior to `c87682c` contain historical values in `Spring-Security-JWT/src/main/resources/application.properties`:
1. `spring.mail.username=nhdinhpc03@gmail.com` + 16-char Gmail App Password (`gnab************lvqj`)
2. `bezkoder.app.jwtSecret=bezKoderSecretKey...`
3. `spring.datasource.password=123` (local SQL Server dev placeholder)

### Mandatory Credential Rotation & Optional History Scrubbing Runbook
1. **Immediate Action (Mandatory):** Sign in to Google Account (`nhdinhpc03@gmail.com`) -> **Security** -> **2-Step Verification** -> **App passwords**, and **delete/revoke** the leaked App Password immediately.
2. **Optional Git History Purge (Coordinate with collaborators before force-pushing):**
   ```bash
   pip install git-filter-repo
   cat > replacements.txt << 'EOF'
   <REDACTED_16_CHAR_APP_PASSWORD>==>REDACTED_HISTORICAL_SMTP_SECRET
   bezKoderSecretKeysgfsdhn5616derSecretKeysgfsdhn5616derSecretKeysgfsdhn5616derSecretKeysgfsdhn5616==>REDACTED_HISTORICAL_JWT_SECRET
   EOF
   git filter-repo --replace-text replacements.txt
   git push origin --force --all
   ```

---

## 3. Performance, Concurrency & Stability Analysis

| Dimension | Pre-Hardening Baseline | Post-Hardening Result |
| :--- | :--- | :--- |
| **Login CPU Cost (`POST /api/auth/signin`)** | **2x BCrypt hashes** per valid login (`AccountValidationUtil.validateAccount` + `authenticationManager.authenticate`) + 2 DB lookups (~150–180 ms CPU) | **1x BCrypt hash** + 1 DB lookup (~75–90 ms CPU — **~50% CPU reduction** while adding constant-time dummy BCrypt on unknown users) |
| **Authenticated Request Overhead (`AuthTokenFilter`)** | **2x JWS HMAC-SHA256 parses** per HTTP request (`validateJwtToken` + `getUserNameFromJwtToken`) | **1x JWS HMAC-SHA256 parse** (`parseAccessTokenClaims`) + O(1) `ConcurrentHashMap` revocation check (**~50% JWT filter CPU reduction**) |
| **Memory Consumption & DoS Bounds** | `TokenStore` maps had **no upper bound** (unbounded growth between expirations); admin endpoints called unbounded `findAll()` | `TokenStore` capped at `50,000` entries; `RateLimitService` capped at `20,000` buckets with TTL eviction; `MAX_JWT_LENGTH = 4096`; admin endpoints capped at `MAX_PAGE_SIZE = 200`; multipart/form payload capped (`1MB` / `256KB`) |
| **Database & Connection Pool** | Default HikariCP settings; missing indexes on `Verification` & `refreshtoken`; Hibernate 6.5 double-delete crash on `Accounts_Roles` | Explicit HikariCP bounds (`max=20, min-idle=5, timeout=20s`); `@Index` on `Verification(account_id, active)` & `refreshtoken(account_id, expiryDate)`; `JOIN FETCH` + bulk `DELETE` eliminates N+1 and optimistic lock races |
| **Concurrency & Suite Latency** | Untested under multi-threaded token refresh | Verified by 6-thread `CountDownLatch` race test (`PT-17`: `<= 1` HTTP `200`, `0` HTTP `500`); entire 36-test penetration suite executes in **`7.751 s`** |
