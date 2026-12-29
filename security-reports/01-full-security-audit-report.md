# 01 — Full Project Security Audit & Vulnerability Assessment Report

- **Repository:** `nhdinhdev03/spring-security-jwt-auth`
- **Audit Date:** `2026-12-29`
- **Baseline Audited:** Branch `nhdinh` (post-merge commit `83fc3aa`)
- **Runtime & Build Stack:** Java `17.0.12` · Spring Boot `3.2.11` -> upgraded to `3.3.10` · Spring Security `6.3.x` · JJWT `0.11.5` · Springdoc OpenAPI `2.6.0` · H2 (Dev/Test) & SQL Server `mssql-jdbc` (Prod)
- **Audit Coverage:** **100%** of accessible repository files (`58/58` baseline files + Git commit history + Maven dependency tree)

---

## 1. Executive Summary

A full-scope application, cryptographic, API, database, frontend, and Git-history security audit was conducted against `spring-security-jwt-auth`. In total, **12 confirmed vulnerabilities** (plus 2 runtime/ORM concurrency defects uncovered during multi-threaded verification testing) were identified, reproduced, remediated at the architectural root cause, and locked down behind **39 automated JUnit 5 / Spring Security MockMvc tests** (`36` dedicated penetration & security regression scenarios + `3` integration/context suites).

| Severity | Found | Remediated in Code | Operational Action Required |
| :--- | :---: | :---: | :---: |
| **Critical** | `2` | `1` (`SEC-02`) + `.gitignore`/CI Gate (`SEC-01`) | `1` (`SEC-01`: Revoke historical Gmail App Password in Google Account Security) |
| **High** | `4` | `4` (`SEC-03..SEC-06`) | `0` |
| **Medium** | `4` | `4` (`SEC-07..SEC-10`) | `0` |
| **Low** | `2` | `2` (`SEC-11..SEC-12`) | `0` |
| **Total** | **`12`** | **`12`** | **`1` credential revocation action** |

---

## 2. Complete Project Inventory & File Audit Matrix

Every file in the repository was read and audited prior to remediation:

| Layer | Audited Files | Pre-Remediation Status | Post-Remediation Status |
| :--- | :--- | :--- | :--- |
| **Build & Config** | `Spring-Security-JWT/pom.xml`, `.gitignore`, `.gitattributes`, `mvnw`, `mvnw.cmd`, `.mvn/wrapper/maven-wrapper.properties`, `application.properties`, `application-dev.properties`, `application-prod.properties` *(new)* | Outdated Boot `3.2.11`, missing `.env*`/key exclusions, Actuator mail health `503`, missing prod fail-closed profile | **Audited & Hardened** |
| **Security & Filter Chain** | `WebSecurityConfig.java`, `RateLimitService.java` *(new)*, `RateLimitFilter.java` *(new)*, `SecurityAuditService.java` *(new)* | Wildcard CORS fallback with credentials, missing CSP/HSTS/Referrer/Permissions headers, no rate limiting | **Audited & Hardened** |
| **JWT & Token Store** | `JwtProperties.java` *(new)*, `JwtUtils.java`, `AuthTokenFilter.java`, `AuthEntryPointJwt.java`, `TokenStore.java`, `TokenRefreshException.java` | Missing `jti`/`iss`/`aud`/`token_type`, double JWT parse per request, raw token echoed in error, no user-wide revocation | **Audited & Hardened** |
| **Refresh Token Lifecycle** | `RefreshToken.java`, `RefreshTokenRepository.java`, `RefreshTokenService.java` | Plaintext refresh token in DB, no rotation, no replay detection, concurrent delete race | **Audited & Hardened** |
| **Controllers & Auth Flows** | `AuthController.java`, `UserController.java`, `OpenApiConfig.java`, `Spring_Security_JWTApplication.java` | Unlimited OTP guesses, cross-purpose OTP reuse, status enumeration, double BCrypt on login, sessions surviving password reset | **Audited & Hardened** |
| **OTP, Validation & Error Handling** | `AccountValidationUtil.java`, `OtpUtil.java`, `EmailUtil.java`, `GlobalExceptionHandler.java`, `AccountLockedException.java`, `AccountNotVerifiedException.java`, `InvalidCredentialsException.java` | Password checked *after* lock/verify flags, plaintext OTP logged when `otpExposeInDev=false`, missing catch-all JSON/DB handlers | **Audited & Hardened** |
| **Request / Response DTOs** | `SignupRequest.java`, `LoginRequest.java`, `ChangePasswordRequest.java`, `ForgotPassword.java`, `NewOtp.java`, `TokenRefreshRequest.java`, `JwtResponseDTO.java`, `MessageResponse.java`, `TokenRefreshResponse.java`, `UserDto.java` | Username allowed `@` (account shadowing), weak password policy (`12345678` accepted) | **Audited & Hardened** |
| **Domain Entities & Admin APIs** | `Account.java`, `AccountDAO.java`, `AccountAPI.java`, `AccountRole.java`, `AccountRolePK.java`, `AccountRoleDAO.java`, `AccountRoleAPI.java`, `Verifications.java`, `VerificationsDAO.java`, `VerificationsAPI.java`, `Gender.java`, `SecurityERole.java`, `SecurityRole.java`, `RoleRepository.java` | `VerificationsAPI` exposed live OTP `code`, unbounded `findAll()`, duplicate `Accounts_Roles` cascade delete conflict | **Audited & Hardened** |
| **Frontend Test Console** | `src/main/resources/static/index.html` | `btn.innerHTML` DOM-XSS sink on `op.path`, unvalidated `Base URL` protocol, missing `autocomplete="off"` on JWT input | **Audited & Hardened** |
| **Test Suite** | `AuthIntegrationTest.java`, `DemoApplicationTests.java`, `SecurityPenetrationTest.java` *(new — 36 cases)* | Covered happy path + basic 401/403; lacked cryptographic JWT, replay, concurrency, rate-limit, and header tests | **Audited & Expanded (39 tests)** |

---

## 3. Detailed Vulnerability Assessment (`SEC-01` – `SEC-12`)

### `SEC-01` [CRITICAL] — Historical Credentials Leaked in Git Commit History (`CWE-798`, `CWE-312`)
- **Evidence:** Git history (`git log --all -p` prior to `c87682c`) contains a real Gmail SMTP username (`nhdinhpc03@gmail.com`) and 16-character Gmail App Password (`gnab************lvqj`), a static `bezkoder.app.jwtSecret`, and local DB password `123`.
- **Impact:** Anyone with read access to the Git repository history can extract the SMTP App Password and send spoofed emails from the account.
- **Remediation:** Hardened `.gitignore`, added Gitleaks (`fetch-depth: 0`) in `.github/workflows/security-gate.yml`, confirmed `HEAD` is clean, and documented immediate Google App Password revocation + `git filter-repo` purge instructions in Report `05`.

### `SEC-02` [CRITICAL] — OTP Brute-Force, Cross-Purpose OTP Reuse & Missing Rate Limiting (`CWE-307`, `OWASP API2:2023`, `API4:2023`)
- **Evidence:** `Verifications` lacked an attempt counter and purpose field; `verifyOtp` and `resetPassword` queried *by matching `code`*, allowing unlimited guesses across the $9 \times 10^5$ 6-digit space within 10 minutes—enabling unauthenticated account takeover via `/api/auth/reset-password`. No IP or account rate limits existed.
- **Remediation:** Added `attemptCount` (auto-deactivating OTP at 5 failed attempts), `purpose` (`VERIFY_ACCOUNT` vs `RESET_PASSWORD`), constant-time `MessageDigest.isEqual` verification, per-account login failure lockout, and `RateLimitFilter` (`429 Too Many Requests` + `Retry-After`). Verified by `PT-22`, `PT-23`, `PT-24`, `PT-27`, `PT-28`.

### `SEC-03` [HIGH] — Refresh Token Replay, Plaintext Storage, Raw Token Error Reflection & Session Survival (`CWE-294`, `CWE-522`, `CWE-384`)
- **Evidence:** `RefreshToken` stored raw UUIDs in plaintext, never rotated tokens, had no replay detection, echoed failed tokens in `TokenRefreshException` HTTP `403` bodies, skipped account lock checks on refresh, and left tokens active after `change-password` / `reset-password`.
- **Remediation:** Implemented 256-bit `SecureRandom` opaque tokens stored as `SHA-256` hex digests, atomic single-use rotation (`markRevokedIfActive`), family-wide compromise revocation on replay, account lock/verification checks on refresh, full session revocation on password change/reset, and sanitized `TokenRefreshException`. Verified by `PT-14..PT-21`.

### `SEC-04` [HIGH] — Incomplete JWT Claims Validation, Double Parsing & Production Ephemeral Key Fallback (`CWE-345`, `CWE-347`)
- **Evidence:** Access JWTs omitted `jti`, `iss`, `aud`, and `token_type`; `AuthTokenFilter` parsed every JWT twice; `JwtUtils` silently generated an ephemeral HS256 key even if `JWT_SECRET` was omitted in production; no dual-key rotation or sub-second user-wide revocation existed.
- **Remediation:** Added `JwtProperties`, pinned `HS256` header check, mandatory `jti`/`iss`/`aud`/`token_type=access`/`ug` claims, single-parse `parseAccessTokenClaims`, dual-key rotation (`previous-secret`), fail-closed production startup, and O(1) user generation counter (`ug`) revocation in `TokenStore`. Verified by `PT-02..PT-13`.

### `SEC-05` [HIGH] — Active Plaintext OTP Exposure & Unbounded Admin Entity Dumps (`CWE-200`, `OWASP API3:2023 BOPLA`)
- **Evidence:** `GET /api/verifications/get/all` serialized raw `Verifications` entities including live `code` values; all admin list endpoints executed unbounded `findAll()`.
- **Remediation:** Annotated `Verifications.code` with `@JsonIgnore` (exposing only `maskedCode: "******"`) and enforced bounded pagination (`size <= 200`) across `AccountAPI`, `AccountRoleAPI`, `VerificationsAPI`, and `AuthController.findAll`. Verified by `PT-32`.

### `SEC-06` [HIGH] — Wildcard CORS Credential Reflection, Missing Security Headers & Actuator Exposure (`CWE-942`, `OWASP API8:2023`)
- **Evidence:** `WebSecurityConfig` fell back to `allowedOriginPatterns("*")` with `allowCredentials(true)` when `CORS_ALLOWED_ORIGINS` was empty; lacked `CSP`, `HSTS`, `Referrer-Policy`, and `Permissions-Policy`; lacked route-level `/actuator/**` admin gating.
- **Remediation:** Rejected wildcard CORS origins, restricted allowed headers, configured full HTTP Security Headers (`CSP`, `HSTS`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`), locked `/actuator/**` (except `/actuator/health`) to `ROLE_ADMIN`, and suppressed stacktraces. Verified by `PT-35`, `PT-36`.

### `SEC-07` [MEDIUM] — Account Status Enumeration, Timing Oracle & Duplicate BCrypt Execution (`CWE-204`, `CWE-208`)
- **Evidence:** `AccountValidationUtil` threw `AccountLockedException` / `AccountNotVerifiedException` *before* verifying the password; unknown users skipped BCrypt; valid logins executed BCrypt twice (`AccountValidationUtil` + `AuthenticationManager`).
- **Remediation:** Reordered `AccountValidationUtil` to verify password first, added dummy BCrypt verification for non-existent principals, eliminated duplicate `AuthenticationManager` BCrypt pass (50% login CPU reduction), and normalized `/regenerate-otp` & `/verify-account` responses. Verified by `PT-25`, `PT-26`.

### `SEC-08` [MEDIUM] — Multi-Field Login Account Shadowing & Email Case Drift (`CWE-287`, `CWE-178`)
- **Evidence:** Unrestricted `SignupRequest.id` allowed registering another user's email/phone as `id`, shadowing `findById().or(findByPhone).or(findByEmail)`; emails were not case-normalized.
- **Remediation:** Restricted `id` to `^[a-zA-Z0-9._-]{3,50}$` (disallowing `@`), blocked `id`/phone cross-collisions, and normalized all emails to lowercase (`Locale.ROOT`) with case-insensitive repository checks. Verified by `PT-29`.

### `SEC-09` [MEDIUM] — Weak Password Policy, Non-Dev OTP Log Leak & Unhandled Exceptions (`CWE-521`, `CWE-532`, `CWE-209`)
- **Evidence:** Passwords required only `@Size(min=8, max=40)`; `EmailUtil` logged plaintext OTPs at `INFO` even when `otpExposeInDev=false`; `GlobalExceptionHandler` lacked malformed JSON, DB conflict, and catch-all `500` handlers.
- **Remediation:** Enforced `8–64` char complexity regex across all password DTOs, removed plaintext OTP from logs, and added sanitized exception handlers. Verified by `PT-30`, `PT-36`.

### `SEC-10` [MEDIUM] — Outdated Spring Boot `3.2.11` / Embedded Tomcat `10.1.31` Dependencies (`CWE-1395`)
- **Remediation:** Upgraded `spring-boot-starter-parent` to `3.3.10` (Hibernate `6.5.3.Final`, Spring Security `6.3.8`, patched Embedded Tomcat `10.1.39+`) and `springdoc-openapi` to `2.6.0`.

### `SEC-11` [LOW] — DOM-Based XSS Sink & Token Input Autofill in `static/index.html` (`CWE-79`)
- **Evidence:** `renderEndpointList()` injected `op.method` and `op.path` from fetched OpenAPI JSON into `btn.innerHTML`; `getBaseUrl()` did not enforce `http(s):` scheme; `#jwt-token` lacked `autocomplete="off"`.
- **Remediation:** Replaced `innerHTML` with `document.createElement` + `.textContent`, validated `http:`/`https:` URL protocol, and disabled autofill on `#jwt-token`. Verified by `PT-34`.

### `SEC-12` [LOW] — Missing Database Indexes, Expired Token Cleanup & Hibernate Double-Join Cascade (`CWE-400`)
- **Remediation:** Added `@Index` annotations on `Verification(account_id, active)` and `refreshtoken(account_id)` / `(expiryDate)`, added lazy expired row cleanup, fixed duplicate `Accounts_Roles` cascade delete on `Account.accountRoles`, and added `application-prod.properties`.
