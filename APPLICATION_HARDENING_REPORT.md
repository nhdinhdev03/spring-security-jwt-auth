# APPLICATION_HARDENING_REPORT — Wave 1 (Phase D & Phase E)

- **Project:** `spring-security-jwt-auth`
- **Date:** `2026-12-29`
- **Verification Status:** **`50/50` Automated Tests PASS** (`36 PT-*` + `11 W1-*` + `3 Integration/Context`) · **`mvn package` BUILD SUCCESS**

---

## 1. Hardening Controls Summary (Phase D & Phase E)

| Control Domain | Implementation & Root-Cause Defense | HTTP + Data/Access Verification Test IDs |
| :--- | :--- | :--- |
| **JWT Signature, Claims & Key Rotation** | Pinned `HS256` verification, `>= 256-bit` key enforcement, mandatory `jti`, `iss`, `aud`, `exp` (`30s` skew), `token_type="access"`, monotonic user generation `ug`, `4096`-char DoS guard, single-parse `AuthTokenFilter`, zero-downtime `previous-secret` key rotation. | `PT-01..PT-13`, `W1-JWT-02` |
| **Refresh Token Rotation, Replay & Family Revocation** | 256-bit `SecureRandom` opaque tokens stored as `SHA-256` digests (`refreshtoken.token`). Single-use atomic SQL transition (`markRevokedIfActive`). Replaying any consumed token marks the **entire account/family token chain `revoked=true` in DB** (`revokeAllActiveByAccountId`) and increments `ug` to kill active Access JWTs immediately. | `PT-14..PT-21`, `W1-JWT-01`, `W1-JWT-02` |
| **OTP Expiration, Purpose Isolation & Attempt Cap** | 6-digit `SecureRandom` OTPs bound to `VERIFY_ACCOUNT` or `RESET_PASSWORD` with 10-minute `expiresAt`, constant-time `MessageDigest.isEqual` check, and persistent `attemptCount` auto-deactivating the OTP (`active=false`) at `5` failed attempts. | `PT-22..PT-24`, `W1-BRUTE-02` |
| **Login Rate Limiting, Lockout & Anti-Enumeration** | `RateLimitFilter` (`10 req/min/IP` OTP, `30 req/min/IP` auth, ignores untrusted `X-Forwarded-For`), controlled 15-min temporary login lockout after 5 failures (`429` + `Retry-After`) preserving DB `Account.status=1`, password-first check + dummy BCrypt hash on unknown principal. | `PT-25..PT-28`, `W1-BRUTE-01` |
| **RBAC, Anti-IDOR & BOPLA Protection** | `@PreAuthorize("hasRole('ADMIN')")` on all 5 admin APIs and `/actuator/**` (except `/actuator/health`); explicit `403` + `IDOR_ATTEMPT_BLOCKED` audit log when `ChangePasswordRequest.id != currentUser.id`; `@JsonIgnore` on `Account.password` & `Verifications.code` (`maskedCode: "******"`); `MAX_PAGE_SIZE=200`. | `PT-31`, `PT-32`, `W1-AUTHZ-01` |
| **Input Validation, SQLi, XSS, CSRF, CORS & Headers** | `@Size(max=128)` password cap blocking BCrypt CPU-DoS; `@`-free username regex preventing multi-field login shadowing; parameterized JPA queries; DOM `.textContent` + CSPRNG session samples in `index.html`; cookie-less Bearer auth (`0` `Set-Cookie` headers); strict non-wildcard CORS; `CSP`, `HSTS`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`. | `PT-29`, `PT-30`, `PT-33..PT-36`, `W1-SEC-01`, `W1-VAL-01`, `W1-HDR-01`, `W1-CORS-01`, `W1-EXP-01` |
| **Production Fail-Fast & Error/Audit Hygiene** | `ProductionSecurityValidator` blocks startup on unsafe DB/JWT/CORS/SMTP defaults in `prod`; `application-prod.properties` hides `/index.html` & Swagger; `GlobalExceptionHandler` suppresses stacktraces/tokens; `SecurityAuditService` logs masked structured security events. | `PT-16`, `PT-36`, `W1-SEC-02`, `W1-EXP-01` |

---

## 2. Inventory of Wave 1 Code Changes

### Added in Wave 1 Delta
- `Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/security/ProductionSecurityValidator.java` — Fail-fast `@Profile({"prod", "production"})` startup configuration validator.
- `Spring-Security-JWT/src/test/java/Spring_Security_JWT/Wave1AppSecVerificationTest.java` — 11 automated tests (`W1-SEC-01..W1-EXP-01`) asserting HTTP status, DB state, and access control.
- `SECURITY_TEST_RESULTS.md`, `SECRETS_AUDIT_REPORT.md`, `APPLICATION_HARDENING_REPORT.md` — Wave 1 Exit Gate reports.

### Modified in Wave 1 Delta (Building on Baseline Hardening)
- `Spring-Security-JWT/src/main/resources/application-prod.properties` — Removed dev fallbacks and removed `/`, `/index.html`, `/v3/api-docs/**`, `/swagger-ui/**` from production `public-paths`.
- `Spring-Security-JWT/src/main/resources/static/index.html` — Removed all static default sample passwords (`Password@123`, etc.) in favor of per-session `crypto.getRandomValues` generation.
- `Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/repository/RefreshTokenRepository.java` & `RefreshTokenService.java` — Added `findAllByAccountId` and `revokeAllActiveByAccountId` to persist `revoked=true` across compromised token families.
- `Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/controllers/AuthController.java` — Added cross-account IDOR rejection (`403`) on `/change-password`, input length guard on `/verify-account`, and user-wide JWT generation revocation on `/logout`.
- `Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/payload/request/LoginRequest.java`, `ChangePasswordRequest.java`, `TokenRefreshRequest.java` — Added strict `@Size` upper bounds (`<=128` on passwords, `<=350` on identifier, `<=12` on OTP, `<=256` on refresh token).

*(Note: `SecurityPenetrationTest.java` with its 36 `PT-01..PT-36` test cases was preserved 100% unmodified.)*

---

## 3. Rollback Procedure

If any Wave 1 change needs to be rolled back cleanly without impacting Git history:

1. **Rollback only specific Wave 1 delta files to `HEAD` (`83fc3aa`):**
   ```powershell
   # Revert modified tracked files back to post-merge HEAD if full rollback is desired
   git checkout HEAD -- Spring-Security-JWT/src/main/resources/static/index.html `
     Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/payload/request/LoginRequest.java `
     Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/payload/request/ChangePasswordRequest.java `
     Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/payload/request/TokenRefreshRequest.java

   # Remove newly added Wave 1 validator & test class if reverting Wave 1 delta only
   Remove-Item Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/security/ProductionSecurityValidator.java
   Remove-Item Spring-Security-JWT/src/test/java/Spring_Security_JWT/Wave1AppSecVerificationTest.java
   ```
2. **Or create a Git safety checkpoint commit before proceeding to Wave 2 (Recommended):**
   ```powershell
   git add .
   git commit -m "security(wave-1): complete AppSec hardening, fail-fast prod validator, and 50/50 security tests"
   # If rollback from Wave 2+ back to Wave 1 is ever needed:
   # git revert <wave2-commit-sha>  (or git reset --hard <wave1-commit-sha> on local branch)
   ```
3. **Post-Rollback Verification:** Run `cd Spring-Security-JWT; mvn -B clean test` to confirm clean compilation and green test suite.
