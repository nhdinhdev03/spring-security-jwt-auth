# 04 — Security Remediation & Enterprise JWT Architecture Report

## 1. Root-Cause Remediation Summary

Following the **Ponytail** principle (*smallest complete architectural change, zero third-party runtime dependencies added, existing API wire contracts preserved*), only **4 new focused classes** (`JwtProperties`, `RateLimitService`, `RateLimitFilter`, `SecurityAuditService`) and **1 production profile** (`application-prod.properties`) were added while hardening existing components in-place:

| Component | Root-Cause Architectural Upgrade |
| :--- | :--- |
| `JwtProperties` & `JwtUtils` | Centralized configuration binding (`app.jwt.*`); enforced `>= 32-byte` secret & fail-closed startup in `prod`; pinned `HS256` algorithm verification; added `jti`, `iss`, `aud`, `token_type="access"`, and monotonic user generation `ug` claims; added dual-key verification (`previous-secret`) for zero-downtime key rotation; added `4096`-char fast DoS guard. |
| `AuthTokenFilter` & `TokenStore` | Reduced per-request JWT verification from **2 parses to 1 parse** (`parseAccessTokenClaims`); added `jti` revocation and atomic per-user generation counter (`revokeAllUserTokens`) for sub-millisecond invalidation of all prior user JWTs without clock-granularity races; capped map sizes (`50,000`) with TTL eviction. |
| `RefreshToken*` & `TokenRefreshException` | Migrated DB storage from plaintext UUIDs to `SHA-256` hex digests of 256-bit `SecureRandom` Base64URL tokens; changed `@OneToOne` to indexed `@ManyToOne` with `familyId` & `revoked`; used atomic SQL conditional update (`markRevokedIfActive`) + bulk JPQL delete (`deleteAllByAccountId`) for race-safe rotation and full session-family revocation on replay; stripped raw token strings from `TokenRefreshException`. |
| `RateLimitService` & `RateLimitFilter` | Lock-bounded sliding-window IP limiter (`10 req/min` OTP routes, `30 req/min` auth routes) + consecutive login failure lockout (`5` failures -> `15 min` `429` + `Retry-After`); normalized `requestURI` path stripping trailing slashes; ignores untrusted `X-Forwarded-For` headers unless `trust-forwarded-headers=true`. |
| `WebSecurityConfig` | Stripped wildcard `*` origins when `allowCredentials(true)`; added `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`; made `/api/auth/logout` RFC-7009 idempotent; locked `/actuator/**` (except `/actuator/health`) to `ROLE_ADMIN`. |
| `AuthController` & `AccountValidationUtil` | Verified BCrypt password *before* checking locked/verified flags; added dummy BCrypt check on missing user; removed duplicate `AuthenticationManager` BCrypt pass; added constant-time purpose-isolated OTP attempt counter (`max=5`); revoked all JWTs + RefreshTokens on `change-password` and `reset-password`. |
| `DTOs`, `Admin APIs`, `Account` & `index.html` | Enforced `@`-free username regex, lowercase email normalization, strong password regex (`8–64` chars), `@JsonIgnore` on `Verifications.code` (`maskedCode`), `MAX_PAGE_SIZE=200` pagination cap, fixed Hibernate 6.5 duplicate `Accounts_Roles` cascade delete, and replaced `innerHTML` with safe DOM `textContent` in `static/index.html`. |

---

## 2. Updated JWT & Key Rotation Specification

### Issued Access JWT Structure
- **Header:** `{"typ": "JWT", "kid": "current", "alg": "HS256"}`
- **Payload Claims:**
  - `jti`: Unique UUID v4 per token
  - `iss`: `${JWT_ISSUER:spring-security-jwt-auth}`
  - `aud`: `${JWT_AUDIENCE:spring-security-jwt-clients}`
  - `sub`: Canonical `Account.id`
  - `token_type`: `"access"`
  - `ug`: Monotonic user token generation (`long`)
  - `iat` / `exp`: Default `15 minutes` (`900000 ms`), verified with `30s` max clock skew

### Zero-Downtime Secret Rotation Procedure
1. Generate a new 256-bit Base64 secret: `openssl rand -base64 32`.
2. Deploy with `JWT_PREVIOUS_SECRET=<old_secret>` and `JWT_SECRET=<new_secret>`. All newly minted tokens are signed with `<new_secret>`, while in-flight tokens signed with `<old_secret>` continue validating seamlessly up to their 15-minute `exp`.
3. After `15 minutes` (`JWT_EXPIRATION_MS`), unset `JWT_PREVIOUS_SECRET`.

---

## 3. Backward Compatibility Verification

- **Zero Endpoint URL or HTTP Method Changes:** All 15 documented REST endpoints keep their exact paths, HTTP verbs, and JSON field names (`token`, `refreshToken`, `accessToken`, `message`, `otp` in dev profile).
- **Client Compatibility:** Clients calling `POST /api/auth/refreshtoken` already receive `{ "accessToken": "...", "refreshToken": "...", "tokenType": "Bearer" }` (`static/index.html` automatically captures `parsed.refreshToken`). Clients should persist the newly rotated `refreshToken` returned on each refresh call.
