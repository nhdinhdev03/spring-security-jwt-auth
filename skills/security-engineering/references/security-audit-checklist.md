# Comprehensive Application Security Audit Checklist

Use this master checklist during Reconnaissance and Full Source Code Audit phases to ensure 100% repository coverage across backend, database, frontend, and infrastructure boundaries.

## 1. Repository & Configuration Hygiene
- Check `git log --all -p` and tracked configuration files (`application*.properties`, `application*.yml`, `.env*`, `docker-compose*`) for hardcoded credentials, API keys, SMTP app passwords, and signing keys.
- Confirm `.gitignore` excludes `.env*`, `*.pem`, `*.key`, `*.p12`, `*.jks`, and local developer secret overrides.
- Verify production profiles fail closed when critical secrets (`JWT_SECRET`, `DB_PASSWORD`) are absent.

## 2. Authentication & Credential Lifecycle
- Password hashing uses adaptive work-factor algorithms (`BCrypt` cost >= 10 or `Argon2id`).
- Password validation occurs *before* account lock/verification status branches to prevent unauthenticated status enumeration, with dummy hash verification when a principal does not exist.
- Login runs password hashing **once** per request (avoid double check between custom validator and `AuthenticationManager`).
- OTP / MFA codes use `SecureRandom`, have short TTLs (5–10 min), enforce strict attempt caps (e.g., 5 attempts before invalidation), compare in constant time (`MessageDigest.isEqual`), and bind to a single purpose (`VERIFY_ACCOUNT` vs `RESET_PASSWORD`).
- Multi-field login (`username | email | phone`) enforces disjoint identifier formats at registration so one user's username cannot shadow another user's email or phone.

## 3. Stateless Token & Session Architecture
- Access JWTs enforce pinned signature algorithms, >= 256-bit secret entropy, `iss`, `aud`, `exp`, `jti`, and `token_type` validation in a single parse pass.
- Refresh tokens are generated with >= 256 bits of `SecureRandom` entropy, stored hashed (`SHA-256`), rotated atomically on use, and revoke the entire session family upon replay detection.
- Logout, password change, password reset, and administrative account lock immediately invalidate both refresh tokens and active access tokens.

## 4. Authorization & Data Exposure
- Every non-public route requires authentication by default (`anyRequest().authenticated()`).
- Method/route RBAC (`@PreAuthorize`) and object-level ownership checks (BOLA/IDOR) are enforced server-side.
- API responses use DTOs or `@JsonIgnore` to prevent leaking password hashes, active OTPs, or internal state (BOPLA).
- Collection endpoints enforce bounded page sizes (`max <= 200`).

## 5. Transport, Browser & Operational Controls
- Strict CORS origin allow-list (never `*` with `allowCredentials(true)`).
- Full HTTP security header suite (`CSP`, `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on auth endpoints).
- Actuator restricted to `/actuator/health` (`show-details=never`); all diagnostic routes require admin authority or isolated management port.
- Centralized exception handler suppresses stacktraces, SQL constraint names, and raw secret values.
