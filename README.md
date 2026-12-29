# Spring Security JWT Authentication — Enterprise-Hardened Auth Service

<p align="left">
  <img src="https://img.shields.io/badge/Java-17-ED8B00?style=flat-square&logo=openjdk&logoColor=white" alt="Java 17" />
  <img src="https://img.shields.io/badge/Spring%20Boot-3.5.16-6DB33F?style=flat-square&logo=springboot&logoColor=white" alt="Spring Boot 3.5.16" />
  <img src="https://img.shields.io/badge/Spring%20Security-6%20%7C%20Stateless%20JWT-6DB33F?style=flat-square&logo=springsecurity&logoColor=white" alt="Spring Security 6" />
  <img src="https://img.shields.io/badge/JJWT-0.12.7-000000?style=flat-square&logo=jsonwebtokens&logoColor=white" alt="JJWT 0.12.7" />
  <img src="https://img.shields.io/badge/OpenAPI%203-springdoc%202.10.3-85EA2D?style=flat-square&logo=swagger&logoColor=black" alt="OpenAPI 3 springdoc 2.10.3" />
  <img src="https://img.shields.io/badge/CycloneDX-1.6%20SBOM-0A66C2?style=flat-square" alt="CycloneDX 1.6 SBOM" />
  <img src="https://img.shields.io/badge/Security%20Tests-80%20Passing-10B981?style=flat-square" alt="Security Tests: 80 Passing" />
  <a href="https://github.com/nhdinhdev03/spring-security-jwt-auth/actions/workflows/security-gate.yml"><img src="https://github.com/nhdinhdev03/spring-security-jwt-auth/actions/workflows/security-gate.yml/badge.svg?branch=main" alt="Enterprise Security Gate" /></a>
  <a href="https://github.com/nhdinhdev03/spring-security-jwt-auth/actions/workflows/deploy-pages.yml"><img src="https://github.com/nhdinhdev03/spring-security-jwt-auth/actions/workflows/deploy-pages.yml/badge.svg?branch=main" alt="Deploy GitHub Pages" /></a>
  <a href="https://nhdinhdev03.github.io/spring-security-jwt-auth/"><img src="https://img.shields.io/badge/Live%20Security%20Lab-GitHub%20Pages-38BDF8?style=flat-square&logo=githubpages&logoColor=white" alt="Live Security Lab: GitHub Pages" /></a>
</p>

A reusable, stateless authentication and authorization service built on **Spring Boot 3.5.16**, **Spring Security 6**, and **JJWT 0.12.7**, packaged as a standalone `jar`. Ports, databases, JWT dual-key rotation, SMTP, CORS, rate limits, and public routes are configured via environment variables, with **Zero-Setup Dev Mode** (H2 in-memory) and **Fail-Fast Production Mode** (`ProductionSecurityValidator`).

- **Repository:** [nhdinhdev03/spring-security-jwt-auth](https://github.com/nhdinhdev03/spring-security-jwt-auth)
- **Live Security Lab:** [nhdinhdev03.github.io/spring-security-jwt-auth](https://nhdinhdev03.github.io/spring-security-jwt-auth/)
- **Author Profile:** [@nhdinhdev03](https://nhdinhdev03.github.io/nhdinhdev03/)
- **GitHub About & Pages Guide:** [docs/security/GITHUB_ABOUT_AND_PAGES_GUIDE.md](docs/security/GITHUB_ABOUT_AND_PAGES_GUIDE.md)

> [!IMPORTANT]
> ### Use This Repo Directly With Any AI Agent (1-Line Prompt)
> ```text
> Inspect https://github.com/nhdinhdev03/spring-security-jwt-auth.git, read AGENTS.md, then apply skills/auth-security/ (or skills/security-engineering/) to audit and safely harden this repository with verified tests.
> ```
> Works across **Antigravity, Claude Code, Cursor, Codex, and GitHub Copilot** via [`AGENTS.md`](AGENTS.md) and `.agents/skills.json`.

## Table of Contents

- [Live Proof in 30 Seconds (Real HTTP + Restart)](#live-proof-in-30-seconds-real-http--restart)
- [Live Interactive Security Lab](#live-interactive-security-lab)
- [Security Controls Summary](#security-controls-summary)
- [Authentication & Refresh Rotation Flow](#authentication--refresh-rotation-flow)
- [Quick Start (Dev vs. Production)](#quick-start-dev-vs-production)
- [Testing & Inspection Tools](#testing--inspection-tools)
- [Environment Variables Reference](#environment-variables-reference)
- [API Endpoints (15 Endpoints)](#api-endpoints-15-endpoints)
- [4-Wave Security Program, 80 Tests & Reports](#4-wave-security-program-80-tests--reports)
- [Import as a Reusable Security Skill (v2.2.0)](#import-as-a-reusable-security-skill-v220)
- [Project Structure](#project-structure)
- [Operational Notes & Residual Risks](#operational-notes--residual-risks)

---

## Live Proof in 30 Seconds (Real HTTP + Restart)

Beyond JUnit/MockMvc suites, this repository ships a **one-command live verification runner** that boots the **real packaged JAR**, fires live HTTP attacks, **kills and restarts the JVM** against a file-backed DB (with `REDIS_ENABLED=false`), and verifies `prod` fails fast when `SWAGGER_ENABLED=true`:

```powershell
# Windows PowerShell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/live-verify.ps1
```

```bash
# Linux / macOS / Git Bash
bash scripts/live-verify.sh
```

| Live Attack Scenario | Real HTTP Result (`JVM #25312 -> #30080`) | Status |
| :--- | :--- | :---: |
| **Email pre-registration takeover** (`signup` by squatter -> verify w/ wrong or missing password -> `reset-password`) | Wrong pw: `401` · Missing pw: `400` · Reset sets `verified=true`: `200` · Old squatter pw: `401` · Victim pw: `200` | `PASS` |
| **Third-party login lockout DoS** (5 bad logins from attacker IP vs valid login from victim IP) | Attacker IP: `429` (`Retry-After: 900s`) · Victim IP: `200` | `PASS` |
| **OTP quota drain & invalidation** (6 `forgot-password` calls from attacker IP -> `regenerate-otp` -> use **1st** OTP) | Reset capped at `5/6` · Verify quota intact: `200` · First OTP still works: `200` | `PASS` |
| **Refresh token replay** (rotate `RT_1` -> replay `RT_1` from attacker IP -> call `/users/me`) | Rotate: `200` · Replay: `403` · Active JWT after replay: `401` | `PASS` |
| **Real JVM kill & restart (no Redis)** (empty non-JSON `POST /logout` -> kill `PID=25312` -> boot `PID=30080` -> replay JWT) | Logout: `200` · Replay on new JVM: `401` · Tampered JWT: `401` | `PASS` |
| **Production Swagger guard** (`--spring.profiles.active=prod --SWAGGER_ENABLED=true`) | Refuses to start with `Production security fail-fast check failed: ... SWAGGER_ENABLED` | `PASS` |

> **Real bug caught & fixed during live proof:** Empty non-JSON `POST /api/auth/logout` requests (e.g., default PowerShell `Invoke-WebRequest` / form posts) previously hit `HttpMediaTypeNotSupportedException` -> `HTTP 500` **before revoking the JWT**. Fixed in `AuthController.logoutUser` + `GlobalExceptionHandler` (`415`) and locked down by regression test `H-17`. Full captured log & honest scope notes: [docs/security/LIVE_VERIFICATION_EVIDENCE.md](docs/security/LIVE_VERIFICATION_EVIDENCE.md).

---

## Live Interactive Security Lab

> [!TIP]
> ### Try Every Defense Directly in the Browser — No Java Required
> **[Open Interactive Security Lab → https://nhdinhdev03.github.io/spring-security-jwt-auth/](https://nhdinhdev03.github.io/spring-security-jwt-auth/)**
>
> Designed with `Inter` + `JetBrains Mono` typography and a **Quick Test — 1 Click** action bar matching [@nhdinhdev03](https://nhdinhdev03.github.io/nhdinhdev03/), the lab uses the **Web Crypto API (`SubtleCrypto` HMAC-SHA256 & SHA-256)** offline or connects directly to your running Spring Boot instance:
> - **Tab 1 — Cryptographic JWT & Refresh Rotation Sandbox:** Real HS256 signing/verification, `alg: none` and `sub: admin` tampering checks, `iss`/`aud`/`token_type` confusion tests, zero-downtime dual-key rotation, and **stolen refresh token replay family revocation** (`revoked=true` across the entire family + `ug++`).
> - **Tab 2 — OTP Brute-Force, Lockout & Anti-IDOR Simulator:** Automatic OTP deactivation on the 5th failed attempt, temporary `429 + Retry-After` login lockout without mutating `Account.status=1`, dummy BCrypt anti-enumeration, and cross-account `/change-password` blocking (`403 IDOR_ATTEMPT_BLOCKED`).
> - **Tab 3 — Live Spring Boot HTTP Probe:** Runs end-to-end requests (`/actuator/health`, `/v3/api-docs`, `signup -> verify -> signin -> /users/me -> RBAC 403 -> refresh rotation -> logout revocation`) and inspects security headers.
> - **Tab 4 — 61-Test Security Gate, SBOM & Skill v2.0.0 Matrix:** Interactive lookup across all 61 automated tests, CycloneDX 1.6 supply-chain artifacts, and reusable framework adapters.

---

## Security Controls Summary

| Control Area | Implemented Mechanism | Verification |
| :--- | :--- | :--- |
| **Hardened Access JWT** (`JJWT 0.12.7`) | Pinned `HS256` (blocks `alg: none` & algorithm swap), minimum 256-bit key, strict validation of `jti`, `iss`, `aud`, `exp` (`30s` skew), and `token_type="access"`, header length cap `<= 4096` chars, **zero-downtime dual-key rotation** (`JWT_SECRET` + `JWT_PREVIOUS_SECRET`), and **DB-persisted revocation (`Accounts.token_generation`)** that survives JVM restarts even without Redis (optional Redis backend supported). | `PT-*`, `W1-*`, `H-13` |
| **Refresh Token Rotation & Replay Defense** | 256-bit `SecureRandom` tokens stored strictly as **SHA-256** hashes in `refreshtoken` (never plaintext). Atomic `markRevokedIfActive` rotation; replaying a consumed token revokes the **entire token family** (`revoked=true`) and increments `Accounts.token_generation` to invalidate active access JWTs. | `PT-*`, `W1-*`, `H-04` |
| **Purpose-Bound 6-Digit OTP** | `SecureRandom` OTPs (`OtpUtil`) stored as keyed **HMAC-SHA256** digests, bound to `VERIFY_ACCOUNT` or `RESET_PASSWORD` with **isolated quotas per purpose & IP** (5/IP, 15 global), non-destructive issuance (new requests don't cancel valid codes), constant-time check, auto-deactivated after **5 failed attempts**. | `PT-*`, `W1-*`, `H-01`, `H-08`, `H-15` |
| **Brute-Force, Pre-Reg & Anti-Enumeration** | `RateLimitFilter` enforces `10 req/min/IP` for OTP and `30 req/min/IP` for Auth (right-most trusted proxy hop for `X-Forwarded-For`). Login locks per **`(account + IP)`** (5 failures) plus a higher global ceiling (25) with `429 + Retry-After`. `verify-account` requires matching signup `password`, `reset-password` sets `verified=true`, and stale unverified accounts auto-clean after 24h. | `PT-*`, `W1-*`, `H-07`, `H-11`, `H-12`, `H-14` |
| **5-Role RBAC, Anti-IDOR & BOPLA** | Auto-seeds `ADMIN`, `USER`, `MANAGER`, `SUPPLIER`, `STAFF` (`SecurityERole`). Restricts 5 admin endpoints and `/actuator/**` to `ROLE_ADMIN`. Blocks cross-account password changes (`403` + `IDOR_ATTEMPT_BLOCKED` audit event), masks `Account.password` and `Verifications.code` (`maskedCode: "******"`), and caps pagination at `MAX_PAGE_SIZE=200`. | `PT-*`, `W1-*` |
| **Supply Chain & 5-State CI/CD Gate** | `maven-enforcer-plugin 3.6.2` (HTTPS Maven Central, release-only deps, upper-bound convergence), `cyclonedx-maven-plugin 2.9.3` (**CycloneDX 1.6 SBOM**), SHA-256 pinned Maven Wrapper (`3.9.9`), and GitHub Actions workflows pinned to **40-char commit SHAs** with least-privilege permissions. | `W2-*` |

---

## Authentication & Refresh Rotation Flow

```mermaid
sequenceDiagram
    actor Client
    participant API as AuthController / UserController
    participant Sec as RateLimitFilter & AuthTokenFilter
    participant Store as TokenStore (ug & JTI)
    participant DB as H2 / SQL Server
    participant Mail as EmailUtil (SMTP / Dev Log)

    Client->>API: POST /api/auth/signup (id, email, password)
    API->>DB: Save Account (verified=false) & OTP (purpose=VERIFY_ACCOUNT, attempts=0)
    API->>Mail: Send 6-digit CSPRNG OTP (or log INFO / return otp in dev)
    API-->>Client: 200 MessageResponse (Cache-Control: no-store)

    Client->>API: POST /api/auth/verify-account (id, otp)
    API->>DB: Constant-time OTP check (max 5 attempts -> active=false) & verified=true
    API-->>Client: 200 Account verified successfully

    Client->>API: POST /api/auth/signin (id/email/phone, password)
    API->>API: Check 429 lockout -> BCrypt (or dummy hash) -> status/verified
    API->>DB: Issue 256-bit RT_1 (store SHA-256 hash + familyId)
    API->>Store: Mint HS256 Access JWT (jti, iss, aud, token_type="access", ug)
    API-->>Client: 200 JwtResponseDTO (token, refreshToken=RT_1, roles)

    Client->>Sec: GET /users/me (Authorization: Bearer JWT)
    Sec->>Store: Verify HS256 (current/previous key), claims & token.ug == active ug
    Sec->>API: Authenticated UserDetailsImpl
    API-->>Client: 200 UserDto

    Client->>API: POST /api/auth/refreshtoken (RT_1)
    API->>DB: Lookup SHA-256(RT_1) -> Atomic markRevokedIfActive(RT_1)
    alt Normal Rotation (RT_1 active)
        API->>DB: Issue rotated RT_2 (same familyId, SHA-256 hash)
        API-->>Client: 200 TokenRefreshResponse (new accessToken, new RT_2)
    else Replay Detected (RT_1 already revoked)
        API->>DB: revokeAllActiveByAccountId (mark ENTIRE family revoked=true)
        API->>Store: revokeAllUserTokens (increment ug -> kills active JWTs)
        API-->>Client: 403 TokenRefreshException (no token leakage)
    end

    Client->>API: POST /api/auth/logout (Authorization: Bearer JWT)
    API->>Store: Revoke JTI & increment user generation (ug++)
    API->>DB: Delete RefreshTokens by accountId
    API-->>Client: 200 Logged out successfully
```

---

## Quick Start (Dev vs. Production)

### Prerequisites
- **JDK 17+** (Eclipse Temurin 17 LTS recommended)
- **Maven 3.9+** (or the bundled SHA-256 pinned Maven Wrapper `./mvnw` / `.\mvnw.cmd` in `Spring-Security-JWT/`)

### 1. Clone the repository

```bash
git clone https://github.com/nhdinhdev03/spring-security-jwt-auth.git
cd spring-security-jwt-auth/Spring-Security-JWT
```

### 2. Zero-Setup Dev Mode (H2 in-memory, no SQL Server or SMTP needed)

```bash
# Linux / macOS
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev
```

```powershell
# Windows PowerShell
.\mvnw.cmd spring-boot:run -Dspring-boot.run.profiles=dev
```

In the `dev` profile (`application-dev.properties`), `app.auth.otp-expose-in-dev=true` and `app.jwt.allow-ephemeral-secret=true`. When `MAIL_HOST` is blank, generated OTP codes are logged at `INFO` level and included in the JSON `MessageResponse.otp` field for fast local testing.

### 3. Fail-Fast Production Mode (`--spring.profiles.active=prod`)

The `prod` profile (`application-prod.properties` + `ProductionSecurityValidator.java`) fails closed on startup with an `IllegalStateException` if any unsafe setting is detected:
- Embedded `jdbc:h2:` database or privileged DB account (`sa`, `root`, `admin`, `postgres`, `dbo`)
- Empty `DB_PASSWORD`, or SQL Server JDBC URL missing `encrypt=true`
- Missing/weak `JWT_SECRET` (`< 32 bytes / 256-bit`) or `JWT_ALLOW_EPHEMERAL_SECRET=true`
- Empty `CORS_ALLOWED_ORIGINS` or wildcard `*`
- `AUTH_OTP_EXPOSE_IN_DEV=true`, `SWAGGER_ENABLED=true` (`springdoc.swagger-ui.enabled` / `springdoc.api-docs.enabled`), or missing `MAIL_HOST` when OTP verification is enabled
- Disables Swagger UI, `/v3/api-docs`, H2 Console, and removes `/index.html` from `APP_PUBLIC_PATHS`

### 4. Build, Run 80 Security Tests & Generate CycloneDX 1.6 SBOM

```bash
./mvnw -B clean package
```

---

## Testing & Inspection Tools

| Interface | URL | Purpose |
| :--- | :--- | :--- |
| **Live Interactive Security Lab (GitHub Pages)** | `https://nhdinhdev03.github.io/spring-security-jwt-auth/` | Browser-based WebCrypto HS256 JWT & Refresh Family Revocation Sandbox, OTP/Login Brute-Force & Anti-IDOR Simulator, Live HTTP Probe against Spring Boot, and searchable 61-Test Matrix (`docs/index.html`) |
| **Local API Test Studio UI** | `http://localhost:8081/` | Reads OpenAPI JSON automatically, runs auth flows with CSPRNG passwords, autofills OTP/refresh tokens, and copies `curl` commands (`src/main/resources/static/index.html`) |
| **Swagger UI** | `http://localhost:8081/swagger-ui/index.html` | Interactive OpenAPI 3 docs (`springdoc 2.10.3`) with `bearerAuth` security scheme (disabled in `prod`) |
| **OpenAPI JSON & Health** | `http://localhost:8081/v3/api-docs` · `/actuator/health` | OpenAPI 3 specification JSON and minimal health probe (`show-details=never`) |

---

## Environment Variables Reference

All properties are defined in `Spring-Security-JWT/src/main/resources/application.properties` and overridden by `application-prod.properties` or environment variables. Never commit real credentials to Git.

| Environment Variable | Default (`application.properties`) | Production Requirement (`prod`) | Description |
| :--- | :--- | :--- | :--- |
| `SERVER_PORT` | `8081` | Optional | HTTP listening port |
| `APP_NAME` | `Auth Service` | Optional | Display name used in OpenAPI and OTP emails |
| `DB_URL` | `jdbc:h2:mem:authdb;DB_CLOSE_DELAY=-1` | **Required** (no H2; SQL Server requires `encrypt=true`) | JDBC connection URL |
| `DB_USERNAME` | `sa` | **Required** least-privilege user (blocks `sa`/`root`/`admin`/`postgres`) | Database username |
| `DB_PASSWORD` | *(empty)* | **Required** (non-empty) | Database password from Secret Manager |
| `DB_POOL_MAX_SIZE` | `20` | Tune to workload | HikariCP maximum pool size |
| `DB_POOL_MIN_IDLE` | `5` | Tune to workload | HikariCP minimum idle connections |
| `DB_POOL_TIMEOUT_MS` | `20000` | Tune to workload | HikariCP connection timeout (ms) |
| `JPA_DDL_AUTO` | `update` | `validate` (`prod` default) | Hibernate schema DDL mode |
| `JWT_SECRET` | *(empty — ephemeral key)* | **Required** `>= 32 bytes` (Base64/UTF-8) | Active HS256 signing secret (`kid="current"`) |
| `JWT_PREVIOUS_SECRET` | *(empty)* | Optional during key rotation | Previous HS256 secret for dual-key rotation |
| `JWT_ALLOW_EPHEMERAL_SECRET` | `true` | `false` (enforced by `prod` profile) | Disables ephemeral secret generation in production |
| `JWT_ISSUER` | `spring-security-jwt-auth` | Match client expectation | Required `iss` claim on access JWTs |
| `JWT_AUDIENCE` | `spring-security-jwt-clients` | Match client expectation | Required `aud` claim on access JWTs |
| `JWT_EXPIRATION_MS` | `900000` (`15 min`) | `<= 900000` | Access token TTL (ms) |
| `JWT_REFRESH_EXPIRATION_MS` | `604800000` (`7 days`) | Per session policy | Refresh token TTL (ms) |
| `JWT_CLOCK_SKEW_SECONDS` | `30` | `<= 30` | Allowed clock skew for `exp` validation |
| `JWT_REFRESH_ROTATION_ENABLED` | `true` | `true` | Enables single-use refresh rotation & replay detection |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://localhost:8081` | **Required** explicit origins (no `*`) | Allowed CORS origins (add `https://nhdinhdev03.github.io` when probing from GitHub Pages) |
| `APP_PUBLIC_PATHS` | `/`, `/index.html`, Swagger, `/actuator/health`, public auth | `/actuator/health` & public auth endpoints only | Unauthenticated path allowlist |
| `TRUST_FORWARDED_HEADERS` | `false` | `true` only behind trusted proxy | Controls `X-Forwarded-For` trust for rate limiting |
| `AUTH_REQUIRE_VERIFICATION` | `true` | `true` | Requires OTP verification before sign-in |
| `AUTH_OTP_EXPIRATION_MINUTES` | `10` | `<= 10` | OTP expiration window (minutes) |
| `AUTH_OTP_MAX_ATTEMPTS` | `5` | `<= 5` | Max failed OTP attempts before deactivation |
| `AUTH_LOGIN_MAX_ATTEMPTS` | `5` | `<= 5` | Max failed logins before temporary lockout |
| `AUTH_LOCKOUT_MINUTES` | `15` | `>= 15` | Temporary login lockout duration (minutes) |
| `AUTH_DEFAULT_ROLE` | `USER` | `USER` | Default role assigned on self-registration |
| `AUTH_OTP_EXPOSE_IN_DEV` | `false` (`true` in `dev`) | `false` (enforced by `prod` profile) | Never expose OTPs in JSON responses in production |
| `RATE_LIMIT_ENABLED` | `true` | `true` | Enables IP-based request throttling |
| `RATE_LIMIT_AUTH_RPM` | `30` | Tune to workload | Max auth requests/minute per IP |
| `RATE_LIMIT_OTP_RPM` | `10` | Tune to workload | Max OTP requests/minute per IP |
| `MAIL_HOST` | *(empty)* | **Required** when OTP is enabled | SMTP host (blank skips SMTP in `dev`) |
| `MAIL_PORT` | `587` | Match SMTP provider | SMTP port |
| `MAIL_USERNAME` | *(empty)* | Match SMTP provider | SMTP username |
| `MAIL_PASSWORD` | *(empty)* | Secret Manager value | SMTP password / app secret |
| `MAIL_SMTP_AUTH` | `true` | `true` | Enables SMTP authentication |
| `MAIL_SMTP_STARTTLS` | `true` | `true` | Enables STARTTLS encryption |
| `MAIL_HEALTH_ENABLED` | `false` | Optional | Includes mail indicator in `/actuator/health` |
| `SWAGGER_ENABLED` | `true` | `false` (`prod` default) | Enables/disables Swagger UI & `/v3/api-docs` |
| `ACTUATOR_ENDPOINTS` | `health` | `health` | Exposed Actuator web endpoints (`show-details=never`) |

Minimal production configuration example (placeholders only):

```bash
export SPRING_PROFILES_ACTIVE="prod"
export DB_URL="jdbc:sqlserver://<DB_HOST>:1433;databaseName=<DB_NAME>;encrypt=true;trustServerCertificate=false"
export DB_USERNAME="<LEAST_PRIV_APP_USER>"
export DB_PASSWORD="<DB_SECRET_FROM_VAULT>"
export JWT_SECRET="<BASE64_256BIT_SECRET>"
export CORS_ALLOWED_ORIGINS="https://app.example.com"
export MAIL_HOST="smtp.example.com"
export MAIL_PORT="587"
export MAIL_USERNAME="<SMTP_USER>"
export MAIL_PASSWORD="<SMTP_APP_SECRET>"
```

---

## API Endpoints (15 Endpoints)

All 15 endpoints are verified directly against the 5 controllers (`AuthController`, `UserController`, `AccountAPI`, `AccountRoleAPI`, `VerificationsAPI`):

| # | Method | Path | Access | Request Body / Query Params | Response & Security Notes |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `POST` | `/api/auth/signup` | Public | `id` (3–50 chars, `^[a-zA-Z0-9._-]{3,50}$`), `email` (max 350), `password` (8–64 chars, upper/lower/digit/special); optional `fullname` (max 100), `phone` (10–15 digits), `gender`, `role` | `MessageResponse` — blocks non-admin role escalation (`403`), normalizes email |
| 2 | `POST` | `/api/auth/verify-account` | Public | `id` (username/email, max 350), `password` (max 128, must match signup password), `otp` (max 12 chars) | `MessageResponse` — prevents email pre-registration takeover (`401` on wrong pw), HMAC-SHA256 OTP at rest, constant-time check, locks after 5 failed attempts |
| 3 | `PUT` | `/api/auth/regenerate-otp` | Public | `email` | `MessageResponse` — neutral anti-enumeration response, deactivates prior OTPs |
| 4 | `POST` | `/api/auth/signin` | Public | `id` (username/phone/email, max 350), `password` (max 128) | `JwtResponseDTO` (`token`, `refreshToken`, `roles`) — dummy BCrypt anti-timing oracle, `429 + Retry-After` lockout |
| 5 | `POST` | `/api/auth/refreshtoken` | Public | `refreshToken` | `TokenRefreshResponse` — single-use SHA-256 rotation; replay revokes entire family & `ug++` (`403`) |
| 6 | `PUT` | `/api/auth/forgot-password` | Public | `email` | `MessageResponse` — neutral anti-enumeration response, `RESET_PASSWORD` purpose binding |
| 7 | `PUT` | `/api/auth/reset-password` | Public | `email`, `code`, `newPassword` | `MessageResponse` — updates password, revokes all prior JWTs/refresh tokens, clears lockouts |
| 8 | `PUT` | `/api/auth/change-password` | Authenticated (`Bearer JWT`) | `oldPassword` (max 128), `newPassword` (8–64, complexity regex), `confirmNewPassword` (max 128), optional `id` (max 100) | `MessageResponse` — blocks cross-account IDOR (`403 IDOR_ATTEMPT_BLOCKED`), revokes prior sessions |
| 9 | `POST` | `/api/auth/logout` | Authenticated (`Bearer JWT`) | Header `Authorization: Bearer <token>` | `MessageResponse` — revokes JTI, increments `ug++`, deletes account refresh tokens |
| 10 | `GET` | `/users/me` | Authenticated (`Bearer JWT`) | — | `UserDto` for authenticated user (password hash excluded) |
| 11 | `GET` | `/api/auth/getAll` | `ROLE_ADMIN` | Query `page`, `size` (max `200`) | `List<UserDto>` — BOPLA-safe & pagination capped |
| 12 | `GET` | `/api/auth/{email}` | `ROLE_ADMIN` | Path variable `email` | `UserDto` or `404` |
| 13 | `GET` | `/api/accounts/get/all` | `ROLE_ADMIN` | Query `page`, `size` (max `200`) | `List<Account>` (`password` hidden via `@JsonIgnore`) |
| 14 | `GET` | `/api/accountRole/get/all` | `ROLE_ADMIN` | Query `page`, `size` (max `200`) | `List<AccountRole>` |
| 15 | `GET` | `/api/verifications/get/all` | `ROLE_ADMIN` | Query `page`, `size` (max `200`) | `List<Verifications>` (`code` hidden via `@JsonIgnore`, returns `maskedCode: "******"`) |

---

## 4-Wave Security Program, 80 Tests & Reports

All controls are verified across **4 waves + hardening enhancements** with **80 automated JUnit 5 tests** (`0` failures, `0` errors) plus **live standalone JAR verification**:

| Wave | Test Suite / Scope | Tests | Reports & Artifacts |
| :--- | :--- | :---: | :--- |
| **Baseline Pentest** | `SecurityPenetrationTest` (`PT-01..PT-36`): JWT forgery, replay, OTP/login brute-force, RBAC, BOPLA, SQLi, XSS, CORS, headers | `36` | [SECURITY_TEST_RESULTS.md](docs/security/SECURITY_TEST_RESULTS.md) |
| **Wave 1 — AppSec & Fail-Fast** | `Wave1AppSecVerificationTest` (`W1-SEC-01..W1-EXP-01`): Secrets scan, prod fail-fast validator, DB family revocation, IDOR, cookie-less CSRF | `11` | [SECRETS_AUDIT_REPORT.md](docs/security/SECRETS_AUDIT_REPORT.md) · [APPLICATION_HARDENING_REPORT.md](docs/security/APPLICATION_HARDENING_REPORT.md) |
| **Wave 2 — Supply Chain & SBOM** | `Wave2SupplyChainVerificationTest` (`W2-DEP-01`, `W2-GHA-01`, `W2-SBOM-01`, `W2-INT-01`): Boot 3.5.16, JJWT 0.12.7, Enforcer, CycloneDX 1.6 SBOM, 40-char SHA CI gate | `4` | [DEPENDENCY_SECURITY_REPORT.md](docs/security/DEPENDENCY_SECURITY_REPORT.md) · [SOFTWARE_SUPPLY_CHAIN_REPORT.md](docs/security/SOFTWARE_SUPPLY_CHAIN_REPORT.md) · [SBOM_REPORT.md](docs/security/SBOM_REPORT.md) · [sbom-cyclonedx.json](security-reports/sbom-cyclonedx.json) |
| **Wave 3 — Threat Model & Resilience** | `Wave3ResilienceVerificationTest` (`W3-DB-01`, `W3-BKP-01`, `W3-AUDIT-01`): Least-privilege DB DDL denial, AES-256-GCM backup/restore drill, audit log masking | `3` | [THREAT_MODEL.md](docs/security/THREAT_MODEL.md) · [INFRASTRUCTURE_HARDENING_CHECKLIST.md](docs/security/INFRASTRUCTURE_HARDENING_CHECKLIST.md) · [RANSOMWARE_RECOVERY_PLAN.md](docs/security/RANSOMWARE_RECOVERY_PLAN.md) · [INCIDENT_RESPONSE_PLAYBOOK.md](docs/security/INCIDENT_RESPONSE_PLAYBOOK.md) · [SECURITY_DEFENSE_ARCHITECTURE.md](docs/security/SECURITY_DEFENSE_ARCHITECTURE.md) · [FINAL_SECURITY_ASSESSMENT.md](docs/security/FINAL_SECURITY_ASSESSMENT.md) |
| **Wave 4 — Reusable Security Skill** | `Wave4PortabilityVerificationTest` (`W4-PORT-01..W4-PORT-06`): Cross-stack portability, `rules.tsv` (45 rules), `run-all` orchestrator & standalone `auth-security` skill self-integrity | `6` | [PORTABILITY_VALIDATION_REPORT.md](docs/security/PORTABILITY_VALIDATION_REPORT.md) · [skills/security-engineering/SKILL.md](skills/security-engineering/SKILL.md) · [skills/auth-security/SKILL.md](skills/auth-security/SKILL.md) |
| **Hardening Enhancements (`H-01..H-17`)** | `HardeningEnhancementsTest`: Flyway V1–V3, HMAC OTP, CSP, Redis backend, pre-reg takeover, stale account cleanup, persisted `token_generation`, `(account+IP)` lockout, isolated OTP quotas, Swagger prod guard, empty non-JSON `POST /logout` + `415` | `17` | [LIVE_VERIFICATION_EVIDENCE.md](docs/security/LIVE_VERIFICATION_EVIDENCE.md) · [`scripts/live-verify.ps1`](scripts/live-verify.ps1) |
| **E2E & Context** | `AuthIntegrationTest` (`2`) + `DemoApplicationTests` (`1`): Full auth lifecycle, OpenAPI 3 & Spring context wiring | `3` | [SECURITY_TEST_RESULTS.md](docs/security/SECURITY_TEST_RESULTS.md) |
| **TOTAL** | **8 automated test suites — Release Gate Passed** | **`80`** | [SECURITY_DOCS_INDEX.md](docs/security/SECURITY_DOCS_INDEX.md) · [FINAL_SECURITY_ASSESSMENT.md](docs/security/FINAL_SECURITY_ASSESSMENT.md) · [LIVE_VERIFICATION_EVIDENCE.md](docs/security/LIVE_VERIFICATION_EVIDENCE.md) |

---

## Import as a Reusable Security Skill (v2.2.0)

This repository ships **three Antigravity slash-command skills** (auto-discovered via `.agents/skills.json`, and copyable into Claude Code, Cursor, Codex, or GitHub Copilot):

| Skill Package / Command | Best For | Structure |
| :--- | :--- | :--- |
| **[`skills/sec-gate/`](skills/sec-gate/SKILL.md)** (`/sec-gate`) | One-command shortcut for everyone (`fast`, `auth`, `full`, `live`) returning a 5-state gate table | Thin orchestrator routing to `auth-security` & `security-engineering` |
| **[`skills/auth-security/`](skills/auth-security/SKILL.md)** (`/auth-security`, `v1.1.0`) | Fast, low-token **Login / Register / OTP / Forgot-Reset / JWT / Cookie** audits in **any language** | Compact 4-phase orchestrator + 4 Pass/Fail checklists (`LOGIN-*`, `REG-*` incl. `REG-08`, `RST-*` incl. `RST-09`, `SES-*`) + `templates/audit-report.md` |
| **[`skills/security-engineering/`](skills/security-engineering/README.md)** (`/security-engineering`, `v2.2.0`) | Full 12-step **DevSecOps, AppSec, Supply Chain, SBOM, Docker & CI/CD** release gating | 6 lazy-loaded stack adapters + 46 cross-OS rules (`rules.tsv`) + 12 paired `.ps1`/`.sh` scripts + `prompts.md` |

- **One-command Auth Audit Prompt (`skills/auth-security/`):** `Read skills/auth-security/SKILL.md. Auto-discover our stack and auth endpoints, audit against only the relevant checklists/ rules (Safe-Edit: preserve API contracts), fix Critical/High issues, add tests, and report using templates/audit-report.md.`

### Full Framework Highlights (`skills/security-engineering/` v2.1.0)

- **12-step standardized workflow:** `Project ID -> Repo Analysis -> Stack Detection -> Config/Deps -> Threat Model -> Vuln Detection -> Remediation -> Hardening -> Automated Security Tests -> 5-State CI/CD Gate -> Post-Fix Verify -> Standardized Report`
- **6 lazy-loaded stack adapters:** `java-spring-boot`, `nodejs-express-nestjs`, `react`, `sqlserver-postgresql`, `docker`, `github-actions` (reports `NOT CONFIGURED` for absent layers)
- **45 cross-platform detection rules** (`rules.tsv`: secrets, provider keys, DB URIs, SQLi/JPQL, `alg: none`, `NoOpPasswordEncoder`, `ObjectInputStream`, DOM XSS, Web Storage JWT, TLS bypass, privileged Docker, unpinned GitHub Actions)
- **12 paired scripts** (5 checks + `run-all` 1-command orchestrator, `.ps1` for Windows PowerShell 5.1+ & LF `.sh` for Linux/macOS/Git Bash):

```powershell
# Windows PowerShell — One-command 5-state security check
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/run-all.ps1 . --dry-run
```

```bash
# Linux / macOS / Git Bash — One-command 5-state security check
bash skills/security-engineering/scripts/run-all.sh . --dry-run
```

### Copy-Paste Quick Prompts

- **Full 12-step audit & fix:** `Read skills/security-engineering/SKILL.md, run run-all, load only matching adapters, fix Critical/High findings at root cause with regression tests, and emit a 5-state 12-section report.`
- **JWT & auth pentest:** `Read skills/security-engineering/SKILL.md and checklists/jwt-review.md. Audit alg: none, claims, dual-key rotation, refresh hash/replay family revocation, OTP/login lockout, and logout invalidation; add negative tests.`
- **Pre-release gate only:** `Read skills/security-engineering/SKILL.md and run run-all --strict-tools. Return only the 5-state summary table (PASS | FAIL | BLOCKED | NOT CONFIGURED | EXCEPTION APPROVED).`

See [`skills/security-engineering/prompts.md`](skills/security-engineering/prompts.md) for all 6 battle-tested prompts and [`skills/security-engineering/USAGE.md`](skills/security-engineering/USAGE.md) for multi-tool import instructions.

---

## Project Structure

```text
spring-security-jwt-auth/
├── README.md                                          # Project overview & security documentation index
├── security.config.yml                                # Policy configuration for the reusable security framework
├── .security/approved-exceptions.json                 # Controlled security exception ledger (schema & expiry checked)
├── .github/workflows/
│   ├── security-gate.yml                              # 5-state CI/CD Security Gate (40-char SHA pinned)
│   └── deploy-pages.yml                               # Deploys docs/ to GitHub Pages (40-char SHA pinned)
├── docs/
│   ├── .nojekyll
│   ├── index.html                                     # Interactive Security Lab (WebCrypto + Live API Probe)
│   └── security/                                      # 14 audit reports, threat model, playbooks & About/Pages guide
├── scripts/security-ops/                              # Reference ops scripts (DB least privilege, AES-256 backup, systemd)
├── security-reports/sbom-cyclonedx.json               # CycloneDX 1.6 Software Bill of Materials (SBOM)
├── skills/
│   ├── auth-security/                                 # Standalone Login/Register/Reset/JWT Pass-Fail skill (v1.0.0)
│   └── security-engineering/                          # Reusable multi-stack DevSecOps skill v2.1.0 (6 adapters + 12 scripts)
└── Spring-Security-JWT/
    ├── pom.xml                                        # Spring Boot 3.5.16, JJWT 0.12.7, springdoc 2.10.3, Enforcer, CycloneDX
    ├── mvnw / mvnw.cmd                                # Maven Wrapper (SHA-256 pinned)
    └── src/
        ├── main/java/Spring_Security_JWT/
        │   ├── auth/
        │   │   ├── config/OpenApiConfig.java          # OpenAPI 3 & bearerAuth scheme
        │   │   ├── controllers/                       # AuthController, UserController
        │   │   ├── models/                            # Gender, RefreshToken (SHA-256 + familyId), SecurityERole, SecurityRole
        │   │   ├── OTP/util/                          # EmailUtil, OtpUtil, AccountValidationUtil, GlobalExceptionHandler
        │   │   ├── payload/                           # Validated Request DTOs & Response DTOs (TokenStore, UserDto)
        │   │   ├── repository/                        # RefreshTokenRepository, RoleRepository
        │   │   └── security/                          # WebSecurityConfig, ProductionSecurityValidator, RateLimitFilter/Service, SecurityAuditService, JwtUtils
        │   └── modules/                               # account, accountRole, verification (BOPLA-protected APIs)
        ├── main/resources/
        │   ├── application.properties                 # Zero-setup H2 & environment-driven defaults
        │   ├── application-dev.properties             # Dev overrides (otp-expose-in-dev=true)
        │   ├── application-prod.properties            # Fail-closed production defaults
        │   └── static/index.html                      # Local API Test Studio UI
        └── test/java/Spring_Security_JWT/             # 7 JUnit 5 suites = 63 automated tests
            ├── SecurityPenetrationTest.java           # 36 PT-01..PT-36
            ├── Wave1AppSecVerificationTest.java       # 11 W1-*
            ├── Wave2SupplyChainVerificationTest.java  #  4 W2-*
            ├── Wave3ResilienceVerificationTest.java   #  3 W3-*
            ├── Wave4PortabilityVerificationTest.java  #  6 W4-*
            ├── AuthIntegrationTest.java               #  2 E2E
            └── demo/DemoApplicationTests.java         #  1 Context
```

---

## Operational Notes & Residual Risks

- **Single-node in-memory state (`TokenStore` & `RateLimitService`):** JWT revocation state (`ug` / `jti`) and IP rate-limit counters use `ConcurrentHashMap` for zero-setup startup. Replace both with centralized Redis when scaling across multiple production replicas behind a load balancer.
- **Major version upgrades:** Spring Boot stays on `3.5.16` (the `4.x` major upgrade is intentionally deferred pending compatibility assessment).
- **Historical & external controls:** No security audit guarantees absolute immunity. See [docs/security/FINAL_SECURITY_ASSESSMENT.md](docs/security/FINAL_SECURITY_ASSESSMENT.md), [docs/security/SECRETS_AUDIT_REPORT.md](docs/security/SECRETS_AUDIT_REPORT.md), and [`.security/approved-exceptions.json`](.security/approved-exceptions.json) for tracked findings, external credential-rotation notes, and residual risks.
