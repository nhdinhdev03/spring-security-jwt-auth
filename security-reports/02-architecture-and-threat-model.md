# 02 — Architecture Mapping & STRIDE Threat Model

This document maps all 10 runtime security lifecycles and trust boundaries of the hardened service.

---

## 1. End-to-End Request, Filter & Trust Boundary Architecture

```mermaid
flowchart TD
    subgraph Untrusted["Untrusted External Zone"]
        Browser["Browser / API Test Studio (index.html)"]
        APIClient["External Mobile / Web / CLI Client"]
    end

    subgraph Edge["HTTP Ingress & Security Filter Chain"]
        CORS["Strict CORS Filter (No Wildcard + Credentials)"]
        Headers["Security Headers Writer (CSP, HSTS, DENY, nosniff)"]
        RL["RateLimitFilter (IP Sliding Window, Ignores Unverified XFF)"]
        AF["AuthTokenFilter (Single-Parse HS256 + Claims + TokenStore Check)"]
        AZ["AuthorizationFilter & @PreAuthorize RBAC"]
    end

    subgraph Core["Application Services"]
        AC["AuthController / UserController"]
        AdminAPI["Admin APIs (Bounded Page <= 200, OTP Redacted)"]
        RTS["RefreshTokenService (SHA-256 + Atomic Rotation + Family Reuse Detection)"]
        TS["TokenStore (Revoked JTIs + Monotonic User Generation 'ug')"]
        Audit["SecurityAuditService (Masked Structured Events)"]
        Mail["EmailUtil (SMTP STARTTLS / Dev-Only Flag)"]
    end

    subgraph Data["Persistence Boundary"]
        DB[("H2 In-Memory (Dev) / SQL Server (Prod)")]
    end

    Browser --> CORS
    APIClient --> CORS
    CORS --> Headers --> RL --> AF --> AZ
    AZ --> AC
    AZ --> AdminAPI
    AC --> RTS
    AC --> TS
    AC --> Audit
    AC --> Mail
    AC --> DB
    RTS --> DB
    AdminAPI --> DB
```

---

## 2. Authentication, OTP & Password Lifecycle

```mermaid
sequenceDiagram
    actor User
    participant RL as RateLimitFilter / Lockout
    participant Auth as AuthController
    participant DB as AccountDAO / VerificationsDAO
    participant TS as TokenStore & RefreshTokenService

    User->>RL: POST /api/auth/signup (id, email, strongPassword)
    RL->>Auth: Allowed (<= 30 req/min/IP)
    Auth->>DB: Validate regex, normalize lowercase email, save Account(verified=false)
    Auth->>DB: Save Verifications(purpose=VERIFY_ACCOUNT, attempts=0, ttl=10m)
    Auth-->>User: 200 OK (Cache-Control: no-store)

    User->>RL: POST /api/auth/verify-account (id, otp)
    RL->>Auth: Allowed (<= 10 req/min/IP)
    Auth->>DB: Load active VERIFY_ACCOUNT OTP & constant-time compare
    alt Wrong OTP (>= 5 attempts)
        Auth->>DB: Increment attemptCount & set active=false
        Auth-->>User: 400 OTP deactivated
    else Valid OTP
        Auth->>DB: Set active=false & Account.verified=true
        Auth-->>User: 200 Account verified
    end

    User->>RL: POST /api/auth/signin (id/email/phone, password)
    Auth->>RL: Check temporary login lockout
    Auth->>DB: Lookup principal (or run dummy BCrypt if missing)
    Auth->>Auth: Single BCrypt verify BEFORE checking locked/verified flags
    Auth->>TS: Mint Access JWT (jti, iss, aud, token_type=access, ug) + Hashed RefreshToken
    Auth-->>User: 200 JwtResponseDTO (Cache-Control: no-store)
```

---

## 3. Stateless JWT, Atomic Refresh Rotation & Compromise Detection Flow

```mermaid
sequenceDiagram
    actor Client
    actor Attacker
    participant Auth as AuthController
    participant RTS as RefreshTokenService
    participant DB as RefreshTokenRepository
    participant TS as TokenStore

    Client->>Auth: POST /api/auth/refreshtoken (RT_1)
    Auth->>RTS: rotateRefreshToken(RT_1)
    RTS->>DB: Lookup SHA-256(RT_1) -> active, valid account
    RTS->>DB: Atomic UPDATE revoked=true WHERE id=? AND revoked=false (rows=1)
    RTS->>DB: Insert SHA-256(RT_2) in same familyId
    Auth-->>Client: 200 OK (JWT_2, RT_2)

    Attacker->>Auth: POST /api/auth/refreshtoken (Replays stolen RT_1)
    Auth->>RTS: rotateRefreshToken(RT_1)
    RTS->>DB: Lookup SHA-256(RT_1) -> revoked == true (REUSE DETECTED!)
    RTS->>DB: Bulk DELETE all RefreshTokens for accountId
    RTS->>TS: revokeAllUserTokens(accountId) (increments user generation 'ug')
    Auth-->>Attacker: 403 Forbidden (Sanitized error, no token echoed)

    Client->>Auth: GET /users/me (Bearer JWT_2) or POST /refreshtoken (RT_2)
    Auth-->>Client: 401 / 403 (Compromised session family cleanly terminated; re-login required)
```

---

## 4. Authorization, Session, Database & Frontend-to-Backend Flows

1. **Authorization Flow:** Stateless `AuthTokenFilter` resolves `UserDetailsImpl` authorities (`ROLE_USER`, `ROLE_ADMIN`, `ROLE_MANAGER`, `ROLE_SUPPLIER`, `ROLE_STAFF`) from `Accounts_Roles` only when `isEnabled()` and `isAccountNonLocked()` hold; `@PreAuthorize("hasRole('ADMIN')")` gates all 5 administrative endpoints and `/actuator/**` beyond `/actuator/health`.
2. **Password Change & Recovery Lifecycle:** Both `PUT /api/auth/change-password` (requires valid old password) and `PUT /api/auth/reset-password` (requires active `RESET_PASSWORD` OTP with `< 5` failed attempts) re-encode with `BCrypt(10)`, bulk-delete all refresh tokens for the account, and increment `ug` in `TokenStore` to invalidate every previously minted Access JWT instantly.
3. **Session Lifecycle:** Strictly stateless (`SessionCreationPolicy.STATELESS`); server maintains zero `HttpSession` state. Revocation state is bounded (`MAX_ENTRIES = 50,000`) with automatic TTL pruning.
4. **Database Access Flow:** All persistence traverses Spring Data JPA parameterized queries (`open-in-view=false`, bounded HikariCP pool `max=20`), storing BCrypt password hashes and SHA-256 refresh token digests with dedicated lookup indexes.
5. **Frontend-to-Backend Flow (`static/index.html`):** Holds captured JWT/RefreshToken strictly in volatile JS memory (`autocomplete="off"`), renders OpenAPI paths exclusively via DOM `.textContent`, enforces `http(s):` Base URL validation, and operates under a strict `Content-Security-Policy`.

---

## 5. STRIDE Threat Model Summary

| Threat (STRIDE) | Primary Attack Vector | Mitigating Controls Implemented |
| :--- | :--- | :--- |
| **Spoofing** | Forged JWT (`alg: none`), algorithm confusion, username-as-email shadowing, OTP brute-force | Pinned `HS256` + `>= 256-bit` key, `iss`/`aud`/`token_type` checks, `@`-free username regex, 5-attempt OTP auto-lockout |
| **Tampering** | Modifying JWT `sub`/claims, concurrent refresh race condition | HMAC-SHA256 verification, atomic conditional SQL `markRevokedIfActive` + bulk delete |
| **Repudiation** | Untracked brute-force, privilege escalation, or token replay | `SecurityAuditService` structured event logs with PII masking and zero secret leakage |
| **Information Disclosure** | Git history secrets, status enumeration oracle, admin OTP dump, error stacktraces, raw token in `403` | Password-first check + dummy BCrypt, `@JsonIgnore` on `Verifications.code`, sanitized `GlobalExceptionHandler` & `TokenRefreshException` |
| **Denial of Service** | Double BCrypt per login, oversized JWT hashing, unbounded `findAll()`, unbounded maps, spoofed `X-Forwarded-For` | Single BCrypt pass, `4096`-char JWT cap, `MAX_PAGE_SIZE=200`, bounded `ConcurrentHashMap` buckets, `trust-forwarded-headers=false` default |
| **Elevation of Privilege** | Passing `"role":["ADMIN"]` on `/signup`, calling `/api/accounts/get/all` or `/actuator/env` as `USER` | Admin caller check on elevated signup roles (`403`), `@PreAuthorize("hasRole('ADMIN')")`, Actuator route lockdown |
