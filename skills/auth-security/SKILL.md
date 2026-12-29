---
name: auth-security
description: >-
  Portable, modular authentication security audit and safe-remediation skill
  covering Login, Register/OTP, Forgot/Reset Password, and Session/JWT/Cookie
  flows across any language or framework (Node.js, Java/Spring, Python, Go,
  .NET, PHP, Ruby). Use when asked to audit, harden, review, or fix auth,
  login, signup, OTP, password reset, JWT, cookie, or logout security.
---

# Auth Security Skill (`v1.1.0`)

A lightweight, **project-agnostic** orchestrator for auditing and safely hardening authentication flows in **any repository** and with **any AI coding agent**.

## Non-Negotiable Rules

1. **Auto-Discovery First:** Never assume a framework, folder name, ORM, or database. Discover the real stack from repository manifests and source files before reading checklists or making edits.
2. **Modular Lazy Loading:** Keep context tight. Load **only** the checklist file(s) matching the auth flows present in the target project.
3. **Pass/Fail Criteria Only:** Evaluate every control strictly as `PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, or `EXCEPTION APPROVED` with `file:line` evidence. Never claim `100% secure` and never mark unexecuted checks as `PASS`.
4. **Safe-Edit Contract:** Read existing API contracts and DTO/response schemas first. **Preserve** HTTP methods, route paths, JSON field names, and response structures unless a field directly leaks sensitive data (password hash, OTP, token, secret, stack trace). Never delete business logic or failing tests.
5. **Zero Secret Disclosure:** Redact all secret values (`<REDACTED>`) in outputs, logs, tests, and reports. Never hardcode secrets as a quick fix.

## Lazy-Load Routing Table

| Auth Flow Detected | Load Only This File |
| :--- | :--- |
| Login / Sign-in | [checklists/01-login-audit.md](./checklists/01-login-audit.md) |
| Register / Sign-up / OTP / Email Verification | [checklists/02-register-audit.md](./checklists/02-register-audit.md) |
| Forgot Password / Reset Password / Change Password | [checklists/03-reset-password.md](./checklists/03-reset-password.md) |
| Session / JWT / Refresh Token / Cookie / Logout | [checklists/04-session-jwt.md](./checklists/04-session-jwt.md) |
| Final Output Report | [templates/audit-report.md](./templates/audit-report.md) |

If a flow does not exist in the repository, mark it **`NOT CONFIGURED`** and skip its checklist.

## 4-Phase Workflow

### Phase 1 — Discovery (Read-Only, No Edits)
1. Scan root and service manifests (`package.json`, `pom.xml`, `build.gradle*`, `requirements.txt`, `pyproject.toml`, `go.mod`, `*.csproj`, `composer.json`, `Gemfile`, `Dockerfile*`, `.env.example`) to identify:
   - Language, web framework, ORM/DB, password hashing library, token/session library, and mailer/OTP provider.
2. Locate auth files dynamically (search for routes/controllers, auth services, middleware/filters, user/token/OTP models or migrations, security config, and frontend token storage).
3. Inventory every auth endpoint with: `Method`, `Path`, `Auth Required`, `Request Fields`, `Response Schema`, and `File:Line`.

### Phase 2 — Gap Audit (Checklist Comparison)
1. Load **only** the applicable checklist file(s) from `checklists/`.
2. Evaluate every rule ID (`LOGIN-*`, `REG-*`, `RST-*`, `SES-*`) against actual code lines.
3. Record each `FAIL` with: `Rule ID`, `Severity` (`Critical | High | Medium | Low`), `file:line`, concise exploit scenario, and Safe-Edit fix note.

### Phase 3 — Safe Remediation (Controlled Fixes)
1. Fix in priority order: **`Critical` -> `High` -> `Medium`** (flag `Low` / contract-changing items like duplicate-email UX trade-offs explicitly before altering public behavior).
2. Read the caller contract (frontend, API docs, tests) before editing any endpoint response.
3. Make minimal, centralized root-cause fixes using environment variables / secret injection and existing project libraries (do not add heavy dependencies for a few lines).

### Phase 4 — Mandatory Self-Verification Gate (MUST PASS Before Finishing)
Do **not** report completion until every applicable item below is executed and verified with real output (`PASS`, or explicitly reported `FAIL`/`BLOCKED` — never silently skipped):
1. **Abuse & Negative Auth Tests:**
   - Login rate limit / lockout exceeded -> `429` (+ `Retry-After`).
   - **Unverified or locked account + WRONG password** -> same generic `401` as unknown user (no status oracle / no inline OTP leak).
   - Expired or reused OTP / password-reset token -> rejected (`400`/`401`).
   - Mass-assignment (`role: "ADMIN"`, `verified: true`) on register -> rejected (`403`) or ignored.
   - **Concurrent `/refreshtoken` race** (2 parallel calls with same token) -> at most 1 succeeds; replay revokes entire family.
   - Old access/refresh token after reset, password change, or logout -> rejected (`401`/`403`).
2. **Fail-Closed Runtime & Boundary Checks:**
   - Dev-only shortcuts (`devOtp`, ephemeral secret) default **`false`** when env is **unset**, and prod fails fast when secret or required SMTP/mailer is missing.
   - Oversized JSON body (`> 64–256 KB`) and oversized password (`> 128` chars) rejected before expensive hashing (`scrypt`/`Argon2`/`BCrypt`).
   - Security headers present: `CSP`, `HSTS` (HTTPS/prod), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`; no raw `refreshToken` echoed in JSON when using an `HttpOnly` cookie.
   - Persistent auth store handles concurrent writes atomically (DB transaction/lock or mutex + atomic temp-file rename; flag JSON file stores as non-production).
3. **Project Build, Suite, Live HTTP & Security Scans:**
   - Verify against the **real packaged server** (not mocks only): empty/non-JSON `POST /logout` revokes tokens (`200`, never `500`), real process **kill & restart** preserves token revocation (DB-persisted `ug` or Redis), and `prod` fails fast on `SWAGGER_ENABLED=true` / missing secrets.
   - Generate test secrets/passwords at runtime via CSPRNG (never commit hardcoded credential literals in verification scripts).
   - Run the project's full test + build + integrity suite **plus** secret/dependency audit (`npm audit --omit=dev`, `run-all.{ps1,sh}`, or Maven/Gradle equivalents).
   - Output the completed report using the exact structure in [templates/audit-report.md](./templates/audit-report.md). If any check is `FAIL`, fix it and re-run before finishing.
