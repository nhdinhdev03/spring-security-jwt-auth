# SECRETS_AUDIT_REPORT — Wave 1 (Phase D)

- **Project:** `spring-security-jwt-auth`
- **Audit Date:** `2026-12-29`
- **Scope:** Working tree (`HEAD`), configuration profiles (`application*.properties`), frontend (`static/index.html`), test fixtures, `.gitignore`, and full Git commit history (`git log --all -p`).
- **Confidentiality Rule Applied:** All historical credential values are strictly masked; Git history was **not** forcibly rewritten.

---

## 1. Current Working Tree (`HEAD`) & Frontend Audit

| Target Area | Files Inspected | Findings & Remediation Status | Status |
| :--- | :--- | :--- | :---: |
| **Backend Properties** | `application.properties`, `application-dev.properties`, `application-prod.properties` | Zero hardcoded secrets. All sensitive values bind exclusively to environment placeholders (`${DB_PASSWORD:}`, `${JWT_SECRET:}`, `${MAIL_PASSWORD:}`). | **PASS** |
| **Java Source Code** | All `51` Java source files under `src/main/java` | Zero hardcoded API keys, JWT signing secrets, SMTP passwords, or JDBC passwords. Dummy timing-equalization BCrypt string is generated in-memory at startup and grants access to no account. | **PASS** |
| **Frontend (`index.html`)** | `src/main/resources/static/index.html` | **Fixed in Wave 1:** Removed all static default passwords (`Password@123`, `NewPassword@123`, `ResetPassword@123`) from HTML/JS presets; replaced with ephemeral per-session browser CSPRNG values (`window.crypto.getRandomValues`). Zero tokens persisted to `localStorage` or `sessionStorage`; `#jwt-token` enforces `autocomplete="off"`. | **PASS** (`W1-SEC-01`) |
| **VCS Secret Exclusions** | `Spring-Security-JWT/.gitignore` | Excludes `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.jks`, `application-local.properties`, and `application-secret.properties`. | **PASS** (`W1-SEC-01`) |

---

## 2. Git Commit History Scan (`git log --all -p`)

A full historical diff scan across all reachable commits identified **3 historical secrets** committed in early development (`036bb5a` on `2025-08-10` through `1df999b` on `2025-08-23`) and removed from `HEAD` in commit `c87682c`:

| Historical Finding | Secret Type | File Path in History | Masked Value | Present in `HEAD`? | Required Owner Action |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `HIST-SEC-01` (**Critical**) | Gmail SMTP App Password (`nhdinhpc03@gmail.com`) | `Spring-Security-JWT/src/main/resources/application.properties` | `gnab********lvqj` *(16 chars)* | **No** (Removed) | **Mandatory:** Revoke this App Password immediately in Google Account Security -> App Passwords. |
| `HIST-SEC-02` (**High**) | Legacy Static HMAC JWT Key (`bezkoder.app.jwtSecret`) | `Spring-Security-JWT/src/main/resources/application.properties` | `bezKoder********5616` | **No** (Removed) | Never reuse this string in any environment; inject a fresh 256-bit `JWT_SECRET` (`openssl rand -base64 32`). |
| `HIST-SEC-03` (**Low**) | Local SQL Server Dev Password (`sa`) | `Spring-Security-JWT/src/main/resources/application.properties` | `1**` *(3 chars)* | **No** (Removed) | Local placeholder; blocked from production usage by `ProductionSecurityValidator`. |

> **Note on External Binary Scanners:** Local `gitleaks` / `trufflehog` CLI binaries are not installed on this Windows host (`BLOCKED` locally); automated `gitleaks/gitleaks-action` scanning (`fetch-depth: 0`) is configured in `.github/workflows/security-gate.yml`, and deterministic regex scanning runs on every `mvn test` build via `W1-SEC-01`.

---

## 3. Production Fail-Fast Startup Protection (`ProductionSecurityValidator`)

When the application runs with `SPRING_PROFILES_ACTIVE=prod` (or `production`), `ProductionSecurityValidator` executes at `@PostConstruct` and **aborts startup immediately (`IllegalStateException`)** if any mandatory production control is missing or unsafe:

1. `DB_URL` (`spring.datasource.url`) is blank, uses embedded H2 (`jdbc:h2:`), or uses `jdbc:sqlserver:` without `encrypt=true`.
2. `DB_USERNAME` is blank or uses a privileged/default administrative login (`sa`, `root`, `admin`, `administrator`, `dbo`, `postgres`).
3. `DB_PASSWORD` is blank.
4. `app.jwt.allow-ephemeral-secret` is `true`, or `JWT_SECRET` (`app.jwt.secret`) is blank / shorter than 256 bits (`32` bytes).
5. `AUTH_OTP_EXPOSE_IN_DEV` (`app.auth.otp-expose-in-dev`) is `true`.
6. `CORS_ALLOWED_ORIGINS` is blank or contains any wildcard (`*`).
7. `AUTH_REQUIRE_VERIFICATION=true` while `MAIL_HOST` (`spring.mail.host`) is blank.

**Automated Verification Evidence:** `Wave1AppSecVerificationTest#w1Sec02_productionFailFastValidatorRejectsInsecureConfigsAndAcceptsHardenedConfig` (**PASS**).
