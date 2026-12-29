# Auth Security Audit Report (`Output Contract`)

Use this exact structure after completing Phases 1–4 of `skills/auth-security/SKILL.md`. Redact all secret values as `<REDACTED>`. Never claim `100% secure` or mark unexecuted checks as `PASS`.

## 1. Discovered Project & Auth Inventory

- **Repository / Target:** `<path or repo name>`
- **Detected Stack:** `<language> / <framework> / <ORM or DB> / <auth lib> / <mailer>`
- **Active Checklists Loaded:** `[01-login-audit | 02-register-audit | 03-reset-password | 04-session-jwt]`
- **Flows Marked `NOT CONFIGURED`:** `<none or list>`

| Method | Endpoint Path | Flow | Auth Required | Handler (`file:line`) |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/...` | Login / Register / Reset / Refresh / Logout | Public / Auth / Role | `path/to/file:line` |

## 2. Findings by Severity (`PASS | FAIL | BLOCKED | NOT CONFIGURED | EXCEPTION APPROVED`)

| Rule ID | Severity | Status | Location (`file:line`) | Finding / Evidence | Safe-Edit Remediation |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `LOGIN-01` | High | `PASS` / `FAIL` | `file:line` | Concise observed evidence | Action taken or needed |

*(Order findings strictly: **Critical -> High -> Medium -> Low**. Explicitly flag any contract-changing UX trade-offs deferred under Safe-Edit.)*

## 3. Files Modified (Safe-Edit Summary)

| File | Change Summary | API / Response Contract Impact |
| :--- | :--- | :--- |
| `path/to/file` | Minimal root-cause fix | `None (preserved)` or exact approved change |

## 4. Verification Results

| Test / Command | Result | Evidence |
| :--- | :---: | :--- |
| Rate limit / lockout test (`429` + `Retry-After`) | `PASS` / `FAIL` / `BLOCKED` | Observed status code / test name |
| Unverified or locked user + wrong password (`401` generic) | `PASS` / `FAIL` / `BLOCKED` | Observed status code (no status oracle) |
| Expired / reused OTP or reset token | `PASS` / `FAIL` / `BLOCKED` | Observed status code / test name |
| Mass-assignment / role escalation | `PASS` / `FAIL` / `BLOCKED` | Observed status code / test name |
| Concurrent `/refreshtoken` race + replay family revocation | `PASS` / `FAIL` / `BLOCKED` | At most 1 succeeds; family revoked |
| Post-reset / post-logout old token rejection | `PASS` / `FAIL` / `BLOCKED` | Observed status code / test name |
| Fail-closed env (`devOtp=false` when unset, prod secret + SMTP) | `PASS` / `FAIL` / `BLOCKED` | Observed startup/behavior test |
| Headers (`CSP`, `HSTS`, `nosniff`, `no-store`) & body/pw cap | `PASS` / `FAIL` / `BLOCKED` | Observed headers / `400` or `413` |
| Secret & dependency scan (`run-all` / `npm audit` / CVE) | `PASS` / `FAIL` / `BLOCKED` | Exact findings / missing tools noted |
| Project build & full test suite | `PASS` / `FAIL` / `BLOCKED` | Exact count (`X passed, Y failed, Z skipped`) |

## 5. Residual Risks & External Actions

- List any `BLOCKED` checks, single-node in-memory limits (e.g., rate-limit/revocation store requiring Redis for multi-replica prod), deferred contract changes, or leaked secrets requiring immediate rotation at the provider.
