# Live Verification Evidence (Real HTTP + JVM Restart)

This report captures **reproducible, live execution evidence** against the packaged standalone Spring Boot JAR (`spring-security-jwt-0.0.1-SNAPSHOT.jar`) — **not** mocked calls or `MockMvc` transactions.

- **Run date:** 2026-12-29
- **Environment:** Windows 11, OpenJDK 17.0.12, Apache Maven 3.10.3, `REDIS_ENABLED=false`, H2 file-backed database (`jdbc:h2:file:...`), `TRUST_FORWARDED_HEADERS=true`, runtime CSPRNG `JWT_SECRET` & demo passwords
- **Automated suite status:** `mvn -B package` -> **`Tests run: 80, Failures: 0, Errors: 0, Skipped: 0`** (Enforcer 4/4 rules, CycloneDX 1.6 SBOM 115 components)
- **Live runner scripts:** [`scripts/live-verify.ps1`](../../scripts/live-verify.ps1) (Windows) · [`scripts/live-verify.sh`](../../scripts/live-verify.sh) (Linux/macOS/Git Bash)

## Reproduce in One Command

```powershell
# Windows PowerShell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/live-verify.ps1
```

```bash
# Linux / macOS / Git Bash
bash scripts/live-verify.sh
```

## Captured Live Output (`scripts/live-verify.ps1`)

```text
=== Live Security Verification (Standalone JAR, No Redis, H2 File DB) ===
JVM #1 started (PID=25312, port=8099, /actuator/health=200)

[1] Email Pre-Registration Takeover Defense
  [PASS] verify-account rejects wrong password — HTTP 401
  [PASS] verify-account rejects missing password — HTTP 400
  [PASS] reset-password marks account verified & blocks squatter password — reset=200, attacker=401, victim=200

[2] Per-(Account + IP) Login Lockout
  [PASS] attacker IP locked after 5 failures — HTTP 429, Retry-After=900s
  [PASS] legitimate IP still signs in — HTTP 200

[3] Isolated OTP Quotas & Non-Destructive Issuance
  [PASS] RESET quota capped per (purpose, account, IP) — issued=5/6
  [PASS] VERIFY quota unaffected & first OTP stays valid after regen — regen=200, verifyFirst=200

[4] Refresh Token Rotation & Replay Family Revocation
  [PASS] consumed refresh replay revokes entire session family — rotate=200, replay=403, /users/me=401

[5] Real JVM Kill & Restart Persistence (No Redis)
  [PASS] empty non-JSON POST /logout revokes JWT — before=200, logout=200
  [PASS] logged-out JWT stays rejected after real JVM restart — JVM #25312 -> JVM #30080, /users/me=401
  [PASS] tampered JWT signature rejected — HTTP 401

[6] Production Profile Fail-Fast (SWAGGER_ENABLED=true)
  [PASS] prod rejects SWAGGER_ENABLED=true at startup — stopped=True, matchedValidator=True

=== SUMMARY: failures=0 ===
```

## Real Bugs Caught During Live Verification (and Fixed)

Running real HTTP clients and the repository's own secret gate surfaced two issues that earlier unit tests missed:

1. **Empty non-JSON `POST /api/auth/logout` returned `HTTP 500` without revoking the JWT:**
   - **Root cause:** Clients such as PowerShell `Invoke-WebRequest` or HTML forms send `POST` requests with an empty body and `Content-Type: application/x-www-form-urlencoded`. Because `logoutUser` bound `@RequestBody(required = false) TokenRefreshRequest`, Spring threw `HttpMediaTypeNotSupportedException` before entering the controller, and `GlobalExceptionHandler` returned `500` — leaving the JWT active after restart.
   - **Fix:** `AuthController.logoutUser` now parses `refreshToken` safely only when `Content-Type` is `application/json` (allowing empty/non-JSON logout POSTs to revoke the JWT and return `200 OK`), and `GlobalExceptionHandler` now maps `HttpMediaTypeNotSupportedException` to `415 Unsupported Media Type`.
   - **Regression test:** `HardeningEnhancementsTest.h17_logoutAcceptsEmptyNonJsonPostAndUnsupportedMediaTypeReturns415`.

2. **Hardcoded dummy passwords inside initial live verification scripts:**
   - **Root cause:** `Wave4PortabilityVerificationTest` runs the built-in secret scanner (`GEN-SEC-005`) across the repository and rejected hardcoded password literals even inside verification scripts.
   - **Fix:** Both `scripts/live-verify.ps1` and `scripts/live-verify.sh` now generate `JWT_SECRET` and every test password at runtime via CSPRNG (`RandomNumberGenerator` / `openssl rand`), so zero credential literals exist in Git.

## 5-State Honest Verification Summary

| Check | Status | Notes |
| :--- | :---: | :--- |
| Maven build, Enforcer, CycloneDX 1.6 SBOM & 80 JUnit tests | `PASS` | `mvn -B package` (`Tests run: 80, Failures: 0, Errors: 0, Skipped: 0`) |
| Live HTTP verification + real JVM kill/restart (`scripts/live-verify.ps1`) | `PASS` | 12/12 assertions passed (`failures=0`), `JVM #25312 -> #30080` |
| Built-in secret scan & static rule scan | `PASS` | `findings=0, exceptions_approved=0` (via `Wave4PortabilityVerificationTest` & scripts) |
| External `gitleaks` / `semgrep` / `trivy` binaries | `BLOCKED` | Not installed locally on this machine (configured in CI workflow) |
| SQL Server live connection in Check [6] | `NOT CONFIGURED` | Check [6] disables Flyway/DDL to verify `ProductionSecurityValidator` rejects `SWAGGER_ENABLED=true` without an external SQL Server instance |

## Honest Scope Notes

- `scripts/live-verify.sh` was written for parity and checked against the repository secret scanner, though only `scripts/live-verify.ps1` was executed on this Windows host.
- `POST /api/auth/verify-account` intentionally requires `password` alongside `id` and `otp` to block email pre-registration takeover; external callers must pass `password`.
