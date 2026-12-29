# AGENTS.md — Universal AI Agent Entry Point

When a user shares `https://github.com/nhdinhdev03/spring-security-jwt-auth.git` and asks you to **audit, harden, or scaffold authentication security** in another repository, follow this routing guide immediately.

## 1. Pick the Right Standalone Skill (Load Only What You Need)

| Goal | Read This File First | Standalone? |
| :--- | :--- | :---: |
| One-command **`/sec-gate`** shortcut (`fast`, `auth`, `full`, `live`) | [`skills/sec-gate/SKILL.md`](skills/sec-gate/SKILL.md) | Routes to skills below |
| Fast **Login, Register/OTP, Forgot/Reset Password, JWT, Cookie, Logout** audit & safe fix (any language) | [`skills/auth-security/SKILL.md`](skills/auth-security/SKILL.md) | Yes |
| Full 12-step **DevSecOps, AppSec, Supply Chain, SBOM, Docker & CI/CD** release gate (polyglot) | [`skills/security-engineering/SKILL.md`](skills/security-engineering/SKILL.md) | Yes |
| Copy-paste prompts for common security tasks | [`skills/security-engineering/prompts.md`](skills/security-engineering/prompts.md) | — |

## 2. Reusable Reference Architecture Blueprint (Spring Boot 3.5 / Spring Security 6 / JJWT 0.12)

If the user asks to **reuse this repository's security structure/layout** in a new or existing service, mirror these components (adapt names/packages to the target project — never copy project-specific identifiers):

- **Stateless filter chain, headers, CORS, RBAC, BCrypt(10):** `Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/security/WebSecurityConfig.java`
- **Fail-closed production startup validator:** `Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/security/ProductionSecurityValidator.java`
- **Pinned HS256 JWT + dual-key rotation + claims (`iss`, `aud`, `exp`, `jti`, `token_type`, `ug`):** `Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/security/jwt/`
- **SHA-256 hashed single-use refresh tokens + family replay revocation (+ OTP hashing):** `Spring-Security-JWT/src/main/java/Spring_Security_JWT/auth/security/services/RefreshTokenService.java`
- **IP rate limiting, temporary `429` login lockout & redacted audit log:** `RateLimitFilter.java`, `RateLimitService.java`, `SecurityAuditService.java`
- **Environment-driven config profiles (`dev` zero-setup / `prod` fail-closed):** `application.properties`, `application-dev.properties`, `application-prod.properties`
- **40-char SHA-pinned 5-state CI/CD gate (Gitleaks, CodeQL, Trivy, Enforcer, CycloneDX 1.6 SBOM, JUnit):** `.github/workflows/security-gate.yml`
- **Governance & exception ledger:** `security.config.yml`, `.security/approved-exceptions.json`

## 3. Mandatory Execution Rules

1. **Auto-Discovery First:** Inspect the target repo's manifests and routes before editing anything.
2. **Safe-Edit Contract:** Preserve existing HTTP paths, methods, and JSON field names unless a field leaks sensitive data.
3. **5-State Honest Reporting:** Report `PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, or `EXCEPTION APPROVED` backed by real command/test output. **Never** claim "100% unhackable" and **never** mark skipped checks as `PASS`.
4. **Zero Secret Disclosure:** Always redact secret values as `<REDACTED>` in logs, tests, and reports.
5. **Cross-OS Verification:** Run `skills/security-engineering/scripts/run-all.ps1` (Windows) or `run-all.sh` (Linux/macOS) plus the target repo's test suite after any edit.
6. **Mandatory Self-Check Gate (No Premature "Done"):** After implementing auth changes, you MUST run and pass every applicable Phase 4 check in `skills/auth-security/SKILL.md` (unverified+wrong-password `401`, concurrent refresh race, `devOtp` fail-closed when env unset, prod secret/SMTP fail-fast, `CSP`/`HSTS`/`no-store`, body/password size cap, secret/dependency audit). If any check fails, fix and re-run before finishing.
