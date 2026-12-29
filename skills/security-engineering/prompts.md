# Ready-to-Use Prompt Playbook (`security-engineering` v2.1.0)

Copy and paste any prompt below into Antigravity, Claude Code, Cursor, Codex, or GitHub Copilot after importing `skills/security-engineering/`.

All prompts enforce: **5-state verdicts only** (`PASS | FAIL | BLOCKED | NOT CONFIGURED | EXCEPTION APPROVED`), **zero secret disclosure (`<REDACTED>`)**, **minimal root-cause fixes**, and **mandatory automated verification**.

---

## 1. Full 12-Step Security Audit, Hardening & Verification

> Read `skills/security-engineering/SKILL.md`. Run `scripts/run-all.ps1 .` (Windows) or `bash skills/security-engineering/scripts/run-all.sh .` (Linux/macOS) first, load only adapters matching detected layers, and execute all 12 steps:
> 1. Report absent layers as `NOT CONFIGURED` and missing scanners as `BLOCKED` (never fake `PASS`).
> 2. Identify and rank real findings using `<STACK>-<CATEGORY>-<NNN>` IDs (redact all secret values).
> 3. Remediate Critical and High findings at their root cause without breaking existing APIs or tests.
> 4. Add regression tests for every fix and re-run `run-all` plus the project test suite.
> 5. Produce a factual 12-section report using `templates/standardized-12-section-report.md`.

---

## 2. JWT, OAuth2 & Authentication Deep Pentest

> Read `skills/security-engineering/SKILL.md`, `references/jwt-security-standard.md`, `references/authentication-authorization.md`, and `checklists/jwt-review.md`. Audit and test our entire authentication lifecycle for:
> - `alg: none`, algorithm confusion, weak/ephemeral secrets, missing `iss`/`aud`/`exp`/`token_type`/`jti` checks, and excessive clock skew.
> - Refresh token storage (must be hashed), atomic single-use rotation, and replay-triggered family revocation.
> - OTP/login brute-force limits, timing/status enumeration oracles, password reset cross-purpose abuse, and logout invalidation.
> Fix confirmed gaps and prove each defense with automated negative/abuse tests.

---

## 3. API Access Control (RBAC, IDOR/BOLA, BOPLA & Injection) Sweep

> Read `skills/security-engineering/SKILL.md`, `references/api-security.md`, and `checklists/api-review.md`. Map every HTTP endpoint with its method, route, auth requirement, and role/ownership check. Verify:
> - No unauthenticated admin/actuator/debug endpoints and no missing object-ownership checks (IDOR/BOLA).
> - No entity mass assignment, password/token leakage in responses (BOPLA), or unbounded pagination.
> - No SQL/JPQL/command injection, wildcard CORS with credentials, or DOM XSS sinks (`innerHTML`, `dangerouslySetInnerHTML`, tokens in Web Storage).
> Patch verified flaws and add negative authorization tests.

---

## 4. Supply Chain, SBOM & GitHub Actions Hardening

> Read `skills/security-engineering/SKILL.md`, `adapters/github-actions.md`, and `references/security-release-gate.md`. Audit our build manifests, lockfiles, container configs, and `.github/workflows/*.yml`:
> - Run `scripts/dependency-audit.{ps1,sh}` and verify HTTPS-only registries, pinned lockfiles/wrappers, and SBOM generation.
> - Enforce `permissions: {}` at workflow root, `persist-credentials: false`, 40-char commit SHA pinning on all external actions, and fork PR secret isolation.
> - Implement a 5-state release gate summary (`PASS | FAIL | BLOCKED | NOT CONFIGURED | EXCEPTION APPROVED`).

---

## 5. Secret Leak Triage & Incident Response

> Read `skills/security-engineering/SKILL.md` and `core/security-policies.md`. Run `scripts/secret-scan.{ps1,sh} .` and inspect recent Git diffs for committed secrets, tokens, private keys, or embedded DB URIs.
> - Redact every matched value as `<REDACTED>` — never print raw secrets.
> - Replace literals with environment-variable / secret-manager bindings and fail-closed prod startup validation.
> - List exact external keys requiring immediate revocation/rotation at the provider (deleting a line from `HEAD` does not revoke a leaked secret).

---

## 6. Fast Pre-Release 5-State Gate Check

> Read `skills/security-engineering/SKILL.md` and run `run-all.{ps1,sh}` against this repository (add `--strict-tools` in CI). Return a single Markdown table with: Control, 5-State Outcome, Exit Code, Evidence, and Blocking Action (if any). Do not modify files.
