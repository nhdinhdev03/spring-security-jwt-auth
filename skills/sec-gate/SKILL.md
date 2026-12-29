---
name: sec-gate
description: >-
  One-command security gate shortcut (/sec-gate). Runs cross-platform secret,
  dependency, static analysis, and automated test gates with optional auth
  checklist audit and live HTTP verification, returning an honest 5-state
  PASS / FAIL / BLOCKED / NOT CONFIGURED / EXCEPTION APPROVED summary.
---

# `/sec-gate` — Unified Security Gate Shortcut

A thin workspace slash-command entrypoint that dispatches to the sibling skills in this `skills/` directory without duplicating their rules.

## Modes (Optional Argument After `/sec-gate`)

| Invocation | Action |
| :--- | :--- |
| `/sec-gate` *(or `/sec-gate full`)* | Run `run-all` (`PASS`/`FAIL`/`BLOCKED`/`NOT CONFIGURED`/`EXCEPTION APPROVED`), audit auth flows if detected via [auth-security](../auth-security/SKILL.md), and output the 5-state gate table. |
| `/sec-gate fast` | Run `run-all --dry-run` (stack detection, config validation, and tool availability) and return only the 5-state summary table. |
| `/sec-gate auth` | Load and execute [auth-security](../auth-security/SKILL.md) (`v1.1.0`) — Safe-Edit audit of Login, Register/OTP, Reset Password, Session/JWT/Logout (`LOGIN-*`, `REG-*`, `RST-*`, `SES-*`). |
| `/sec-gate live` | If the target repository includes `scripts/live-verify.ps1` (Windows) or `scripts/live-verify.sh` (Linux/macOS), execute it against the real packaged server (real HTTP + restart revocation + `prod` fail-fast) and report exact exit status. |

## Execution Steps

1. **Detect OS & Run Orchestrator:**
   - Resolve `../security-engineering/scripts/` relative to this `SKILL.md` (so `/sec-gate` works both inside a repo and when registered globally via `skills.json`).
   - Windows PowerShell:
     `powershell -NoProfile -ExecutionPolicy Bypass -File <skill-dir>/../security-engineering/scripts/run-all.ps1 .` *(append `--dry-run` for `fast`)*
   - Linux / macOS / Git Bash:
     `bash <skill-dir>/../security-engineering/scripts/run-all.sh .` *(append `--dry-run` for `fast`)*
   - Consult [security-engineering](../security-engineering/SKILL.md) (`v2.2.0`) only if deep adapter remediation or 12-section reporting is requested.
2. **Auth Check (when `authentication=CONFIGURED` and mode is `full` or `auth`):**
   - Load [auth-security](../auth-security/SKILL.md) (`v1.1.0`) and only the matching checklists (`01-login-audit.md` .. `04-session-jwt.md`).
   - Preserve existing HTTP paths, methods, and JSON field names unless a field leaks sensitive data.
3. **Live Proof (when mode is `live`):**
   - Run the repository's live verification script if present; otherwise mark live HTTP proof `NOT CONFIGURED` rather than guessing.
4. **Honest 5-State Report:**
   - Report every check strictly as `PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, or `EXCEPTION APPROVED` backed by real command output.
   - Redact all secret/token values as `<REDACTED>`. Never claim `100% secure` and never mark skipped/uninstalled checks as `PASS`.
