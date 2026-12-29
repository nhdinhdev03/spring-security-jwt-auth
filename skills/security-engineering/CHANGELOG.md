# Changelog

All notable changes to the `security-engineering` framework are documented in this file.  
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.2.0] - 2026-12-29

### Added
- **Static Rule `JAVA-CFG-006` (`MEDIUM`, `rules.tsv` -> 46 rules):** Flags `springdoc.swagger-ui.enabled=true` or `springdoc.api-docs.enabled=true` hardcoded in `prod`/`production` configuration files.
- **Real-Process Verification Guidance (`SKILL.md`, `checklists/jwt-review.md`, `adapters/java-spring-boot.md`):** Adds explicit verification gates for DB-persisted token generation surviving JVM restarts without Redis, empty non-JSON `POST /logout` resilience (`415` error mapping instead of `500`), `(account + IP)` composite login lockout, isolated OTP quotas with non-destructive issuance, email pre-registration defense, and production Swagger fail-fast validation.

---

## [2.1.0] - 2026-12-29

### Added
- **One-Command Orchestrators (`scripts/run-all.ps1`, `scripts/run-all.sh`):** Executes all 5 checks in sequence, prints a unified 5-state summary table, and returns deterministic worst-case exit code (`2 > 1 > 3 > 0`).
- **Battle-Tested Prompt Playbook (`prompts.md`):** Added 6 copy-paste prompts covering full 12-step audits, JWT/OAuth2 pentesting, RBAC/IDOR/BOPLA sweeps, supply-chain/CI hardening, secret-leak triage, and fast release gates.
- **High-Signal Cross-Stack Detection Rules (`rules.tsv`, 40 -> 45 rules):**
  - `GEN-SEC-009` (`CRITICAL`): Cloud/payment/AI API key literals (POSIX-ERE & .NET compatible).
  - `GEN-SEC-010` (`CRITICAL`): Embedded literal credentials inside database/broker connection URIs.
  - `JAVA-AUTH-002` (`HIGH`): Plaintext `NoOpPasswordEncoder`.
  - `JAVA-INJ-002` (`HIGH`): Unsafe `new ObjectInputStream(` deserialization.
  - `NODE-CFG-003` (`HIGH`): Global `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- **Multi-Tool Import Guide (`USAGE.md`):** Added explicit setup paths for Antigravity, Claude Code, Cursor, Codex, and GitHub Copilot.

### Changed
- Expanded `REACT-INJ-002` (DOM HTML sinks) and `REACT-AUTH-001` (tokens in Web Storage) from `layer=frontend` to `layer=any` so plain HTML/Vanilla-JS apps are audited even without React.
- Refined `SKILL.md` YAML `description` frontmatter for more accurate auto-activation on security audit, pentest, JWT/OAuth2, and CI/CD hardening prompts.

---

## [2.0.0] - 2026-12-29

### Added
- **Universal 12-Step Security Engineering Workflow (`SKILL.md`, `core/workflow-12-step.md`):** Expanded and generalized the lifecycle into 12 standardized phases (`Project ID -> Repo Analysis -> Stack Detection -> Config/Deps Inventory -> Threat Model -> Vuln Detection -> Remediation -> Hardening -> Automated Security Tests -> CI/CD Gate -> Post-Fix Verify -> Standardized Report`).
- **Context-Aware Lazy-Load Routing Table (`SKILL.md`):** Progressive-disclosure routing table instructing AI agents to load only detected stack adapters and mark absent layers (`database`, `authentication`, `frontend`, `docker`, `ci_cd`) as `NOT CONFIGURED`.
- **Core Governance Policies (`core/security-policies.md`):** Formalized the 5-state security gate model (`PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, `EXCEPTION APPROVED`), deterministic Finding ID format (`<STACK>-<CATEGORY>-<NNN>`), zero-disclosure secret redaction policy, and CI exit code contract (`0/1/2/3`).
- **Fail-Closed Governance Config (`config/security.config.example.yml`):** Added standardized YAML configuration schema enforcing mandatory non-empty `id`, `target`, `reason`, `approved_by`, and `expires_at` on all `exclusions:` entries (exiting `2` when violated).
- **6 Independent Technology Adapters (`adapters/`):**
  - `adapters/java-spring-boot.md` (lazily linking existing Spring & JWT deep references without duplication)
  - `adapters/nodejs-express-nestjs.md`
  - `adapters/react.md`
  - `adapters/sqlserver-postgresql.md`
  - `adapters/docker.md`
  - `adapters/github-actions.md`
  Each standardized across 6 sections: `1. Detection`, `2. Security Checklist`, `3. Vulnerability Patterns`, `4. Secure Configuration`, `5. Test Strategy`, and `6. Verification Commands`.
- **Cross-Platform PowerShell 5.1+ & Bash Script Suite (`scripts/`):**
  - Added `detect-stack.ps1` & `detect-stack.sh`
  - Added `secret-scan.ps1` & upgraded `secret-scan.sh`
  - Added `dependency-audit.ps1` & upgraded `dependency-audit.sh`
  - Added `static-analysis.ps1` & upgraded `static-analysis.sh`
  - Added `security-test.ps1` & upgraded `security-test.sh`
  All 10 scripts support `--dry-run`, `--strict-tools`, `--config <path>`, `security.config.yml` exclusion `reason` validation, secret redaction, read-only workspace safety, and exit codes `0/1/2/3`.
- **Master 12-Section Report Template (`templates/standardized-12-section-report.md`):** Unified executive and technical security assessment template aligned to the 12-step workflow and 5-state gate taxonomy.
- **Framework Documentation (`README.md`, `CHANGELOG.md`, `USAGE.md`):** Added layered architecture guide, OS/stack compatibility matrices, and portable installation documentation.

### Changed
- **Breaking (Major `v1.0.0 -> v2.0.0`):** Upgraded entry workflow from a Java-centric 10-step guide to a stack-agnostic 12-step architecture with lazy adapter routing and standardized CLI exit codes (`0=PASS`, `1=FAIL`, `2=CONFIG/USAGE_ERROR`, `3=BLOCKED` under `--strict-tools`). Existing `references/`, `checklists/`, `examples/`, and specialized `templates/` are preserved intact in-place.

---

## [1.0.0] - 2026-03-01

### Added
- Initial 10-step Java / Spring Boot security engineering skill (`SKILL.md`, `USAGE.md`).
- Domain references (`references/`), review checklists (`checklists/`), reference implementations (`examples/`), specialized report templates (`templates/`), and initial Bash helper scripts (`scripts/*.sh`).
