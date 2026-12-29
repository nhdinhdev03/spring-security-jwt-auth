---
name: security-engineering
description: >-
  Reusable layered enterprise security engineering framework (v2.2.0) for
  polyglot repositories (Java/Spring Boot, Node.js/Express/NestJS, React/HTML,
  SQL Server/PostgreSQL, Docker, GitHub Actions). Use when asked to perform a
  security audit, OWASP review, JWT/OAuth2 pentest, secret scan, SAST, supply-chain
  or CI/CD hardening, remediation, regression testing, or 5-state release gating.
  Executes a universal 12-step workflow with context-aware lazy adapter loading.
---

# Enterprise Security Engineering Framework (`v2.2.0`)

Use this skill as a **project-agnostic, defense-in-depth operational runbook** to discover, threat-model, audit, remediate, harden, test, and gate any modern software repository without assuming any fixed technology stack.

**Core Engineering Mandates:**
- **Defense in Depth & Fail-Closed Defaults:** Missing production secrets, malformed exclusions, or ambiguous privileges fail closed.
- **Evidence-Backed 5-State Verdicts Only:** Never claim `100% secure` and never mark an unexecuted check as `PASS`. Classify every control and gate strictly as `PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, or `EXCEPTION APPROVED` per [core/security-policies.md](./core/security-policies.md).
- **Zero Secret Disclosure:** Redact all secret values (`<REDACTED>`) in terminal output, logs, tests, and reports.
- **Progressive Lazy Loading:** Load **only** the core policies and the technology adapters matching signals actually detected in the target repository.

---

## Context-Aware Lazy-Load Routing Table

Before loading deep references or checklists, run `scripts/run-all.ps1` (Windows PowerShell) or `scripts/run-all.sh` (Linux/macOS/Git Bash) — or `scripts/detect-stack.{ps1,sh}` for fingerprinting only — and consult this routing matrix. Ready-to-paste task prompts live in [prompts.md](./prompts.md).

> **Mandatory Rule for Absent Layers:** If a layer (such as Database, Authentication, Frontend, Docker, or CI/CD) is absent from the target repository, record its state as `NOT CONFIGURED` (`NOT_CONFIGURED`) and **DO NOT** load its adapter, **DO NOT** invent synthetic failures for missing optional layers, and **DO NOT** mark unconfigured checks as `PASS`.

| Layer / Stack Signal | Detection Trigger | Primary Adapter (Load Only If Detected) | Linked Deep References & Checklists (Lazy-Load on Demand) | When Absent |
| :--- | :--- | :--- | :--- | :--- |
| **Core Governance** | *Always loaded first* | [core/workflow-12-step.md](./core/workflow-12-step.md)<br>[core/security-policies.md](./core/security-policies.md) | [config/security.config.example.yml](./config/security.config.example.yml)<br>[vulnerability-classification.md](./references/vulnerability-classification.md) | *Mandatory Core* |
| **Java / Spring Boot** | `pom.xml`, `build.gradle*` with Spring / Java sources | [adapters/java-spring-boot.md](./adapters/java-spring-boot.md) | [java-spring-security.md](./references/java-spring-security.md)<br>[api-security.md](./references/api-security.md)<br>[api-review.md](./checklists/api-review.md) | `NOT CONFIGURED` |
| **Node.js (Express / NestJS)** | `package.json` with `express`, `@nestjs/core`, `fastify`, or `koa` | [adapters/nodejs-express-nestjs.md](./adapters/nodejs-express-nestjs.md) | [api-security.md](./references/api-security.md)<br>[api-review.md](./checklists/api-review.md) | `NOT CONFIGURED` |
| **React / Browser UI** | `package.json` with `react`, `react-dom`, `next`, or `.jsx`/`.tsx`/`.html` UI | [adapters/react.md](./adapters/react.md) | [frontend-security.md](./references/frontend-security.md) | `NOT CONFIGURED` |
| **Authentication / JWT / OAuth2** | Security filter/middleware, JWT library (`jjwt`, `jsonwebtoken`, `jose`), OAuth2/OIDC, or password/OTP flows | *(Via active backend adapter)* | [jwt-security-standard.md](./references/jwt-security-standard.md)<br>[oauth2-security.md](./references/oauth2-security.md)<br>[authentication-authorization.md](./references/authentication-authorization.md)<br>[jwt-review.md](./checklists/jwt-review.md) | `NOT CONFIGURED` |
| **SQL Server / PostgreSQL / RDBMS** | JDBC drivers (`mssql-jdbc`, `postgresql`), `pg`/`mssql`/Prisma/TypeORM/JPA, or `*.sql` migrations | [adapters/sqlserver-postgresql.md](./adapters/sqlserver-postgresql.md) | [database-security.md](./references/database-security.md) | `NOT CONFIGURED` |
| **Docker / Containers** | `Dockerfile*`, `Containerfile`, `docker-compose*.yml`, `compose*.yaml` | [adapters/docker.md](./adapters/docker.md) | [infrastructure-security.md](./references/infrastructure-security.md) | `NOT CONFIGURED` |
| **GitHub Actions CI/CD** | `.github/workflows/*.yml` or `*.yaml` | [adapters/github-actions.md](./adapters/github-actions.md) | [security-release-gate.md](./references/security-release-gate.md)<br>[pre-deployment.md](./checklists/pre-deployment.md) | `NOT CONFIGURED` |

---

## Universal 12-Step Security Engineering Workflow

Execute all 12 steps in sequence. Detailed entry/exit criteria and evidence specifications live in [core/workflow-12-step.md](./core/workflow-12-step.md).

1. **Project ID (`Step 1`):** Establish repository root, runtime profiles (`dev`/`staging`/`prod`), deployment model, and validate `security.config.yml` governance (failing closed with exit code `2` if any exclusion lacks a non-empty `reason`).
2. **Repo Analysis (`Step 2`):** Map module layout, entry points, trust boundaries, public vs protected surfaces, and data sensitivity classifications without modifying project files.
3. **Stack Detection (`Step 3`):** Run `scripts/detect-stack.{ps1,sh}` to fingerprint configured frameworks and mark absent architectural layers (`database`, `authentication`, `frontend`, `docker`, `ci_cd`) as `NOT CONFIGURED`. Load only matching adapters from the routing table above.
4. **Config/Deps Inventory (`Step 4`):** Catalog runtime configurations, secret injection channels, lockfiles/manifests, SBOM availability, and third-party dependencies via `scripts/dependency-audit.{ps1,sh}`.
5. **Threat Model (`Step 5`):** Build an evidence-driven threat model covering external attackers, credential/token compromise, brute-force, supply-chain/dependency tampering, CI/CD compromise, data-layer exposure, privilege escalation, and ransomware/resilience (8 structured fields per threat).
6. **Vuln Detection (`Step 6`):** Execute `scripts/secret-scan.{ps1,sh}` and `scripts/static-analysis.{ps1,sh}` alongside manual code review against loaded adapter vulnerability patterns. Assign stable Finding IDs (`<STACK>-<CATEGORY>-<NNN>`).
7. **Remediation (`Step 7`):** Apply minimal, root-cause, contract-preserving code and configuration fixes following [remediation-guidelines.md](./references/remediation-guidelines.md). Never delete failing tests or weaken security controls.
8. **Hardening (`Step 8`):** Enforce fail-closed production startup validators, strict HTTP/CORS/CSP headers, cryptographic key rotation, token family replay revocation, least-privilege DB roles, and non-root runtime configs.
9. **Automated Security Tests (`Step 9`):** Write and execute deterministic abuse-case and regression tests (authn bypass, tampering, replay, brute-force, IDOR/BOLA, injection, fail-fast config) via `scripts/security-test.{ps1,sh}` and [penetration-testing.md](./references/penetration-testing.md).
10. **CI/CD Gate (`Step 10`):** Configure or verify least-privilege, commit-SHA-pinned CI/CD security gates (`permissions: {}`, `persist-credentials: false`, fork secret isolation, SBOM integrity, 5-state summary verdict).
11. **Post-Fix Verify (`Step 11`):** Re-run clean builds, 100% of unit/integration/security regression tests, **real-process live HTTP checks** (including non-JSON empty `POST /logout`, process kill/restart revocation survival, and `prod` fail-fast startup), and all portable scans (`detect-stack`, `secret-scan`, `dependency-audit`, `static-analysis`, `security-test`) to prove zero regressions.
12. **Standardized Report (`Step 12`):** Produce factual, redacted deliverables using [templates/standardized-12-section-report.md](./templates/standardized-12-section-report.md) (and specialized templates in `templates/` as requested), documenting all 5 gate states and residual risks honestly.

---

## Portable Cross-Platform Script Suite

Every script in `scripts/` ships in paired PowerShell 5.1+ (`.ps1`) and POSIX/Bash (`.sh`, LF line endings) implementations with identical flags (`--dry-run`, `--strict-tools`, `--config <path>`) and standard CI exit codes (`0=PASS`, `1=FAIL`, `2=CONFIG/USAGE_ERROR`, `3=BLOCKED`):

- **One-command orchestrator:** `scripts/run-all.ps1` / `scripts/run-all.sh` (runs all 5 checks and prints a 5-state summary)
- `scripts/detect-stack.ps1` / `scripts/detect-stack.sh`
- `scripts/secret-scan.ps1` / `scripts/secret-scan.sh`
- `scripts/dependency-audit.ps1` / `scripts/dependency-audit.sh`
- `scripts/static-analysis.ps1` / `scripts/static-analysis.sh`
- `scripts/security-test.ps1` / `scripts/security-test.sh`
