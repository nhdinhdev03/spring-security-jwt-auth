# Enterprise Security Engineering Framework (`v2.1.0`)

A reusable, zero-coupling, cross-platform Agent Skill and DevSecOps framework for auditing, threat-modeling, remediating, hardening, testing, and release-gating polyglot software repositories.

---

## Layered Architecture

```mermaid
flowchart TD
    Entry["SKILL.md (Universal 12-Step Entry & Lazy-Load Router)"]
    Core["core/ (workflow-12-step.md + security-policies.md)"]
    Config["config/ (security.config.example.yml)"]
    Scripts["scripts/ (Paired .ps1 + .sh Portable Verification Suite)"]
    Adapters["adapters/ (6 Lazy-Loaded Technology Adapters)"]
    Knowledge["references/ + checklists/ + examples/ + templates/"]

    Entry --> Core
    Entry --> Config
    Entry --> Scripts
    Scripts -->|"Detected Signals Only"| Adapters
    Adapters -->|"Progressive Disclosure"| Knowledge
```

### Directory Layout

```text
skills/security-engineering/
├── SKILL.md                                  # Universal 12-step entry point & lazy-load routing table
├── README.md                                 # Architecture overview & design guarantees
├── CHANGELOG.md                              # Semantic versioning history (v1.0.0 -> v2.1.0)
├── prompts.md                                # 6 copy-paste, battle-tested AI agent prompts
├── USAGE.md                                  # Multi-tool import, OS/Stack matrix & CLI reference
├── core/
│   ├── workflow-12-step.md                   # Entry/exit criteria for all 12 workflow phases
│   └── security-policies.md                  # 5-state gate model, Finding IDs, redaction & exclusions
├── config/
│   └── security.config.example.yml           # Fail-closed defaults & mandatory exclusion reason schema
├── adapters/
│   ├── java-spring-boot.md                   # Java / Spring Boot 3.x / Maven / Gradle adapter
│   ├── nodejs-express-nestjs.md              # Node.js / Express / NestJS / npm adapter
│   ├── react.md                              # React / Next.js / Browser DOM security adapter
│   ├── sqlserver-postgresql.md               # SQL Server / PostgreSQL / ORM persistence adapter
│   ├── docker.md                             # Dockerfile / Compose runtime hardening adapter
│   └── github-actions.md                     # GitHub Actions SHA-pinned CI/CD gate adapter
├── scripts/
│   ├── run-all.ps1            & .sh          # One-command orchestrator + 5-state summary gate
│   ├── detect-stack.ps1       & .sh          # Stack & layer detector (CONFIGURED vs NOT_CONFIGURED)
│   ├── secret-scan.ps1        & .sh          # Redacted secret scanner + Gitleaks integration
│   ├── dependency-audit.ps1   & .sh          # Manifest/lockfile audit + Trivy/npm integration
│   ├── static-analysis.ps1    & .sh          # Polyglot SAST anti-pattern & Semgrep integration
│   └── security-test.ps1      & .sh          # Polyglot automated security test runner
├── references/                               # Deep domain standards (JWT, OAuth2, Spring, DB, API, UI, Infra)
├── checklists/                               # Pre-deployment, production, JWT & API review checklists
├── examples/                                 # Hardened reference implementations
└── templates/
    ├── standardized-12-section-report.md     # Master 12-section assessment report template
    └── ...                                   # Specialized audit, pentest, remediation & acceptance templates
```

---

## Key Guarantees

1. **Zero Project Coupling:** Contains zero hardcoded project names, package namespaces, database names, branch names, or workstation paths. Drop `skills/security-engineering/` directly into any repository.
2. **Context-Aware Lazy Loading:** Agents load only the adapters matching layers detected in the target repo. Absent layers (`database`, `authentication`, `docker`, `frontend`, `ci_cd`) report `NOT CONFIGURED` rather than causing false failures or unnecessary token overhead.
3. **5-State Honest Verdicts:** Every check reports `PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, or `EXCEPTION APPROVED` with deterministic CI exit codes (`0`, `1`, `2`, `3`).
4. **Governed Exclusions:** Any exclusion in `security.config.yml` missing a non-empty `reason` (or `id`, `target`, `approved_by`, `expires_at`) fails closed immediately with exit code `2`.
5. **Cross-Platform Parity:** Native Windows PowerShell 5.1+ (`.ps1`) and POSIX/Bash (`.sh`, LF line endings) scripts share identical CLI flags (`--dry-run`, `--strict-tools`, `--config`), exit codes, and read-only safety guarantees.
