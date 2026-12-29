# Usage & Installation Guide — Security Engineering Framework (`v2.0.0`)

`skills/security-engineering/` is a self-contained, zero-coupling DevSecOps and AI Agent Skill package. Copy it into any repository to run standardized 12-step security audits, polyglot static/secret/dependency checks, and 5-state CI/CD release gates.

---

## 1. Compatibility Matrix

### Operating System & Shell Compatibility

| OS / Environment | Shell Runtime | Script Set | Line Endings | Status |
| :--- | :--- | :--- | :---: | :--- |
| **Windows 10 / 11 / Server** | Windows PowerShell `5.1+` / `pwsh 7+` | `scripts/*.ps1` | CRLF / LF | Supported |
| **Windows (Git for Windows / WSL)** | Git Bash / WSL Bash `4.4+` | `scripts/*.sh` | LF (`\n`) | Supported |
| **Linux (Ubuntu, Debian, RHEL, Alpine)** | Bash `4.4+` | `scripts/*.sh` | LF (`\n`) | Supported |
| **macOS** | Bash / zsh (`bash scripts/*.sh`) | `scripts/*.sh` | LF (`\n`) | Supported |

### Technology Stack & Layer Compatibility

| Stack / Layer | Adapter | Manifests / Signals Detected | Behavior When Absent |
| :--- | :--- | :--- | :--- |
| **Java / Spring Boot** | `adapters/java-spring-boot.md` | `pom.xml`, `build.gradle*`, `application*.properties/yml` | `backend=NOT_CONFIGURED` (if no other backend) |
| **Node.js (Express / NestJS)** | `adapters/nodejs-express-nestjs.md` | `package.json` (`express`, `@nestjs/core`, `fastify`, `koa`) | `backend=NOT_CONFIGURED` (if no other backend) |
| **React / Frontend UI** | `adapters/react.md` | `package.json` (`react`, `next`), `*.jsx`, `*.tsx`, `index.html` | `frontend=NOT_CONFIGURED` |
| **SQL Server / PostgreSQL** | `adapters/sqlserver-postgresql.md` | `mssql-jdbc`, `postgresql`, `pg`, `mssql`, `prisma`, `typeorm`, `*.sql` | `database=NOT_CONFIGURED` (exits `0`) |
| **Authentication (JWT / OAuth2)** |Backend Adapter + `references/jwt-*` | `spring-boot-starter-security`, `jjwt`, `jsonwebtoken`, `passport`, `jose` | `authentication=NOT_CONFIGURED` (exits `0`) |
| **Docker / Containers** | `adapters/docker.md` | `Dockerfile*`, `Containerfile`, `docker-compose*.yml`, `compose*.yaml` | `docker=NOT_CONFIGURED` (exits `0`) |
| **GitHub Actions CI/CD** | `adapters/github-actions.md` | `.github/workflows/*.yml`, `.github/workflows/*.yaml` | `ci_cd=NOT_CONFIGURED` (exits `0`) |

---

## 2. Installing into Another Repository

### Linux / macOS / Git Bash
```bash
cp -R skills/security-engineering /path/to/target-repo/skills/security-engineering
cp skills/security-engineering/config/security.config.example.yml /path/to/target-repo/security.config.yml

mkdir -p /path/to/target-repo/.agents
cat > /path/to/target-repo/.agents/skills.json << 'EOF'
{
  "entries": [
    { "path": "skills" }
  ]
}
EOF
```

### Windows PowerShell 5.1+
```powershell
Copy-Item -Recurse "skills\security-engineering" "D:\target-repo\skills\security-engineering"
Copy-Item "skills\security-engineering\config\security.config.example.yml" "D:\target-repo\security.config.yml"
New-Item -ItemType Directory -Force "D:\target-repo\.agents" | Out-Null
Set-Content -Path "D:\target-repo\.agents\skills.json" -Value '{"entries":[{"path":"skills"}]}'
```

---

## 3. Activating with an AI Coding Agent

- **Full 12-Step Security Program:**
  > Read `skills/security-engineering/SKILL.md`, run `detect-stack` first, load only matching adapters from the Lazy-Load Routing Table, and execute the 12-step workflow. Produce `security-reports/security-assessment.md` using `templates/standardized-12-section-report.md`.

- **Targeted Pre-Release CI/CD Gate Audit:**
  > Read `skills/security-engineering/SKILL.md` and `skills/security-engineering/core/security-policies.md`, run all scripts in `skills/security-engineering/scripts/`, and evaluate our 5-state release readiness.

---

## 4. Running the Cross-Platform Scripts

All 5 script pairs share identical arguments and never modify target repository files:

| Flag | Description |
| :--- | :--- |
| `<target-dir>` | Target project root to inspect (defaults to `.` when omitted). |
| `--dry-run` | Validate arguments and `security.config.yml`, check prerequisites, and print planned checks without running external scanners or build suites. |
| `--strict-tools` | Return exit code `3` (`BLOCKED`) when optional external CLI scanners (`gitleaks`, `trivy`, `semgrep`) are missing on `PATH`. |
| `--config <file>` | Override path to `security.config.yml` (defaults to `<target-dir>/security.config.yml` if present). |

### Windows PowerShell 5.1+
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/detect-stack.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/secret-scan.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/dependency-audit.ps1 . --dry-run
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/static-analysis.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/security-test.ps1 . --dry-run
```

### Linux / macOS / Git Bash
```bash
bash skills/security-engineering/scripts/detect-stack.sh .
bash skills/security-engineering/scripts/secret-scan.sh .
bash skills/security-engineering/scripts/dependency-audit.sh . --dry-run
bash skills/security-engineering/scripts/static-analysis.sh .
bash skills/security-engineering/scripts/security-test.sh . --dry-run
```

### CI Exit Codes
- `0` — `PASS` (or `NOT_CONFIGURED` / valid `EXCEPTION_APPROVED` with zero unapproved findings)
- `1` — `FAIL` (vulnerability, secret exposure, static anti-pattern, or test failure detected)
- `2` — `CONFIG/USAGE_ERROR` (unknown flag, missing target path, or `security.config.yml` exclusion with empty/missing `reason`)
- `3` — `BLOCKED` (`--strict-tools` enabled and an external scanner/tool binary is not installed)
