# Core Security Policies, 5-State Gate Model & Governance Contract

All adapters, scripts, CI/CD workflows, and reports in `security-engineering` v2.0.0 enforce the policies defined in this document.

---

## 1. Universal 5-State Security Gate Model

Every security check, architectural layer audit, and CI/CD release gate MUST report one of five exact states. Conflating `BLOCKED` or `NOT CONFIGURED` with `PASS` is strictly prohibited.

| Gate State | Machine Token | Meaning & Evidence Requirement | CI Release Impact |
| :--- | :--- | :--- | :--- |
| **`PASS`** | `PASS` | Control or scan executed end-to-end against the target with reproducible passing output. | Allowed (`exit 0`) |
| **`FAIL`** | `FAIL` | Control or scan executed and found an unapproved vulnerability, secret leak, policy error, or test failure. | **Blocks Release (`exit 1`)** |
| **`BLOCKED`** | `BLOCKED` | Required external binary (e.g., `gitleaks`, `trivy`, `semgrep`), credential, or runtime is absent in the current execution host. | Logged explicitly; **Blocks (`exit 3`)** when `--strict-tools` is enabled; must execute in CI before production cutover. |
| **`NOT CONFIGURED`** | `NOT_CONFIGURED` | Optional architectural layer (e.g., Database, Authentication, Docker, Frontend, CI/CD) does not exist in the target repository. | Allowed (`exit 0`) unless layer is declared mandatory in `security.config.yml`. |
| **`EXCEPTION APPROVED`** | `EXCEPTION_APPROVED` | Specific finding/path matched a valid, non-expired governance entry in `security.config.yml` with a non-empty `reason`, `approved_by`, and future `expires_at`. | Allowed (`exit 0`) with explicit audit trail in report. |

---

## 2. Standard CI Script Exit Code Contract

All cross-platform scripts in `scripts/*.ps1` and `scripts/*.sh` adhere to deterministic POSIX/CI exit codes:

- **`0` (`PASS` / `NOT_CONFIGURED` / `EXCEPTION_APPROVED`):** Execution succeeded with zero unapproved security findings.
- **`1` (`FAIL`):** One or more security vulnerabilities, hardcoded secrets, static anti-patterns, dependency CVEs, or security regression test failures were detected.
- **`2` (`CONFIG/USAGE_ERROR`):** Invalid CLI flags, missing target directory, malformed `security.config.yml`, or an exclusion entry with a missing/empty/placeholder `reason` (or missing `id`, `target`, `approved_by`, `expires_at`).
- **`3` (`BLOCKED`):** `--strict-tools` was requested and one or more external verification binaries (`gitleaks`, `trivy`, `semgrep`, build/test tool) were unavailable on `PATH`.

---

## 3. Stable Finding ID Taxonomy (`<STACK>-<CATEGORY>-<NNN>`)

Every finding in scripts, tests, exclusions, and reports MUST carry a deterministic identifier formatted as:

```text
<STACK>-<CATEGORY>-<NNN>
```

### Allowed `<STACK>` Prefixes
- `GEN` — Cross-cutting / Generic repository level (secrets, VCS history, governance config)
- `JAVA` — Java / Spring Boot / Maven / Gradle
- `NODE` — Node.js / Express / NestJS / npm ecosystem
- `REACT` — React / Next.js / Browser DOM frontend
- `DB` — SQL Server / PostgreSQL / Relational persistence & backups
- `DOCKER` — Container images, `Dockerfile`, Compose runtimes
- `GHA` — GitHub Actions & CI/CD pipelines

### Allowed `<CATEGORY>` Codes
- `SEC` — Hardcoded secrets, private keys, token disclosure, unmasked logging
- `AUTH` — Authentication, session management, JWT/OAuth2 validation, brute-force/OTP controls
- `AUTHZ` — Authorization, RBAC/ABAC, IDOR/BOLA, BOPLA/mass assignment
- `INJ` — SQL/JPQL/NoSQL injection, XSS/DOM-XSS, command/eval/script injection
- `CFG` — Security configuration, CORS, CSRF, HTTP headers, TLS, container/CI permissions
- `DEP` — Vulnerable dependencies, unpinned actions/images, insecure registries, SBOM gaps
- `RES` — Operational resilience, least-privilege runtime, encrypted backups, audit trail integrity

### Sequence `<NNN>`
- Three-digit zero-padded integer (`001` through `999`), e.g., `GEN-SEC-001`, `JAVA-AUTH-002`, `REACT-INJ-001`, `DB-CFG-001`, `DOCKER-CFG-001`, `GHA-DEP-001`.

---

## 4. Zero-Disclosure Secret Redaction Policy

1. **Mandatory Masking:** Automated scanners, debug logs, test assertions, and Markdown reports MUST NEVER print raw secret literals. Replace detected values with `<REDACTED>` (optionally preserving non-reversible metadata such as `length` or rule category).
2. **No Destructive File Mutation:** Portable verification scripts (`scripts/*.ps1`, `scripts/*.sh`) operate strictly read-only against project source files and never overwrite or strip repository files silently.
3. **VCS History Rule:** Any live credential committed to Git history is permanently compromised; remediation requires immediate revocation and key rotation at the provider, not merely deleting the line in `HEAD`.

---

## 5. Mandatory Exclusion Governance (`security.config.yml`)

Risk exceptions and false-positive exclusions are permitted **only** under explicit, auditable governance in `security.config.yml`:

```yaml
exclusions:
  - id: "REACT-INJ-001"
    target: "src/components/SanitizedMarkdownView.tsx"
    reason: "HTML payload passes through strict DOMPurify allow-list prior to render; verified by unit test XSS-04"
    approved_by: "appsec-team"
    expires_at: "2027-06-30"
```

### Fail-Closed Validation Rules
Every entry under `exclusions:` MUST satisfy all five rules or every framework script immediately exits with code **`2`**:
1. `id` is non-empty.
2. `target` (relative file path or rule selector) is non-empty.
3. `reason` is non-empty, meaningful, and NOT an empty string (`""`, `''`), `null`, `~`, or placeholder (`TBD`, `TODO`, `N/A`, `none`).
4. `approved_by` is non-empty.
5. `expires_at` is formatted as `YYYY-MM-DD` and has not passed the current UTC date.
