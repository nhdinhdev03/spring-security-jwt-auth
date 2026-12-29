# Universal 12-Step Security Engineering Workflow Specification

This specification defines the required inputs, execution actions, script invocations, and exit criteria for each stage of the `security-engineering` v2.0.0 framework.

---

## Step 1 — Project Identification (`Project ID`)
- **Objective:** Establish operational scope, deployment profile semantics (`dev`, `test`, `staging`, `prod`), and policy governance before scanning or editing files.
- **Actions:**
  1. Locate repository root and check for `security.config.yml` (or `.security/security.config.yml`).
  2. Validate `security.config.yml` schema and `exclusions:` entries. Any exclusion entry missing a non-empty `reason`, `id`, `target`, `approved_by`, or valid `expires_at` immediately terminates execution with exit code `2` (`CONFIG/USAGE_ERROR`).
  3. Inventory installed local verification binaries (`git`, `java`/`mvn`/`gradle`, `node`/`npm`, `docker`, `gitleaks`, `trivy`, `semgrep`) without faking missing tools.
- **Exit Criteria:** Governance config validated (or safe fail-closed defaults applied) and tool availability matrix recorded.

## Step 2 — Repository Analysis (`Repo Analysis`)
- **Objective:** Map directory topology, module boundaries, runtime entry points, and trust boundaries.
- **Actions:**
  1. Identify source roots, configuration directories, static web assets, infrastructure manifests, and CI workflows.
  2. Trace request flow from network ingress (reverse proxy, CORS, rate limiters, auth filters/middlewares) through controllers/handlers down to persistence and external integrations.
  3. Classify endpoints and assets into `Public`, `Authenticated`, `Privileged/Admin`, and `Internal Operational`.
- **Exit Criteria:** Documented trust-boundary map and attack-surface inventory.

## Step 3 — Stack Detection (`Stack Detection`)
- **Objective:** Deterministically fingerprint active technology layers and prevent irrelevant checks on absent layers.
- **Script Invocation:**
  - PowerShell: `powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/detect-stack.ps1 <target-dir>`
  - Bash: `bash skills/security-engineering/scripts/detect-stack.sh <target-dir>`
- **Actions:**
  1. Record detected adapters (`java-spring-boot`, `nodejs-express-nestjs`, `react`, `sqlserver-postgresql`, `docker`, `github-actions`).
  2. Record layer states (`backend`, `frontend`, `database`, `authentication`, `docker`, `ci_cd`) as `CONFIGURED` or `NOT_CONFIGURED`.
  3. Load **only** the adapters and linked references corresponding to `CONFIGURED` layers per the Lazy-Load Routing Table in [SKILL.md](../SKILL.md).
- **Exit Criteria:** Explicit layer configuration matrix with zero unloaded/irrelevant adapter bloat.

## Step 4 — Configuration & Dependencies Inventory (`Config/Deps Inventory`)
- **Objective:** Audit build manifests, transitive dependency trees, lockfile pinning, repository transport security, and runtime secret bindings.
- **Script Invocation:**
  - PowerShell: `powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/dependency-audit.ps1 <target-dir>`
  - Bash: `bash skills/security-engineering/scripts/dependency-audit.sh <target-dir>`
- **Actions:**
  1. Verify HTTPS-only package registries, lockfile/wrapper checksum integrity, dependency convergence/enforcer policies, and SBOM generation capability (CycloneDX / SPDX).
  2. Inspect configuration files (`*.properties`, `*.yml`, `.env.example`, `config/*.json`) to ensure secrets bind exclusively from environment variables or secret managers.
- **Exit Criteria:** Dependency & configuration inventory with CVE/prerequisite status (`PASS`, `FAIL`, `BLOCKED`, or `NOT CONFIGURED`).

## Step 5 — Threat Modeling (`Threat Model`)
- **Objective:** Evaluate realistic adversarial paths tailored to the detected architecture.
- **Actions:**
  1. Analyze applicable threat groups across: external unauthenticated attackers, compromised user accounts, stolen session/JWT/refresh credentials, credential brute-force/enumeration, vulnerable dependencies, malicious supply-chain packages, leaked VCS/CI secrets, compromised CI/CD runners, database credential exposure, vertical/horizontal privilege escalation (RBAC/IDOR/BOLA), ransomware/data destruction, and lateral movement.
  2. Document every applicable threat with 8 required attributes: `Attack surface`, `Entry point`, `Required privilege`, `Potential impact`, `Existing protection`, `Missing protection`, `Mitigation`, and `Verification test`.
  3. Explicitly mark threats tied to `NOT CONFIGURED` layers (for example, DB or Auth threats in a stateless static utility) as `NOT CONFIGURED / Out of Layer Scope`.
- **Exit Criteria:** Structured threat model cross-linked to concrete verification tests.

## Step 6 — Vulnerability Detection (`Vuln Detection`)
- **Objective:** Combine deterministic automated scanning with line-level manual architecture review to uncover exploitable weaknesses.
- **Script Invocations:**
  - `scripts/secret-scan.{ps1,sh} <target-dir>`
  - `scripts/static-analysis.{ps1,sh} <target-dir>`
- **Actions:**
  1. Review working tree and VCS history for hardcoded credentials, private keys, API tokens, and unmasked log sinks (redacting all matched values).
  2. Check adapter-specific vulnerability patterns (injection, broken authn/authz, DOM XSS, insecure deserialization, permissive CORS, unpinned CI actions, root containers).
  3. Assign each confirmed issue a stable Finding ID (`<STACK>-<CATEGORY>-<NNN>`) and severity (`Critical`, `High`, `Medium`, `Low`, `Informational`) per [security-policies.md](./security-policies.md).
- **Exit Criteria:** Triaged, deduplicated, redacted findings ledger.

## Step 7 — Remediation (`Remediation`)
- **Objective:** Eliminate root causes cleanly without breaking legitimate functional contracts.
- **Actions:**
  1. Remediate `Critical` and `High` findings first, followed by `Medium` and quick-win `Low` findings.
  2. Implement centralized fixes in shared security filters, validators, ORM repositories, or UI rendering helpers rather than scattered ad-hoc patches.
  3. Preserve API wire formats and legitimate workflows; never silence findings by deleting tests or adding unjustified exclusions.
- **Exit Criteria:** Root-cause source and configuration fixes applied cleanly.

## Step 8 — Hardening (`Hardening`)
- **Objective:** Raise baseline resilience beyond point-bug fixes using defense-in-depth controls.
- **Actions:**
  1. Add fail-closed production startup validation rejecting blank/weak secrets, wildcard CORS with credentials, privileged DB superusers (`sa`, `postgres`, `root`), unencrypted DB links, or debug endpoints.
  2. Enforce strict HTTP security headers (`CSP`, `HSTS`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`).
  3. Harden session/token lifecycles (key rotation, hashed refresh tokens, atomic rotation + family replay revocation), least-privilege DB scripts, and encrypted backup/restore drills where applicable.
- **Exit Criteria:** Verifiable defense-in-depth controls active across all `CONFIGURED` layers.

## Step 9 — Automated Security Tests (`Automated Security Tests`)
- **Objective:** Prove every remediation and hardening control through repeatable automated regression tests.
- **Script Invocation:**
  - `scripts/security-test.{ps1,sh} <target-dir>`
- **Actions:**
  1. Author automated tests covering both positive authorized flows and adversarial abuse cases (tampered tokens, `alg: none`, replay, lockout, IDOR/BOLA, mass assignment, XSS/SQLi payloads, startup fail-fast validation).
  2. Map each test ID directly to Finding IDs and Threat Model entries.
- **Exit Criteria:** Deterministic automated security test suite passing locally or ready for CI verifier execution.

## Step 10 — CI/CD Gate (`CI/CD Gate`)
- **Objective:** Enforce automated fail-closed release gating on every push and pull request.
- **Actions:**
  1. Enforce least-privilege workflow permissions (`permissions: {}` at top level, scoped job permissions), `persist-credentials: false`, and 40-character commit SHA pinning on all external actions.
  2. Isolate untrusted fork PRs from write tokens and secrets.
  3. Emit a 5-state release gate summary (`PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, `EXCEPTION APPROVED`) blocking merges on any `FAIL`.
- **Exit Criteria:** Hardened CI/CD security gate workflow verified against [adapters/github-actions.md](../adapters/github-actions.md).

## Step 11 — Post-Fix Verification (`Post-Fix Verify`)
- **Objective:** Re-verify the complete build, test suite, SBOM/artifact integrity, and portable scans after all edits finish.
- **Actions:**
  1. Execute `--dry-run` and live runs of `detect-stack`, `secret-scan`, `dependency-audit`, `static-analysis`, and `security-test`.
  2. Confirm 100% of unit, integration, and security regression tests pass with zero warnings hiding failures.
  3. Confirm `git status` contains zero leftover temporary files, test fixtures, or unredacted dumps.
- **Exit Criteria:** Reproducible green verification evidence across all configured checks.

## Step 12 — Standardized Report (`Standardized Report`)
- **Objective:** Deliver executive-ready and engineer-actionable documentation with complete honesty regarding scope, tool blocks, and residual risks.
- **Actions:**
  1. Populate [templates/standardized-12-section-report.md](../templates/standardized-12-section-report.md) covering all 12 sections.
  2. Verify every Finding ID follows `<STACK>-<CATEGORY>-<NNN>`, every secret reference is redacted, every absent layer is labeled `NOT CONFIGURED`, and every missing external binary is labeled `BLOCKED`.
- **Exit Criteria:** Finalized security report package with zero false `PASS` claims and zero leaked secrets.
