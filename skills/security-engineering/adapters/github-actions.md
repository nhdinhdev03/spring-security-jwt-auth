# Technology Adapter — GitHub Actions CI/CD (`github-actions`)

**Stack Prefix:** `GHA`  
**Lazy-Loaded Deep References:**
- 5-state release gate criteria: [../references/security-release-gate.md](../references/security-release-gate.md) & [../checklists/pre-deployment.md](../checklists/pre-deployment.md)

---

## 1. Detection
Activate this adapter **only** when `scripts/detect-stack.{ps1,sh}` detects workflow files under:
- `.github/workflows/*.yml` or `.github/workflows/*.yaml`.
- **When Absent:** If `.github/workflows/` does not exist or contains no YAML workflows, mark `ci_cd=NOT_CONFIGURED` (`NOT CONFIGURED`) unless another CI system is declared mandatory in `security.config.yml`.

---

## 2. Security Checklist
- [ ] **Default Deny Token Permissions:** Declare `permissions: {}` (or `permissions: contents: read`) at the workflow top level and grant minimal job-scoped permissions (`security-events: write` or `pages: write` only on the single job requiring it).
- [ ] **100% Full 40-Character Commit SHA Pinning:** Pin every `uses: owner/repo@<40-hex-sha>` reference to an immutable full commit SHA (with `# vX.Y.Z` version comment for maintainability), never mutable `@main`, `@master`, or `@v4` tags.
- [ ] **Credential Non-Persistence:** Pass `persist-credentials: false` on every `actions/checkout` step so `.git/config` does not retain `GITHUB_TOKEN` on runner disk during third-party build/test execution.
- [ ] **Script Injection Prevention:** Never interpolate untrusted event context (`${{ github.event.issue.title }}`, `${{ github.event.pull_request.head.ref }}`, `${{ github.event.comment.body }}`) directly inside `run:` shell scripts; bind via `env:` variables instead.
- [ ] **Fork Pull-Request Secret Isolation:** Avoid `pull_request_target` checking out untrusted PR `head.sha` with write permissions or secrets; guard privileged SARIF upload or deployment jobs on fork PRs.
- [ ] **5-State Release Gate Summary:** Separate build/test/scan/SBOM jobs from a final release-gate evaluation job publishing an honest `$GITHUB_STEP_SUMMARY` distinguishing `PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, and `EXCEPTION APPROVED`.

---

## 3. Vulnerability Patterns

| Finding ID | Severity | Pattern / Sink | Root Cause & Remediation |
| :--- | :--- | :--- | :--- |
| `GHA-DEP-001` | High | Mutable action reference `uses: actions/checkout@v4` or `uses: org/action@main` | Resolve annotated tag to its dereferenced 40-char commit SHA (`git ls-remote --tags`) and pin `uses: org/action@<40-char-sha> # vX.Y.Z`. |
| `GHA-CFG-001` | High | Missing top-level `permissions:` block or `permissions: write-all` | Set top-level `permissions: {}` and grant minimal `contents: read` per job. |
| `GHA-CFG-002` | Medium | `actions/checkout` invoked without `with: persist-credentials: false` | Explicitly add `persist-credentials: false` on every checkout step unless a job explicitly pushes signed release tags. |
| `GHA-INJ-001` | Critical | `run: echo "${{ github.event.pull_request.title }}"` inline shell interpolation | Assign `PR_TITLE: ${{ github.event.pull_request.title }}` in step `env:` and reference `"$PR_TITLE"` safely in Bash. |
| `GHA-SEC-001` | Critical | `on: pull_request_target` combined with `actions/checkout` of `github.event.pull_request.head.sha` | Use standard `on: pull_request` (read-only token, no secrets for forks) for untrusted code builds and tests. |

---

## 4. Secure Configuration

```yaml
name: Hardened Security Release Gate

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

permissions: {}

jobs:
  verify:
    name: Build, Scan & Security Regression Suite
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Checkout source without persisting token
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
          fetch-depth: 0

      - name: Run portable secret & static security checks
        run: |
          bash skills/security-engineering/scripts/detect-stack.sh .
          bash skills/security-engineering/scripts/secret-scan.sh .
          bash skills/security-engineering/scripts/static-analysis.sh .
```

---

## 5. Test Strategy
- **Automated Workflow Policy Test:** Parse every `.github/workflows/*.yml` file in automated tests to assert:
  1. Top-level `permissions:` is explicitly defined and contains no `write-all`.
  2. Every `uses:` directive (excluding local `./` actions) matches `@[0-9a-f]{40}\b`.
  3. Every `actions/checkout` step sets `persist-credentials: false`.
  4. Zero `run:` blocks interpolate untrusted `github.event.pull_request.*` or `github.event.issue.*` fields directly.

---

## 6. Verification Commands

```powershell
# Windows PowerShell 5.1+
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/detect-stack.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/static-analysis.ps1 .
```

```bash
# Linux / macOS / Git Bash
bash skills/security-engineering/scripts/detect-stack.sh .
bash skills/security-engineering/scripts/static-analysis.sh .
```
