# Final Security Acceptance Report — `<Project Name>`

- **Evaluation Date:** `YYYY-MM-DD`
- **Release Gate Verdict:** `<APPROVED FOR RELEASE | CONDITIONAL | BLOCKED>`

---

## 1. Verification Gate Status

Use strictly factual statuses (`PASS`, `FAIL`, `BLOCKED`, `NOT TESTED`, `ACCEPTED RISK`):

| Gate Item | Status | Evidence / Notes |
| :--- | :---: | :--- |
| 100% Source Scope Audited | `PASS / ...` | `<File count and inventory link>` |
| Zero Open Critical Findings | `PASS / ...` | `<Audit matrix>` |
| Zero Open High Findings | `PASS / ...` | `<Audit matrix>` |
| JWT & Refresh Regression Suite | `PASS / ...` | `<Surefire output>` |
| Auth & RBAC Regression Suite | `PASS / ...` | `<Surefire output>` |
| Dependency Audit | `PASS / BLOCKED` | `<Maven tree / Trivy status>` |
| Secret Scan (Working Tree & History) | `PASS / ACTION REQUIRED` | `<Gitleaks / Git log status>` |
| Production Artifact Build | `PASS / ...` | `<mvn package result>` |

## 2. Blocked / Not Tested Areas & Residual Risks
Transparently list external scanners not installed locally, multi-node infrastructure assumptions (e.g., migrating in-memory rate limiters/revocation to Redis for horizontal scaling), and manual operational actions required (e.g., rotating leaked historical credentials).
