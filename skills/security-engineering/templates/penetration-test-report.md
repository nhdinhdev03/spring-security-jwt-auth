# Penetration & Defensive Security Verification Report — `<Project Name>`

- **Execution Date:** `YYYY-MM-DD`
- **Environment:** `Authorized Local / Test Runtime`
- **Test Harness:** `JUnit 5 / Spring Security MockMvc / Concurrency Executor`
- **Total Test Cases:** `<N>` (`<Passed>` PASS / `<Failed>` FAIL / `<Blocked>` BLOCKED)

---

## Test Case Execution Matrix

| Test ID | Category | Scenario | Expected Secure Behavior | Actual Pre-Fix | Retest Post-Fix | Severity |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| `PT-01` | Auth Bypass | Missing/Malformed Bearer token | `401 Unauthorized` | `...` | `PASS` | High |

---

## Detailed Test Case Records

### `<PT-XX>` — `<Title>`
- **Vulnerability Category:** `<OWASP / CWE>`
- **Attack Scenario:** `<Threat actor goal and vector>`
- **Preconditions:** `<Seeded state / configuration>`
- **Test Procedure:** `<Exact verification steps / JUnit method>`
- **Expected Secure Behavior:** `<HTTP status, headers, DB state>`
- **Actual Result (Before Fix):** `<Observed behavior>`
- **Evidence:** `<Test class#method, status code, assertion>`
- **Severity:** `<Critical | High | Medium | Low | Informational>`
- **Remediation:** `<Code fix summary>`
- **Retest Result:** `<PASS | FAIL | BLOCKED>`
