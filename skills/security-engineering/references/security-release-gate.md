# CI/CD Security Release Gate Specification

An enterprise service may advance to production **only** when every automated and operational gate below is satisfied with verifiable evidence.

## 1. Automated Pipeline Gates (Blocking on Push / PR)
1. **Secret History & Working-Tree Gate:** `gitleaks` (with `fetch-depth: 0`) exits `0` with zero exposed secrets.
2. **Dependency & Filesystem CVE Gate:** `trivy fs --severity CRITICAL,HIGH --exit-code 1` (or OWASP Dependency-Check) reports zero unpatched Critical/High runtime CVEs.
3. **Static Security Anti-Pattern Gate:** Static checks verify zero concatenated SQL queries, zero wildcard credentialed CORS configs, and zero unescaped DOM `innerHTML` sinks.
4. **Security Regression & Concurrency Gate:** Full unit, integration, and penetration regression test suite passes 100% (`mvn -B test` / `./gradlew test`).
5. **Clean Production Package Gate:** Production artifact builds reproducibly (`mvn -B package -DskipTests`).

## 2. Release Verdict Classification
In the Final Security Acceptance Report, record every check using exact factual labels:
- `PASS` — Executed in the target/test environment with passing evidence attached.
- `FAIL` — Executed and failed security criteria (blocks release).
- `BLOCKED` — Tool, credential, or target runtime unavailable in the current environment (must run in CI/staging before cutover).
- `NOT TESTED` — Out of current execution scope; explicitly listed so stakeholders are never misled.
- `ACCEPTED RISK` — Documented residual risk formally approved by system owner with compensating controls and expiration date.
