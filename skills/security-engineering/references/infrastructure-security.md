# Infrastructure, Secrets & DevSecOps Reference

## 1. Secret Management & Git History Hygiene
- Inject all secrets (`DB_PASSWORD`, `JWT_SECRET`, `MAIL_PASSWORD`, OAuth client secrets) through secret managers (Vault, AWS/GCP Secret Manager, Kubernetes Sealed/External Secrets, GitHub Encrypted Secrets) or OS environment variables.
- **Historical Leak Response:** Removing a secret in a new commit does **not** remediate exposure. Immediately **revoke/rotate** any credential found in `git log --all -p`, then coordinate history scrubbing (`git filter-repo`) if policy requires.
- Enforce pre-commit / CI secret scanning (`gitleaks`) with `fetch-depth: 0`.

## 2. Container & Runtime Hardening
- Use minimal, patched JRE 17/21 base images (`eclipse-temurin:17-jre-alpine` or distroless), run as a non-root UID (`USER 10001`), mount root filesystem read-only where possible, and drop Linux capabilities (`cap_drop: [ALL]`).
- Disable Java remote debugging (`-agentlib:jdwp`), H2 console, `spring-boot-devtools`, and Swagger UI in production deployments.

## 3. CI/CD Pipeline Least Privilege
- Set explicit workflow permissions (`permissions: contents: read`) by default.
- Pin GitHub Actions / CI steps to trusted versions or commit SHAs, scan dependencies (`trivy fs` / OWASP Dependency-Check), and block merges when any test or high-severity vulnerability gate fails.
