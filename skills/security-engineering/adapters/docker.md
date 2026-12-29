# Technology Adapter — Docker & Container Runtimes (`docker`)

**Stack Prefix:** `DOCKER`  
**Lazy-Loaded Deep Reference:**
- Container, runtime & infrastructure hardening baseline: [../references/infrastructure-security.md](../references/infrastructure-security.md)

---

## 1. Detection
Activate this adapter **only** when `scripts/detect-stack.{ps1,sh}` detects container manifests:
- `Dockerfile`, `Dockerfile.*`, `*/Dockerfile`, or `Containerfile`.
- `docker-compose.yml`, `docker-compose.yaml`, `compose.yml`, or `compose.yaml`.
- **When Absent:** If no `Dockerfile`/`Containerfile` or Compose manifest exists in the repository, mark `docker=NOT_CONFIGURED` (`NOT CONFIGURED`) in stack detection, static analysis, and CI/CD release gate summaries — never fail a non-containerized repository for lacking Docker files.

---

## 2. Security Checklist
Verify every control below alongside [../references/infrastructure-security.md](../references/infrastructure-security.md):
- [ ] **Multi-Stage Minimal Runtime Image:** Compile in a builder stage and copy only the compiled artifact into a minimal runtime image (distroless, `eclipse-temurin:<ver>-jre-alpine`, or `node:<lts>-alpine`) pinned by immutable `@sha256:...` digest.
- [ ] **Non-Root Execution:** Create and switch to an explicit unprivileged UID/GID (`USER 10001:10001`) before `ENTRYPOINT`/`CMD`.
- [ ] **Zero Secrets in Image Layers:** Enforce a strict `.dockerignore` excluding `.git`, `.env*`, `*.pem`, `*.key`, `security-reports/`, and local configs; never pass credentials via `ENV` or `ARG` (which persist in `docker history`). Use runtime secret mounts or BuildKit `--mount=type=secret`.
- [ ] **Least-Privilege Runtime Constraints:** Drop all Linux capabilities (`cap_drop: [ALL]`), set `security_opt: [no-new-privileges:true]`, mount root filesystem `read_only: true` (with bounded `tmpfs` for `/tmp`), never use `privileged: true`, and never mount `/var/run/docker.sock`.
- [ ] **Network & Resource Isolation:** Bind published host ports selectively (`127.0.0.1:` where local), place databases on internal-only Compose networks (`internal: true`), define `HEALTHCHECK`, and cap `mem_limit` / `pids_limit`.

---

## 3. Vulnerability Patterns

| Finding ID | Severity | Pattern / Sink | Root Cause & Remediation |
| :--- | :--- | :--- | :--- |
| `DOCKER-CFG-001` | High | `Dockerfile` missing `USER` directive (defaults to `root` UID `0`) or setting `USER root` in final stage | Add dedicated unprivileged user (`UID 10001`) and switch `USER 10001:10001` prior to `ENTRYPOINT`. |
| `DOCKER-CFG-002` | Critical | `privileged: true`, `network_mode: host`, or `/var/run/docker.sock` volume mount in `compose.yaml` | Remove `privileged` and `docker.sock` mounts; apply `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`. |
| `DOCKER-SEC-001` | Critical | `ENV JWT_SECRET=...`, `ARG DB_PASSWORD=...`, or `COPY . .` without `.dockerignore` baking `.env`/`.git` into layers | Strip secrets from `Dockerfile`, add `.dockerignore`, inject secrets at container runtime, and rotate any leaked image secrets. |
| `DOCKER-DEP-001` | Medium | Mutable `FROM image:latest` base tag or unpatched `CRITICAL`/`HIGH` OS/runtime CVEs in base layer | Pin base image version + `@sha256:<digest>` and scan built images with `trivy image --severity CRITICAL,HIGH --exit-code 1`. |

---

## 4. Secure Configuration

```dockerfile
# Hardened Multi-Stage Dockerfile Template (Non-Root, Pinned Base, Zero Secrets)
FROM eclipse-temurin:17-jdk-alpine AS builder
WORKDIR /workspace
COPY pom.xml ./
COPY src ./src
RUN ./mvnw -B package -DskipTests || mvn -B package -DskipTests

FROM eclipse-temurin:17-jre-alpine AS runtime
RUN addgroup -g 10001 -S appgrp && adduser -u 10001 -S appusr -G appgrp
WORKDIR /app
COPY --from=builder --chown=10001:10001 /workspace/target/*.jar /app/app.jar
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-jar", "/app/app.jar"]
```

```yaml
# Hardened compose.yaml Service Constraints
services:
  api:
    build: .
    read_only: true
    tmpfs:
      - /tmp:size=64m,noexec,nosuid,nodev
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 256
    mem_limit: 512m
```

---

## 5. Test Strategy
- **Static Policy Checks:** Assert final `FROM` stage defines a non-root `USER`, zero `:latest` tags, zero hardcoded `ENV`/`ARG` secrets, `.dockerignore` excludes `.git` and `.env*`, and Compose files contain zero `privileged: true` or `docker.sock` mounts.
- **Image CVE & Config Gate (when Docker & Trivy available):** Build image in CI and execute `trivy image --severity CRITICAL,HIGH --exit-code 1 <image>` plus container `docker inspect` verification that `Config.User` is non-empty and non-zero.

---

## 6. Verification Commands

```powershell
# Windows PowerShell 5.1+
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/detect-stack.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/static-analysis.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/dependency-audit.ps1 .
```

```bash
# Linux / macOS / Git Bash
bash skills/security-engineering/scripts/detect-stack.sh .
bash skills/security-engineering/scripts/static-analysis.sh .
bash skills/security-engineering/scripts/dependency-audit.sh .
```
