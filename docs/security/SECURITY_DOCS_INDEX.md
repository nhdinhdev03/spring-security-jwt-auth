# Security Documentation Synthesis & Skill Feedback Loop

This index consolidates all **15 security documents** in `docs/security/` into a single map linking **Threat Domain → Implemented Controls → Test Suite → Evidence Report**, and documents how real-world findings were promoted back into the two reusable AI skills (`skills/auth-security/` `v1.1.0` and `skills/security-engineering/` `v2.2.0`).

---

## 1. Documentation Map by Program Phase

| Phase | Documents | Primary Scope | Verification Backing |
| :--- | :--- | :--- | :--- |
| **Baseline Pentest** | [SECURITY_TEST_RESULTS.md](./SECURITY_TEST_RESULTS.md) | 36 attack cases (`PT-01..PT-36`): JWT forgery, replay, OTP/login brute-force, RBAC, BOPLA, SQLi, XSS, CORS, headers | `SecurityPenetrationTest` (`36`) |
| **Wave 1 — AppSec & Fail-Fast** | [SECRETS_AUDIT_REPORT.md](./SECRETS_AUDIT_REPORT.md) · [APPLICATION_HARDENING_REPORT.md](./APPLICATION_HARDENING_REPORT.md) | Secrets hygiene, `ProductionSecurityValidator`, DB family replay revocation, IDOR block, cookie-less CSRF | `Wave1AppSecVerificationTest` (`11`) |
| **Wave 2 — Supply Chain & SBOM** | [DEPENDENCY_SECURITY_REPORT.md](./DEPENDENCY_SECURITY_REPORT.md) · [SOFTWARE_SUPPLY_CHAIN_REPORT.md](./SOFTWARE_SUPPLY_CHAIN_REPORT.md) · [SBOM_REPORT.md](./SBOM_REPORT.md) | Spring Boot 3.5.16, JJWT 0.12.7, Maven Enforcer 4/4 rules, CycloneDX 1.6 SBOM (115 components), 40-char SHA CI pinning | `Wave2SupplyChainVerificationTest` (`4`) |
| **Wave 3 — Threat Model & Resilience** | [THREAT_MODEL.md](./THREAT_MODEL.md) · [INFRASTRUCTURE_HARDENING_CHECKLIST.md](./INFRASTRUCTURE_HARDENING_CHECKLIST.md) · [RANSOMWARE_RECOVERY_PLAN.md](./RANSOMWARE_RECOVERY_PLAN.md) · [INCIDENT_RESPONSE_PLAYBOOK.md](./INCIDENT_RESPONSE_PLAYBOOK.md) · [SECURITY_DEFENSE_ARCHITECTURE.md](./SECURITY_DEFENSE_ARCHITECTURE.md) · [FINAL_SECURITY_ASSESSMENT.md](./FINAL_SECURITY_ASSESSMENT.md) | Least-privilege DB DDL denial, AES-256-GCM backup/restore drill, redacted audit logging, residual risks | `Wave3ResilienceVerificationTest` (`3`) |
| **Wave 4 — Reusable Security Skills** | [PORTABILITY_VALIDATION_REPORT.md](./PORTABILITY_VALIDATION_REPORT.md) | Cross-stack detection, `rules.tsv`, `.ps1`/`.sh` parity, standalone `auth-security` integrity | `Wave4PortabilityVerificationTest` (`6`) |
| **Hardening & Live Proof (`H-01..H-17`)** | [LIVE_VERIFICATION_EVIDENCE.md](./LIVE_VERIFICATION_EVIDENCE.md) · [`scripts/live-verify.ps1`](../../scripts/live-verify.ps1) · [`scripts/live-verify.sh`](../../scripts/live-verify.sh) | Standalone JAR HTTP attacks, real JVM kill/restart (`PID=25312 -> #30080`), email pre-reg defense, `(account+IP)` lockout, isolated OTP quotas, Swagger prod guard, empty non-JSON `POST /logout` fix | `HardeningEnhancementsTest` (`17`) + Live Run (`12/12 PASS`) |
| **Repo Showcase & Pages** | [GITHUB_ABOUT_AND_PAGES_GUIDE.md](./GITHUB_ABOUT_AND_PAGES_GUIDE.md) | GitHub About metadata & interactive browser lab (`docs/index.html`) | `deploy-pages.yml` |

*(Plus `AuthIntegrationTest` (`2`) + `DemoApplicationTests` (`1`) = **`80` passing JUnit 5 tests**.)*

---

## 2. Threat-to-Control Matrix

| Threat / Abuse Case | Active Control | Automated + Live Proof |
| :--- | :--- | :--- |
| **JWT Forgery / `alg: none` / Claim Confusion** | Pinned `HS256`, `>= 256`-bit key, dual-key rotation, required `iss`/`aud`/`jti`/`exp`/`token_type`, header length cap `4096` | `PT-*`, `W1-*`, Live `[5]` (`401`) |
| **Revoked JWT Surviving Restart (No Redis)** | `Accounts.token_generation` (Flyway `V3`) persisted in DB; `Math.max(dbGen, redisGen)` when Redis enabled | `H-13`, Live `[5]` (`JVM #25312 -> #30080` -> `401`) |
| **Refresh Token Theft & Replay** | 256-bit CSPRNG, `SHA-256` hash at rest, atomic `markRevokedIfActive`, family-wide revocation + `token_generation++` | `PT-*`, `W1-JWT-01`, Live `[4]` (`403` + `401`) |
| **Email Pre-Registration Takeover** | `POST /api/auth/verify-account` requires matching signup `password` (`401` on mismatch without burning OTP); `reset-password` sets `verified=true` and deactivates `VERIFY_ACCOUNT` OTPs; `UnverifiedAccountCleanupService` purges stale unverified accounts (`24h`) | `H-11`, `H-12`, Live `[1]` |
| **Third-Party Login Lockout DoS** | Failure tracking per **`(account + IP)`** (5 failures -> `429 + Retry-After`) plus higher global aggregate ceiling (25) | `H-14`, Live `[2]` |
| **OTP Quota Drain & Code Invalidation** | Separate quotas for `VERIFY_ACCOUNT` vs `RESET_PASSWORD` (Flyway `V2`/`V3`), per `(purpose, account, IP)` cap (`5`) + global cap (`15`), non-destructive issuance, HMAC-SHA256 peppered OTPs, atomic attempt increment across active codes | `H-01`, `H-02`, `H-08`, `H-15`, Live `[3]` |
| **Non-JSON Empty `POST /logout` Failure** | Safe optional JSON parsing in `logoutUser` (allows empty/form POSTs -> `200` + revokes JWT) and `HttpMediaTypeNotSupportedException -> 415` | `H-17`, Live `[5]` |
| **Production Misconfiguration (Swagger/DB/Secrets)** | `ProductionSecurityValidator` rejects H2, admin DB users, weak/ephemeral JWT, wildcard CORS, `AUTH_OTP_EXPOSE_IN_DEV=true`, missing `MAIL_HOST`, `trustServerCertificate=true`, and `SWAGGER_ENABLED=true` | `W1-SEC-02`, `W3-DB-01`, `H-10`, `H-16`, Live `[6]` |
| **IDOR / Privilege Escalation / BOPLA** | `ROLE_ADMIN` guards, cross-account `/change-password` block (`403`), `@JsonIgnore` on passwords/OTP hashes, pagination cap `200` | `PT-*`, `W1-AUTHZ-01` |
| **Supply Chain & CI/CD Tampering** | HTTPS Maven Central, Enforcer release-only & upper-bound checks, CycloneDX 1.6 SBOM, 40-char SHA-pinned GitHub Actions | `W2-*` |

---

## 3. Upgrades Promoted Back Into Reusable Skills

Every lesson proved in the real live run was generalized (zero project coupling) into both skill packages:

| Real-World Lesson Discovered | `skills/auth-security` (`v1.1.0`) | `skills/security-engineering` (`v2.2.0`) |
| :--- | :--- | :--- |
| Email pre-registration / squatting takeover | New **`REG-08`** (`verify-account` password check + stale unverified cleanup) & **`RST-09`** (`reset-password` sets `verified=true` + cancels pending verify OTPs) | Referenced via `SKILL.md` changelog & auth hardening guidance |
| Third-party account lockout DoS | Tightened **`LOGIN-02`**: require `(account + IP)` composite lockout + higher global ceiling | Documented in `adapters/java-spring-boot.md` |
| OTP quota drain & canceling valid codes | Tightened **`REG-05`**: isolated `(purpose, account, IP)` quotas + non-destructive issuance + atomic multi-active attempt counting | Documented in `adapters/java-spring-boot.md` |
| Restart reviving logged-out JWTs without Redis | Tightened **`SES-09`**: DB-persisted `token_generation` (`ug`) survives restart even when Redis is off | Updated `checklists/jwt-review.md` & `adapters/java-spring-boot.md` |
| Empty non-JSON `POST /logout` returning `500` | Tightened **`SES-07`**: accept empty/non-JSON logout POSTs + map unsupported `Content-Type` to `415` | Updated `checklists/jwt-review.md` & `adapters/java-spring-boot.md` |
| `SWAGGER_ENABLED=true` slipping past prod startup | Tightened **`SES-09`**: prod fail-fast blocks Swagger/OpenAPI | Added **`JAVA-CFG-006`** rule in `rules.tsv` (46 total rules) & updated `adapters/java-spring-boot.md` |
| Unit tests missing real HTTP/restart behavior | Expanded Phase 4 with **Live JAR / Real-Process Proof** requirements | Noted in `SKILL.md` & `CHANGELOG.md` (`v2.2.0`) |

---

## 4. Honest Residual Risks & External Tool States

- **External CLI scanners:** `gitleaks`, `semgrep`, and `trivy` are configured in `.github/workflows/security-gate.yml` and marked `BLOCKED` locally whenever not installed (built-in redacted secret & static scans remain `PASS` with `0` findings).
- **Single-node vs multi-replica:** `token_generation` is now DB-persistent even without Redis; enable Redis (`REDIS_ENABLED=true`) when scaling IP rate limits and `jti` blacklists across multiple replicas.
- **No absolute guarantee:** Security is risk reduction backed by verifiable evidence — never claimed as "100% unhackable."
