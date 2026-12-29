# SECURITY_TEST_RESULTS — Waves 1–4 Final Exit Gate (`61/61 PASS`)

- **Project:** `spring-security-jwt-auth` (`Spring-Security-JWT`)
- **Execution Timestamp:** `2026-12-29T08:20:56+07:00`
- **Runtime Environment:** Java `17.0.12` · Maven `3.10.3` · Spring Boot `3.5.16` · JJWT `0.12.7` · springdoc `2.10.3` · CycloneDX `1.6` (`97` components) · H2 In-Memory Isolated Test Runtime
- **Commands Executed:**
  1. `mvn -B clean package` → **`BUILD SUCCESS` (`01:17 min`)** — Enforcer `3.6.2` (`4/4` rules passed), CycloneDX `2.9.3` BOM (`97` components), `61/61` tests passed, production JAR built
  2. `Copy-Item target\bom.json ..\security-reports\sbom-cyclonedx.json` → **SHA-256 match confirmed (`6ece37581c9c5e385692f623d01a8a01b0f8e94b7b486c9d0fe5d1f3e8eaac11`)**
  3. `mvn -B test` (second pass with JAR + SBOM on disk) → **`BUILD SUCCESS` (`01:05 min`)** — **`61/61` tests passed, `0` failures, `0` errors, `0` skipped**

- **Build Artifacts & SHA-256 Integrity:**
  - `spring-security-jwt-0.0.1-SNAPSHOT.jar`: `34dd8577521765c862c81121d69e1966e7a6084fcf3f1e5b8f87ead3b9ecc311`
  - `security-reports/sbom-cyclonedx.json` (identical to `target/bom.json`): `6ece37581c9c5e385692f623d01a8a01b0f8e94b7b486c9d0fe5d1f3e8eaac11`

---

## 1. Suite-Level Execution Summary (`7` Test Classes · `61` Tests)

| Test Suite Class | Wave / Category | Tests Run | Passed | Failed | Errors | Skipped | Elapsed Time (Surefire) | Verdict |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Spring_Security_JWT.SecurityPenetrationTest` | Baseline 36 Penetration Tests (`PT-01..PT-36`) | `36` | `36` | `0` | `0` | `0` | `9.104 s` | **PASS** |
| `Spring_Security_JWT.Wave1AppSecVerificationTest` | Wave 1 AppSec, Secrets, DB-State & Fail-Fast (`W1-*`) | `11` | `11` | `0` | `0` | `0` | `3.531 s` | **PASS** |
| `Spring_Security_JWT.Wave2SupplyChainVerificationTest` | Wave 2 Supply Chain, SHA Pinning, Enforcer & SBOM (`W2-*`) | `4` | `4` | `0` | `0` | `0` | `0.307 s` | **PASS** |
| `Spring_Security_JWT.Wave3ResilienceVerificationTest` | Wave 3 DB Least-Privilege, Encrypted Backup & Audit (`W3-*`) | `3` | `3` | `0` | `0` | `0` | `1.910 s` | **PASS** |
| `Spring_Security_JWT.Wave4PortabilityVerificationTest` | Wave 4 Cross-Platform Skill Portability Tests A–D (`W4-*`) | `4` | `4` | `0` | `0` | `0` | `14.383 s` | **PASS** |
| `Spring_Security_JWT.AuthIntegrationTest` | End-to-End Auth Lifecycle & OpenAPI Contract | `2` | `2` | `0` | `0` | `0` | `22.909 s` | **PASS** |
| `Spring_Security_JWT.demo.DemoApplicationTests` | Spring Context & Bean Wiring Verification | `1` | `1` | `0` | `0` | `0` | `2.249 s` | **PASS** |
| **TOTAL** | **All 7 Automated Suites (Waves 1–4 + E2E)** | **`61`** | **`61`** | **`0`** | **`0`** | **`0`** | **`54.393 s`** | **PASS** |

> Note: Sum of per-suite Surefire elapsed times is `54.393 s`; total Maven wall-clock time for `mvn -B test` including compilation/startup was `01:05 min` (`01:17 min` for `mvn -B clean package`).

---

## 2. Wave 1 Dedicated AppSec & Secrets Test Matrix (`11` Tests)

Each stateful Wave 1 test verifies **HTTP status + persisted database state + post-operation access rights**:

| Test ID | Method (`Wave1AppSecVerificationTest`) | Focus Area | HTTP Verification | DB & Access-State Verification | Result |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `W1-SEC-01` | `w1Sec01_sourceConfigAndFrontendContainZeroHardcodedSecretsOrStaticPasswords` | Secret & Frontend Static Credential Scan | N/A (Static File AST/Regex Scan) | Walks all `src/main` Java/properties/HTML files: `0` hardcoded secrets, `0` static `Password@123` strings or `localStorage` sinks in `static/index.html`, CSPRNG `crypto.getRandomValues` active, `.gitignore` hardened | **PASS** |
| `W1-SEC-02` | `w1Sec02_productionFailFastValidatorRejectsInsecureConfigsAndAcceptsHardenedConfig` | Production Fail-Fast Gate (`Phase D`) | Startup Guard (`IllegalStateException`) | Rejects `jdbc:h2:`, admin DB user `sa`, empty `DB_PASSWORD`, SQL Server missing `encrypt=true`, ephemeral/short `JWT_SECRET`, `otp-expose-in-dev=true`, wildcard CORS `*`, and missing `MAIL_HOST`; accepts hardened prod config | **PASS** |
| `W1-JWT-01` | `w1Jwt01_stolenRefreshReplayMarksDbFamilyRevokedAndTerminatesAttackerAccess` | Stolen Refresh Replay & Family Revocation | Replay returns `403`; attacker's active JWT returns `401`; attacker's rotated `RT_2` returns `403` | Queries `RefreshTokenRepository`: confirms **all** tokens in `familyId` are persisted with `revoked == true` and `TokenStore.userTokenGeneration > 0` | **PASS** |
| `W1-JWT-02` | `w1Jwt02_logoutInvalidatesAllAccountAccessTokensAndPurgesDbRefreshState` | Multi-JWT Session Invalidation on Logout | `/logout` returns `200`; both `JWT_1` (login) and `JWT_2` (refreshed) return `401` on `/users/me` | Queries `RefreshTokenRepository`: confirms `0` refresh tokens remain for user; replaying `RT_2` returns `403` | **PASS** |
| `W1-BRUTE-01` | `w1Brute01_controlledLoginLockoutPreservesDbStatusAndRecoversAfterOtpReset` | Controlled Login Lockout & Recovery | 5 failures -> `401`; 6th attempt -> `429` + `Retry-After`; post-OTP-reset signin -> `200` | Verifies `Account.status` in DB stays `1` (temporary memory lockout does not corrupt persistent admin lock), and `BCrypt` hash updates cleanly upon reset | **PASS** |
| `W1-BRUTE-02` | `w1Brute02_otpExpirationAndAttemptCounterVerifiedInDatabase` | OTP Expiration & Attempt Limit DB Proof | 5 bad OTPs -> `400`; expired OTP -> `400` (`expired`) | Inspects `Verifications` row after every guess (`attemptCount`: `1 -> 2 -> 3 -> 4 -> 5`, `active` flips `false` on #5); expired OTP flips `active=false` and keeps `Account.verified=false` | **PASS** |
| `W1-AUTHZ-01` | `w1Authz01_crossAccountIdorBlockedAndVictimPasswordPreservedInDb` | Cross-Account Anti-IDOR & Admin RBAC | `userA` passing `"id":"userB"` on `/change-password` -> `403`; `userA` calling admin endpoints -> `403` | Verifies `userB` BCrypt hash in `AccountDAO` is **unchanged** byte-for-byte, `IDOR_ATTEMPT_BLOCKED` audit logged, and `userB` still logs in (`200`) | **PASS** |
| `W1-VAL-01` | `w1Val01_oversizedPasswordsAndInvalidPayloadsRejectedWithoutDbMutation` | API Input Bounds & BCrypt CPU-DoS Defense | `2000`-char password on `/signin` & `/change-password`, `600`-char `refreshToken`, `400`-char `id`, malformed `phone` -> all `400` | Verifies `accountDAO.count()` is unchanged (`0` invalid rows persisted) | **PASS** |
| `W1-HDR-01` | `w1Hdr01_zeroSessionCookiesEmittedAndSecurityHeadersEnforced` | Stateless CSRF Immunity & HTTP Headers | `200` with `Cache-Control: no-store`, `CSP`, `HSTS`, `X-Frame-Options: DENY`, `nosniff` | Verifies **zero `Set-Cookie` headers** across `/signin` and `/users/me` (confirming cookie-less Bearer CSRF immunity) | **PASS** |
| `W1-CORS-01` | `w1Cors01_nullOriginAndSuffixSpoofedOriginsBlocked` | Strict CORS Allowlist Edge Cases | `OPTIONS` with `Origin: null`, `http://localhost.evil.com:3000`, `https://localhost:3000`, `http://evil-localhost:3000` -> all `403` | Confirms `Access-Control-Allow-Origin` header is absent on every spoofed preflight | **PASS** |
| `W1-EXP-01` | `w1Exp01_prodProfileHidesDevSurfaceAndErrorsNeverLeakInternals` | Prod Surface Lockdown & Error Redaction | Malformed JSON (`400`), unauth (`401`), invalid refresh (`403`) | Confirms `application-prod.properties` disables Swagger/H2 and omits `/index.html` from `public-paths`; error bodies leak `0` package/class names or probe tokens | **PASS** |

---

## 3. Wave 2 Supply Chain & CI Gate Test Matrix (`4` Tests)

| Test ID | Suite | Coverage Summary | Result |
| :--- | :--- | :--- | :---: |
| `W2-DEP-01` | `Wave2SupplyChainVerificationTest` | Validates `pom.xml` HTTPS-only Maven Central repositories (`snapshots=false`), `maven-enforcer-plugin:3.6.2` rules (`RequireJavaVersion`, `RequireMavenVersion`, `RequireReleaseDeps`, `RequireUpperBoundDeps`), and Boot 3.5.16 / JJWT 0.12.7 / springdoc 2.10.3 alignment | **PASS** |
| `W2-GHA-01` | `Wave2SupplyChainVerificationTest` | Validates `.github/workflows/security-gate.yml` 40-char commit SHA pinning, minimal permissions (`permissions: {}` default), `persist-credentials: false`, fork PR isolation, and 5-state gate summary | **PASS** |
| `W2-SBOM-01` | `Wave2SupplyChainVerificationTest` | Validates real CycloneDX 1.6 BOM (`target/bom.json` / `security-reports/sbom-cyclonedx.json`) schema, 97 components, and SHA-256 component hashes | **PASS** |
| `W2-INT-01` | `Wave2SupplyChainVerificationTest` | Validates `maven-wrapper.properties` `distributionSha256Sum` pinning and `.security/approved-exceptions.json` schema integrity | **PASS** |

---

## 4. Wave 3 Resilience, Backup & Audit Test Matrix (`3` Tests)

| Test ID | Suite | Coverage Summary | Result |
| :--- | :--- | :--- | :---: |
| `W3-DB-01` | `Wave3ResilienceVerificationTest` | Rejects privileged DB accounts (`sa`, `root`, `admin`, `postgres`) and unencrypted SQL Server URLs; proves isolated H2 DML-only user allows `SELECT/INSERT/UPDATE/DELETE` while `DROP TABLE` throws `SQLException` | **PASS** |
| `W3-BKP-01` | `Wave3ResilienceVerificationTest` | Exports real seeded `Account` rows, encrypts with `AES/GCM/NoPadding` (256-bit key + 12-byte IV) + SHA-256 manifest, proves 1-byte ciphertext tamper fails auth (`AEADBadTagException`), and verifies clean scratch restore | **PASS** |
| `W3-AUDIT-01` | `Wave3ResilienceVerificationTest` | Attaches Logback `ListAppender` to `SECURITY_AUDIT`, triggers login failure/lockout/refresh reuse/privilege escalation/IDOR/log-injection probes, proves zero raw secrets leaked + newline sanitization, and verifies `JwtUtils` key rotation | **PASS** |

---

## 5. Wave 4 Cross-Platform Skill Portability Test Matrix (`4` Tests)

| Test ID | Suite | Coverage Summary | Result |
| :--- | :--- | :--- | :---: |
| `W4-PORT-01` | `Wave4PortabilityVerificationTest` | Test A (real repo): detects `java-spring-boot`, `sqlserver-postgresql`, `github-actions`, `authentication=CONFIGURED`, `docker=NOT_CONFIGURED`; `findings=0`, `exit 0` | **PASS** |
| `W4-PORT-02` | `Wave4PortabilityVerificationTest` | Test B (synthetic Node+React fixture): missing exclusion `reason` -> `exit 2`; vulnerable fixture (`dangerouslySetInnerHTML`, redacted hardcoded secret) -> `exit 1`; remediated -> `exit 0` | **PASS** |
| `W4-PORT-03` | `Wave4PortabilityVerificationTest` | Test C (synthetic no-DB/no-auth fixture): reports `database=NOT_CONFIGURED`, `authentication=NOT_CONFIGURED`, `exit 0` | **PASS** |
| `W4-PORT-04` | `Wave4PortabilityVerificationTest` | Test D (cross-OS & zero coupling): validates PS 5.1 + Git Bash execution and confirms `0` hardcoded project identifiers inside `skills/security-engineering/` | **PASS** |

---

## 6. Preserved Baseline 36 Penetration Tests (`PT-01` – `PT-36`)

All 36 baseline tests in `SecurityPenetrationTest.java` were preserved at exactly 36 tests (adapted cleanly to JJWT `0.12.7` `SecretKey` API) and passed:

| Test ID Range | Coverage Summary | Count | Result |
| :--- | :--- | :---: | :---: |
| `PT-01` .. `PT-13` | Auth bypass (`401`), `alg: none`, `HS512` swap, invalid signature, `sub` tampering, expired JWT, missing `exp`, wrong `iss`, wrong `aud`, `token_type` confusion, dual-key rotation, fail-closed weak secret, oversized `6000`-char JWT guard | `13` | **13/13 PASS** |
| `PT-14` .. `PT-21` | `SHA-256` hashed refresh token storage & rotation, replay family revocation, no token echoed in `403`, 6-thread concurrent refresh race safety (`0` HTTP 500s), locked account revocation, password change/reset revocation, logout revocation | `8` | **8/8 PASS** |
| `PT-22` .. `PT-30` | 5-attempt OTP lockout on `/verify-account` & `/reset-password`, cross-purpose OTP isolation, password-first status-oracle prevention, 404 enumeration prevention, 5-failure login `429` lockout, IP rate limit + `X-Forwarded-For` spoofing resistance, `@`-in-username shadowing block, strong password enforcement | `9` | **9/9 PASS** |
| `PT-31` .. `PT-36` | Signup role escalation block (`403`), 5 admin endpoints RBAC (`403`), BOPLA OTP & password hash redaction + page cap (`<=200`), SQLi neutralization, XSS `nosniff` + safe DOM `textContent`, CORS untrusted origin block, CSP/HSTS/Frame/Referrer/Permissions headers + Actuator lockdown + sanitized errors | `6` | **6/6 PASS** |

---

## 7. Baseline Integration & Context Tests (`3` Tests)

- `AuthIntegrationTest#minimalSignupRejectsPrivilegeEscalationAndCoversFullAuthLifecycle`: **PASS**
- `AuthIntegrationTest#openApiDocsAndSwaggerUiArePubliclyAccessible`: **PASS**
- `DemoApplicationTests#contextLoads`: **PASS**

---

## 8. Portable Script Verification (Verifier Pass)

| Script | PowerShell 5.1 | Git Bash (`sh`) | Findings | External Tools Local |
| :--- | :---: | :---: | :---: | :--- |
| `detect-stack` | `exit 0` (`PASS`) | `exit 0` (`PASS`) | N/A (`java-spring-boot`, `sqlserver-postgresql`, `github-actions`, `docker=NOT_CONFIGURED`) | N/A |
| `secret-scan` | `exit 0` (`PASS`) | `exit 0` (`PASS`) | `0` (`exceptions_approved=0`) | `gitleaks`: `BLOCKED` locally (runs in CI) |
| `static-analysis` | `exit 0` (`PASS`) | `exit 0` (`PASS`) | `0` (`exceptions_approved=0`) | `semgrep`: `BLOCKED` locally (runs in CI) |

- Coupling scan inside `skills/security-engineering/`: **`COUPLING_HITS=0`**
- 40-char commit SHA pinning check:
  - `.github/workflows/security-gate.yml`: **`14/14` `uses:` entries valid 40-char hex SHAs**
  - `.github/workflows/deploy-pages.yml`: **`4/4` `uses:` entries valid 40-char hex SHAs**
