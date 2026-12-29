# Technology Adapter — Java & Spring Boot (`java-spring-boot`)

**Stack Prefix:** `JAVA`  
**Lazy-Loaded Deep References (Do Not Duplicate — Load Only As Needed):**
- Spring Security 6 filter chain, CORS, CSRF, headers, Actuator: [../references/java-spring-security.md](../references/java-spring-security.md)
- Stateless JWT claims, key rotation, refresh token hashing & family replay revocation: [../references/jwt-security-standard.md](../references/jwt-security-standard.md) & [../checklists/jwt-review.md](../checklists/jwt-review.md)
- OAuth2 / OIDC resource server & client controls: [../references/oauth2-security.md](../references/oauth2-security.md)
- Password hashing, OTP lockout, anti-enumeration, RBAC/ABAC: [../references/authentication-authorization.md](../references/authentication-authorization.md)
- Reference implementations: [../examples/spring-boot-security/HardenedSecurityConfigExample.md](../examples/spring-boot-security/HardenedSecurityConfigExample.md) & [../examples/jwt-implementation/JwtTokenProviderExample.md](../examples/jwt-implementation/JwtTokenProviderExample.md)

---

## 1. Detection
Activate this adapter **only** when `scripts/detect-stack.{ps1,sh}` detects one or more of:
- `pom.xml` or `*/pom.xml` containing `org.springframework.boot` or Java Maven project descriptors.
- `build.gradle` or `build.gradle.kts` applying `org.springframework.boot` or `java` plugins.
- `src/main/java/**/*.java` paired with `application*.properties` or `application*.yml`.
- **Sub-layer signals:**
  - `authentication=CONFIGURED` when `spring-boot-starter-security`, `jjwt-*`, or `spring-boot-starter-oauth2-*` is present; otherwise mark `authentication=NOT_CONFIGURED`.
  - `database=CONFIGURED` when `spring-boot-starter-data-jpa`, `spring-jdbc`, or JDBC drivers exist; otherwise mark `database=NOT_CONFIGURED`.

---

## 2. Security Checklist
Verify every applicable control below (cross-referencing [../references/java-spring-security.md](../references/java-spring-security.md) and [../references/jwt-security-standard.md](../references/jwt-security-standard.md)):
- [ ] **Filter Chain & Fail-Closed Routing:** `SessionCreationPolicy.STATELESS` for bearer APIs, explicit `permitAll()` allow-list, `.anyRequest().authenticated()`, and `@EnableMethodSecurity` on administrative endpoints.
- [ ] **Production Startup Fail-Fast:** Startup validator aborts boot in `prod` if `JWT_SECRET` is blank/ephemeral/under 256 bits, CORS wildcard `*` is paired with credentials, Swagger/H2 console is exposed, or privileged DB superusers (`sa`, `postgres`, `root`) are configured.
- [ ] **JWT & Refresh Lifecycle (if `authentication=CONFIGURED`):** Explicit algorithm pinning, `iss`/`aud`/`exp`/`jti`/`token_type`/`ug` validation, dual-key rotation (`current` + `previous`), `SHA-256` refresh token hashing at rest, atomic rotation, and family-wide replay revocation.
- [ ] **Brute-Force, Pre-Registration & Anti-Enumeration:** Bounded OTP/login attempts with **`(account + IP)` composite lockout** + higher global ceiling (`429 + Retry-After`), isolated OTP quotas per purpose/IP with non-destructive issuance, matching password check on `verify-account` + stale unverified account cleanup, timing-equalized dummy `BCrypt` check for unknown principals, and uniform error messages.
- [ ] **HTTP Media-Type & Logout Hygiene:** Empty non-JSON `POST /logout` bodies still revoke the JWT (`200`), and `HttpMediaTypeNotSupportedException` returns `415` instead of `500`.
- [ ] **Versioned Migrations & Restart Revocation:** Schema changes (including persisted `token_generation`) ship in versioned migrations (`Flyway`/`Liquibase`) under `ddl-auto=validate`, so JWT revocation survives restarts even without Redis.
- [ ] **DTO & Mass-Assignment Protection:** Dedicated request/response DTOs with Jakarta Bean Validation (`@Valid`), never binding raw JPA `@Entity` objects from HTTP payloads or leaking password/OTP fields.
- [ ] **Supply Chain & Build Integrity:** HTTPS-only Maven/Gradle repositories, pinned `maven-wrapper.properties` (`distributionSha256Sum`), `maven-enforcer-plugin` rules, and CycloneDX SBOM generation (`bom.json`).

---

## 3. Vulnerability Patterns

| Finding ID | Severity | Pattern / Sink | Root Cause & Remediation |
| :--- | :--- | :--- | :--- |
| `JAVA-SEC-001` | Critical | Hardcoded `jwt.secret`, `spring.datasource.password`, or `spring.mail.password` in `application*.properties`/`yml` | Bind exclusively via `${ENV_VAR:}` with production fail-fast startup validation and secret rotation. |
| `JAVA-AUTH-001` | Critical | Unpinned JWT parser (`parse(token)` accepting `alg: none` or missing `iss`/`aud`/`token_type` checks) | Enforce `verifyWith(secretKey)`, `requireIssuer(...)`, `requireAudience(...)`, bounded clock skew, and explicit `token_type` check. |
| `JAVA-AUTH-002` | High | Reusable or plaintext-stored refresh tokens surviving password reset | Hash refresh tokens (`SHA-256`), rotate atomically on `/refresh`, revoke token family on replay, and increment user generation (`ug`) on password change. |
| `JAVA-AUTHZ-001` | High | Missing ownership check on user-scoped mutation/read endpoints (IDOR / BOLA) | Compare authenticated principal ID from `SecurityContextHolder` against target resource owner before reading or mutating. |
| `JAVA-INJ-001` | Critical | String concatenation inside `EntityManager.createQuery`, `createNativeQuery`, or `JdbcTemplate` | Replace with Spring Data derived queries or `@Param` bound parameters; escape `LIKE` wildcards. |
| `JAVA-CFG-001` | High | `allowedOriginPatterns("*")` with `allowCredentials(true)`, or stacktrace disclosure (`server.error.include-stacktrace=always`) | Restrict CORS to explicit origin allow-list; set `include-stacktrace=never` and sanitize exceptions via `@RestControllerAdvice`. |
| `JAVA-DEP-001` | High | Plaintext `http://` Maven repository or unpatched `CRITICAL`/`HIGH` transitive Spring/JJWT dependency | Lock `<repositories>` and `<pluginRepositories>` to `https://repo.maven.apache.org/maven2` (`snapshots=false`) and upgrade within non-breaking minor/patch train. |

---

## 4. Secure Configuration

```properties
# application-prod.properties (Fail-Closed Production Profile)
spring.datasource.url=${DB_URL:}
spring.datasource.username=${DB_USERNAME:}
spring.datasource.password=${DB_PASSWORD:}
spring.jpa.hibernate.ddl-auto=validate
spring.jpa.open-in-view=false
spring.h2.console.enabled=false

management.endpoints.web.exposure.include=health
management.endpoint.health.show-details=never
server.error.include-stacktrace=never
server.error.include-message=never
server.error.include-binding-errors=never
springdoc.api-docs.enabled=false
springdoc.swagger-ui.enabled=false
```

For full `SecurityFilterChain` and `JwtTokenProvider` reference code, load [../examples/spring-boot-security/HardenedSecurityConfigExample.md](../examples/spring-boot-security/HardenedSecurityConfigExample.md) and [../examples/jwt-implementation/JwtTokenProviderExample.md](../examples/jwt-implementation/JwtTokenProviderExample.md).

---

## 5. Test Strategy
- **Framework:** `JUnit 5`, `spring-boot-starter-test`, `spring-security-test` (`MockMvc`).
- **Required Regression Coverage:**
  1. **JWT Cryptographic Abuse:** Unsigned `alg: none`, payload claim tampering, wrong `iss`/`aud`, expired token beyond clock skew, refresh-as-access token confusion, and dual-key rotation continuity.
  2. **Session & Concurrency Abuse:** Parallel refresh token replay triggering family revocation (`403`) and immediate access-token invalidation on password change/reset.
  3. **Auth & Access Control:** OTP attempt exhaustion, login brute-force `429` + `Retry-After`, horizontal IDOR (`403`), vertical RBAC escalation (`403`), and DTO mass-assignment rejection.
  4. **Fail-Fast & Headers:** Unit tests asserting production validator throws `IllegalStateException` on insecure prod properties, and HTTP responses include `CSP`, `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

---

## 6. Verification Commands

```powershell
# Windows PowerShell 5.1+
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/detect-stack.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/secret-scan.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/static-analysis.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/dependency-audit.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/security-test.ps1 .
```

```bash
# Linux / macOS / Git Bash
bash skills/security-engineering/scripts/detect-stack.sh .
bash skills/security-engineering/scripts/secret-scan.sh .
bash skills/security-engineering/scripts/static-analysis.sh .
bash skills/security-engineering/scripts/dependency-audit.sh .
bash skills/security-engineering/scripts/security-test.sh .
```
