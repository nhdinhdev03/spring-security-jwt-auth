# DEPENDENCY_SECURITY_REPORT — Wave 2 (Dependency Patching)

- **Date:** 2026-12-29 · **Toolchain:** JDK 17.0.12, Apache Maven 3.10.3
- **Evidence:** `mvn -B clean package` → `BUILD SUCCESS` (57 tests, 0 failures), `mvn -B test` → `BUILD SUCCESS` (57 tests, 0 failures) in `Spring-Security-JWT`.
- **Scope note:** Totals count the 6 test classes present when this report was produced (36 PT + 11 W1 + 4 W2 + 3 W3 + 2 AuthIntegration + 1 DemoApplication). Wave 4's 4 tests are verified by `@verifier`.

## 1. Version changes (non-major only)

| Component | Before | After | Notes |
| :--- | :--- | :--- | :--- |
| `spring-boot-starter-parent` | 3.3.10 | **3.5.16** | Same 3.x major line. Resolved: Spring Framework 6.2.19, Spring Security 6.5.11, Tomcat embed 10.1.55, Jackson 2.21.4 |
| `springdoc-openapi-starter-webmvc-ui` | 2.6.0 | **2.10.3** | Same 2.x line |
| `io.jsonwebtoken:jjwt-api/impl/jackson` | 0.11.5 | **0.12.7** | Source migration (see §3) |
| `org.yaml:snakeyaml` (BOM override) | 2.4 (Boot-managed) | **2.6** | Convergence fix (see §2) |
| `org.apache.commons:commons-lang3` (BOM override) | 3.17.0 (Boot-managed) | **3.22.0** | Convergence fix (see §2) |

### Why Spring Boot 4.x was deferred
Boot 4.x is a **major** upgrade (Spring Framework 7, Spring Security 7, Jackson 3, Hibernate 7 and package/auto-configuration changes). The Wave 2 rules require non-major upgrades only, so that API-breaking migration was not performed. 3.5.16 stays on the supported 3.x line and keeps the public API contract and all 36 `PT-*` tests unchanged. A Boot 4 migration should be a separate, explicitly approved change.

## 2. Maven Enforcer (`maven-enforcer-plugin:3.6.2`, phase `validate`)

| Rule | Configuration | Result |
| :--- | :--- | :--- |
| `requireJavaVersion` | `[17,)` | passed |
| `requireMavenVersion` | `[3.9.0,)` | passed |
| `requireReleaseDeps` | `onlyWhenRelease=false`, `failWhenParentIsSnapshot=false` | passed (no SNAPSHOT dependencies) |
| `requireUpperBoundDeps` | no excludes | passed after the alignment below |

**Real convergence skew found.** On the first run, `requireUpperBoundDeps` failed with:
- `org.yaml:snakeyaml`: Boot BOM manages 2.4, while `swagger-core-jakarta` needs 2.6 and `jackson-dataformat-yaml` needs 2.5.
- `org.apache.commons:commons-lang3`: Boot BOM manages 3.17.0, while `springdoc-openapi-starter-common` / `swagger-core-jakarta` need 3.22.0.

**Resolution.** I raised the BOM-managed versions via the `snakeyaml.version=2.6` and `commons-lang3.version=3.22.0` properties in `pom.xml`. This moves to the highest version any component requests, within the same major line. I did not add an exclude and did not weaken the rule: the build runs the rule with an empty configuration.

## 3. JJWT 0.11.5 → 0.12.7 source migration
`JwtUtils.java` and `SecurityPenetrationTest.java` were adapted to the 0.12 API:
- Keys are now `javax.crypto.SecretKey`, built with `Keys.hmacShaKeyFor(...)` or `Jwts.SIG.HS256.key().build()`.
- Builder: `.header().type("JWT").keyId("current").and()`, `.id()`, `.issuer()`, `.audience().add(...).and()`, `.subject()`, `.issuedAt()`, `.expiration()`, `.signWith(key, Jwts.SIG.HS256)`.
- Parser: `Jwts.parser().verifyWith(key).requireIssuer(..).requireAudience(..).clockSkewSeconds(..).build().parseSignedClaims(token)`.
- **Wire format is unchanged:** claims `jti`, `iss`, `aud`, `sub`, `token_type="access"`, `ug`, `iat`, `exp`, header `alg=HS256`, `typ=JWT`, `kid=current`. Algorithm pinning to HS256, the 4096-char guard, and dual-key rotation (`previous-secret`, `rotateSigningKey`) are preserved.
- One behavioural difference: `aud` is serialized as a JSON array in 0.12 (`"aud":["..."]`) instead of a string. The parser accepts both forms, and `requireAudience` still enforces the value. The `PT-09` wrong-audience test passes.
- `SecurityPenetrationTest` still contains exactly **36** tests (`PT-01..PT-36`); only the token-construction helper calls were adapted.

## 4. Repository lock-down
`<repositories>` and `<pluginRepositories>` contain only `central` → `https://repo.maven.apache.org/maven2`, with `snapshots.enabled=false` and `checksumPolicy=fail`. The Maven Wrapper distribution is pinned by SHA-256 (see `SOFTWARE_SUPPLY_CHAIN_REPORT.md`).

## 5. Limits of this report
- No CVE scanner (Trivy/OSV/OWASP DC) was run locally, so CVE status is **BLOCKED locally** and delegated to the CI `dependency-and-container-scan` job (`aquasecurity/trivy-action`, CRITICAL/HIGH, `exit-code: 1`).
- The version choices are the latest 3.x-line patch levels. They are not a claim that the dependency tree has zero known vulnerabilities.
