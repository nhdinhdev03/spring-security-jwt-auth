# SBOM_REPORT — CycloneDX 1.6

- **Generator:** `org.cyclonedx:cyclonedx-maven-plugin:2.9.3`, goal `makeAggregateBom`, phase `package`, `projectType=application`, `outputFormat=all`, test scope excluded.
- **Produced by:** `mvn -B clean package` in `Spring-Security-JWT` (JDK 17.0.12, Maven 3.10.3), 2026-12-29.
- **Tracked copy:** [security-reports/sbom-cyclonedx.json](security-reports/sbom-cyclonedx.json). It is byte-identical to `target/bom.json`.

## 1. Facts measured from `target/bom.json`

| Metric | Value |
| :--- | :--- |
| `bomFormat` / `specVersion` | `CycloneDX` / `1.6` |
| `serialNumber` | `urn:uuid:1f4103ed-d77a-33ad-ad62-9470fae136c7` |
| Total components | **97** |
| Components with a SHA-256 hash | **97** (100%) |
| Scope split | `required` 96, `optional` 1 (devtools) |
| Files | `target/bom.json`, `target/bom.xml` |

## 2. Artifact SHA-256 (this build)

| Artifact | SHA-256 |
| :--- | :--- |
| `target/bom.json` (= `security-reports/sbom-cyclonedx.json`) | `6ece37581c9c5e385692f623d01a8a01b0f8e94b7b486c9d0fe5d1f3e8eaac11` |
| `target/bom.xml` | `3299e8a55b7bfdebe792a807b5c372c1c3427a9558e2e94db4e38353e28b2119` |
| `target/spring-security-jwt-0.0.1-SNAPSHOT.jar` (68,406,890 bytes) | `34dd8577521765c862c81121d69e1966e7a6084fcf3f1e5b8f87ead3b9ecc311` |

The JAR hash is specific to this local build and will change on rebuild. The CI gate records its own JAR and SBOM hashes in `target/SHA256SUMS.txt` and in `$GITHUB_STEP_SUMMARY`.

## 3. Key resolved components

| Component | Version |
| :--- | :--- |
| `org.springframework.boot:spring-boot` | 3.5.16 |
| `org.springframework:spring-core` | 6.2.19 |
| `org.springframework.security:spring-security-core` | 6.5.11 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 10.1.55 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.21.4 |
| `org.springdoc:springdoc-openapi-starter-webmvc-ui` | 2.10.3 |
| `io.jsonwebtoken:jjwt-api` / `jjwt-impl` / `jjwt-jackson` | 0.12.7 |
| `org.yaml:snakeyaml` | 2.6 (BOM override) |
| `org.apache.commons:commons-lang3` | 3.22.0 (BOM override) |

## 4. Verification
- `W2-SBOM-01` reads `target/bom.json` (falling back to the tracked copy). It asserts format and version, `urn:uuid` serial, at least 40 components, every component having a `pkg:maven/` purl, a non-SNAPSHOT version and a valid 64-hex SHA-256, and the expected upgraded versions above. If `target/bom.xml` exists, it also checks the `http://cyclonedx.org/schema/bom/1.6` namespace.
- The first `clean package` after a fresh checkout runs tests before the SBOM is generated, so the test falls back to the tracked copy `security-reports/sbom-cyclonedx.json`. That is why the copy is committed.

## 5. Limits
An SBOM is an inventory, not a vulnerability assessment. It is not signed or attested here. CVE matching is delegated to the CI Trivy job, and no local scanner was run.
