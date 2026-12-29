# SOFTWARE_SUPPLY_CHAIN_REPORT — Wave 2

- **Date:** 2026-12-29 · **Verification:** `mvn -B clean package` and `mvn -B test` both `BUILD SUCCESS`; `Wave2SupplyChainVerificationTest` 4/4 pass.

## 1. Control summary

| Control | Implementation | Evidence |
| :--- | :--- | :--- |
| Repository trust | Only HTTPS Maven Central in `<repositories>` / `<pluginRepositories>`; snapshots disabled; `checksumPolicy=fail` | `W2-DEP-01` |
| Build-time policy | `maven-enforcer-plugin:3.6.2`: Java `[17,)`, Maven `[3.9.0,)`, `requireReleaseDeps`, `requireUpperBoundDeps` | 4 rules passed in the build log |
| SBOM | `cyclonedx-maven-plugin:2.9.3`, `makeAggregateBom` at `package`, CycloneDX **1.6**, `target/bom.json` + `target/bom.xml` | `W2-SBOM-01` |
| Wrapper integrity | `distributionSha256Sum` pinned in `.mvn/wrapper/maven-wrapper.properties` | `W2-INT-01` |
| CI action pinning | 100% of `uses:` pinned to 40-char commit SHAs | `W2-GHA-01` |
| Exception governance | `.security/approved-exceptions.json` (empty ledger; fields and expiry validated in CI and in tests) | `W2-INT-01` |

## 2. Maven Wrapper checksum pin
1. `apache-maven-3.9.9-bin.zip` was downloaded once from Maven Central to `$env:TEMP`.
2. Its SHA-512 was `8beac8d11ef208f1e2a8df0682b9448a9a363d2ad13ca74af43705549e72e74c9378823bf689287801cbbfc2f6ea9596201d19ccacfdfb682ee8a2ff4c4418ba`. This **matched** Apache's published value.
3. Its SHA-256 was computed as `4ec3f26fb1a692473aea0235c300bd20f0f9fe741947c82c1234cefd76ac3a3c` and pinned as `distributionSha256Sum`.
4. The temporary zip was deleted.

## 3. GitHub Actions gate (`.github/workflows/security-gate.yml`)
- `permissions: {}` at workflow level. Every job grants `contents: read`.
- `security-events: write` appears **once**, only on the `sast-codeql` job. That job is skipped for fork PRs (`head.repo.full_name == github.repository`), so a fork PR never gets a write token.
- Fork PR secret isolation: the Gitleaks step that receives `GITHUB_TOKEN` runs only for same-repo events. Fork PRs use a token-less step.
- All 5 `actions/checkout` steps use `persist-credentials: false`.
- Jobs: `secret-scan`, `sast-codeql`, `dependency-and-container-scan`, `build-test-and-sbom`, then `production-release-gate` (`needs` all four, `if: always()`).
- `build-test-and-sbom` runs `enforcer:enforce`, `clean package`, `test`, validates the SBOM (CycloneDX 1.6, non-empty), writes `SHA256SUMS.txt` (JAR, `bom.json`, `bom.xml`), verifies it with `sha256sum -c`, and uploads it as an artifact.
- `dependency-and-container-scan` validates the exception ledger (schema, mandatory fields, expiry) and runs Trivy. It reports the container scan as **`NOT CONFIGURED`** when there is no `Dockerfile`.
- `production-release-gate` writes a table to `$GITHUB_STEP_SUMMARY` using the 5 states `PASS`, `FAIL`, `BLOCKED`, `NOT CONFIGURED`, `EXCEPTION APPROVED`.
  - `FAIL` or `BLOCKED` on a required control fails the gate.
  - `NOT CONFIGURED` does not fail the gate. It is reported, not counted as a pass.
  - An active approved exception shows `EXCEPTION APPROVED`.

### Pinned actions
| Action | Commit SHA | Tag |
| :--- | :--- | :--- |
| `actions/checkout` | `11bd71901bbe5b1630ceea73d27597364c9af683` | v4.2.2 |
| `actions/setup-java` | `3a4f6e1af504cf6a31855fa899c6aa5355ba6c12` | v4.7.0 |
| `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | v4.6.2 |
| `gitleaks/gitleaks-action` | `ff98106e4c7b2bc287b24eaf42907196329070c7` | v2.3.9 |
| `aquasecurity/trivy-action` | `57a97c7e7821a5776cebc9bb87c984fa69cba8f1` | v0.35.0 |
| `github/codeql-action/init` and `/analyze` | `faf3e3d1797bc5b1e86869552ce4a683cbc8d678` | v4.39.7 |

The SHAs were supplied by the Wave 2 assignment. I did not re-resolve them against GitHub in this session, and the test checks only the format (40-char hex) and the exact expected values.

## 4. Honest limitations (not verified locally)
- The workflow has **not been executed on GitHub** here. Only static structure checks were done (`W2-GHA-01`).
- `trivy`, `gitleaks` and CodeQL were not run locally, so their local state is **BLOCKED**.
- Gitleaks (`v2.x`) may require `GITHUB_TOKEN` or a license for organization repositories. Check this when the workflow first runs.
- Local JAR SHA-256 values change on every rebuild because the JAR embeds timestamps. The CI gate hashes the JAR of its own build.
