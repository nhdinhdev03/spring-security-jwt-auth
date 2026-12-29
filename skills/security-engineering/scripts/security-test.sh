#!/usr/bin/env bash
# security-test.sh - security-engineering v2.1.0
# Detects and executes project automated test suites (Maven / Gradle / npm).
# Strictly read-only against project source files.
# Exit codes: 0=PASS, 1=FAIL, 2=CONFIG/USAGE_ERROR, 3=BLOCKED (when --strict-tools).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
trap sec_cleanup_tmp EXIT

if ! sec_parse_args "$@"; then
  echo "ERROR: ${SEC_PARSE_ERROR}" >&2
  exit 2
fi
if [ "$SEC_SHOW_HELP" -eq 1 ]; then
  echo "Usage: security-test.sh [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]"
  exit 0
fi
if [ ! -d "$SEC_TARGET_DIR" ]; then
  echo "ERROR: Target directory not found: ${SEC_TARGET_DIR}" >&2
  exit 2
fi
TARGET_ROOT="$(cd "$SEC_TARGET_DIR" && pwd)"

if ! sec_load_config "$TARGET_ROOT" "$SEC_CONFIG_PATH"; then
  exit 2
fi

STRICT=0
if [ "$SEC_STRICT_TOOLS" -eq 1 ] || [ "$SEC_CFG_STRICT" -eq 1 ]; then
  STRICT=1
fi

sec_collect_files "$TARGET_ROOT"

MAVEN_DIRS=()
GRADLE_DIRS=()
NPM_DIRS=()

while IFS= read -r rel; do
  [ -z "$rel" ] && continue
  # Only top-level or direct child module manifests
  slashes="${rel//[^\/]/}"
  [ "${#slashes}" -gt 1 ] && continue
  base="${rel##*/}"
  dir="${TARGET_ROOT}"
  [ "$rel" != "$base" ] && dir="${TARGET_ROOT}/${rel%/*}"
  case "$base" in
    pom.xml) MAVEN_DIRS+=("$dir") ;;
    build.gradle|build.gradle.kts) GRADLE_DIRS+=("$dir") ;;
    package.json)
      if grep -qE '"test"[[:space:]]*:' "${TARGET_ROOT}/${rel}" 2>/dev/null && \
         ! grep -qE '"test"[[:space:]]*:[[:space:]]*"[^"]*no test specified' "${TARGET_ROOT}/${rel}" 2>/dev/null; then
        NPM_DIRS+=("$dir")
      fi
      ;;
  esac
done < "$SEC_FILES_LIST"

echo "=== Automated Security Test Runner (security-engineering v2.1.0) ==="
echo "Target:     ${TARGET_ROOT}"
echo "Config:     $([ "$SEC_CFG_FOUND" -eq 1 ] && echo "$SEC_CFG_PATH" || echo "default (fail-closed)")"

TOTAL=$(( ${#MAVEN_DIRS[@]} + ${#GRADLE_DIRS[@]} + ${#NPM_DIRS[@]} ))
if [ "$TOTAL" -eq 0 ]; then
  echo "STATUS: NOT_CONFIGURED - no executable Maven, Gradle or npm test suites detected."
  exit 0
fi

if [ "$SEC_DRY_RUN" -eq 1 ]; then
  echo "Mode:       DRY-RUN"
  for d in "${MAVEN_DIRS[@]}"; do  echo "Plan[maven]:  ${d} -> mvn -B test (or ./mvnw)"; done
  for d in "${GRADLE_DIRS[@]}"; do echo "Plan[gradle]: ${d} -> gradle test (or ./gradlew)"; done
  for d in "${NPM_DIRS[@]}"; do    echo "Plan[npm]:    ${d} -> npm test"; done
  echo "STATUS: PASS (dry-run validated config and test targets)"
  exit 0
fi

FAILED=0
BLOCKED=0

for d in "${MAVEN_DIRS[@]}"; do
  if [ -x "${d}/mvnw" ]; then
    echo "--- Running Maven tests (./mvnw) in ${d} ---"
    (cd "$d" && ./mvnw -B test) || FAILED=1
  elif command -v mvn >/dev/null 2>&1; then
    echo "--- Running Maven tests (mvn) in ${d} ---"
    (cd "$d" && mvn -B test) || FAILED=1
  else
    echo "STATUS: BLOCKED - Maven not installed for ${d}"
    BLOCKED=1
  fi
done

for d in "${GRADLE_DIRS[@]}"; do
  if [ -x "${d}/gradlew" ]; then
    echo "--- Running Gradle tests (./gradlew) in ${d} ---"
    (cd "$d" && ./gradlew test) || FAILED=1
  elif command -v gradle >/dev/null 2>&1; then
    echo "--- Running Gradle tests (gradle) in ${d} ---"
    (cd "$d" && gradle test) || FAILED=1
  else
    echo "STATUS: BLOCKED - Gradle not installed for ${d}"
    BLOCKED=1
  fi
done

for d in "${NPM_DIRS[@]}"; do
  if command -v npm >/dev/null 2>&1; then
    echo "--- Running npm tests in ${d} ---"
    (cd "$d" && npm test) || FAILED=1
  else
    echo "STATUS: BLOCKED - npm not installed for ${d}"
    BLOCKED=1
  fi
done

if [ "$FAILED" -eq 1 ]; then
  echo "STATUS: FAIL"
  exit 1
fi
if [ "$BLOCKED" -eq 1 ] && [ "$STRICT" -eq 1 ]; then
  echo "STATUS: BLOCKED"
  exit 3
fi
if [ "$BLOCKED" -eq 1 ]; then
  echo "STATUS: BLOCKED (missing local test runner binary)"
  exit 0
fi
echo "STATUS: PASS"
exit 0
