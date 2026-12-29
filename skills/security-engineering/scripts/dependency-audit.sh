#!/usr/bin/env bash
# dependency-audit.sh - security-engineering v2.1.0
# Audits package/build manifests for insecure registries/unpinned versions and checks CVE scanners.
# Strictly read-only. Exit codes: 0=PASS, 1=FAIL, 2=CONFIG/USAGE_ERROR, 3=BLOCKED (when --strict-tools).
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
  echo "Usage: dependency-audit.sh [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]"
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
sec_detect_stack "$TARGET_ROOT"

HAS_TRIVY=0; command -v trivy >/dev/null 2>&1 && HAS_TRIVY=1
HAS_MVN=0;   command -v mvn   >/dev/null 2>&1 && HAS_MVN=1
HAS_NPM=0;   command -v npm   >/dev/null 2>&1 && HAS_NPM=1

echo "=== Dependency Audit (security-engineering v2.1.0) ==="
echo "Target:     ${TARGET_ROOT}"
echo "Config:     $([ "$SEC_CFG_FOUND" -eq 1 ] && echo "$SEC_CFG_PATH" || echo "default (fail-closed)")"
echo "BuildTools: $([ -n "$SEC_BUILD_TOOLS" ] && echo "${SEC_BUILD_TOOLS// /,}" || echo "none")"

if [ "$SEC_DRY_RUN" -eq 1 ]; then
  echo "Mode:       DRY-RUN"
  echo "Tool[trivy]: $([ "$HAS_TRIVY" -eq 1 ] && echo "AVAILABLE" || echo "BLOCKED (not installed)")"
  echo "Tool[mvn]:   $([ "$HAS_MVN" -eq 1 ] && echo "AVAILABLE" || echo "MISSING")"
  echo "Tool[npm]:   $([ "$HAS_NPM" -eq 1 ] && echo "AVAILABLE" || echo "MISSING")"
  if [ -z "$SEC_BUILD_TOOLS" ]; then
    echo "STATUS: NOT_CONFIGURED (no supported dependency manifests detected)"
    exit 0
  fi
  if [ "$HAS_TRIVY" -eq 0 ] && [ "$STRICT" -eq 1 ]; then
    echo "STATUS: BLOCKED (--strict-tools set and trivy is missing)"
    exit 3
  fi
  echo "STATUS: PASS (dry-run validated config and prerequisites)"
  exit 0
fi

if [ -z "$SEC_BUILD_TOOLS" ]; then
  echo "STATUS: NOT_CONFIGURED - no Maven, Gradle or npm manifests detected."
  exit 0
fi

echo ""
echo "--- [1/2] Manifest Integrity & Registry Transport Check ---"
sec_run_rules "dep" "$TARGET_ROOT" "0"

echo ""
echo "--- [2/2] Vulnerability Database Scan (trivy) ---"
BLOCKED=0
TRIVY_FAILED=0
if [ "$HAS_TRIVY" -eq 1 ]; then
  trivy fs --severity CRITICAL,HIGH --exit-code 1 "$TARGET_ROOT" || TRIVY_FAILED=1
else
  BLOCKED=1
  echo "STATUS: BLOCKED - trivy binary is not installed locally. Run in CI or install trivy for CVE DB matching."
fi

echo ""
echo "Summary: findings=${SEC_FINDING_COUNT} exceptions_approved=${SEC_EXCEPTION_COUNT} external_blocked=$([ "$BLOCKED" -eq 1 ] && echo True || echo False)"

if [ "$TRIVY_FAILED" -eq 1 ] || [ "$SEC_FINDING_COUNT" -gt 0 ]; then
  echo "STATUS: FAIL"
  exit 1
fi
if [ "$BLOCKED" -eq 1 ] && [ "$STRICT" -eq 1 ]; then
  echo "STATUS: BLOCKED"
  exit 3
fi
if [ "$SEC_EXCEPTION_COUNT" -gt 0 ]; then
  echo "STATUS: EXCEPTION_APPROVED"
  exit 0
fi
echo "STATUS: PASS"
exit 0
