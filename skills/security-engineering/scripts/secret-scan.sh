#!/usr/bin/env bash
# secret-scan.sh - security-engineering v2.0.0
# Scans working-tree files for hardcoded secrets without printing raw values (<REDACTED>).
# Checks for gitleaks without faking results. Strictly read-only.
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
  echo "Usage: secret-scan.sh [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]"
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

HAS_GITLEAKS=0
command -v gitleaks >/dev/null 2>&1 && HAS_GITLEAKS=1

echo "=== Secret Scan (security-engineering v2.0.0) ==="
echo "Target:  ${TARGET_ROOT}"
echo "Config:  $([ "$SEC_CFG_FOUND" -eq 1 ] && echo "$SEC_CFG_PATH" || echo "default (fail-closed)")"

if [ "$SEC_DRY_RUN" -eq 1 ]; then
  echo "Mode:    DRY-RUN"
  echo "ExternalScanner[gitleaks]: $([ "$HAS_GITLEAKS" -eq 1 ] && echo "AVAILABLE" || echo "BLOCKED (not installed)")"
  echo "PlannedFiles: ${SEC_FILES_COUNT}"
  if [ "$HAS_GITLEAKS" -eq 0 ] && [ "$STRICT" -eq 1 ]; then
    echo "STATUS: BLOCKED (--strict-tools set and gitleaks is missing)"
    exit 3
  fi
  echo "STATUS: PASS (dry-run validated config and prerequisites)"
  exit 0
fi

BLOCKED=0
GITLEAKS_FAILED=0

echo ""
echo "--- [1/2] External Secret Scanner (gitleaks) ---"
if [ "$HAS_GITLEAKS" -eq 1 ]; then
  if [ -d "${TARGET_ROOT}/.git" ]; then
    gitleaks detect --source "$TARGET_ROOT" --redact --no-banner || GITLEAKS_FAILED=1
  else
    gitleaks detect --source "$TARGET_ROOT" --no-git --redact --no-banner || GITLEAKS_FAILED=1
  fi
else
  BLOCKED=1
  echo "STATUS: BLOCKED - gitleaks binary is not installed; continuing with built-in redacted pattern scan."
fi

echo ""
echo "--- [2/2] Built-In Redacted Credential Pattern Scan ---"
sec_run_rules "secret" "$TARGET_ROOT" "1"

echo ""
echo "Summary: findings=${SEC_FINDING_COUNT} exceptions_approved=${SEC_EXCEPTION_COUNT} external_blocked=$([ "$BLOCKED" -eq 1 ] && echo True || echo False)"

if [ "$GITLEAKS_FAILED" -eq 1 ] || [ "$SEC_FINDING_COUNT" -gt 0 ]; then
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
