#!/usr/bin/env bash
# static-analysis.sh - security-engineering v2.1.0
# Polyglot static anti-pattern check across configured layers; checks semgrep without faking results.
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
  echo "Usage: static-analysis.sh [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]"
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

HAS_SEMGREP=0
command -v semgrep >/dev/null 2>&1 && HAS_SEMGREP=1

echo "=== Static Analysis (security-engineering v2.1.0) ==="
echo "Target:   ${TARGET_ROOT}"
echo "Config:   $([ "$SEC_CFG_FOUND" -eq 1 ] && echo "$SEC_CFG_PATH" || echo "default (fail-closed)")"
echo "Adapters: $([ -n "$SEC_ADAPTERS" ] && echo "${SEC_ADAPTERS// /,}" || echo "none")"
echo "database=$(sec_layer_state database)"
echo "authentication=$(sec_layer_state authentication)"
echo "docker=$(sec_layer_state docker)"
echo "ci_cd=$(sec_layer_state ci_cd)"

if [ "$SEC_DRY_RUN" -eq 1 ]; then
  echo "Mode:     DRY-RUN"
  echo "ExternalScanner[semgrep]: $([ "$HAS_SEMGREP" -eq 1 ] && echo "AVAILABLE" || echo "BLOCKED (not installed)")"
  echo "PlannedFiles: ${SEC_FILES_COUNT}"
  if [ "$HAS_SEMGREP" -eq 0 ] && [ "$STRICT" -eq 1 ]; then
    echo "STATUS: BLOCKED (--strict-tools set and semgrep is missing)"
    exit 3
  fi
  echo "STATUS: PASS (dry-run validated config and prerequisites)"
  exit 0
fi

BLOCKED=0
SEMGREP_FAILED=0

echo ""
echo "--- [1/2] External SAST Scanner (semgrep) ---"
if [ "$HAS_SEMGREP" -eq 1 ]; then
  semgrep scan --config auto --error "$TARGET_ROOT" || SEMGREP_FAILED=1
else
  BLOCKED=1
  echo "STATUS: BLOCKED - semgrep binary is not installed locally; continuing with built-in rule scan."
fi

echo ""
echo "--- [2/2] Built-In Polyglot Security Rule Scan ---"
sec_run_rules "static" "$TARGET_ROOT" "0"

# Structural check: Dockerfile missing any USER directive (only when docker=CONFIGURED)
if [ "$SIG_DOCKER" -eq 1 ]; then
  while IFS= read -r rel; do
    [ -z "$rel" ] && continue
    base="${rel##*/}"
    case "$base" in
      Dockerfile|Dockerfile.*|Containerfile)
        if ! grep -qE '^[[:space:]]*USER[[:space:]]+[^[:space:]]+' "${TARGET_ROOT}/${rel}" 2>/dev/null; then
          if sec_find_exclusion "DOCKER-CFG-001" "$rel"; then
            SEC_EXCEPTION_COUNT=$((SEC_EXCEPTION_COUNT + 1))
            echo "EXCEPTION_APPROVED [DOCKER-CFG-001] ${rel}:1 - ${MATCHED_EXCL_REASON} (approved_by=${MATCHED_EXCL_BY}, expires=${MATCHED_EXCL_EXP})"
          else
            SEC_FINDING_COUNT=$((SEC_FINDING_COUNT + 1))
            echo "FAIL [DOCKER-CFG-001] (HIGH) ${rel}:1 - Dockerfile has no USER directive (container defaults to root)"
          fi
        fi
        ;;
    esac
  done < "$SEC_FILES_LIST"
fi

echo ""
echo "Summary: findings=${SEC_FINDING_COUNT} exceptions_approved=${SEC_EXCEPTION_COUNT} external_blocked=$([ "$BLOCKED" -eq 1 ] && echo True || echo False)"

if [ "$SEMGREP_FAILED" -eq 1 ] || [ "$SEC_FINDING_COUNT" -gt 0 ]; then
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
