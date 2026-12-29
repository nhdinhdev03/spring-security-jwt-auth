#!/usr/bin/env bash
# run-all.sh - security-engineering v2.1.0
# Runs all 5 portable checks in order and prints a unified 5-state summary gate.
# Strictly read-only. Exit code precedence: 2 (CONFIG/USAGE) > 1 (FAIL) > 3 (BLOCKED) > 0 (PASS).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

if ! sec_parse_args "$@"; then
  echo "ERROR: ${SEC_PARSE_ERROR}" >&2
  exit 2
fi
if [ "$SEC_SHOW_HELP" -eq 1 ]; then
  echo "Usage: run-all.sh [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]"
  exit 0
fi
if [ ! -d "$SEC_TARGET_DIR" ]; then
  echo "ERROR: Target directory not found: ${SEC_TARGET_DIR}" >&2
  exit 2
fi
TARGET_ROOT="$(cd "$SEC_TARGET_DIR" && pwd)"

FORWARD=("$TARGET_ROOT")
[ -n "$SEC_CONFIG_PATH" ] && FORWARD+=("--config" "$SEC_CONFIG_PATH")
[ "$SEC_DRY_RUN" -eq 1 ] && FORWARD+=("--dry-run")
[ "$SEC_STRICT_TOOLS" -eq 1 ] && FORWARD+=("--strict-tools")

STEPS=("detect-stack" "secret-scan" "dependency-audit" "static-analysis" "security-test")
SUMMARY_LINES=()
HAS_CFG_ERR=0
HAS_FAIL=0
HAS_BLOCKED=0

for step in "${STEPS[@]}"; do
  echo ""
  echo "==================== [${step}] ===================="
  tmp_out="$(mktemp)"
  bash "${SCRIPT_DIR}/${step}.sh" "${FORWARD[@]}" >"$tmp_out" 2>&1
  code=$?
  cat "$tmp_out"

  state="PASS"
  if [ "$code" -eq 2 ]; then
    state="CONFIG_ERROR"; HAS_CFG_ERR=1
  elif [ "$code" -eq 1 ]; then
    state="FAIL"; HAS_FAIL=1
  elif [ "$code" -eq 3 ]; then
    state="BLOCKED"; HAS_BLOCKED=1
  elif grep -q 'STATUS: NOT_CONFIGURED' "$tmp_out"; then
    state="NOT_CONFIGURED"
  elif grep -q 'STATUS: EXCEPTION_APPROVED' "$tmp_out"; then
    state="EXCEPTION_APPROVED"
  fi
  rm -f "$tmp_out"

  SUMMARY_LINES+=("$(printf '  %-18s %-18s (exit %d)' "$step" "$state" "$code")")
done

echo ""
echo "==================== 5-STATE SUMMARY (v2.1.0) ===================="
for line in "${SUMMARY_LINES[@]}"; do
  echo "$line"
done

if [ "$HAS_CFG_ERR" -eq 1 ]; then
  echo "OVERALL: CONFIG_ERROR"
  exit 2
fi
if [ "$HAS_FAIL" -eq 1 ]; then
  echo "OVERALL: FAIL"
  exit 1
fi
if [ "$HAS_BLOCKED" -eq 1 ]; then
  echo "OVERALL: BLOCKED"
  exit 3
fi
echo "OVERALL: PASS"
exit 0
