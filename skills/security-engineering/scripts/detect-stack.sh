#!/usr/bin/env bash
# detect-stack.sh - security-engineering v2.0.0
# Detects active technology stacks and marks absent layers as NOT_CONFIGURED.
# Strictly read-only. Exit codes: 0=PASS, 1=FAIL (required layer missing), 2=CONFIG/USAGE_ERROR.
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
  echo "Usage: detect-stack.sh [<target-dir>] [--config <file>] [--dry-run] [--strict-tools] [--json]"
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

sec_collect_files "$TARGET_ROOT"
sec_detect_stack "$TARGET_ROOT"

MISSING_REQ=""
for lyr in $SEC_REQUIRED_LAYERS; do
  if [ "$(sec_layer_state "$lyr")" != "CONFIGURED" ]; then
    MISSING_REQ="$(sec_add_word "$MISSING_REQ" "$lyr")"
  fi
done

if [ "$SEC_JSON" -eq 1 ]; then
  adapters_json=""
  for a in $SEC_ADAPTERS; do
    [ -n "$adapters_json" ] && adapters_json="${adapters_json}, "
    adapters_json="${adapters_json}\"${a}\""
  done
  status_val="PASS"
  [ -n "$MISSING_REQ" ] && status_val="FAIL"
  printf '{\n  "schema_version": "2.0",\n  "tool": "detect-stack",\n  "dry_run": %s,\n  "adapters": [%s],\n  "layers": {\n    "backend": "%s",\n    "frontend": "%s",\n    "database": "%s",\n    "authentication": "%s",\n    "docker": "%s",\n    "ci_cd": "%s"\n  },\n  "status": "%s"\n}\n' \
    "$([ "$SEC_DRY_RUN" -eq 1 ] && echo true || echo false)" \
    "$adapters_json" \
    "$(sec_layer_state backend)" \
    "$(sec_layer_state frontend)" \
    "$(sec_layer_state database)" \
    "$(sec_layer_state authentication)" \
    "$(sec_layer_state docker)" \
    "$(sec_layer_state ci_cd)" \
    "$status_val"
  [ -n "$MISSING_REQ" ] && exit 1
  exit 0
fi

echo "=== Stack & Layer Detection (security-engineering v2.0.0) ==="
echo "Target:  ${TARGET_ROOT}"
echo "Config:  $([ "$SEC_CFG_FOUND" -eq 1 ] && echo "$SEC_CFG_PATH" || echo "default (fail-closed)")"
[ "$SEC_DRY_RUN" -eq 1 ] && echo "Mode:    DRY-RUN (read-only fingerprint only)"
echo ""
echo "Adapters:"
if [ -z "$SEC_ADAPTERS" ]; then
  echo "  (none detected)"
else
  for a in $SEC_ADAPTERS; do
    echo "  - ${a}"
  done
fi
echo ""
echo "Layers:"
for lyr in backend frontend database authentication docker ci_cd; do
  echo "  ${lyr}=$(sec_layer_state "$lyr")"
done
echo ""
echo "BuildTools: $([ -n "$SEC_BUILD_TOOLS" ] && echo "${SEC_BUILD_TOOLS// /,}" || echo "none")"
echo "FilesScanned: ${SEC_FILES_COUNT}"

if [ -n "$MISSING_REQ" ]; then
  echo ""
  echo "FAIL: Required layer(s) not configured: ${MISSING_REQ// /, }"
  exit 1
fi

echo ""
echo "STATUS: PASS"
exit 0
