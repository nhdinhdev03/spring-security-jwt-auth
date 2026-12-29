# Shared POSIX/Bash library for security-engineering v2.0.0 scripts.
# Strictly read-only against target repositories; LF line endings required.

SEC_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SEC_RULES_FILE="${SEC_LIB_DIR}/rules.tsv"

SEC_TARGET_DIR="."
SEC_CONFIG_PATH=""
SEC_DRY_RUN=0
SEC_STRICT_TOOLS=0
SEC_JSON=0
SEC_SHOW_HELP=0
SEC_PARSE_ERROR=""

sec_parse_args() {
  local positional=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run) SEC_DRY_RUN=1 ;;
      --strict-tools) SEC_STRICT_TOOLS=1 ;;
      --json) SEC_JSON=1 ;;
      -h|--help) SEC_SHOW_HELP=1 ;;
      --config)
        if [ "$#" -lt 2 ]; then
          SEC_PARSE_ERROR="Missing value for --config"
          return 2
        fi
        shift
        SEC_CONFIG_PATH="$1"
        ;;
      --config=*)
        SEC_CONFIG_PATH="${1#--config=}"
        ;;
      -*)
        SEC_PARSE_ERROR="Unknown flag: $1"
        return 2
        ;;
      *)
        if [ "$positional" -ge 1 ]; then
          SEC_PARSE_ERROR="Unexpected extra positional argument: $1"
          return 2
        fi
        SEC_TARGET_DIR="$1"
        positional=1
        ;;
    esac
    shift
  done
  return 0
}

# Validates security.config.yml (if present) and writes parsed state to shell variables:
#   SEC_CFG_FOUND, SEC_CFG_PATH, SEC_CFG_STRICT, SEC_IGNORE_DIRS, SEC_REQUIRED_LAYERS, SEC_EXCL_FILE
SEC_CFG_FOUND=0
SEC_CFG_PATH=""
SEC_CFG_STRICT=0
SEC_IGNORE_DIRS=".git node_modules target build dist coverage skills security-reports"
SEC_REQUIRED_LAYERS=""
SEC_EXCL_FILE=""

sec_cleanup_tmp() {
  if [ -n "${SEC_EXCL_FILE:-}" ] && [ -f "${SEC_EXCL_FILE}" ]; then
    rm -f "${SEC_EXCL_FILE}"
  fi
  if [ -n "${SEC_FILES_LIST:-}" ] && [ -f "${SEC_FILES_LIST}" ]; then
    rm -f "${SEC_FILES_LIST}"
  fi
}

sec_load_config() {
  local root="$1"
  local explicit="$2"
  local cfg=""

  if [ -n "$explicit" ]; then
    if [ ! -f "$explicit" ]; then
      echo "CONFIG_ERROR: Config file not found: $explicit" >&2
      return 2
    fi
    cfg="$explicit"
  elif [ -f "${root}/security.config.yml" ]; then
    cfg="${root}/security.config.yml"
  elif [ -f "${root}/.security/security.config.yml" ]; then
    cfg="${root}/.security/security.config.yml"
  fi

  SEC_EXCL_FILE="$(mktemp)"
  if [ -z "$cfg" ]; then
    SEC_CFG_FOUND=0
    SEC_CFG_PATH=""
    return 0
  fi

  SEC_CFG_FOUND=1
  SEC_CFG_PATH="$cfg"
  local today_utc
  today_utc="$(date -u +%Y-%m-%d)"

  local parse_out
  local rc=0
  parse_out="$(awk -v today="$today_utc" -v excl_out="$SEC_EXCL_FILE" '
    function trim(s) {
      sub(/^[ \t\r\n]+/, "", s)
      sub(/[ \t\r\n]+$/, "", s)
      return s
    }
    function strip_comment(line,    i, c, prev, ins, ind) {
      sub(/\r$/, "", line)
      ins = 0; ind = 0
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        prev = (i > 1) ? substr(line, i - 1, 1) : ""
        if (c == "\047" && !ind) ins = !ins
        else if (c == "\"" && !ins && prev != "\\") ind = !ind
        else if (c == "#" && !ins && !ind && (i == 1 || prev ~ /[ \t]/)) {
          return trim(substr(line, 1, i - 1))
        }
      }
      return trim(line)
    }
    function unquote(s) {
      s = trim(s)
      if (length(s) >= 2) {
        if ((substr(s,1,1) == "\"" && substr(s,length(s),1) == "\"") ||
            (substr(s,1,1) == "\047" && substr(s,length(s),1) == "\047")) {
          s = substr(s, 2, length(s) - 2)
        }
      }
      return trim(s)
    }
    function is_blank_or_placeholder(s,    l) {
      l = tolower(trim(s))
      return (l == "" || l == "null" || l == "~" || l == "tbd" || l == "todo" || l == "n/a" || l == "na" || l == "none" || l == "pending" || l == "-")
    }
    function finalize_excl(    lbl) {
      if (!has_excl) return
      excl_idx++
      lbl = (cur_id != "") ? ("exclusion \047" cur_id "\047") : ("exclusion #" excl_idx)
      if (is_blank_or_placeholder(cur_id))      { print "CONFIG_ERROR: " lbl " is missing a non-empty \047id\047"; errs++ }
      if (is_blank_or_placeholder(cur_target))  { print "CONFIG_ERROR: " lbl " is missing a non-empty \047target\047"; errs++ }
      if (is_blank_or_placeholder(cur_reason))  { print "CONFIG_ERROR: " lbl " is missing a non-empty \047reason\047 (mandatory for all exclusions)"; errs++ }
      if (is_blank_or_placeholder(cur_by))      { print "CONFIG_ERROR: " lbl " is missing a non-empty \047approved_by\047"; errs++ }
      if (cur_exp == "") {
        print "CONFIG_ERROR: " lbl " is missing \047expires_at\047 (expected YYYY-MM-DD)"; errs++
      } else if (cur_exp !~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/) {
        print "CONFIG_ERROR: " lbl " has invalid \047expires_at\047 value \047" cur_exp "\047 (expected YYYY-MM-DD)"; errs++
      } else if (cur_exp < today) {
        print "CONFIG_ERROR: " lbl " expired on " cur_exp; errs++
      }
      gsub(/~/, " ", cur_reason)
      print cur_id "~" cur_target "~" cur_reason "~" cur_by "~" cur_exp >> excl_out
      has_excl = 0; cur_id = ""; cur_target = ""; cur_reason = ""; cur_by = ""; cur_exp = ""
    }
    function set_excl(k, v) {
      if (k == "id") cur_id = v
      else if (k == "target") cur_target = v
      else if (k == "reason") cur_reason = v
      else if (k == "approved_by") cur_by = v
      else if (k == "expires_at") cur_exp = v
    }
    BEGIN {
      section = ""; subsec = ""; in_excl = 0; has_excl = 0; excl_idx = 0; errs = 0
      strict = 0; req_layers = ""; ignores = ""; saw_ignore = 0
      cur_id = ""; cur_target = ""; cur_reason = ""; cur_by = ""; cur_exp = ""
    }
    {
      raw = $0
      sub(/\r$/, "", raw)
      clean = strip_comment(raw)
      if (clean == "") next

      if (raw ~ /^[A-Za-z_][A-Za-z0-9_-]*:/) {
        if (in_excl) finalize_excl()
        colon = index(clean, ":")
        section = trim(substr(clean, 1, colon - 1))
        val = unquote(substr(clean, colon + 1))
        subsec = ""
        in_excl = (section == "exclusions")
        if (in_excl && val != "" && val != "[]") {
          print "CONFIG_ERROR: Invalid exclusions value at line " NR ": expected YAML list or []"
          errs++
        }
        next
      }

      if (in_excl) {
        if (clean ~ /^-[ \t]*[A-Za-z_][A-Za-z0-9_-]*:/) {
          finalize_excl()
          has_excl = 1
          rest = clean
          sub(/^-[ \t]*/, "", rest)
          colon = index(rest, ":")
          set_excl(trim(substr(rest, 1, colon - 1)), unquote(substr(rest, colon + 1)))
        } else if (clean ~ /^[A-Za-z_][A-Za-z0-9_-]*:/) {
          if (!has_excl) {
            print "CONFIG_ERROR: Malformed exclusion entry at line " NR
            errs++
          } else {
            colon = index(clean, ":")
            set_excl(trim(substr(clean, 1, colon - 1)), unquote(substr(clean, colon + 1)))
          }
        } else {
          print "CONFIG_ERROR: Invalid syntax inside exclusions at line " NR ": " clean
          errs++
        }
        next
      }

      if (section == "policy" && clean ~ /^[A-Za-z_][A-Za-z0-9_-]*:/) {
        colon = index(clean, ":")
        k = trim(substr(clean, 1, colon - 1))
        v = tolower(unquote(substr(clean, colon + 1)))
        if (k == "strict_tools" && v == "true") strict = 1
        next
      }

      if (section == "layers" && clean ~ /^[A-Za-z_][A-Za-z0-9_-]*:/) {
        colon = index(clean, ":")
        k = trim(substr(clean, 1, colon - 1))
        v = tolower(unquote(substr(clean, colon + 1)))
        if (v == "required") req_layers = (req_layers == "" ? k : req_layers " " k)
        next
      }

      if (section == "scan") {
        if (clean ~ /^ignore_paths:/) {
          subsec = "ignore_paths"
          saw_ignore = 1
          next
        }
        if (subsec == "ignore_paths" && clean ~ /^-[ \t]*.+$/) {
          item = clean
          sub(/^-[ \t]*/, "", item)
          item = unquote(item)
          if (item != "") ignores = (ignores == "" ? item : ignores " " item)
        }
      }
    }
    END {
      if (in_excl) finalize_excl()
      print "STRICT=" strict
      print "REQUIRED=" req_layers
      if (saw_ignore && ignores != "") print "IGNORES=" ignores
      if (errs > 0) exit 2
    }
  ' "$cfg")" || rc=$?

  while IFS= read -r line; do
    case "$line" in
      CONFIG_ERROR:*) echo "$line" >&2 ;;
      STRICT=*) SEC_CFG_STRICT="${line#STRICT=}" ;;
      REQUIRED=*) SEC_REQUIRED_LAYERS="${line#REQUIRED=}" ;;
      IGNORES=*) SEC_IGNORE_DIRS="${line#IGNORES=}" ;;
    esac
  done <<< "$parse_out"

  return "$rc"
}

SEC_FILES_LIST=""
SEC_FILES_COUNT=0

sec_collect_files() {
  local root="$1"
  SEC_FILES_LIST="$(mktemp)"
  local prune_args=()
  local ig
  for ig in $SEC_IGNORE_DIRS; do
    ig="${ig#/}"
    ig="${ig%/}"
    [ -n "$ig" ] && prune_args+=(-name "$ig" -o)
  done

  if [ "${#prune_args[@]}" -gt 0 ]; then
    unset 'prune_args[${#prune_args[@]}-1]'
    (
      cd "$root" && find . \( -type d \( "${prune_args[@]}" \) -prune \) -o -type f -size -2048k -print
    ) | sed 's|^\./||' | grep -viE '\.(jar|war|ear|zip|gz|tar|png|jpe?g|gif|webp|ico|woff2?|ttf|eot|pdf|class|exe|dll|so|dylib|bin)$' | sort > "$SEC_FILES_LIST" || true
  else
    (cd "$root" && find . -type f -size -2048k -print) | sed 's|^\./||' | sort > "$SEC_FILES_LIST" || true
  fi
  SEC_FILES_COUNT="$(wc -l < "$SEC_FILES_LIST" | tr -d ' ')"
}

SIG_JAVA=0
SIG_NODE=0
SIG_FRONTEND=0
SIG_DATABASE=0
SIG_AUTH=0
SIG_DOCKER=0
SIG_CICD=0
SEC_ADAPTERS=""
SEC_BUILD_TOOLS=""

sec_add_word() {
  local current="$1"
  local word="$2"
  case " $current " in
    *" $word "*) echo "$current" ;;
    *) [ -z "$current" ] && echo "$word" || echo "$current $word" ;;
  esac
}

sec_detect_stack() {
  local root="$1"
  SIG_JAVA=0; SIG_NODE=0; SIG_FRONTEND=0; SIG_DATABASE=0; SIG_AUTH=0; SIG_DOCKER=0; SIG_CICD=0
  SEC_ADAPTERS=""; SEC_BUILD_TOOLS=""

  local rel base full
  while IFS= read -r rel; do
    [ -z "$rel" ] && continue
    full="${root}/${rel}"
    base="${rel##*/}"
    case "$base" in
      pom.xml)
        SIG_JAVA=1
        SEC_BUILD_TOOLS="$(sec_add_word "$SEC_BUILD_TOOLS" "maven")"
        grep -qE 'mssql-jdbc|postgresql|spring-boot-starter-data-jpa|spring-jdbc|com\.h2database|mysql-connector|ojdbc' "$full" 2>/dev/null && SIG_DATABASE=1 || true
        grep -qE 'spring-boot-starter-security|jjwt-|spring-boot-starter-oauth2|spring-security-' "$full" 2>/dev/null && SIG_AUTH=1 || true
        ;;
      build.gradle|build.gradle.kts)
        SIG_JAVA=1
        SEC_BUILD_TOOLS="$(sec_add_word "$SEC_BUILD_TOOLS" "gradle")"
        grep -qE 'mssql-jdbc|postgresql|spring-boot-starter-data-jpa|spring-jdbc|com\.h2database|mysql-connector|ojdbc' "$full" 2>/dev/null && SIG_DATABASE=1 || true
        grep -qE 'spring-boot-starter-security|jjwt-|spring-boot-starter-oauth2|spring-security-' "$full" 2>/dev/null && SIG_AUTH=1 || true
        ;;
      package.json)
        SEC_BUILD_TOOLS="$(sec_add_word "$SEC_BUILD_TOOLS" "npm")"
        grep -qE '"(express|@nestjs/core|@nestjs/platform-express|@nestjs/platform-fastify|fastify|koa)"[[:space:]]*:' "$full" 2>/dev/null && SIG_NODE=1 || true
        grep -qE '"(react|react-dom|next|@remix-run/react)"[[:space:]]*:' "$full" 2>/dev/null && SIG_FRONTEND=1 || true
        grep -qE '"(pg|mssql|tedious|prisma|@prisma/client|typeorm|sequelize|knex|mongoose|better-sqlite3|mysql2)"[[:space:]]*:' "$full" 2>/dev/null && SIG_DATABASE=1 || true
        grep -qE '"(jsonwebtoken|jose|passport|passport-jwt|@nestjs/jwt|@nestjs/passport|bcrypt|bcryptjs|argon2|express-session|next-auth)"[[:space:]]*:' "$full" 2>/dev/null && SIG_AUTH=1 || true
        ;;
      Dockerfile|Dockerfile.*|Containerfile|docker-compose*.yml|docker-compose*.yaml|compose.yml|compose.yaml)
        SIG_DOCKER=1
        ;;
      schema.prisma)
        SIG_DATABASE=1
        ;;
    esac

    case "$rel" in
      *.jsx|*.tsx) SIG_FRONTEND=1 ;;
      *.sql) SIG_DATABASE=1 ;;
      .github/workflows/*.yml|.github/workflows/*.yaml) SIG_CICD=1 ;;
      *.properties|*.yml|*.yaml)
        if [ "$base" != "security.config.yml" ] && [ "$base" != "security.config.yaml" ]; then
          case "$rel" in
            .github/workflows/*) ;;
            *)
              grep -qE 'jdbc:(sqlserver|postgresql|mysql|mariadb|oracle|h2):|spring\.datasource\.' "$full" 2>/dev/null && SIG_DATABASE=1 || true
              grep -qE 'app\.jwt\.|jwt\.secret|spring\.security\.|oauth2\.client' "$full" 2>/dev/null && SIG_AUTH=1 || true
              ;;
          esac
        fi
        ;;
      *.java)
        if [ "$SIG_AUTH" -eq 0 ]; then
          grep -qE 'SecurityFilterChain|@EnableWebSecurity|JwtUtils|OncePerRequestFilter' "$full" 2>/dev/null && SIG_AUTH=1 || true
        fi
        ;;
      *.js|*.mjs|*.cjs|*.ts)
        if [ "$SIG_AUTH" -eq 0 ]; then
          grep -qE "require\(['\"](jsonwebtoken|passport|express-session)['\"]\)|from[[:space:]]+['\"](jsonwebtoken|jose|passport)['\"]" "$full" 2>/dev/null && SIG_AUTH=1 || true
        fi
        ;;
    esac
  done < "$SEC_FILES_LIST"

  [ "$SIG_JAVA" -eq 1 ]     && SEC_ADAPTERS="$(sec_add_word "$SEC_ADAPTERS" "java-spring-boot")" || true
  [ "$SIG_NODE" -eq 1 ]     && SEC_ADAPTERS="$(sec_add_word "$SEC_ADAPTERS" "nodejs-express-nestjs")" || true
  [ "$SIG_FRONTEND" -eq 1 ] && SEC_ADAPTERS="$(sec_add_word "$SEC_ADAPTERS" "react")" || true
  [ "$SIG_DATABASE" -eq 1 ] && SEC_ADAPTERS="$(sec_add_word "$SEC_ADAPTERS" "sqlserver-postgresql")" || true
  [ "$SIG_DOCKER" -eq 1 ]   && SEC_ADAPTERS="$(sec_add_word "$SEC_ADAPTERS" "docker")" || true
  [ "$SIG_CICD" -eq 1 ]     && SEC_ADAPTERS="$(sec_add_word "$SEC_ADAPTERS" "github-actions")" || true
  return 0
}

sec_layer_state() {
  case "$1" in
    backend)        [ "$SIG_JAVA" -eq 1 ] || [ "$SIG_NODE" -eq 1 ] && echo "CONFIGURED" || echo "NOT_CONFIGURED" ;;
    frontend)       [ "$SIG_FRONTEND" -eq 1 ] && echo "CONFIGURED" || echo "NOT_CONFIGURED" ;;
    database)       [ "$SIG_DATABASE" -eq 1 ] && echo "CONFIGURED" || echo "NOT_CONFIGURED" ;;
    authentication) [ "$SIG_AUTH" -eq 1 ] && echo "CONFIGURED" || echo "NOT_CONFIGURED" ;;
    docker)         [ "$SIG_DOCKER" -eq 1 ] && echo "CONFIGURED" || echo "NOT_CONFIGURED" ;;
    ci_cd)          [ "$SIG_CICD" -eq 1 ] && echo "CONFIGURED" || echo "NOT_CONFIGURED" ;;
    *)              echo "NOT_CONFIGURED" ;;
  esac
}

sec_layer_enabled_for_rule() {
  case "$1" in
    any)      return 0 ;;
    java)     [ "$SIG_JAVA" -eq 1 ] ;;
    node)     [ "$SIG_NODE" -eq 1 ] ;;
    frontend) [ "$SIG_FRONTEND" -eq 1 ] ;;
    database) [ "$SIG_DATABASE" -eq 1 ] ;;
    docker)   [ "$SIG_DOCKER" -eq 1 ] ;;
    ci_cd)    [ "$SIG_CICD" -eq 1 ] ;;
    *)        return 0 ;;
  esac
}

# Sets MATCHED_EXCL_REASON, MATCHED_EXCL_BY, MATCHED_EXCL_EXP if excluded.
MATCHED_EXCL_REASON=""
MATCHED_EXCL_BY=""
MATCHED_EXCL_EXP=""

sec_find_exclusion() {
  local rule_id="$1"
  local rel_path="$2"
  MATCHED_EXCL_REASON=""
  MATCHED_EXCL_BY=""
  MATCHED_EXCL_EXP=""
  [ -s "$SEC_EXCL_FILE" ] || return 1

  local eid etarget ereason eby eexp
  while IFS='~' read -r eid etarget ereason eby eexp; do
    [ -z "$eid" ] && continue
    if [ "$eid" = "$rule_id" ] || [ "$eid" = "*" ]; then
      local tn="${etarget#/}"
      tn="${tn%/}"
      if [ "$tn" = "*" ] || [ "$rel_path" = "$tn" ] || [[ "$rel_path" == *"/$tn" ]] || [[ "$rel_path" == *"$tn"* ]]; then
        MATCHED_EXCL_REASON="$ereason"
        MATCHED_EXCL_BY="$eby"
        MATCHED_EXCL_EXP="$eexp"
        return 0
      fi
    fi
  done < "$SEC_EXCL_FILE"
  return 1
}

SEC_FINDING_COUNT=0
SEC_EXCEPTION_COUNT=0

sec_run_rules() {
  local kind="$1"
  local root="$2"
  local show_redacted="$3"
  SEC_FINDING_COUNT=0
  SEC_EXCEPTION_COUNT=0

  local r_kind r_id r_sev r_flags r_path r_layer r_line r_ignore r_desc
  local rel full grep_flags matches line_no cand_files
  while IFS='~' read -r r_kind r_id r_sev r_flags r_path r_layer r_line r_ignore r_desc; do
    [ -z "$r_kind" ] && continue
    case "$r_kind" in \#*) continue ;; esac
    [ "$r_kind" = "$kind" ] || continue
    sec_layer_enabled_for_rule "$r_layer" || continue

    cand_files="$(grep -iE -- "$r_path" "$SEC_FILES_LIST" 2>/dev/null || true)"
    [ -z "$cand_files" ] && continue

    if [ "$r_id" = "GEN-SEC-005" ]; then
      cand_files="$(printf '%s\n' "$cand_files" | grep -viE '(^|/)src/test/|(^|/)__tests__/|\.(test|spec)\.[a-z]+$|Test(s)?\.java$' || true)"
      [ -z "$cand_files" ] && continue
    fi

    grep_flags="-nHE"
    [ "$r_flags" = "i" ] && grep_flags="-niHE"

    local cand_arr=()
    while IFS= read -r rel; do
      [ -z "$rel" ] && continue
      cand_arr+=("$rel")
    done <<< "$cand_files"
    [ "${#cand_arr[@]}" -eq 0 ] && continue

    matches="$(cd "$root" && grep "$grep_flags" -- "$r_line" "${cand_arr[@]}" 2>/dev/null || true)"
    [ -z "$matches" ] && continue

    while IFS= read -r mline; do
      [ -z "$mline" ] && continue
      local after body
      rel="${mline%%:*}"
      after="${mline#*:}"
      line_no="${after%%:*}"
      body="${after#*:}"
      if [ "$r_ignore" != "-" ]; then
        if [ "$r_flags" = "i" ]; then
          printf '%s\n' "$body" | grep -qiE "$r_ignore" && continue || true
        else
          printf '%s\n' "$body" | grep -qE "$r_ignore" && continue || true
        fi
      fi
      if sec_find_exclusion "$r_id" "$rel"; then
        SEC_EXCEPTION_COUNT=$((SEC_EXCEPTION_COUNT + 1))
        echo "EXCEPTION_APPROVED [${r_id}] ${rel}:${line_no} - ${MATCHED_EXCL_REASON} (approved_by=${MATCHED_EXCL_BY}, expires=${MATCHED_EXCL_EXP})"
      else
        SEC_FINDING_COUNT=$((SEC_FINDING_COUNT + 1))
        if [ "$show_redacted" = "1" ]; then
          echo "FAIL [${r_id}] (${r_sev}) ${rel}:${line_no} - ${r_desc} [value=<REDACTED>]"
        else
          echo "FAIL [${r_id}] (${r_sev}) ${rel}:${line_no} - ${r_desc}"
        fi
      fi
    done <<< "$matches"
  done < "$SEC_RULES_FILE"
  return 0
}
