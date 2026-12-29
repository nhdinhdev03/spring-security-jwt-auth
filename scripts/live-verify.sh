#!/usr/bin/env bash
set -euo pipefail

PORT="${1:-8099}"
PROD_PORT="${2:-8098}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
JAR_PATH="${REPO_ROOT}/Spring-Security-JWT/target/spring-security-jwt-0.0.1-SNAPSHOT.jar"

if [[ ! -f "${JAR_PATH}" ]]; then
  echo "[BUILD] Packaged JAR not found; running './mvnw -B -DskipTests package'..."
  (cd "${REPO_ROOT}/Spring-Security-JWT" && ./mvnw -B -DskipTests package)
fi

WORK_DIR="$(mktemp -d)"
DB_PATH="${WORK_DIR}/livedb"
BASE_URL="http://127.0.0.1:${PORT}"
JWT_SECRET="$(openssl rand -base64 32)"
ATTACKER_PW="At1#$(openssl rand -base64 9)"
VICTIM_INIT_PW="Vi1#$(openssl rand -base64 9)"
VICTIM_REAL_PW="Vr2#$(openssl rand -base64 9)"
OTP_VICTIM_PW="Ot3#$(openssl rand -base64 9)"
DUMMY_PROD_DB_PW="Db4#$(openssl rand -base64 9)"
SERVER_PID=""
FAILURES=0

cleanup() {
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill -9 "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

assert_check() {
  local label="$1" ok="$2" detail="$3"
  if [[ "${ok}" == "1" ]]; then
    echo "  [PASS] ${label} — ${detail}"
  else
    echo "  [FAIL] ${label} — ${detail}"
    FAILURES=$((FAILURES + 1))
  fi
}

json_field() {
  python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get(sys.argv[1],""))' "$1" 2>/dev/null || true
}

start_server() {
  local prefix="$1"
  java -jar "${JAR_PATH}" \
    --spring.profiles.active=dev \
    --server.port="${PORT}" \
    --DB_URL="jdbc:h2:file:${DB_PATH};DB_CLOSE_DELAY=-1" \
    --JWT_SECRET="${JWT_SECRET}" \
    --REDIS_ENABLED=false \
    --TRUST_FORWARDED_HEADERS=true \
    >"${WORK_DIR}/${prefix}.out.log" 2>"${WORK_DIR}/${prefix}.err.log" &
  SERVER_PID=$!
  for _ in $(seq 1 120); do
    if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
      echo "Server exited early:" >&2
      cat "${WORK_DIR}/${prefix}.err.log" >&2 || true
      exit 1
    fi
    if [[ "$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/actuator/health" || true)" == "200" ]]; then
      return 0
    fi
    sleep 0.5
  done
  echo "Server did not become healthy within 60s." >&2
  exit 1
}

echo "=== Live Security Verification (Standalone JAR, No Redis, H2 File DB) ==="
start_server "jvm1"
PID1="${SERVER_PID}"
echo "JVM #1 started (PID=${PID1}, port=${PORT}, /actuator/health=200)"

echo ""
echo "[1] Email Pre-Registration Takeover Defense"
S1_BODY="$(curl -s -H 'Content-Type: application/json' -H 'X-Forwarded-For: 203.0.113.11' -X POST "${BASE_URL}/api/auth/signup" \
  -d "{\"id\":\"squatter1\",\"email\":\"realvictim@example.com\",\"password\":\"${ATTACKER_PW}\"}")"
S1_OTP="$(printf '%s' "${S1_BODY}" | json_field otp)"
S1_BAD="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.11' -X POST "${BASE_URL}/api/auth/verify-account" \
  -d "{\"id\":\"realvictim@example.com\",\"password\":\"${VICTIM_INIT_PW}\",\"otp\":\"${S1_OTP}\"}")"
S1_NOPW="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.11' -X POST "${BASE_URL}/api/auth/verify-account" \
  -d "{\"id\":\"realvictim@example.com\",\"otp\":\"${S1_OTP}\"}")"
S1_FORGOT="$(curl -s -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.11' -X PUT "${BASE_URL}/api/auth/forgot-password" \
  -d '{"email":"realvictim@example.com"}')"
S1_ROTP="$(printf '%s' "${S1_FORGOT}" | json_field otp)"
S1_RESET="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.11' -X PUT "${BASE_URL}/api/auth/reset-password" \
  -d "{\"email\":\"realvictim@example.com\",\"code\":\"${S1_ROTP}\",\"newPassword\":\"${VICTIM_REAL_PW}\"}")"
S1_ATK="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 203.0.113.11' -X POST "${BASE_URL}/api/auth/signin" \
  -d "{\"id\":\"realvictim@example.com\",\"password\":\"${ATTACKER_PW}\"}")"
S1_VIC="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.11' -X POST "${BASE_URL}/api/auth/signin" \
  -d "{\"id\":\"realvictim@example.com\",\"password\":\"${VICTIM_REAL_PW}\"}")"
assert_check "verify-account rejects wrong password" "$([[ "${S1_BAD}" == "401" ]] && echo 1 || echo 0)" "HTTP ${S1_BAD}"
assert_check "verify-account rejects missing password" "$([[ "${S1_NOPW}" == "400" ]] && echo 1 || echo 0)" "HTTP ${S1_NOPW}"
assert_check "reset-password marks account verified & blocks squatter password" "$([[ "${S1_RESET}" == "200" && "${S1_ATK}" == "401" && "${S1_VIC}" == "200" ]] && echo 1 || echo 0)" "reset=${S1_RESET}, attacker=${S1_ATK}, victim=${S1_VIC}"

echo ""
echo "[2] Per-(Account + IP) Login Lockout"
for i in 1 2 3 4 5; do
  WRONG_PW="Wp${i}#$(openssl rand -base64 6)"
  curl -s -o /dev/null -H 'Content-Type: application/json' -H 'X-Forwarded-For: 203.0.113.10' -X POST "${BASE_URL}/api/auth/signin" \
    -d "{\"id\":\"realvictim@example.com\",\"password\":\"${WRONG_PW}\"}"
done
S2_BLK="$(curl -s -D "${WORK_DIR}/s2.hdr" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 203.0.113.10' -X POST "${BASE_URL}/api/auth/signin" \
  -d "{\"id\":\"realvictim@example.com\",\"password\":\"${VICTIM_REAL_PW}\"}")"
S2_RETRY="$(grep -i '^Retry-After:' "${WORK_DIR}/s2.hdr" | tr -d '\r' | awk '{print $2}' || true)"
S2_ALLOW_BODY="$(curl -s -w '\n%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.20' -X POST "${BASE_URL}/api/auth/signin" \
  -d "{\"id\":\"realvictim@example.com\",\"password\":\"${VICTIM_REAL_PW}\"}")"
S2_ALLOW_CODE="$(printf '%s' "${S2_ALLOW_BODY}" | tail -n1)"
S2_ALLOW_JSON="$(printf '%s' "${S2_ALLOW_BODY}" | sed '$d')"
S2_RT1="$(printf '%s' "${S2_ALLOW_JSON}" | json_field refreshToken)"
assert_check "attacker IP locked after 5 failures" "$([[ "${S2_BLK}" == "429" && -n "${S2_RETRY}" ]] && echo 1 || echo 0)" "HTTP ${S2_BLK}, Retry-After=${S2_RETRY}s"
assert_check "legitimate IP still signs in" "$([[ "${S2_ALLOW_CODE}" == "200" ]] && echo 1 || echo 0)" "HTTP ${S2_ALLOW_CODE}"

echo ""
echo "[3] Isolated OTP Quotas & Non-Destructive Issuance"
S3_SIGNUP="$(curl -s -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.60' -X POST "${BASE_URL}/api/auth/signup" \
  -d "{\"id\":\"otpvictim\",\"email\":\"otpvictim@example.com\",\"password\":\"${OTP_VICTIM_PW}\"}")"
S3_OTP1="$(printf '%s' "${S3_SIGNUP}" | json_field otp)"
S3_ISSUED=0
for _ in 1 2 3 4 5 6; do
  R="$(curl -s -H 'Content-Type: application/json' -H 'X-Forwarded-For: 203.0.113.50' -X PUT "${BASE_URL}/api/auth/forgot-password" \
    -d '{"email":"otpvictim@example.com"}')"
  [[ -n "$(printf '%s' "${R}" | json_field otp)" ]] && S3_ISSUED=$((S3_ISSUED + 1))
done
S3_REGEN="$(curl -s -w '\n%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.60' -X PUT "${BASE_URL}/api/auth/regenerate-otp" \
  -d '{"email":"otpvictim@example.com"}')"
S3_REGEN_CODE="$(printf '%s' "${S3_REGEN}" | tail -n1)"
S3_REGEN_OTP="$(printf '%s' "${S3_REGEN}" | sed '$d' | json_field otp)"
S3_FIRST="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.60' -X POST "${BASE_URL}/api/auth/verify-account" \
  -d "{\"id\":\"otpvictim\",\"password\":\"${OTP_VICTIM_PW}\",\"otp\":\"${S3_OTP1}\"}")"
assert_check "RESET quota capped per (purpose, account, IP)" "$([[ "${S3_ISSUED}" == "5" ]] && echo 1 || echo 0)" "issued=${S3_ISSUED}/6"
assert_check "VERIFY quota unaffected & first OTP stays valid after regen" "$([[ "${S3_REGEN_CODE}" == "200" && -n "${S3_REGEN_OTP}" && "${S3_FIRST}" == "200" ]] && echo 1 || echo 0)" "regen=${S3_REGEN_CODE}, verifyFirst=${S3_FIRST}"

echo ""
echo "[4] Refresh Token Rotation & Replay Family Revocation"
S4_ROT="$(curl -s -w '\n%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.20' -X POST "${BASE_URL}/api/auth/refreshtoken" \
  -d "{\"refreshToken\":\"${S2_RT1}\"}")"
S4_ROT_CODE="$(printf '%s' "${S4_ROT}" | tail -n1)"
S4_JWT="$(printf '%s' "${S4_ROT}" | sed '$d' | json_field accessToken)"
S4_REPLAY="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 203.0.113.99' -X POST "${BASE_URL}/api/auth/refreshtoken" \
  -d "{\"refreshToken\":\"${S2_RT1}\"}")"
S4_ME="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${S4_JWT}" -H 'X-Forwarded-For: 198.51.100.20' "${BASE_URL}/users/me")"
assert_check "consumed refresh replay revokes entire session family" "$([[ "${S4_ROT_CODE}" == "200" && "${S4_REPLAY}" == "403" && "${S4_ME}" == "401" ]] && echo 1 || echo 0)" "rotate=${S4_ROT_CODE}, replay=${S4_REPLAY}, /users/me=${S4_ME}"

echo ""
echo "[5] Real JVM Kill & Restart Persistence (No Redis)"
FRESH="$(curl -s -H 'Content-Type: application/json' -H 'X-Forwarded-For: 198.51.100.20' -X POST "${BASE_URL}/api/auth/signin" \
  -d "{\"id\":\"realvictim@example.com\",\"password\":\"${VICTIM_REAL_PW}\"}")"
FRESH_JWT="$(printf '%s' "${FRESH}" | json_field token)"
ME_BEFORE="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${FRESH_JWT}" -H 'X-Forwarded-For: 198.51.100.20' "${BASE_URL}/users/me")"
LOGOUT_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${FRESH_JWT}" -H 'X-Forwarded-For: 198.51.100.20' -X POST "${BASE_URL}/api/auth/logout")"

kill -9 "${PID1}"
wait "${PID1}" 2>/dev/null || true
SERVER_PID=""
start_server "jvm2"
PID2="${SERVER_PID}"
ME_AFTER="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${FRESH_JWT}" -H 'X-Forwarded-For: 198.51.100.20' "${BASE_URL}/users/me")"
TAMPERED="${FRESH_JWT%??}XX"
ME_TAMPERED="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${TAMPERED}" -H 'X-Forwarded-For: 198.51.100.20' "${BASE_URL}/users/me")"
assert_check "empty non-JSON POST /logout revokes JWT" "$([[ "${ME_BEFORE}" == "200" && "${LOGOUT_CODE}" == "200" ]] && echo 1 || echo 0)" "before=${ME_BEFORE}, logout=${LOGOUT_CODE}"
assert_check "logged-out JWT stays rejected after real JVM restart" "$([[ "${ME_AFTER}" == "401" ]] && echo 1 || echo 0)" "JVM #${PID1} -> JVM #${PID2}, /users/me=${ME_AFTER}"
assert_check "tampered JWT signature rejected" "$([[ "${ME_TAMPERED}" == "401" ]] && echo 1 || echo 0)" "HTTP ${ME_TAMPERED}"

echo ""
echo "[6] Production Profile Fail-Fast (SWAGGER_ENABLED=true)"
set +e
java -jar "${JAR_PATH}" \
  --spring.profiles.active=prod \
  --server.port="${PROD_PORT}" \
  --spring.flyway.enabled=false \
  --spring.jpa.hibernate.ddl-auto=none \
  --spring.sql.init.mode=never \
  --spring.datasource.hikari.initialization-fail-timeout=-1 \
  --spring.jpa.properties.hibernate.temp.use_jdbc_metadata_defaults=false \
  --spring.jpa.database-platform=org.hibernate.dialect.SQLServerDialect \
  --DB_URL="jdbc:sqlserver://db.internal:1433;databaseName=auth;encrypt=true;trustServerCertificate=false" \
  --DB_USERNAME="auth_app_svc" \
  --DB_PASSWORD="${DUMMY_PROD_DB_PW}" \
  --JWT_SECRET="${JWT_SECRET}" \
  --CORS_ALLOWED_ORIGINS="https://app.example.com" \
  --MAIL_HOST="smtp.example.com" \
  --SWAGGER_ENABLED=true \
  >"${WORK_DIR}/prod.out.log" 2>"${WORK_DIR}/prod.err.log"
PROD_RC=$?
set -e
MATCHED="$(grep -E "Production security fail-fast check failed:.*SWAGGER_ENABLED" "${WORK_DIR}/prod.out.log" "${WORK_DIR}/prod.err.log" || true)"
assert_check "prod rejects SWAGGER_ENABLED=true at startup" "$([[ ${PROD_RC} -ne 0 && -n "${MATCHED}" ]] && echo 1 || echo 0)" "exit=${PROD_RC}"

echo ""
echo "=== SUMMARY: failures=${FAILURES} ==="
[[ ${FAILURES} -eq 0 ]]
