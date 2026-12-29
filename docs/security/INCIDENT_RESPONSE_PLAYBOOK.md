# INCIDENT_RESPONSE_PLAYBOOK — Anomaly Detection, 8-Phase Response & Emergency Secret Rotation

- **System:** `spring-security-jwt-auth` (`Spring-Security-JWT`)
- **Date:** `2026-12-29`
- **Audit Telemetry Source:** SLF4J Logger `SECURITY_AUDIT` (`SecurityAuditService`, verified by `W3-AUDIT-01`), Reverse Proxy Access Logs, Database Audit Logs, GitHub Actions Security Gate Logs, and Backup Manifests.
- **Forensic Golden Rule:** **LOG DELETION IS STRICTLY FORBIDDEN** during any security incident, containment step, or recovery action.

---

## 1. Standard 8-Phase Incident Response Lifecycle

Every confirmed or suspected security incident follows this mandatory 8-phase workflow:

```mermaid
flowchart LR
    P1["1. Detect"] --> P2["2. Triage"]
    P2 --> P3["3. Contain"]
    P3 --> P4["4. Preserve Evidence\n(NO LOG DELETION)"]
    P4 --> P5["5. Eradicate"]
    P5 --> P6["6. Recover"]
    P6 --> P7["7. Verify"]
    P7 --> P8["8. Post-Incident Review"]
```

| Phase | Mandatory Actions & Guardrails |
| :--- | :--- |
| **1. Detect** | Correlate real-time alerts from `SECURITY_AUDIT`, HTTP `401/403/429` telemetry, DB audit logs, CI/CD `security-gate.yml`, Gitleaks/Trivy, and backup verification scripts. |
| **2. Triage** | Assign Severity (`SEV-1 Critical`, `SEV-2 High`, `SEV-3 Medium`, `SEV-4 Low`), declare Incident Commander (IC), determine blast radius (accounts, tokens, DB tables, hosts, secrets), and open an immutable incident ticket/timeline. |
| **3. Contain** | Execute immediate low-collateral containment: revoke compromised tokens/families (`ug++`, `DELETE FROM refreshtoken`), block malicious source IPs/ASNs at edge WAF, isolate affected hosts/CI runners, disable compromised accounts (`Account.status = 0`), or freeze deployments. |
| **4. Preserve Evidence** | **LOG DELETION IS STRICTLY FORBIDDEN.** Immediately export & hash (`SHA-256`) `SECURITY_AUDIT` logs, `journald` logs, reverse proxy logs, DB audit trails, GitHub Actions run logs, `refreshtoken`/`Verification` snapshots, and volatile memory/disk images into an append-only WORM forensic bucket with chain-of-custody timestamps. |
| **5. Eradicate** | Remove root cause: patch vulnerable code/dependencies, remove unauthorized roles/accounts/SSH keys, rebuild compromised hosts/JARs from clean verified sources, and complete **Emergency Secret Rotation** (Section 4). |
| **6. Recover** | Restore service into a clean environment (using `RANSOMWARE_RECOVERY_PLAN.md` if DB/host integrity was impacted), re-enable traffic gradually with `SPRING_PROFILES_ACTIVE=prod` and `ProductionSecurityValidator` active. |
| **7. Verify** | Run full automated security regression suite (`61/61` tests: `PT-01..36`, `W1-*`, `W2-*`, `W3-*`, `W4-*`), confirm pre-incident credentials/JWTs/refresh tokens fail (`401`/`403`), verify DB least-privilege & clean SBOM/JAR hashes, and monitor closely for 72h. |
| **8. Post-Incident Review** | Conduct blameless RCA within 5 business days: document timeline, root cause, detection gap, new regression tests added (e.g., new `PT-*`/`W*-*` cases), SIEM rule tuning, and track remediation actions to closure. |

---

## 2. Severity SLA Matrix

| Severity | Examples | Initial Triage SLA | Containment Target | Executive Escalation |
| :--- | :--- | :---: | :---: | :--- |
| **SEV-1 (Critical)** | Ransomware/data tampering, active JWT signing key leak, compromised CI/CD pipeline, DB credential compromise, unauthorized `ROLE_ADMIN` takeover | `<= 15 min` | `<= 30 min` | Immediate (Security Lead + Eng Lead + Legal/Compliance) |
| **SEV-2 (High)** | Active refresh token replay wave, leaked SMTP/GitHub secret (`HIST-SEC-01`), unauthorized admin API access attempt with valid staff creds, backup verification failure | `<= 30 min` | `<= 2 hours` | Within 2 hours |
| **SEV-3 (Medium)** | Targeted login/OTP brute-force surge (contained by `429`/lockout), IDOR probing (`403`), new High CVE in Maven dependency | `<= 4 hours` | `<= 24 hours` | Daily summary |
| **SEV-4 (Low)** | Isolated scanner noise, single failed login, blocked untrusted CORS preflight | `<= 24 hours` | Automated | Weekly metrics |

---

## 3. Detection & Response Matrix for All 11 Mandatory Anomaly Signals

| # | Anomaly Signal | Primary Detection Source & Trigger Threshold | Immediate Containment & Investigation Playbook |
| :---: | :--- | :--- | :--- |
| **1** | **Login Fail Surge** | `SECURITY_AUDIT` events `AUTH_LOGIN_FAILED` + `AUTH_LOGIN_LOCKED`; HTTP `401`/`429` spike (`> 20` fails/min per IP or `> 10` distinct accounts locked in 5 min) | **Triage:** Distinguish single-user typo vs credential stuffing/password spraying. **Contain:** Confirm `RateLimitFilter` & 15-min temporary lockout (`429` + `Retry-After`) are active; block offending source CIDRs/ASNs at WAF; keep `Account.status=1` intact unless account compromise confirmed. **Preserve:** Snapshot `SECURITY_AUDIT` + edge proxy logs. |
| **2** | **Refresh Token Replay** | **Any** `SECURITY_AUDIT` event `REFRESH_TOKEN_REUSE_DETECTED` (severity **SEV-2** minimum; single occurrence is high-confidence token theft!) | **Auto-Defense Already Fired:** `RefreshTokenService` marked the entire DB token family `revoked=true` and incremented `TokenStore` `ug` to kill active JWTs. **Contain:** Force password reset on affected account, inspect all recent IPs/requests for that masked principal, and check whether token exfiltration came from client XSS or host compromise. **Verify:** Confirm `0` active `refreshtoken` rows remain for the account. |
| **3** | **Anomalous Login** | `AUTH_LOGIN_SUCCESS` from impossible-travel geolocation, Tor/anonymizer IP, unusual off-hours admin login, or login immediately following a brute-force burst | **Triage:** Verify with user/admin out-of-band. **Contain:** If unauthorized, lock account (`Account.status=0`), call logout/delete `refreshtoken` rows, increment user token generation (`ug++`) or rotate JWT key if widespread, and audit subsequent `/users/me` or admin API calls. |
| **4** | **Request Spike** | Edge reverse proxy RPS surge (`> 5x` baseline), `RateLimitFilter` `429` flood (`RATE_LIMIT_EXCEEDED`), or sudden CPU/GC/HikariCP pool saturation | **Contain:** Engage edge WAF rate limits / geo-blocking / challenge rules; verify `TRUST_FORWARDED_HEADERS` is not spoofable (`PT-28`); confirm oversized payloads (`> 4096` JWT, `> 128` password, `> 256KB` form) are rejected cleanly (`400`/`401`). **Preserve:** Capture proxy access logs and JVM thread dumps before scaling. |
| **5** | **Unauthorized Admin Attempt** | `SECURITY_AUDIT` events `PRIVILEGE_ESCALATION_BLOCKED`, `IDOR_ATTEMPT_BLOCKED`, or HTTP `403` hits on `/api/accounts/**`, `/api/verifications/**`, `/api/account-roles/**`, `/api/auth/getAll`, or `/actuator/**` | **Triage:** Check if caller is an external probe or a compromised authenticated `ROLE_USER` (insider/ATO). **Contain:** Suspend offending `ROLE_USER` (`Account.status=0`), revoke their sessions, verify `Accounts_Roles` table for any unauthorized `ROLE_ADMIN` rows, and audit admin route access logs. |
| **6** | **Security Config Change** | Unexpected Git commit, PR, or host file modification to `application-prod.properties`, `WebSecurityConfig.java`, `ProductionSecurityValidator.java`, `/etc/spring-security-jwt-auth/authsvc.env`, or `.github/workflows/*.yml` | **Contain (SEV-1/2):** Freeze CI/CD deployments immediately; verify file integrity hashes against signed Git commit; revert unauthorized changes; check if `app.jwt.allow-ephemeral-secret`, `otp-expose-in-dev`, `CORS_ALLOWED_ORIGINS`, or `spring.h2.console.enabled` were weakened. **Preserve:** Export Git audit log, GitHub org audit log, and host FIM/auditd trail. |
| **7** | **Unusual DB Access** | DB audit log showing `DROP`/`ALTER`/`TRUNCATE`/`CREATE USER` attempts by `auth_app_svc` (blocked by `db-least-privilege.sql`), bulk off-hours `SELECT` on `Accounts`, connections from non-App/non-Backup IPs, or `sa`/`postgres` login attempts | **Contain (SEV-1):** Immediately revoke suspicious DB sessions, block source IP at DB subnet Security Group, inspect application host for RCE/compromise, and rotate `DB_PASSWORD` (Section 4.2). **Preserve:** Export DB audit logs, active connection snapshots, and VPC Flow Logs (never truncate DB audit tables). |
| **8** | **Unexpected Dependency / Artifact** | Maven Enforcer failure (`W2-DEP-01`), CycloneDX SBOM component/hash drift (`W2-SBOM-01`), Trivy Critical/High CVE alert, `maven-wrapper.properties` SHA-256 mismatch (`W2-INT-01`), or production JAR `SHA-256` mismatch | **Contain (SEV-1/2):** Halt deployment pipeline immediately; quarantine affected artifact; inspect `pom.xml` diff, `security-reports/sbom-cyclonedx.json`, and GitHub Actions run provenance. **Eradicate:** Pin/upgrade clean dependency from HTTPS Maven Central only, re-verify SHA-256, and rotate CI secrets if a malicious dependency executed during build. |
| **9** | **Leaked Secret** | Gitleaks / GitHub Secret Scanning / `W1-SEC-01` / `secret-scan.*` alert detecting a credential in PR, working tree, logs, or Git history (e.g., `HIST-SEC-01` Gmail App Password `gnab********lvqj`, `HIST-SEC-02` legacy JWT secret `bezKoder********5616`) | **Contain (SEV-1/2):** **Assume immediate compromise.** Do NOT waste time rewriting Git history before revoking! Immediately revoke & rotate the exposed credential at the provider (Section 4), audit provider access logs for abuse during exposure window, remove secret from working tree, and verify `W1-SEC-01` + CI Gitleaks pass. |
| **10** | **Backup Failure** | Missed daily schedule, non-zero exit from `scripts/security-ops/encrypted-backup-and-verify.sh`, `SHA-256` manifest mismatch, `AEADBadTagException` / decryption failure, or Stage 5 scratch-DB restore failure | **Triage (SEV-2):** Treat repeated or integrity-failing backups as potential ransomware precursor or storage tampering. **Contain & Verify:** Inspect immutable WORM vault retention locks and IAM logs for unauthorized `DeleteObject`/`PutObjectRetention` attempts; verify previous known-good snapshot SHA-256; resolve root cause and re-run clean-room drill until `0` errors. |
| **11** | **Abnormal File / Data Modification** | Host FIM/EDR alert on `/opt/spring-security-jwt-auth/app.jar`, `/etc/spring-security-jwt-auth/*`, mass file renames/encryption, ransom notes, or unexpected mass `UPDATE`/`DELETE` across `Accounts`/`Accounts_Roles` | **Contain (SEV-1 — Ransomware Protocol):** Immediately isolate affected app/DB hosts from the network (preserve RAM/disk/logs — **zero log deletion**), disable ingress traffic, trigger `RANSOMWARE_RECOVERY_PLAN.md` clean-room rebuild from immutable WORM vault, and perform full emergency rotation of all 4 secret classes (Section 4). |

---

## 4. Emergency Secret Rotation Runbook

> **Critical Rule:** Never paste plaintext rotated secrets into tickets, chat, logs, or Git commits. Verify zero secret echoes in `SECURITY_AUDIT` (`W3-AUDIT-01`).

### 4.1 JWT Signing Key Rotation (`JWT_SECRET` / `JWT_PREVIOUS_SECRET`)

Two distinct operational modes are supported by `JwtUtils` (verified by `PT-11` and `W3-AUDIT-01`):

1. **Planned Zero-Downtime Rotation (Scheduled 90-Day Hygiene):**
   - Generate a fresh 256-bit key: `openssl rand -base64 32`
   - Move current `JWT_SECRET` -> `JWT_PREVIOUS_SECRET`, and set new key as `JWT_SECRET` in Secret Manager / `/etc/spring-security-jwt-auth/authsvc.env`.
   - Rolling-restart app nodes. Tokens signed with the previous key remain valid until natural expiry (`15 min` default), while all new tokens are signed with the new key.
   - After `JWT_EXPIRATION_MS + JWT_CLOCK_SKEW_SECONDS` (`>= 16 minutes`), clear `JWT_PREVIOUS_SECRET` and rolling-restart to retire the old key.
2. **Emergency Compromise Rotation (Suspected Key Leak / SEV-1):**
   - Generate a fresh 256-bit key (`openssl rand -base64 32`).
   - Set `JWT_SECRET=<new_key>` and **explicitly clear `JWT_PREVIOUS_SECRET=""`** (single-step hard cutover — or double-rotate via `JwtUtils.rotateSigningKey` in-process if runtime rotation hook is exposed).
   - Purge all active refresh sessions in DB so attackers cannot mint new JWTs:
     ```sql
     DELETE FROM refreshtoken;
     ```
   - Restart all application instances immediately. **Result:** 100% of pre-incident Access JWTs immediately return `401` and 100% of Refresh Tokens return `403`.

### 4.2 Database Credential Rotation (`DB_USERNAME` / `DB_PASSWORD`)

1. **Zero-Downtime Dual-Credential Swap (Planned):** Provision secondary least-privilege login `auth_app_svc_b` using `scripts/security-ops/db-least-privilege.sql` (exact same `role_auth_app_runtime` permissions), update Secret Manager -> rolling-restart app -> confirm zero active sessions on `auth_app_svc` -> disable & drop old login.
2. **Emergency Compromise Rotation (SEV-1):**
   - Immediately rotate `auth_app_svc` password in SQL Server (`ALTER LOGIN [auth_app_svc] WITH PASSWORD = ...`) or PostgreSQL (`ALTER ROLE auth_app_svc WITH PASSWORD ...`) and terminate existing compromised DB sessions (`KILL <spid>` / `pg_terminate_backend`).
   - Update Secret Manager / `authsvc.env`, restart app, and verify `ProductionSecurityValidator` passes.
   - Rotate `auth_backup_ro` separately if backup runner exposure is suspected.

### 4.3 SMTP Credential Rotation (`MAIL_USERNAME` / `MAIL_PASSWORD`)

1. **Mandatory Immediate Action for Historical Finding `HIST-SEC-01`:**
   - Sign in to Google Account Security for the historical sender account -> **App Passwords** -> immediately **Revoke** the leaked historical App Password (`gnab********lvqj`).
2. **Production Rotation Procedure:**
   - Prefer a dedicated transactional email relay (SES / SendGrid / Postmark with scoped API-only SMTP credentials and SPF/DKIM/DMARC) over personal Gmail accounts.
   - Revoke compromised SMTP credential at provider, issue fresh scoped SMTP secret, inject via Secret Manager (`MAIL_PASSWORD`), restart service, and audit SMTP sent-mail logs for spoofed OTPs during the exposure window.

### 4.4 GitHub Tokens & CI/CD Credentials Rotation

1. Revoke any compromised Personal Access Tokens (PATs), Fine-Grained Tokens, SSH Deploy Keys, or GitHub Actions Repository/Environment Secrets immediately in **GitHub Settings -> Developer Settings / Repository Secrets**.
2. Inspect GitHub Audit Log and `.github/workflows/*` run history for unauthorized commits, tags, releases, or Pages deployments.
3. Re-issue minimal-scope, short-lived credentials (prefer GitHub Actions OIDC federation over static cloud keys) and verify both `.github/workflows/security-gate.yml` and `.github/workflows/deploy-pages.yml` retain `permissions: {}` / minimal job permissions and 40-char commit SHA pinning (`W2-GHA-01`).

---

## 5. Evidence Preservation & Audit Verification Checklist

- Confirm `SECURITY_AUDIT` logs mask principals (`au***@example.com`, `au***r`) and never contain raw passwords, JWTs, refresh tokens, or BCrypt hashes (`W3-AUDIT-01`).
- Confirm newline/quote injection (`\r`, `\n`, `"`) is sanitized by `SecurityAuditService` so attackers cannot forge fake audit log lines (`W3-AUDIT-01`).
- Confirm every forensic export generates a `SHA-256` manifest stored alongside the read-only incident archive.
