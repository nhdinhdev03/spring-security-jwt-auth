# RANSOMWARE_RECOVERY_PLAN — 3-2-1-1-0 Immutable Backup & Clean-Room Restore Plan

- **System:** `spring-security-jwt-auth` (`Spring-Security-JWT`)
- **Date:** `2026-12-29`
- **Operational Script:** `scripts/security-ops/encrypted-backup-and-verify.sh`
- **Automated Verification Evidence:** `Wave3ResilienceVerificationTest` (`W3-DB-01`, `W3-BKP-01`, `W3-AUDIT-01`)

---

## 1. Recovery Objectives (RPO / RTO)

| Recovery Tier / Asset | Target RPO | Target RTO | Primary Recovery Source |
| :--- | :---: | :---: | :--- |
| **Primary Auth Database (`Accounts`, `Accounts_Roles`, `roles`, `Verification`, `refreshtoken`)** | **<= 15 minutes** *(continuous encrypted WAL / transaction-log archive + hourly/daily full snapshots)* | **<= 60 minutes** *(clean-room DB provisioning + verified restore + smoke tests)* | Immutable Offsite WORM Vault (3-2-1-1-0) |
| **Application Runtime Artifact (`spring-security-jwt-*.jar`)** | **0 (Stateless / Git-Reproducible)** | **<= 20 minutes** | Clean rebuild from signed Git tag + verified CycloneDX SBOM (`security-reports/sbom-cyclonedx.json`) & JAR SHA-256 |
| **Application Configuration & Secrets (`JWT_SECRET`, `DB_PASSWORD`, `MAIL_PASSWORD`)** | **0 (Vault-Backed)** | **<= 15 minutes** | Enterprise Secret Manager / Offline Break-Glass Escrow *(always rotated fresh during ransomware recovery)* |
| **Security Audit Logs (`SECURITY_AUDIT`)** | **<= 1 minute** | **Immediate Read-Only Access** | Separate WORM SIEM / Append-Only Audit Bucket |

> **Honest Scope Note:** RPO/RTO targets define the engineering architecture and operational SLA. Achieving the 15-minute RPO in production requires enabling continuous WAL/transaction-log shipping on the managed SQL Server / PostgreSQL cluster alongside the scheduled full backup pipeline in `scripts/security-ops/encrypted-backup-and-verify.sh`.

---

## 2. 3-2-1-1-0 Encrypted & Immutable Backup Architecture

| Rule | Principle | Concrete Architecture for `spring-security-jwt-auth` |
| :---: | :--- | :--- |
| **3** | **3 Total Copies of Data** | (1) Live production DB in Private DB Subnet; (2) Local short-retention encrypted staging archive on isolated Backup Runner; (3) Offsite encrypted immutable vault copy. |
| **2** | **2 Distinct Storage Media / Failure Domains** | Primary block storage (DB cluster volumes) + Object storage vault (S3 / Azure Blob / GCS in separate account/subscription). |
| **1** | **1 Offsite Copy** | Replicated to a geographically distinct region and isolated cloud account with separate root identity/MFA. |
| **1** | **1 Immutable / Offline (Air-Gapped) Copy** | S3 Object Lock in **`COMPLIANCE` mode** (minimum 35-day retention — cannot be shortened or deleted even by the cloud account root user) + offline/HSM-escrowed backup decryption key. |
| **0** | **0 Verification Errors** | Every backup cycle automatically verifies `SHA-256` manifest integrity, decrypts ciphertext, restores into an **isolated scratch database**, checks row counts/hashes across all 5 tables, and alerts on any error (`Signal #10`). |

```mermaid
flowchart LR
    ProdDB[("Private Prod DB\n(auth_app_svc: DML only,\nDENY DROP/ALTER/TRUNCATE)")]
    Runner["Isolated Backup Runner\n(auth_backup_ro: SELECT/BACKUP only)"]
    Enc["AES-256 Encryption\n(PBKDF2 600k / AES-GCM)\n+ SHA-256 Manifest"]
    Vault[("Offsite Immutable Vault\n(S3 Object Lock COMPLIANCE\nWrite-Only Upload Creds)")]
    Scratch[("Clean-Room Scratch DB\n(Automated Restore Drill\n0 Unverified Backups)")]
    Escrow["Offline / HSM Decryption Key\n(Dual-Custody Break-Glass)"]

    ProdDB -->|"TLS Read-Only Snapshot"| Runner
    Runner --> Enc
    Enc -->|"PutObject ONLY (No Delete)"| Vault
    Enc -->|"Verify SHA-256 + Decrypt + Row Check"| Scratch
    Escrow -.->|"Clean-Room Recovery Only"| Scratch
```

---

## 3. Write-Separated Credential & Blast-Radius Matrix

Ransomware succeeds when compromised runtime credentials can reach and delete backups. This architecture strictly separates **4 independent identities**:

| Identity / Principal | Allowed Permissions | Explicitly Denied Permissions | Where Stored |
| :--- | :--- | :--- | :--- |
| **`auth_app_svc`** (App Runtime DB User) | `SELECT, INSERT, UPDATE, DELETE` on `Accounts`, `Accounts_Roles`, `roles`, `Verification`, `refreshtoken` | `ALTER`, `DROP`, `TRUNCATE`, `CONTROL`, `CREATE`, `BACKUP DATABASE`, `sysadmin`, `db_owner`, **ZERO** access to backup storage or decryption keys | `/etc/spring-security-jwt-auth/authsvc.env` (`0640 root:authsvc`) |
| **`auth_backup_ro`** (Backup DB User) | Read-only snapshot (`pg_dump` / `BACKUP WITH COPY_ONLY`) over TLS | **ZERO** `INSERT`, `UPDATE`, `DELETE`, `DDL` on production DB | Isolated Backup Runner Secret Store |
| **`backup-vault-writer`** (Storage Upload IAM Role) | `s3:PutObject`, `s3:PutObjectRetention` (append-only upload with `COMPLIANCE` lock) | **DENY** `s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:PutBucketLifecycle`, `s3:BypassGovernanceRetention`, `s3:GetObject` | Isolated Backup Runner (never present on App or DB hosts) |
| **`recovery-break-glass`** (Clean-Room Restore Principal) | `s3:GetObject` (read-only from immutable vault) + HSM/offline decryption passphrase | Disabled during normal operation; requires **dual-custody approval + hardware MFA** | Offline Sealed Vault / HSM Quorum |

---

## 4. Backup Encryption & Tamper-Detection Specification

1. **Operational Script (`scripts/security-ops/encrypted-backup-and-verify.sh`):**
   - Stage 1: Consistent read-only snapshot over TLS (`PGSSLMODE=verify-full pg_dump` or `sqlcmd -N ... WITH COPY_ONLY, CHECKSUM`).
   - Stage 2: Strong symmetric encryption (`openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000 -md sha256`) using a `0400`-protected >= 32-byte key file, immediately followed by `shred -u -z` of plaintext staging dumps.
   - Stage 3: Generates `.enc.sha256` sidecar and `.manifest.json` recording `backupId`, `createdAtUtc`, `cipher`, `kdfIterations`, `ciphertextBytes`, `ciphertextSha256`, and `retainUntilUtc`.
   - Stage 4: Uploads ciphertext and manifest via write-only credentials with `COMPLIANCE` Object Lock.
   - Stage 5: Re-computes `SHA-256`, decrypts to ephemeral scratch path, restores into an isolated scratch DB, executes row integrity queries, and shreds temporary files via `EXIT` trap.
   - Safe validation check: `./scripts/security-ops/encrypted-backup-and-verify.sh --dry-run` (verified `exit 0` with zero side effects).
2. **Automated Cryptographic Verification (`Wave3ResilienceVerificationTest#W3-BKP-01`):**
   - Exports live seeded `Account` records (including BCrypt hashes and roles) from `AccountDAO`.
   - Encrypts using authenticated `AES/GCM/NoPadding` (256-bit key, 12-byte CSPRNG IV, AAD) and writes a `SHA-256` manifest to JUnit `@TempDir`.
   - Proves flipping **1 single byte** of ciphertext triggers **both** `SHA-256` manifest mismatch AND `AEADBadTagException` (fail-closed rejection of tampered backups).
   - Decrypts untouched ciphertext, restores into an isolated H2 clean-room table (`jdbc:h2:mem:backup_restore_verify`), and asserts **100% row-for-row, SHA-256 dataset digest, and BCrypt hash integrity**.

---

## 5. Step-by-Step Clean-Room Restore & Verification Drill

Execute this procedure during both **scheduled quarterly DR drills** and **real ransomware incidents**:

### Phase A — Pre-Restore Containment & Forensic Preservation
1. **Isolate compromised hosts** (detach from VPC / block ingress & egress) — **DO NOT** power off immediately if volatile RAM forensics are required, and **NEVER delete logs** (`SECURITY_AUDIT`, `journald`, DB audit logs, VPC Flow Logs).
2. **Identify last known-clean backup point** prior to initial intrusion timestamp (`T_compromise`) by reviewing `SECURITY_AUDIT` and immutable backup manifests (`*.manifest.json`).
3. **Never restore over compromised infrastructure.** Provision a brand-new, network-isolated **Clean-Room VPC/Subnet**.

### Phase B — Clean-Room Database Provisioning & Cryptographic Verification
4. Provision a fresh patched SQL Server / PostgreSQL instance in the isolated clean-room private subnet with TLS enabled (`encrypt=true` / `sslmode=verify-full`).
5. Activate dual-custody `recovery-break-glass` credentials and pull the target `<backupId>.enc`, `<backupId>.enc.sha256`, and `<backupId>.manifest.json` from the immutable WORM vault.
6. Verify cryptographic integrity BEFORE decryption:
   ```bash
   sha256sum -c <backupId>.enc.sha256
   ```
   - If the checksum fails, **STOP immediately**, log tampering evidence, and step back to the preceding verified immutable snapshot.
7. Decrypt the verified archive inside an encrypted ephemeral directory (`umask 077`):
   ```bash
   openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 \
     -pass file:/run/break-glass/backup-aes256.key \
     -in <backupId>.enc -out /run/restore-work/<backupId>.raw.dump
   ```
8. Restore into the clean-room database (`pg_restore --exit-on-error` or `RESTORE DATABASE ... WITH CHECKSUM, RECOVERY`), then immediately `shred -u -z` the decrypted dump file.

### Phase C — Post-Restore Integrity, Least-Privilege & Forced Credential Hygiene
9. Validate database integrity across all 5 application tables:
   - Confirm expected row counts and no rogue `ROLE_ADMIN` accounts in `Accounts`, `Accounts_Roles`, `roles`.
   - Inspect `Accounts` for unauthorized recent modifications after `T_compromise`.
   - **Purge ALL active sessions & OTPs** so attackers cannot replay stolen pre-incident tokens:
     ```sql
     DELETE FROM refreshtoken;
     UPDATE Verification SET active = 0 WHERE active = 1;
     ```
10. Apply `scripts/security-ops/db-least-privilege.sql` with a **brand-new** `auth_app_svc` password and verify `0` admin/DDL privileges via the post-provisioning audit query.

### Phase D — Clean Application Rebuild, Forced Secret Rotation & Verification
11. Rebuild the application JAR in a clean CI runner from the verified Git commit, verify Maven Enforcer + CycloneDX SBOM (`security-reports/sbom-cyclonedx.json`) + JAR `SHA-256`, and deploy via `scripts/security-ops/non-root-systemd.service` on newly baked OS hosts.
12. Rotate **100% of runtime secrets** prior to startup (see `INCIDENT_RESPONSE_PLAYBOOK.md` Section 4):
    - Generate a **brand-new 256-bit `JWT_SECRET`** (leave `JWT_PREVIOUS_SECRET` empty so 100% of pre-incident Access JWTs are invalidated instantly!).
    - Rotate `DB_PASSWORD`, `MAIL_PASSWORD`, and any CI/CD / GitHub tokens.
13. Start the service with `SPRING_PROFILES_ACTIVE=prod` and verify:
    - `ProductionSecurityValidator` passes cleanly.
    - `/actuator/health` returns `200 UP` (with `show-details=never`).
    - Synthetic smoke login, token refresh rotation, and `/users/me` succeed; pre-incident JWTs return `401` and pre-incident refresh tokens return `403`.
14. Cut over DNS / load balancer to the clean-room environment and maintain heightened SIEM monitoring for 72 hours.

---

## 6. Drill Cadence & Success Criteria

| Drill Type | Frequency | Acceptance Criterion |
| :--- | :--- | :--- |
| Automated Backup + Scratch Restore (`encrypted-backup-and-verify.sh`) | Every daily backup run | Exit `0`, SHA-256 verified, row counts valid, `0` plaintext remnants |
| Automated CI Cryptographic & H2 Clean-Room Test (`W3-BKP-01`) | Every commit & PR | `PASS` (1-byte tamper rejected with `AEADBadTagException`, 100% restored row/hash match) |
| Full End-to-End Clean-Room Tabletop & Live Cutover Drill | Quarterly | Measured RTO `<= 60 min`, RPO `<= 15 min`, full post-drill audit report signed |
