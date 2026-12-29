# Technology Adapter — SQL Server & PostgreSQL (`sqlserver-postgresql`)

**Stack Prefix:** `DB`  
**Lazy-Loaded Deep Reference:**
- Query parameterization, credential hashing at rest, schema indexing & pooling: [../references/database-security.md](../references/database-security.md)

---

## 1. Detection
Activate this adapter **only** when `scripts/detect-stack.{ps1,sh}` detects database persistence signals:
- Java JDBC / JPA dependencies or connection strings: `mssql-jdbc`, `org.postgresql:postgresql`, `spring-boot-starter-data-jpa`, `jdbc:sqlserver:`, `jdbc:postgresql:`, or `jdbc:h2:`.
- Node.js database packages: `pg`, `mssql`, `tedious`, `prisma`, `@prisma/client`, `typeorm`, `sequelize`, `knex`.
- Schema / migration assets: `db/migration/*.sql`, `prisma/schema.prisma`, `liquibase`, or `*.sql` DDL/DML scripts.
- **When Absent:** If no database driver, ORM, or SQL asset exists in the repository, mark `database=NOT_CONFIGURED` (`NOT CONFIGURED`) and skip this adapter completely.

---

## 2. Security Checklist
Verify every control below alongside [../references/database-security.md](../references/database-security.md):
- [ ] **100% Parameterized Queries:** Use prepared statements / bound ORM parameters (`@Param`, `$1`, `@p1`); prohibit string concatenation in SQL/JPQL/T-SQL/PLpgSQL and dynamic `ORDER BY` without strict column allow-lists.
- [ ] **Runtime Least-Privilege DB Role:** Application connects as a dedicated service principal granted **only** `SELECT, INSERT, UPDATE, DELETE` on application tables — never `sa`, `postgres`, `root`, `sysadmin`, `db_owner`, `db_ddladmin`, or `SUPERUSER`, with explicit `DENY` / revocation on `DROP`, `ALTER`, `TRUNCATE`, and `xp_cmdshell`.
- [ ] **Encrypted Transport (TLS 1.2+/1.3):**
  - SQL Server: `encrypt=true;trustServerCertificate=false;` in production JDBC/ADO/Node strings.
  - PostgreSQL: `sslmode=verify-full` (or `ssl: { rejectUnauthorized: true }`).
- [ ] **Cryptographic Protection at Rest:** Adaptive password hashes (`BCrypt` cost >= 10 or `Argon2id`), `SHA-256` digests for refresh tokens/API keys, and Transparent Data Encryption (TDE) / volume encryption.
- [ ] **Controlled Schema Migrations & Pool Limits:** Run schema migrations under a separate CI migration account; lock runtime ORM to `validate` (`spring.jpa.hibernate.ddl-auto=validate`), set `open-in-view=false`, and bound connection pool timeouts.
- [ ] **Ransomware-Resilient Backups (3-2-1-1-0):** Encrypt logical/physical backups (`AES-256`), record `SHA-256` manifests, push to immutable/write-separated storage, and verify via isolated scratch-DB restore drills.

---

## 3. Vulnerability Patterns

| Finding ID | Severity | Pattern / Sink | Root Cause & Remediation |
| :--- | :--- | :--- | :--- |
| `DB-INJ-001` | Critical | Concatenated SQL/JPQL/T-SQL (`"SELECT ... WHERE email = '" + input + "'"` or `EXEC('...' + @user)`) | Use parameterized `PreparedStatement`, JPA `@Param`, `pg` `$1` array bindings, or `sp_executesql` with typed parameters. |
| `DB-CFG-001` | High | Runtime datasource configured as `sa`, `postgres`, `root`, or granted `db_owner` / `SUPERUSER` | Provision a dedicated runtime login/role restricted to `SELECT, INSERT, UPDATE, DELETE` and reject superuser names in production startup validation. |
| `DB-CFG-002` | High | `encrypt=false` or `trustServerCertificate=true` (SQL Server) / `sslmode=disable` (PostgreSQL) in production | Enforce TLS certificate verification (`encrypt=true;trustServerCertificate=false` / `sslmode=verify-full`). |
| `DB-SEC-001` | Critical | Hardcoded JDBC/connection URI password in config file or migration script | Inject `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD` via environment/secret manager with zero plaintext defaults in production. |
| `DB-RES-001` | Medium | `ddl-auto=update`/`create-drop` in production or unencrypted/untested DB backups | Lock production ORM to `validate`, adopt Flyway/Liquibase/Prisma migrations, and verify AES-256 encrypted backup restores regularly. |

---

## 4. Secure Configuration

```sql
-- PostgreSQL Least-Privilege Runtime Role Template (run via admin during provisioning)
CREATE ROLE app_runtime_svc WITH LOGIN PASSWORD '<INJECT_FROM_SECRET_MANAGER>' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE app_prod TO app_runtime_svc;
GRANT USAGE ON SCHEMA public TO app_runtime_svc;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_runtime_svc;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_runtime_svc;
-- Note: Zero CREATE, ALTER, DROP, or TRUNCATE privileges granted to runtime role.
```

```sql
-- SQL Server (T-SQL) Least-Privilege Runtime User Template
CREATE USER [app_runtime_svc] FOR LOGIN [app_runtime_svc] WITH DEFAULT_SCHEMA = [dbo];
GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::[dbo] TO [app_runtime_svc];
DENY ALTER, CONTROL, TAKE OWNERSHIP ON SCHEMA::[dbo] TO [app_runtime_svc];
```

---

## 5. Test Strategy
- **Verification Focus:**
  1. **SQLi Neutralization Tests:** Submit `' OR '1'='1`, `'; DROP TABLE users; --`, and `%_` wildcard payloads across login, search, and filter endpoints; verify parameterized execution treats inputs strictly as literal strings.
  2. **Least-Privilege Enforcement Test:** Connect an isolated ephemeral DB user granted only `SELECT, INSERT, UPDATE, DELETE`, verify CRUD succeeds, and assert `DROP TABLE` / `ALTER TABLE` throws an authorization `SQLException` / database permission error.
  3. **Production Config Validator Test:** Assert startup validator rejects `sa`/`postgres`/`root` usernames and unencrypted `jdbc:sqlserver:` (`trustServerCertificate=true` / `encrypt=false`) or `sslmode=disable` URLs in `prod`.
  4. **Encrypted Backup Integrity Test:** Verify `AES-256-GCM` backup + `SHA-256` manifest detects 1-byte tampering and restores cleanly into a scratch database.

---

## 6. Verification Commands

```powershell
# Windows PowerShell 5.1+
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/detect-stack.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/secret-scan.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/static-analysis.ps1 .
```

```bash
# Linux / macOS / Git Bash
bash skills/security-engineering/scripts/detect-stack.sh .
bash skills/security-engineering/scripts/secret-scan.sh .
bash skills/security-engineering/scripts/static-analysis.sh .
```
