-- =============================================================================
-- scripts/security-ops/db-least-privilege.sql
-- Wave 3 — Parameterized Database Least-Privilege Provisioning Reference
-- Target Application: spring-security-jwt-auth (Spring Boot 3 / JPA)
--
-- SECURITY POLICY ENFORCED:
--   1. Dedicated runtime service principal (e.g., auth_app_svc) — NEVER sa,
--      root, admin, administrator, dbo, or postgres (enforced at startup by
--      ProductionSecurityValidator).
--   2. Runtime principal receives ONLY DML permissions:
--        GRANT SELECT, INSERT, UPDATE, DELETE
--      strictly scoped to the 5 application tables:
--        Accounts, Accounts_Roles, roles, Verification, refreshtoken
--   3. Destructive & schema-mutating DDL capabilities are explicitly blocked:
--        DENY ALTER, DROP, TRUNCATE, CONTROL (plus TAKE OWNERSHIP / CREATE *)
--   4. Zero membership in sysadmin, securityadmin, dbcreator, db_owner,
--      db_ddladmin, db_securityadmin, or PostgreSQL SUPERUSER / CREATEDB.
--   5. Separation of duties: schema migrations (JPA validate in prod; DDL via
--      separate migration principal during controlled deployment windows) and
--      encrypted backups (read-only backup principal) never share runtime creds.
--
-- NEVER hardcode production passwords in this file. Pass all secrets at runtime
-- via sqlcmd variables (-v) or psql variables (-v) from a secret manager.
-- =============================================================================


-- =============================================================================
-- PART A: MICROSOFT SQL SERVER (T-SQL / sqlcmd Parameterized Template)
-- =============================================================================
-- Usage (sqlcmd with TLS encryption enforced):
--   sqlcmd -S tcp:<db-host>,1433 -N -C -U <dba_bootstrap_admin> \
--     -v AppDbName="authprod" \
--     -v AppRuntimeLogin="auth_app_svc" \
--     -v AppRuntimePassword="<strong-random-32+char-secret>" \
--     -i scripts/security-ops/db-least-privilege.sql
-- =============================================================================

/*
:setvar AppDbName "authprod"
:setvar AppRuntimeLogin "auth_app_svc"
*/

USE [master];
GO

-- 1. Create server-level SQL login with password policy & expiration enforcement
--    (Prefer Entra ID / Managed Identity CONTAINED DATABASE USER where supported).
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$(AppRuntimeLogin)')
BEGIN
    CREATE LOGIN [$(AppRuntimeLogin)]
        WITH PASSWORD = N'$(AppRuntimePassword)',
             DEFAULT_DATABASE = [$(AppDbName)],
             CHECK_POLICY = ON,
             CHECK_EXPIRATION = OFF;
END
GO

-- Verify zero server-level administrative roles (zero sysadmin / serveradmin / securityadmin)
IF IS_SRVROLEMEMBER('sysadmin', '$(AppRuntimeLogin)') = 1
    OR IS_SRVROLEMEMBER('securityadmin', '$(AppRuntimeLogin)') = 1
    OR IS_SRVROLEMEMBER('serveradmin', '$(AppRuntimeLogin)') = 1
    OR IS_SRVROLEMEMBER('dbcreator', '$(AppRuntimeLogin)') = 1
BEGIN
    RAISERROR('SECURITY VIOLATION: Runtime DB login must NEVER hold server-level admin roles.', 16, 1);
END
GO

USE [$(AppDbName)];
GO

-- 2. Create database-scoped user mapped to the login and dedicated least-privilege role
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$(AppRuntimeLogin)')
BEGIN
    CREATE USER [$(AppRuntimeLogin)] FOR LOGIN [$(AppRuntimeLogin)] WITH DEFAULT_SCHEMA = [dbo];
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_auth_app_runtime' AND type = 'R')
BEGIN
    CREATE ROLE [role_auth_app_runtime] AUTHORIZATION [dbo];
END
GO

-- Ensure user is NOT in db_owner, db_ddladmin, db_securityadmin, or db_accessadmin
IF IS_ROLEMEMBER('db_owner', '$(AppRuntimeLogin)') = 1
BEGIN
    ALTER ROLE [db_owner] DROP MEMBER [$(AppRuntimeLogin)];
END
IF IS_ROLEMEMBER('db_ddladmin', '$(AppRuntimeLogin)') = 1
BEGIN
    ALTER ROLE [db_ddladmin] DROP MEMBER [$(AppRuntimeLogin)];
END
IF IS_ROLEMEMBER('db_securityadmin', '$(AppRuntimeLogin)') = 1
BEGIN
    ALTER ROLE [db_securityadmin] DROP MEMBER [$(AppRuntimeLogin)];
END
GO

-- 3. Grant ONLY SELECT, INSERT, UPDATE, DELETE on the 5 application tables
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::[dbo].[Accounts]       TO [role_auth_app_runtime];
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::[dbo].[Accounts_Roles] TO [role_auth_app_runtime];
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::[dbo].[roles]          TO [role_auth_app_runtime];
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::[dbo].[Verification]   TO [role_auth_app_runtime];
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::[dbo].[refreshtoken]   TO [role_auth_app_runtime];
GO

-- 4. Explicitly DENY destructive DDL & ownership escalation
--    Note: In T-SQL, DENY ALTER on an object/schema blocks ALTER TABLE, DROP TABLE,
--    and TRUNCATE TABLE; combined with DENY CONTROL and database-level DDL denies,
--    this enforces DENY ALTER, DROP, TRUNCATE, CONTROL across the entire database.
DENY ALTER, CONTROL, TAKE OWNERSHIP, VIEW DEFINITION ON OBJECT::[dbo].[Accounts]       TO [role_auth_app_runtime];
DENY ALTER, CONTROL, TAKE OWNERSHIP, VIEW DEFINITION ON OBJECT::[dbo].[Accounts_Roles] TO [role_auth_app_runtime];
DENY ALTER, CONTROL, TAKE OWNERSHIP, VIEW DEFINITION ON OBJECT::[dbo].[roles]          TO [role_auth_app_runtime];
DENY ALTER, CONTROL, TAKE OWNERSHIP, VIEW DEFINITION ON OBJECT::[dbo].[Verification]   TO [role_auth_app_runtime];
DENY ALTER, CONTROL, TAKE OWNERSHIP, VIEW DEFINITION ON OBJECT::[dbo].[refreshtoken]   TO [role_auth_app_runtime];

DENY ALTER, CONTROL, TAKE OWNERSHIP ON SCHEMA::[dbo] TO [role_auth_app_runtime];
DENY CREATE TABLE, CREATE VIEW, CREATE PROCEDURE, CREATE FUNCTION,
     CREATE SCHEMA, CREATE ROLE, BACKUP DATABASE, BACKUP LOG TO [role_auth_app_runtime];
GO

ALTER ROLE [role_auth_app_runtime] ADD MEMBER [$(AppRuntimeLogin)];
GO

-- 5. Post-provisioning audit query (SQL Server)
SELECT
    dp.name AS principal_name,
    perm.state_desc,
    perm.permission_name,
    COALESCE(OBJECT_NAME(perm.major_id), SCHEMA_NAME(perm.major_id), DB_NAME()) AS target_object
FROM sys.database_permissions AS perm
JOIN sys.database_principals AS dp
    ON perm.grantee_principal_id = dp.principal_id
WHERE dp.name IN (N'role_auth_app_runtime', N'$(AppRuntimeLogin)')
ORDER BY perm.state_desc, perm.permission_name, target_object;
GO


-- =============================================================================
-- PART B: POSTGRESQL 14+ (psql Parameterized Reference Template)
-- =============================================================================
-- Usage (psql with TLS verify-full enforced):
--   PGSSLMODE=verify-full psql -h <db-host> -p 5432 -U <dba_bootstrap_admin> -d authprod \
--     -v app_db_name="authprod" \
--     -v app_runtime_user="auth_app_svc" \
--     -v app_runtime_password="<strong-random-32+char-secret>" \
--     -f scripts/security-ops/db-least-privilege.sql
-- =============================================================================

/*
-- Execute inside PostgreSQL target database (:'app_db_name'):

-- 1. Create non-superuser, non-createdb, non-createrole runtime role & login
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_auth_app_runtime') THEN
        CREATE ROLE role_auth_app_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
    END IF;
END
$$;

-- Parameterized login creation via psql variables:
CREATE ROLE :"app_runtime_user" WITH
    LOGIN
    PASSWORD :'app_runtime_password'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    CONNECTION LIMIT 25
    IN ROLE role_auth_app_runtime;

-- Ensure runtime role Inherits ONLY role_auth_app_runtime
ALTER ROLE :"app_runtime_user" INHERIT;

-- 2. Lock down public schema creation rights (PostgreSQL defense-in-depth)
REVOKE ALL ON DATABASE :"app_db_name" FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM role_auth_app_runtime;
REVOKE CREATE ON SCHEMA public FROM :"app_runtime_user";

GRANT CONNECT ON DATABASE :"app_db_name" TO role_auth_app_runtime;
GRANT USAGE ON SCHEMA public TO role_auth_app_runtime;

-- 3. Revoke ALL default table privileges (including TRUNCATE, REFERENCES, TRIGGER),
--    then grant ONLY SELECT, INSERT, UPDATE, DELETE on the 5 application tables.
--    Non-owner status in PostgreSQL inherently enforces DENY ALTER, DROP, CONTROL,
--    and explicit REVOKE TRUNCATE blocks fast table wiping.
REVOKE ALL PRIVILEGES ON TABLE
    "Accounts",
    "Accounts_Roles",
    "roles",
    "Verification",
    "refreshtoken"
FROM role_auth_app_runtime, :"app_runtime_user";

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    "Accounts",
    "Accounts_Roles",
    "roles",
    "Verification",
    "refreshtoken"
TO role_auth_app_runtime;

REVOKE TRUNCATE, REFERENCES, TRIGGER ON TABLE
    "Accounts",
    "Accounts_Roles",
    "roles",
    "Verification",
    "refreshtoken"
FROM role_auth_app_runtime, :"app_runtime_user";

-- 4. Grant sequence USAGE/SELECT for GenerationType.IDENTITY columns
--    (roles.id, Verification.id, refreshtoken.id) without DDL rights
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO role_auth_app_runtime;

-- 5. Enforce statement & idle-transaction timeouts against DoS / lock exhaustion
ALTER ROLE :"app_runtime_user" SET statement_timeout = '10s';
ALTER ROLE :"app_runtime_user" SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE :"app_runtime_user" SET lock_timeout = '5s';

-- 6. Post-provisioning audit query (PostgreSQL)
SELECT grantee, table_schema, table_name, privilege_type
FROM information_schema.role_table_grants
WHERE grantee IN ('role_auth_app_runtime', :'app_runtime_user')
ORDER BY table_name, privilege_type;
*/
