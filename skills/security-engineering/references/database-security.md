# Database Security & Persistence Hardening Reference

## 1. Query Safety & Parameter Binding
- Use Spring Data JPA repository methods or parameterized JPQL (`@Param`) exclusively; never concatenate user input into `EntityManager.createQuery`, `createNativeQuery`, or `JdbcTemplate` SQL strings.
- Escape `%` and `_` wildcards when building user-driven `LIKE` search predicates to prevent wildcard amplification DoS.

## 2. Credential & Token Storage at Rest
- Passwords: adaptive salted hash (`BCrypt` / `Argon2id`) only.
- Refresh tokens & long-lived API keys: deterministic cryptographic digest (`SHA-256`) at rest so a database snapshot or read-only SQL leak cannot hijack active sessions.
- OTPs: short-lived, purpose-scoped, attempt-capped, or hashed when threat model requires protection against live read-replica inspection; purge expired rows lazily or on schedule.

## 3. Schema Integrity, Indexes & Connection Pooling
- Add explicit `@Index` definitions on high-frequency security lookups (`(account_id, active)` on verification tables, `account_id` and `expiryDate` on refresh token tables, unique constraints on `email` and `phone`).
- Use `spring.jpa.open-in-view=false` to prevent holding JDBC connections across view rendering and accidental lazy-loading leaks.
- Bound HikariCP pool limits (`maximum-pool-size`, `connection-timeout`) and set `spring.jpa.hibernate.ddl-auto=validate` in production alongside versioned migrations (Flyway/Liquibase) with tested rollback scripts.
- Connect using a least-privilege database role (`SELECT, INSERT, UPDATE, DELETE` on app tables; no superuser/`sa` or `xp_cmdshell` in production).
