# Production Runtime Security Checklist

- [ ] **Environment Configuration:** `SPRING_PROFILES_ACTIVE=prod` set; secrets injected via secret manager or protected OS environment variables (never command-line `-D` args visible in `ps`).
- [ ] **TLS & Reverse Proxy:** HTTPS enforced end-to-end or at trusted ingress; `server.forward-headers-strategy` / `trust-forwarded-headers` enabled *only* when ingress strips untrusted client `X-Forwarded-*` headers.
- [ ] **Distributed State Readiness:** In multi-instance deployments, in-memory rate limiters and JWT revocation stores are backed by a shared low-latency store (e.g., Redis) with TTL eviction.
- [ ] **Database Hardening:** Encrypted JDBC connections (`encrypt=true`), bounded HikariCP pool limits, `ddl-auto=validate`, automated backups, and indexes on authentication/token lookup columns.
- [ ] **Structured Security Audit Logging:** Login failures, lockouts, privilege-escalation blocks, password changes, and refresh-token reuse events emit structured audit logs without leaking secrets or unmasked PII.
- [ ] **Dependency & Container Hygiene:** Non-root container user, minimal JRE base image, zero unpatched Critical/High CVEs in runtime dependencies.
