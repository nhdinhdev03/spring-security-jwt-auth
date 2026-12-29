# Pre-Deployment Security Checklist

- [ ] **Zero Unresolved Critical/High Findings:** All Critical and High vulnerabilities remediated and verified by automated tests (or backed by signed `ACCEPTED RISK`).
- [ ] **Secrets Clean:** Zero secrets in `HEAD` or uncommitted files; `.gitignore` blocks `.env*`, `*.pem`, `*.key`, `*.p12`, `*.jks`, and local override properties.
- [ ] **Fail-Closed Production Profile:** Ephemeral JWT signing keys, dev OTP response fields, H2 web console, and verbose debug flags are strictly disabled in `prod`.
- [ ] **Actuator & Docs Locked Down:** Only `/actuator/health` (with `show-details=never`) is public; all other Actuator endpoints require administrative role or internal management port; Swagger/OpenAPI disabled or gated in production as policy requires.
- [ ] **Error Sanitization:** `server.error.include-stacktrace=never` and centralized `@RestControllerAdvice` verified not to leak SQL, class names, or raw tokens.
- [ ] **Transport & Browser Headers:** TLS enforced; `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy` emitted.
- [ ] **CORS Restricted:** Explicit origin allow-list configured; wildcard `*` rejected whenever `allowCredentials=true`.
- [ ] **Rate Limiting Active:** Login, signup, OTP, password reset, and token refresh endpoints enforce request rate limits (`429` + `Retry-After`) without trusting unverified `X-Forwarded-For`.
- [ ] **Database Schema & Privilege Check:** `ddl-auto=validate` (or Flyway/Liquibase migrations tested with rollback plan); application DB user lacks `DDL`/`DROP` superuser privileges where applicable.
- [ ] **All Automated Gates Green:** Unit, integration, and security regression tests pass (`BUILD SUCCESS`).
