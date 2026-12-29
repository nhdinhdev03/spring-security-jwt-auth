# REST API Security Review Checklist (OWASP API Top 10)

- [ ] **API1 — BOLA / IDOR:** Every endpoint taking an object ID or user identifier verifies ownership or administrative authority on the server side.
- [ ] **API2 — Broken Authentication:** Multi-identifier login prevents account shadowing; failed login & OTP attempts are counted and locked out; missing-user login performs dummy password hashing to equalize timing.
- [ ] **API3 — BOPLA / Mass Assignment:** Request DTOs strictly whitelist writable fields (never bind `@RequestBody` directly to JPA entities); responses redact password hashes, OTP codes, and internal flags.
- [ ] **API4 — Unrestricted Resource Consumption:** All collection endpoints enforce bounded pagination (`max page size`); payload body and multipart sizes are capped; BCrypt/Argon2 runs at most once per login.
- [ ] **API5 — BFLA:** Administrative controllers/methods carry explicit `@PreAuthorize` or route-level `hasRole(...)` checks, verified by negative tests with standard user tokens (`403`) and unauthenticated requests (`401`).
- [ ] **API6 — Sensitive Business Flows:** Registration, OTP generation, password recovery, and high-value actions enforce rate limiting and enumeration-neutral responses.
- [ ] **API7 — SSRF:** Any user-supplied URLs validate scheme (`https`), host allow-lists, and block private/link-local IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, etc.).
- [ ] **API8 — Security Misconfiguration:** Strict CORS origins, HTTP security headers, `Cache-Control: no-store` on auth responses, sanitized error responses, and locked-down Actuator endpoints.
- [ ] **API9 — Improper Inventory Management:** Every controller mapping is inventoried; deprecated or debug-only routes are removed or profile-gated.
- [ ] **API10 — Unsafe Consumption of APIs:** Outbound calls (SMTP, webhooks, OAuth providers) enforce TLS, timeouts, and output escaping.
