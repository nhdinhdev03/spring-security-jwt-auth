# Defensive Penetration & Security Verification Methodology

All security testing must be executed **strictly against authorized local, test, or staging environments using synthetic test fixtures**—never destructive floods, credential harvesting, or unauthorized external targets.

## 1. Test Suite Design Matrix (Minimum 30 Attack-Surface Categories)
Build reproducible `JUnit 5` + `MockMvc` / `WebTestClient` verification cases covering:
1. **Authentication Bypass:** Missing, blank, `Basic`, or malformed `Authorization` headers across every protected route (`401`).
2. **JWT Cryptographic Integrity:** `alg: none`, unexpected algorithms (`HS512`/`RS256` swap), wrong signing key, payload `sub`/role tampering (`401`).
3. **JWT Claims Enforcement:** Expired token, missing `exp`, wrong `iss`, wrong `aud`, wrong `token_type`, oversized token DoS (`401`), and dual-key rotation validity (`200`).
4. **Refresh Token Lifecycle:** Hashed DB storage proof, single-use rotation, replay detection revoking entire family + active JWTs (`403` + `401`), error message non-disclosure, and multi-threaded concurrent refresh race testing (`ExecutorService` + `CountDownLatch`).
5. **Credential Change & Lock Revocation:** Immediate invalidation of active JWTs and refresh tokens after password change, password reset, logout, or account lock.
6. **Brute-Force & Enumeration:** OTP lockout after N wrong guesses, cross-purpose OTP rejection, uniform `401` on wrong password for locked/unverified/nonexistent accounts, login failure lockout (`429` + `Retry-After`), IP rate limit + `X-Forwarded-For` spoofing rejection.
7. **Authorization (RBAC, BOLA, BOPLA):** Self-assigned admin role block (`403`), non-admin access to admin endpoints (`403`), DTO redaction of passwords & active OTPs, pagination upper-bound enforcement.
8. **Injection, CORS & Transport Headers:** SQLi payload neutralization, JSON `nosniff` & DOM XSS sink verification, untrusted CORS `Origin` rejection, CSP/HSTS/Frame/Referrer/Permissions headers, Actuator lockdown, and malformed JSON stacktrace suppression.

## 2. Mandatory Evidence Standard
Every recorded test case must link directly to an executable test method, its inputs, expected HTTP status/headers/DB state, pre-fix behavior, post-fix result (`PASS`/`FAIL`/`BLOCKED`), and remediation commit/file.
