# Authentication & Authorization Engineering Reference

## 1. Password Policy & Hashing
- Hash passwords exclusively with `BCryptPasswordEncoder` (cost 10–12) or `Argon2PasswordEncoder` (`Argon2id`).
- Enforce length `8–64` characters (avoid exceeding BCrypt's 72-byte UTF-8 truncation limit unless pre-hashed or using Argon2id) with character-class diversity or breached-password checks.
- On password change or reset: require current password or single-use reset OTP, update hash transactionally, and **revoke all existing refresh tokens and access tokens** for the account.

## 2. Anti-Enumeration & Timing Equalization
- **Uniform Login Errors:** Return `401 Invalid credentials.` for both unknown identifiers and wrong passwords. Execute a dummy BCrypt check (`encoder.matches(input, precomputedDummyHash)`) when the user lookup returns empty.
- **Password-First Status Checks:** Verify the password *before* returning `AccountNotVerified` or `AccountLocked` responses so attackers cannot probe account states without valid credentials.
- **Recovery Endpoints:** `/forgot-password` and `/regenerate-otp` must return identical `200 OK` neutral messages regardless of whether the target email exists.

## 3. OTP & Brute-Force Controls
- Generate codes via `java.security.SecureRandom`.
- Store `purpose` (`VERIFY_ACCOUNT` vs `RESET_PASSWORD`), `expiresAt`, `attemptCount`, and `active`.
- Compare codes with `MessageDigest.isEqual` and increment `attemptCount` on failure in a transaction that commits even when returning `400 Bad Request`; permanently deactivate the code once `attemptCount >= 5`.
- Combine per-account consecutive login failure lockouts (`429` + `Retry-After`) with per-IP endpoint rate limiting.

## 4. Role-Based & Object-Level Authorization
- Block self-assigned elevated roles during public registration unless the authenticated caller holds `ROLE_ADMIN`.
- Enforce BOLA/IDOR checks on every `/users/{id}` or resource mutation by comparing the target owner ID against `@AuthenticationPrincipal` (not client-supplied DTO fields).
