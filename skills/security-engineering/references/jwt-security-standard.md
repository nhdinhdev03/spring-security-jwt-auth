# Enterprise JWT & Refresh Token Security Standard

## 1. Signing Algorithms & Secret Management
- **Algorithm Selection:** Use `RS256` / `ES256` when multiple downstream microservices verify tokens issued by a central auth service (verifiers hold only public keys). Use `HS256` only when a single service both signs and verifies tokens, with a cryptographically random secret >= **256 bits (32 bytes)**.
- **Algorithm Pinning:** Always verify `jws.getHeader().getAlgorithm()` equals the single expected algorithm. Reject `alg: none` and unexpected HMAC/RSA variants.
- **Production Fail-Closed:** Never fall back to a default or random ephemeral secret in production profiles; abort startup (`IllegalStateException`) if `JWT_SECRET` / keypair is missing or under-sized.
- **Zero-Downtime Key Rotation:** Support an active signing key (`kid=current`) and an optional verification-only fallback key (`previous-secret`) during rotation windows.

## 2. Mandatory Access JWT Claims & Validation
Every issued Access JWT must include and validate:
- `jti`: Unique `UUID` per token (prevents identical ciphertexts within the same second and enables per-token revocation).
- `iss`: Expected service issuer (`requireIssuer(...)`).
- `aud`: Expected target audience (`requireAudience(...)`).
- `sub`: Canonical immutable account identifier.
- `iat` & `exp`: Short lifetime (5–15 minutes for access tokens) with bounded clock skew (`<= 30–60s`).
- `token_type`: Explicit `"access"` claim verified on parse to prevent refresh/reset token confusion.
- `ug` (User Generation / Token Version): Monotonic per-user counter allowing O(1) sub-second revocation of all prior user tokens upon password change, password reset, or security compromise.

## 3. Refresh Token Lifecycle, Hashing & Reuse Detection
- **Opaque High-Entropy Secret:** Mint 32-byte (`256-bit`) `SecureRandom` Base64URL tokens.
- **Hash at Rest:** Store only `SHA-256(rawToken)` in the database alongside `accountId`, `familyId`, `revoked`, and `expiryDate`.
- **Atomic Rotation:** On `/refreshtoken`, atomically transition `revoked = false -> true` (`UPDATE ... WHERE id = :id AND revoked = false`). If affected rows `!= 1`, treat as replay/race.
- **Family Reuse Detection:** If an already-revoked token in `familyId` is presented, assume token theft: immediately delete/revoke all refresh tokens for that account, increment the user's token generation (`ug`) to invalidate active Access JWTs, emit a `REFRESH_TOKEN_REUSE_DETECTED` audit event, and return `403 Forbidden` (without echoing the token value).
