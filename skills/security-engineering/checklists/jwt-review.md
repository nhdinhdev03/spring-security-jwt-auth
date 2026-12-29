# JWT & Refresh Token Security Review Checklist

- [ ] **Algorithm Pinning:** Verification parser enforces an explicit expected algorithm (`HS256`, `RS256`, or `ES256`) and rejects `alg: none` and algorithm-switching headers.
- [ ] **Key Entropy & Storage:** Symmetric HMAC keys are >= 256 bits (32 bytes) loaded from environment/secret manager; startup fails closed in production if missing or weak.
- [ ] **Key Rotation Support:** Verifier supports `kid` or dual-key verification (`current` + `previous` key) for zero-downtime key rotation.
- [ ] **Mandatory Claims Present & Validated:** `sub`, `iss`, `aud`, `iat`, `exp`, `jti`, and explicit `token_type` (`access`) are required on parse; bounded clock skew (`<= 60s`) configured.
- [ ] **Single-Parse Filter Execution:** Authentication filter parses and verifies the JWT signature once per request and extracts claims directly.
- [ ] **Oversized Token Guard:** Bearer tokens exceeding reasonable size (e.g., `4096` bytes) are rejected prior to cryptographic work.
- [ ] **No Sensitive Payload Claims:** Passwords, raw secrets, PII beyond minimal subject/identifier, and internal DB secrets are excluded from JWT claims.
- [ ] **Refresh Token Hashing:** Refresh tokens have >= 256 bits of `SecureRandom` entropy and are stored hashed (`SHA-256`) in persistent storage—never plaintext.
- [ ] **Atomic Rotation & Reuse Detection:** Refreshing consumes the current token atomically; replaying an already-consumed token revokes the entire token family and active user sessions.
- [ ] **Lifecycle Revocation & Restart Persistence:** Logout revokes `jti` + refresh token (and accepts empty non-JSON `POST /logout` bodies cleanly, mapping bad `Content-Type` to `415` instead of `500`); user token generation (`ug`) is **persisted in DB** (or mandatory Redis) so restarts never revive logged-out JWTs; password change, password reset, and account lock/disable invalidate all outstanding tokens immediately.
- [ ] **Production API Docs Guard:** Startup validator fails fast in `prod` if `swagger-ui.enabled` or `api-docs.enabled` is `true`.
- [ ] **Log & Error Hygiene:** Raw JWTs and refresh tokens are never written to application logs or echoed in error messages.
