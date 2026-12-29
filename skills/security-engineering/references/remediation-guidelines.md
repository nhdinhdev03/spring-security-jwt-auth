# Security Remediation Engineering Guidelines

## 1. Golden Rules of Security Patching
1. **Fix the Root Cause Once:** Locate the shared trust boundary (filter, token provider, repository query, `@RestControllerAdvice`, DTO constraint) rather than scattering ad-hoc `if` checks across callers.
2. **Preserve Contracts & Business Logic:** Keep URL paths, HTTP methods, and documented JSON fields intact unless the contract itself is the vulnerability (e.g., redacting an exposed secret field).
3. **Zero Security Theater:** Never silence a failing test by loosening `.authenticated()`, disabling CSRF/CORS protections blindly, catching and ignoring security exceptions, or hardcoding fallback secrets.
4. **Transaction Awareness on Security Counters:** When persisting failed OTP attempts, login lockouts, or refresh-token compromise revocations, ensure rolling back or returning `4xx` does **not** roll back the security state mutation (`noRollbackFor` or returning `ResponseEntity` cleanly).
5. **Constant-Time & Atomic Primitives:** Use `MessageDigest.isEqual` for secret/OTP comparisons and atomic conditional SQL updates (`UPDATE ... WHERE id = :id AND revoked = false`) for single-use token consumption.

## 2. Mandatory Post-Fix Verification Loop
- Write a dedicated automated regression test that **fails** against the vulnerable logic and **passes** with the fix.
- Re-run the entire existing test suite to confirm zero functional regressions.
- Check performance impact (ensure fixes do not introduce extra password-hashing passes, N+1 queries, or unbounded in-memory maps).
