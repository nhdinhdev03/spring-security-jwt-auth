# Java & Spring Security Hardening Standard

## 1. SecurityFilterChain Architecture (Spring Security 6+)
- **Stateless REST APIs:** Configure `SessionCreationPolicy.STATELESS`, disable formLogin/httpBasic if unused, and attach custom filters in deterministic order:
  1. `RateLimitFilter` (reject floods before DB/crypto work)
  2. `JwtAuthenticationFilter` (single-parse token verification & revocation check)
  3. `UsernamePasswordAuthenticationFilter` / `AuthorizationFilter`
- **Fail-Closed Route Matching:** Declare explicit `permitAll()` rules first, explicitly gate `/actuator/**` (`hasRole("ADMIN")` except `/actuator/health`), and terminate with `.anyRequest().authenticated()`.
- **Method Security:** Enable `@EnableMethodSecurity` and annotate administrative controllers/methods with `@PreAuthorize("hasRole('ADMIN')")`.

## 2. CORS & CSRF Posture
- **CORS:** Parse configured origins, strip blanks and wildcards (`*`) whenever `allowCredentials(true)` is active, whitelist specific headers (`Authorization`, `Content-Type`, `Accept`, `Origin`, `X-Requested-With`), and set bounded preflight `maxAge`.
- **CSRF:** Safe to disable *only* when authentication relies strictly on explicit `Authorization: Bearer` headers (not ambient browser cookies). If cookies carry tokens (`HttpOnly; Secure; SameSite=Strict`), enforce CSRF tokens + strict Origin verification.

## 3. Mandatory HTTP Security Headers
Configure inside `http.headers(...)`:
- `X-Frame-Options: DENY` and `CSP: frame-ancestors 'none'` (anti-clickjacking)
- `X-Content-Type-Options: nosniff` (anti-MIME sniffing)
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Content-Security-Policy` restricting `default-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`
- `Cache-Control: no-store` on all responses carrying tokens, OTPs, or PII.

## 4. Actuator, DevTools & Error Handling
- Set `management.endpoints.web.exposure.include=health` and `management.endpoint.health.show-details=never`.
- Set `server.error.include-stacktrace=never`, `server.error.include-message=never`, `server.error.include-binding-errors=never`.
- Provide a `@RestControllerAdvice` handling `MethodArgumentNotValidException`, `HttpMessageNotReadableException`, `HttpRequestMethodNotSupportedException`, `DataIntegrityViolationException`, and generic `Exception` with sanitized client messages.
