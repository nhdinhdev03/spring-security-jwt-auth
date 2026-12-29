# API Security Reference (OWASP API Security Top 10 — 2023)

## 1. Input Validation & Mass Assignment Prevention
- Annotate every `@RequestBody` with `@Valid` on dedicated request DTOs (`@NotBlank`, `@Size`, `@Email`, `@Pattern`). Never bind HTTP payloads directly to `@Entity` classes.
- Normalize identifiers at ingress (`trim()`, lowercase emails with `Locale.ROOT`) before uniqueness checks and persistence.
- Cap HTTP request sizes (`server.tomcat.max-http-form-post-size`, `spring.servlet.multipart.max-request-size`) to prevent memory exhaustion.

## 2. Output Filtering & BOPLA Defense
- Never serialize sensitive entity columns (`password`, raw `otp`/`code`, hashed refresh tokens, internal audit notes). Prefer dedicated response DTOs (`UserDto`) or `@JsonIgnore` with masked summary properties.
- Enforce `Content-Type: application/json` with `X-Content-Type-Options: nosniff` so JSON payloads containing HTML characters cannot be interpreted as executable HTML documents by browsers.

## 3. Rate Limiting & Resource Consumption
- Apply sliding-window or token-bucket limits keyed by client IP + route on authentication, OTP, and expensive search routes.
- **Header Spoofing Defense:** Ignore `X-Forwarded-For` / `X-Real-IP` unless running behind a verified reverse proxy explicitly enabled via configuration (`trust-forwarded-headers=true`).
- Cap pagination parameters (`Math.min(Math.max(1, size), MAX_PAGE_SIZE)`) on every list endpoint.

## 4. Injection, Path Traversal & SSRF Controls
- Use parameterized Spring Data JPA derived queries or `@Query` with `:namedParam` bindings exclusively.
- If handling file uploads/downloads: validate canonical paths (`path.normalize().startsWith(baseDir)`), verify MIME magic bytes, generate server-side UUID filenames, and store outside webroot.
- If fetching remote URLs: enforce HTTPS, DNS-resolved IP validation (block loopback, RFC 1918, and cloud metadata `169.254.169.254`), and disable automatic redirects.
