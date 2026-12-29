# Frontend & Browser Client Security Reference

## 1. DOM-Based & Stored XSS Prevention
- **Never sink untrusted API/OpenAPI data into `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write`.** Build DOM nodes via `document.createElement` and assign user/server strings strictly through `.textContent`.
- Validate dynamic URLs before assigning to `element.href` or `window.location`: parse with `new URL(input, window.location.origin)` and enforce `protocol === "http:" || protocol === "https:"` to block `javascript:` and `data:` URI execution.

## 2. Token Storage & Credential Hygiene
- **Avoid `localStorage` and `sessionStorage` for production session tokens:** Any single XSS vector can exfiltrate Web Storage tokens silently. Prefer in-memory JavaScript state paired with `HttpOnly; Secure; SameSite=Strict` refresh cookies (with CSRF protection), or pure volatile memory for interactive developer consoles.
- Set `autocomplete="off"` and `spellcheck="false"` on manual token/secret inputs so browsers do not persist bearer tokens in autofill databases.
- Never log raw JWTs, refresh tokens, passwords, or OTP codes via `console.log`.

## 3. Content Security Policy (CSP) & Subresource Integrity
- Pair frontend static assets with a strict `Content-Security-Policy` (`default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`). Migrate inline scripts to external hashed/nonced bundles when feasible.
- Avoid loading unpinned third-party CDN scripts without `integrity="sha384-..."` (`SRI`) and `crossorigin="anonymous"`.
