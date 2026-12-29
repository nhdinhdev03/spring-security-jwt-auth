# Technology Adapter — React & Modern Browser Frontends (`react`)

**Stack Prefix:** `REACT`  
**Lazy-Loaded Deep Reference:**
- DOM XSS, CSP, Subresource Integrity, browser credential storage: [../references/frontend-security.md](../references/frontend-security.md)

---

## 1. Detection
Activate this adapter **only** when `scripts/detect-stack.{ps1,sh}` detects:
- `package.json` (or `*/package.json`) declaring `react`, `react-dom`, `next`, or `@remix-run/react`.
- Component source files (`**/*.jsx`, `**/*.tsx`) or bundler configs (`vite.config.*`, `next.config.*`).

---

## 2. Security Checklist
Verify every control below alongside [../references/frontend-security.md](../references/frontend-security.md):
- [ ] **Zero Raw HTML Sinks:** Render dynamic content via standard JSX text expressions (`{value}`), never `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, or `document.write`. Where rich HTML is strictly required, sanitize immediately before render with `DOMPurify.sanitize(dirty, { USE_PROFILES: { html: true } })`.
- [ ] **URL Scheme Allow-Listing:** Validate user- or API-supplied URLs passed to `href`, `src`, `formAction`, or `window.location` so only `https:` and `http:` (or relative `/`) schemes render — blocking `javascript:` and `data:text/html` payloads.
- [ ] **Public Env Bundle Hygiene:** Never place server secrets, private API keys, or JWT signing keys in `REACT_APP_*`, `VITE_*`, or `NEXT_PUBLIC_*` variables (which compile directly into public JavaScript bundles).
- [ ] **Session & Token Storage:** Keep short-lived access tokens in volatile JavaScript memory rather than `localStorage` or `sessionStorage`; pair refresh flows with `HttpOnly; Secure; SameSite=Strict` cookies and CSRF protection.
- [ ] **Reverse Tabnabbing & Framing:** Ensure external links (`target="_blank"`) include `rel="noopener noreferrer"` and deploy strict CSP (`default-src 'self'; object-src 'none'; frame-ancestors 'none'`).
- [ ] **Open Redirect Prevention:** Validate post-login `redirect` / `returnTo` query parameters to strictly same-origin relative paths (`path.startsWith('/') && !path.startsWith('//')`).

---

## 3. Vulnerability Patterns

| Finding ID | Severity | Pattern / Sink | Root Cause & Remediation |
| :--- | :--- | :--- | :--- |
| `REACT-INJ-001` | High | `<div dangerouslySetInnerHTML={{ __html: userContent }} />` without `DOMPurify.sanitize(...)` | Replace `dangerouslySetInnerHTML` with JSX text binding `<div>{userContent}</div>` or wrap strictly in `DOMPurify.sanitize(userContent)`. |
| `REACT-INJ-002` | High | `<a href={profile.website}>` or `window.location.href = queryParam` without protocol validation | Parse with `new URL(raw, window.location.origin)` and allow only `http:` / `https:`; reject `javascript:` and `//evil.example` open redirects. |
| `REACT-SEC-001` | Critical | Secret key assigned to `VITE_API_SECRET`, `REACT_APP_PRIVATE_KEY`, `NEXT_PUBLIC_SECRET`, or hardcoded in `.tsx`/`.jsx` | Move privileged calls behind a backend BFF/API endpoint holding the secret in server-only env vars, and rotate exposed keys immediately. |
| `REACT-AUTH-001` | Medium | `localStorage.setItem('accessToken', jwt)` / `localStorage.setItem('refreshToken', rt)` in production auth client | Store access tokens in React memory context/closure and issue refresh tokens via `HttpOnly; Secure; SameSite=Strict` cookies. |
| `REACT-CFG-001` | Medium | Unpinned external `<script src="https://cdn...">` without Subresource Integrity (`integrity="sha384-..."`) or permissive `unsafe-eval` CSP | Bundle dependencies locally with lockfile integrity or pin `integrity` + `crossorigin="anonymous"` under strict CSP. |

---

## 4. Secure Configuration

```tsx
// Safe Text & Validated External Link Component Pattern (React / TypeScript)
import React from 'react';

function toSafeHref(candidate: string): string {
  try {
    const parsed = new URL(candidate, window.location.origin);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.href;
    }
  } catch {
    // Fall through to safe fallback
  }
  return '#';
}

export function UserCommentCard({ author, comment, website }: { author: string; comment: string; website?: string }) {
  return (
    <article>
      <h3>{author}</h3>
      {/* JSX auto-escapes text nodes — immune to stored/reflected HTML injection */}
      <p>{comment}</p>
      {website && (
        <a href={toSafeHref(website)} target="_blank" rel="noopener noreferrer">
          Website
        </a>
      )}
    </article>
  );
}
```

---

## 5. Test Strategy
- **Framework:** `Vitest` or `Jest` with `@testing-library/react`.
- **Required Regression Coverage:**
  1. Render components with adversarial XSS strings (`<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`) and assert zero executable `<img>`/`<svg>`/`<script>` elements are injected into the DOM container.
  2. Render user link props with `javascript:alert(1)` and `data:text/html,...` and assert `href` normalizes to `#`.
  3. Static scan verification ensuring zero `REACT_APP_*` / `VITE_*` / `NEXT_PUBLIC_*` secrets and zero unapproved `dangerouslySetInnerHTML` usages exist in production source trees.

---

## 6. Verification Commands

```powershell
# Windows PowerShell 5.1+
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/detect-stack.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/secret-scan.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/static-analysis.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/dependency-audit.ps1 .
```

```bash
# Linux / macOS / Git Bash
bash skills/security-engineering/scripts/detect-stack.sh .
bash skills/security-engineering/scripts/secret-scan.sh .
bash skills/security-engineering/scripts/static-analysis.sh .
bash skills/security-engineering/scripts/dependency-audit.sh .
```
