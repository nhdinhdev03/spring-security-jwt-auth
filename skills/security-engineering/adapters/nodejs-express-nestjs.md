# Technology Adapter — Node.js, Express & NestJS (`nodejs-express-nestjs`)

**Stack Prefix:** `NODE`  
**Lazy-Loaded Deep References:**
- REST API BOLA/BOPLA, rate limiting, input validation: [../references/api-security.md](../references/api-security.md) & [../checklists/api-review.md](../checklists/api-review.md)
- JWT / OAuth2 / AuthN lifecycle (when `authentication=CONFIGURED`): [../references/jwt-security-standard.md](../references/jwt-security-standard.md) & [../references/authentication-authorization.md](../references/authentication-authorization.md)

---

## 1. Detection
Activate this adapter **only** when `scripts/detect-stack.{ps1,sh}` detects:
- `package.json` (or workspace `*/package.json`) declaring backend dependencies such as `express`, `@nestjs/core`, `@nestjs/platform-express`, `@nestjs/platform-fastify`, `fastify`, or `koa`.
- Node.js server entry files (`server.js`, `app.js`, `src/main.ts`, `index.mjs`) handling HTTP routes.
- Lockfiles (`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`).

---

## 2. Security Checklist
- [ ] **HTTP Security Headers & Fingerprinting:** Enable `helmet()` with explicit Content-Security-Policy and `app.disable('x-powered-by')`.
- [ ] **Strict CORS & Body Limits:** Configure `cors({ origin: allowedOrigins, credentials: true })` (never `origin: '*'` with `credentials: true`) and bound `express.json({ limit: '100kb' })` to prevent payload DoS.
- [ ] **Schema Validation & Prototype Pollution Defense:** Validate every `req.body`, `req.query`, and `req.params` via `zod`, `joi`, or NestJS `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true })`; never recursively merge untrusted JSON (`__proto__`, `constructor.prototype`).
- [ ] **JWT & Cookie Hardening (if `authentication=CONFIGURED`):** Verify `algorithms: ['HS256']` or `['RS256']` explicitly in `jsonwebtoken`/`jose`, require `issuer` and `audience`, fail startup if `process.env.JWT_SECRET` is missing/short, and mark auth cookies `httpOnly: true, secure: true, sameSite: 'strict'`.
- [ ] **Rate Limiting & Brute-Force Protection:** Apply `express-rate-limit` / `@nestjs/throttler` on `/auth/*`, OTP, and password-reset routes; verify `trust proxy` is disabled unless running behind a verified reverse proxy.
- [ ] **Command, Path & Query Safety:** Never pass user input to `eval`, `new Function`, or `child_process.exec`; use `execFile`/`spawn` with argument arrays and parameterized SQL/ORM queries.
- [ ] **Lockfile & Dependency Hygiene:** Commit lockfile, install in CI via `npm ci --ignore-scripts` where feasible, and enforce `npm audit --omit=dev --audit-level=high`.

---

## 3. Vulnerability Patterns

| Finding ID | Severity | Pattern / Sink | Root Cause & Remediation |
| :--- | :--- | :--- | :--- |
| `NODE-SEC-001` | Critical | Hardcoded `JWT_SECRET`, API key, or DB URI literal in `.js`/`.ts` or tracked `.env` | Load secrets from `process.env.*` validated at boot via schema (`zod`/`envalid`); untracked `.env` in `.gitignore` and rotate exposed keys. |
| `NODE-INJ-001` | Critical | `eval(...)`, `new Function(...)`, or `child_process.exec(\`cmd ${req.query.x}\`)` | Remove dynamic evaluation; use `child_process.execFile(binary, [arg], { shell: false })` with strict allow-list validation. |
| `NODE-INJ-002` | Critical | Template-literal SQL `pool.query(\`SELECT * FROM users WHERE id = '${req.params.id}'\`)` or unvalidated NoSQL operator object `User.find({ email: req.body.email })` | Use parameterized placeholders (`$1`, `?`) and coerce scalar types (`z.string().email()`) so `{ "$ne": null }` objects are rejected. |
| `NODE-AUTH-001` | Critical | `jwt.verify(token, secret)` without `algorithms` whitelist or fallback `process.env.JWT_SECRET \|\| 'default-secret'` | Remove fallback secret, abort startup when unset, and pin `algorithms`, `issuer`, and `audience`. |
| `NODE-AUTHZ-001` | High | `await prisma.user.update({ where: { id: req.params.id }, data: req.body })` | Enforce resource ownership (`req.user.sub === req.params.id` or admin guard) and whitelist mutable DTO fields to block mass assignment (`role: 'ADMIN'`). |
| `NODE-CFG-001` | High | Missing `helmet()`, `cors({ origin: '*', credentials: true })`, or verbose stacktraces returned in `500` JSON responses | Add `helmet()`, explicit CORS origin allow-list, and a centralized Express/NestJS exception filter hiding stacktraces in production. |
| `NODE-DEP-001` | High | Unpatched `HIGH`/`CRITICAL` advisory in production `dependencies` or missing `package-lock.json` | Commit `package-lock.json` and remediate via `npm audit fix` or targeted minor/patch version bumps. |

---

## 4. Secure Configuration

```javascript
// Hardened Express Bootstrap Reference (zero hardcoded secrets)
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';

export function createHardenedApp({ allowedOrigins }) {
  if (process.env.NODE_ENV === 'production' && (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32)) {
    throw new Error('FATAL: JWT_SECRET (>= 32 chars) must be configured in production');
  }

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? 1 : false);

  app.use(helmet({
    contentSecurityPolicy: {
      directives: { defaultSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"] }
    }
  }));

  app.use(cors({
    origin(origin, cb) {
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      return cb(new Error('CORS origin denied'));
    },
    credentials: true
  }));

  app.use(express.json({ limit: '100kb' }));
  app.use('/api/auth', rateLimit({ windowMs: 60_000, max: 20, standardHeaders: true, legacyHeaders: false }));

  app.use((err, _req, res, _next) => {
    const status = err.statusCode || 500;
    res.status(status).json({ error: status >= 500 ? 'Internal server error' : err.message });
  });

  return app;
}
```

---

## 5. Test Strategy
- **Framework:** Native `node --test`, `Jest`, or `Vitest` paired with `supertest`.
- **Required Regression Coverage:**
  1. Startup fail-fast test verifying missing `JWT_SECRET` throws in `NODE_ENV=production`.
  2. JWT tampering, `alg: none`, wrong `iss`/`aud`, and expired token rejection (`401`).
  3. Mass-assignment & prototype-pollution payloads (`{"role":"ADMIN","__proto__":{"isAdmin":true}}`) stripped/rejected (`400`/`403`).
  4. Rate-limiter saturation returning `429` with `Retry-After`, plus security header assertions (`content-security-policy`, `x-content-type-options: nosniff`).

---

## 6. Verification Commands

```powershell
# Windows PowerShell 5.1+
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/detect-stack.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/secret-scan.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/static-analysis.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/dependency-audit.ps1 .
powershell -NoProfile -ExecutionPolicy Bypass -File skills/security-engineering/scripts/security-test.ps1 .
```

```bash
# Linux / macOS / Git Bash
bash skills/security-engineering/scripts/detect-stack.sh .
bash skills/security-engineering/scripts/secret-scan.sh .
bash skills/security-engineering/scripts/static-analysis.sh .
bash skills/security-engineering/scripts/dependency-audit.sh .
bash skills/security-engineering/scripts/security-test.sh .
```
