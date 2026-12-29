# OAuth2 & OpenID Connect (OIDC) Security Reference

Apply this guide whenever the target repository acts as an OAuth2 Client, Authorization Server, or Spring Security OAuth2 Resource Server.

## 1. OAuth2 Client & Authorization Code Flow
- **PKCE Mandatory:** Enforce Proof Key for Code Exchange (`S256`) for all public and confidential clients (OAuth 2.1 baseline). Never use the deprecated Implicit flow or Resource Owner Password Credentials (ROPC) grant.
- **State & Nonce Binding:** Validate cryptographically random `state` (CSRF protection on `/login/oauth2/code/*`) and OIDC `nonce` (ID Token replay prevention) bound to an `HttpOnly; Secure; SameSite=Lax` transient cookie.
- **Redirect URI Exact Matching:** Register exact redirect URIs without wildcards or open path traversal; never forward authorization codes via untrusted `redirect_to` query parameters.
- **Account Linking Safety:** Never auto-link an OAuth2 social login to an existing password account based solely on an unverified email claim (`email_verified == true` from trusted IdP required, or require explicit re-authentication before linking).

## 2. OAuth2 Resource Server (`spring-boot-starter-oauth2-resource-server`)
- Pin JWK Set URI over HTTPS with connection/read timeouts and key-id (`kid`) caching limits to prevent JWKS fetch DoS.
- Register composite `OAuth2TokenValidator<Jwt>` enforcing `JwtTimestampValidator`, `JwtIssuerValidator`, explicit `aud` claim validator, and allowed JWS algorithms.
- Map `scope` / `roles` claims explicitly via a dedicated `JwtAuthenticationConverter` using least-privilege prefixes (`SCOPE_`, `ROLE_`).
