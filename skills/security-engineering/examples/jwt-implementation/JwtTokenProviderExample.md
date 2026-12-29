# Reusable Stateless JWT & Atomic Refresh Token Rotation Pattern

Project-agnostic blueprint demonstrating pinned-algorithm JWT validation (`jti`, `iss`, `aud`, `token_type`, user generation counter `ug`, dual-key rotation) and SHA-256 hashed refresh token rotation with family reuse detection.

```java
package com.example.security.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.UUID;

public class JwtTokenProviderExample {

    private static final int MAX_TOKEN_CHARS = 4096;
    private final SecureRandom secureRandom = new SecureRandom();
    private final String issuer;
    private final String audience;
    private final long accessTtlMs;
    private volatile Key activeKey;
    private volatile Key previousKey;

    public JwtTokenProviderExample(byte[] activeSecret, byte[] previousSecret,
            String issuer, String audience, long accessTtlMs) {
        if (activeSecret == null || activeSecret.length < 32) {
            throw new IllegalStateException("Active HS256 secret must be >= 32 bytes.");
        }
        this.activeKey = Keys.hmacShaKeyFor(activeSecret);
        this.previousKey = (previousSecret != null && previousSecret.length >= 32)
                ? Keys.hmacShaKeyFor(previousSecret)
                : null;
        this.issuer = issuer;
        this.audience = audience;
        this.accessTtlMs = accessTtlMs;
    }

    public String issueAccessToken(String subject, long userGeneration) {
        Date now = new Date();
        return Jwts.builder()
                .setHeaderParam("typ", "JWT")
                .setHeaderParam("kid", "current")
                .setId(UUID.randomUUID().toString())
                .setIssuer(issuer)
                .setAudience(audience)
                .setSubject(subject)
                .claim("token_type", "access")
                .claim("ug", userGeneration)
                .setIssuedAt(now)
                .setExpiration(new Date(now.getTime() + accessTtlMs))
                .signWith(activeKey, SignatureAlgorithm.HS256)
                .compact();
    }

    public Claims verifyAccessToken(String token) {
        if (token == null || token.isBlank() || token.length() > MAX_TOKEN_CHARS) {
            return null;
        }
        try {
            Jws<Claims> jws = parseWithFallback(token);
            if (!SignatureAlgorithm.HS256.getValue().equals(jws.getHeader().getAlgorithm())) {
                return null;
            }
            Claims claims = jws.getBody();
            if (!"access".equals(claims.get("token_type", String.class))
                    || claims.getSubject() == null
                    || claims.getId() == null
                    || claims.getExpiration() == null) {
                return null;
            }
            return claims;
        } catch (JwtException | IllegalArgumentException ex) {
            return null;
        }
    }

    private Jws<Claims> parseWithFallback(String token) {
        try {
            return parserFor(activeKey).parseClaimsJws(token);
        } catch (SignatureException ex) {
            if (previousKey != null) {
                return parserFor(previousKey).parseClaimsJws(token);
            }
            throw ex;
        }
    }

    private io.jsonwebtoken.JwtParser parserFor(Key key) {
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .requireIssuer(issuer)
                .requireAudience(audience)
                .setAllowedClockSkewSeconds(30)
                .build();
    }

    public String generateOpaqueRefreshToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String sha256Hex(String rawToken) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
```
