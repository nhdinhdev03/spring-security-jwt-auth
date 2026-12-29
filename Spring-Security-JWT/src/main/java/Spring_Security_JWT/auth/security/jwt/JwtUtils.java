package Spring_Security_JWT.auth.security.jwt;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.util.Arrays;
import java.util.Date;
import java.util.Objects;
import java.util.UUID;

import javax.crypto.SecretKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import Spring_Security_JWT.auth.payload.response.TokenStore;
import Spring_Security_JWT.auth.security.services.UserDetailsImpl;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;

@Component
public class JwtUtils {

    private static final Logger logger = LoggerFactory.getLogger(JwtUtils.class);
    private static final int MAX_JWT_LENGTH = 4096;
    public static final String CLAIM_TOKEN_TYPE = "token_type";
    public static final String CLAIM_USER_GENERATION = "ug";
    public static final String TOKEN_TYPE_ACCESS = "access";

    @Autowired
    private JwtProperties jwtProperties;

    @Autowired
    private TokenStore tokenStore;

    @Autowired(required = false)
    private Environment environment;

    @Value("${bezkoder.app.jwtSecret:}")
    private String legacyJwtSecret;

    private volatile SecretKey signingKey;
    private volatile SecretKey previousSigningKey;

    @PostConstruct
    public void init() {
        String configuredSecret = StringUtils.hasText(jwtProperties.getSecret())
                ? jwtProperties.getSecret()
                : legacyJwtSecret;

        boolean isProdProfile = environment != null && Arrays.stream(environment.getActiveProfiles())
                .anyMatch(p -> "prod".equalsIgnoreCase(p) || "production".equalsIgnoreCase(p));

        if (!StringUtils.hasText(configuredSecret)) {
            if (!jwtProperties.isAllowEphemeralSecret() || isProdProfile) {
                throw new IllegalStateException(
                        "JWT_SECRET (app.jwt.secret) must be configured with at least 32 bytes when running in production or when ephemeral secrets are disabled.");
            }
            this.signingKey = Jwts.SIG.HS256.key().build();
            logger.warn("app.jwt.secret is blank; generated an ephemeral HS256 signing key for non-production runtime.");
        } else {
            this.signingKey = deriveHmacKey(configuredSecret, "app.jwt.secret");
        }

        if (StringUtils.hasText(jwtProperties.getPreviousSecret())) {
            this.previousSigningKey = deriveHmacKey(jwtProperties.getPreviousSecret(), "app.jwt.previous-secret");
        } else {
            this.previousSigningKey = null;
        }
    }

    /**
     * Derives a domain-separated HMAC-SHA256 key for OTP hashing when no dedicated OTP_PEPPER is configured.
     */
    public byte[] deriveOtpKeyBytes() {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(this.signingKey);
            return mac.doFinal("otp-pepper-v1".getBytes(StandardCharsets.UTF_8));
        } catch (java.security.GeneralSecurityException ex) {
            throw new IllegalStateException("HmacSHA256 unavailable", ex);
        }
    }

    public static SecretKey deriveHmacKey(String rawSecret, String propertyName) {
        String trimmed = rawSecret.trim();
        byte[] keyBytes;
        try {
            byte[] decoded = Decoders.BASE64.decode(trimmed);
            keyBytes = decoded.length >= 32 ? decoded : trimmed.getBytes(StandardCharsets.UTF_8);
        } catch (RuntimeException e) {
            keyBytes = trimmed.getBytes(StandardCharsets.UTF_8);
        }
        if (keyBytes.length < 32) {
            throw new IllegalStateException(propertyName + " must be at least 32 bytes (256 bits) for HS256.");
        }
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String generateJwtToken(Authentication authentication) {
        UserDetailsImpl userPrincipal = (UserDetailsImpl) authentication.getPrincipal();
        return generateTokenFromUsername(userPrincipal.getUsername());
    }

    public String generateTokenFromUsername(String username) {
        Date now = new Date();
        long userGen = tokenStore.getUserTokenGeneration(username);
        return Jwts.builder()
                .header()
                .type("JWT")
                .keyId("current")
                .and()
                .id(UUID.randomUUID().toString())
                .issuer(jwtProperties.getIssuer())
                .audience().add(jwtProperties.getAudience()).and()
                .subject(username)
                .claim(CLAIM_TOKEN_TYPE, TOKEN_TYPE_ACCESS)
                .claim(CLAIM_USER_GENERATION, userGen)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + jwtProperties.getExpirationMs()))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
    }

    public Claims parseAccessTokenClaims(String authToken) {
        if (!StringUtils.hasText(authToken) || authToken.length() > MAX_JWT_LENGTH) {
            return null;
        }
        try {
            Jws<Claims> jws = parseWithKeyRotation(authToken);
            if (!Jwts.SIG.HS256.getId().equals(jws.getHeader().getAlgorithm())) {
                logger.warn("Rejected JWT with unexpected algorithm: {}", jws.getHeader().getAlgorithm());
                return null;
            }
            Claims claims = jws.getPayload();
            String tokenType = claims.get(CLAIM_TOKEN_TYPE, String.class);
            if (!TOKEN_TYPE_ACCESS.equals(tokenType)
                    || !StringUtils.hasText(claims.getSubject())
                    || !StringUtils.hasText(claims.getId())
                    || claims.getExpiration() == null) {
                logger.warn("Rejected JWT missing required access token claims.");
                return null;
            }
            return claims;
        } catch (JwtException | IllegalArgumentException e) {
            logger.debug("Invalid JWT token rejected: {}", e.getClass().getSimpleName());
            return null;
        }
    }

    private Jws<Claims> parseWithKeyRotation(String token) {
        try {
            return buildStrictParser(signingKey).parseSignedClaims(token);
        } catch (SignatureException primaryEx) {
            SecretKey fallback = this.previousSigningKey;
            if (fallback != null) {
                return buildStrictParser(fallback).parseSignedClaims(token);
            }
            throw primaryEx;
        }
    }

    private JwtParser buildStrictParser(SecretKey key) {
        return Jwts.parser()
                .verifyWith(key)
                .requireIssuer(jwtProperties.getIssuer())
                .requireAudience(jwtProperties.getAudience())
                .clockSkewSeconds(jwtProperties.getClockSkewSeconds())
                .build();
    }

    public String getUserNameFromJwtToken(String token) {
        Claims claims = parseAccessTokenClaims(token);
        if (claims == null) {
            throw new JwtException("Invalid access JWT");
        }
        return claims.getSubject();
    }

    public Date getExpirationFromJwtToken(String token) {
        Claims claims = parseAccessTokenClaims(token);
        if (claims == null) {
            throw new JwtException("Invalid access JWT");
        }
        return claims.getExpiration();
    }

    public boolean validateJwtToken(String authToken) {
        return parseAccessTokenClaims(authToken) != null;
    }

    public String getJwtFromRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
            String token = bearerToken.substring(7).trim();
            return token.isEmpty() ? null : token;
        }
        return null;
    }

    public long getJwtExpirationMs() {
        return jwtProperties.getExpirationMs();
    }

    public SecretKey getSigningKey() {
        return signingKey;
    }

    public void rotateSigningKey(SecretKey newActiveKey) {
        this.previousSigningKey = this.signingKey;
        this.signingKey = Objects.requireNonNull(newActiveKey, "newActiveKey must not be null");
    }

    public void rotateSigningKey(Key newActiveKey) {
        if (!(newActiveKey instanceof SecretKey secretKey)) {
            throw new IllegalArgumentException("HS256 signing key must be a javax.crypto.SecretKey");
        }
        rotateSigningKey(secretKey);
    }
}
