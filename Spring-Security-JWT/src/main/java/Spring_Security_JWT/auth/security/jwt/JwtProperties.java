package Spring_Security_JWT.auth.security.jwt;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@Component
@ConfigurationProperties(prefix = "app.jwt")
public class JwtProperties {
    private String secret = "";
    private String previousSecret = "";
    private String issuer = "spring-security-jwt-auth";
    private String audience = "spring-security-jwt-clients";
    private long expirationMs = 900_000L;
    private long refreshExpirationMs = 604_800_000L;
    private long clockSkewSeconds = 30L;
    private boolean refreshRotationEnabled = true;
    private boolean allowEphemeralSecret = true;
}
