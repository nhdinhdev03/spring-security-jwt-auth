package Spring_Security_JWT.auth.security;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

/**
 * Enables Spring Data Redis auto-configuration only when {@code app.redis.enabled=true}
 * (keeping zero-setup H2 dev mode and tests free of a local Redis requirement).
 */
@Configuration
@ConditionalOnProperty(name = "app.redis.enabled", havingValue = "true")
@Import(RedisAutoConfiguration.class)
public class RedisSecurityConfig {
}
