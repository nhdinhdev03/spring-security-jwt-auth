package Spring_Security_JWT.auth.security;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import Spring_Security_JWT.auth.security.jwt.JwtProperties;
import Spring_Security_JWT.auth.security.jwt.JwtUtils;
import jakarta.annotation.PostConstruct;

@Component
@Profile({ "prod", "production" })
public class ProductionSecurityValidator {

    private static final Set<String> FORBIDDEN_PROD_DB_USERS = Set.of(
            "sa", "root", "admin", "administrator", "dbo", "postgres");

    private final JwtProperties jwtProperties;
    private final String datasourceUrl;
    private final String datasourceUsername;
    private final String datasourcePassword;
    private final String corsAllowedOrigins;
    private final boolean otpExposeInDev;
    private final boolean requireVerification;
    private final String mailHost;
    private final boolean swaggerUiEnabled;
    private final boolean apiDocsEnabled;

    public ProductionSecurityValidator(
            JwtProperties jwtProperties,
            String datasourceUrl,
            String datasourceUsername,
            String datasourcePassword,
            String corsAllowedOrigins,
            boolean otpExposeInDev,
            boolean requireVerification,
            String mailHost) {
        this(jwtProperties, datasourceUrl, datasourceUsername, datasourcePassword,
                corsAllowedOrigins, otpExposeInDev, requireVerification, mailHost, false, false);
    }

    @Autowired
    public ProductionSecurityValidator(
            JwtProperties jwtProperties,
            @Value("${spring.datasource.url:}") String datasourceUrl,
            @Value("${spring.datasource.username:}") String datasourceUsername,
            @Value("${spring.datasource.password:}") String datasourcePassword,
            @Value("${app.cors.allowed-origins:}") String corsAllowedOrigins,
            @Value("${app.auth.otp-expose-in-dev:false}") boolean otpExposeInDev,
            @Value("${app.auth.require-verification:true}") boolean requireVerification,
            @Value("${spring.mail.host:}") String mailHost,
            @Value("${springdoc.swagger-ui.enabled:false}") boolean swaggerUiEnabled,
            @Value("${springdoc.api-docs.enabled:false}") boolean apiDocsEnabled) {
        this.jwtProperties = jwtProperties;
        this.datasourceUrl = datasourceUrl;
        this.datasourceUsername = datasourceUsername;
        this.datasourcePassword = datasourcePassword;
        this.corsAllowedOrigins = corsAllowedOrigins;
        this.otpExposeInDev = otpExposeInDev;
        this.requireVerification = requireVerification;
        this.mailHost = mailHost;
        this.swaggerUiEnabled = swaggerUiEnabled;
        this.apiDocsEnabled = apiDocsEnabled;
    }

    @PostConstruct
    public void validate() {
        List<String> violations = new ArrayList<>();

        if (!StringUtils.hasText(datasourceUrl)) {
            violations.add("DB_URL (spring.datasource.url) must be configured in production.");
        } else {
            String lowerUrl = datasourceUrl.trim().toLowerCase(Locale.ROOT);
            if (lowerUrl.startsWith("jdbc:h2:")) {
                violations.add("In-memory/embedded H2 database (jdbc:h2:) is forbidden in production.");
            }
            if (lowerUrl.startsWith("jdbc:sqlserver:")) {
                if (!lowerUrl.contains("encrypt=true")) {
                    violations.add("SQL Server JDBC URL in production must enforce TLS (encrypt=true).");
                }
                if (lowerUrl.contains("trustservercertificate=true")
                        || !lowerUrl.contains("trustservercertificate=false")) {
                    violations.add("SQL Server JDBC URL in production must validate server certificates (trustServerCertificate=false).");
                }
            }
        }

        if (!StringUtils.hasText(datasourceUsername)) {
            violations.add("DB_USERNAME (spring.datasource.username) must be configured in production.");
        } else if (FORBIDDEN_PROD_DB_USERS.contains(datasourceUsername.trim().toLowerCase(Locale.ROOT))) {
            violations.add("DB_USERNAME must use a least-privilege application account, not admin user '"
                    + datasourceUsername.trim() + "'.");
        }

        if (!StringUtils.hasText(datasourcePassword)) {
            violations.add("DB_PASSWORD (spring.datasource.password) must not be empty in production.");
        }

        if (jwtProperties == null || jwtProperties.isAllowEphemeralSecret()) {
            violations.add("app.jwt.allow-ephemeral-secret must be false in production.");
        }

        if (jwtProperties == null || !StringUtils.hasText(jwtProperties.getSecret())) {
            violations.add("JWT_SECRET (app.jwt.secret) must be configured in production.");
        } else {
            try {
                JwtUtils.deriveHmacKey(jwtProperties.getSecret(), "app.jwt.secret");
            } catch (IllegalStateException ex) {
                violations.add(ex.getMessage());
            }
        }

        if (otpExposeInDev) {
            violations.add("AUTH_OTP_EXPOSE_IN_DEV (app.auth.otp-expose-in-dev) must be false in production.");
        }

        if (!StringUtils.hasText(corsAllowedOrigins)) {
            violations.add("CORS_ALLOWED_ORIGINS (app.cors.allowed-origins) must be explicitly set in production.");
        } else {
            boolean hasWildcard = Arrays.stream(corsAllowedOrigins.split(","))
                    .map(String::trim)
                    .anyMatch(origin -> origin.contains("*"));
            if (hasWildcard) {
                violations.add("CORS_ALLOWED_ORIGINS must not contain wildcard '*' in production.");
            }
        }

        if (requireVerification && !StringUtils.hasText(mailHost)) {
            violations.add("MAIL_HOST (spring.mail.host) is required in production when AUTH_REQUIRE_VERIFICATION=true.");
        }

        if (swaggerUiEnabled || apiDocsEnabled) {
            violations.add("SWAGGER_ENABLED (springdoc.swagger-ui.enabled / springdoc.api-docs.enabled) must be false in production.");
        }

        if (!violations.isEmpty()) {
            throw new IllegalStateException(
                    "Production security fail-fast check failed: " + String.join(" | ", violations));
        }
    }
}
