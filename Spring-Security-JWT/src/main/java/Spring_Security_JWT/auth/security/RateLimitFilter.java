package Spring_Security_JWT.auth.security;

import java.io.IOException;
import java.util.Set;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import com.fasterxml.jackson.databind.ObjectMapper;

import Spring_Security_JWT.auth.payload.response.MessageResponse;
import Spring_Security_JWT.auth.security.RateLimitService.RateLimitDecision;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class RateLimitFilter extends OncePerRequestFilter {

    private static final Set<String> OTP_PATHS = Set.of(
            "/api/auth/verify-account",
            "/api/auth/regenerate-otp",
            "/api/auth/forgot-password",
            "/api/auth/reset-password");

    private static final Set<String> AUTH_LIMITED_PATHS = Set.of(
            "/api/auth/signin",
            "/api/auth/signup",
            "/api/auth/refreshtoken",
            "/api/auth/change-password");

    private final RateLimitService rateLimitService;
    private final SecurityAuditService securityAuditService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public RateLimitFilter(RateLimitService rateLimitService, SecurityAuditService securityAuditService) {
        this.rateLimitService = rateLimitService;
        this.securityAuditService = securityAuditService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String path = resolveNormalizedPath(request);
        boolean isOtpPath = OTP_PATHS.contains(path);
        boolean isAuthPath = isOtpPath || AUTH_LIMITED_PATHS.contains(path);

        if (isAuthPath) {
            String clientIp = rateLimitService.resolveClientIp(request);
            RateLimitDecision decision = rateLimitService.checkEndpointRate(clientIp, path, isOtpPath);
            if (!decision.allowed()) {
                securityAuditService.logEvent("RATE_LIMIT_EXCEEDED", null, clientIp, "path=" + path);
                response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                response.setHeader("Retry-After", Long.toString(decision.retryAfterSeconds()));
                response.setHeader("Cache-Control", "no-store");
                objectMapper.writeValue(response.getOutputStream(),
                        new MessageResponse("Too many requests. Please try again later."));
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private String resolveNormalizedPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (!StringUtils.hasText(uri)) {
            uri = request.getServletPath();
        }
        String contextPath = request.getContextPath();
        if (StringUtils.hasText(contextPath) && uri != null && uri.startsWith(contextPath)) {
            uri = uri.substring(contextPath.length());
        }
        if (uri != null && uri.length() > 1 && uri.endsWith("/")) {
            uri = uri.substring(0, uri.length() - 1);
        }
        return uri != null ? uri : "";
    }
}
