package Spring_Security_JWT.auth.security;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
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
        String path;
        try {
            path = decodeAndNormalizePath(request);
        } catch (IllegalArgumentException ex) {
            response.setStatus(HttpStatus.BAD_REQUEST.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setHeader("Cache-Control", "no-store");
            objectMapper.writeValue(response.getOutputStream(),
                    new MessageResponse("Malformed request path."));
            return;
        }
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

    static String decodeAndNormalizePath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (!StringUtils.hasText(uri)) {
            uri = request.getServletPath();
        }
        if (!StringUtils.hasText(uri)) {
            return "";
        }
        String decoded = decodeRepeatedly(uri);
        if (decoded.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Null byte in path");
        }
        String contextPath = request.getContextPath();
        if (StringUtils.hasText(contextPath)) {
            String normalizedCtx = canonicalizeSegments(decodeRepeatedly(contextPath));
            if (StringUtils.hasText(normalizedCtx) && !"/".equals(normalizedCtx)) {
                String normalizedFull = canonicalizeSegments(decoded);
                if (normalizedFull.startsWith(normalizedCtx + "/") || normalizedFull.equals(normalizedCtx)) {
                    decoded = normalizedFull.substring(normalizedCtx.length());
                }
            }
        }
        return canonicalizeSegments(decoded);
    }

    private static String decodeRepeatedly(String raw) {
        String current = raw;
        for (int i = 0; i < 3; i++) {
            String safePlus = current.replace("+", "%2B");
            String next = URLDecoder.decode(safePlus, StandardCharsets.UTF_8);
            if (next.equals(current)) {
                return current;
            }
            current = next;
        }
        return current;
    }

    private static String canonicalizeSegments(String rawPath) {
        String unified = rawPath.replace('\\', '/');
        Deque<String> stack = new ArrayDeque<>();
        for (String part : unified.split("/")) {
            int semi = part.indexOf(';');
            String clean = semi >= 0 ? part.substring(0, semi) : part;
            if (clean.isEmpty() || ".".equals(clean)) {
                continue;
            }
            if ("..".equals(clean)) {
                if (!stack.isEmpty()) {
                    stack.removeLast();
                }
                continue;
            }
            stack.addLast(clean);
        }
        return stack.isEmpty() ? "/" : "/" + String.join("/", stack);
    }
}
