package Spring_Security_JWT.auth.security;

import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import jakarta.servlet.http.HttpServletRequest;

@Service
public class RateLimitService {

    private static final int MAX_BUCKETS = 20_000;
    private static final long ONE_MINUTE_MS = 60_000L;

    public record RateLimitDecision(boolean allowed, long retryAfterSeconds) {
    }

    private static final class WindowState {
        long windowStartMs;
        int count;
        long lockedUntilMs;

        WindowState(long nowMs) {
            this.windowStartMs = nowMs;
            this.count = 0;
            this.lockedUntilMs = 0L;
        }
    }

    @Value("${app.rate-limit.enabled:true}")
    private boolean rateLimitEnabled;

    @Value("${app.rate-limit.auth-requests-per-minute:30}")
    private int authRequestsPerMinute;

    @Value("${app.rate-limit.otp-requests-per-minute:10}")
    private int otpRequestsPerMinute;

    @Value("${app.auth.login-max-attempts:5}")
    private int loginMaxAttempts;

    @Value("${app.auth.lockout-minutes:15}")
    private int lockoutMinutes;

    @Value("${app.security.trust-forwarded-headers:false}")
    private boolean trustForwardedHeaders;

    private final ConcurrentHashMap<String, WindowState> ipBuckets = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, WindowState> loginFailureBuckets = new ConcurrentHashMap<>();

    public RateLimitDecision checkEndpointRate(String clientIp, String endpointKey, boolean otpEndpoint) {
        if (!rateLimitEnabled) {
            return new RateLimitDecision(true, 0L);
        }
        evictIfOversized(ipBuckets, ONE_MINUTE_MS);
        int limit = otpEndpoint ? otpRequestsPerMinute : authRequestsPerMinute;
        String key = (StringUtils.hasText(clientIp) ? clientIp : "unknown") + "|" + endpointKey;
        long now = System.currentTimeMillis();

        WindowState state = ipBuckets.computeIfAbsent(key, k -> new WindowState(now));
        synchronized (state) {
            if (now - state.windowStartMs >= ONE_MINUTE_MS) {
                state.windowStartMs = now;
                state.count = 1;
                return new RateLimitDecision(true, 0L);
            }
            if (state.count >= limit) {
                long remainingMs = ONE_MINUTE_MS - (now - state.windowStartMs);
                return new RateLimitDecision(false, Math.max(1L, (remainingMs + 999L) / 1000L));
            }
            state.count++;
            return new RateLimitDecision(true, 0L);
        }
    }

    public RateLimitDecision checkLoginLockout(String identifier) {
        if (!StringUtils.hasText(identifier)) {
            return new RateLimitDecision(true, 0L);
        }
        String key = normalizeKey(identifier);
        WindowState state = loginFailureBuckets.get(key);
        if (state == null) {
            return new RateLimitDecision(true, 0L);
        }
        long now = System.currentTimeMillis();
        synchronized (state) {
            if (state.lockedUntilMs > now) {
                long retrySec = Math.max(1L, (state.lockedUntilMs - now + 999L) / 1000L);
                return new RateLimitDecision(false, retrySec);
            }
            return new RateLimitDecision(true, 0L);
        }
    }

    public void recordLoginFailure(String identifier) {
        if (!StringUtils.hasText(identifier)) {
            return;
        }
        long lockoutWindowMs = lockoutMinutes * ONE_MINUTE_MS;
        evictIfOversized(loginFailureBuckets, lockoutWindowMs);
        String key = normalizeKey(identifier);
        long now = System.currentTimeMillis();

        WindowState state = loginFailureBuckets.computeIfAbsent(key, k -> new WindowState(now));
        synchronized (state) {
            if (now - state.windowStartMs >= lockoutWindowMs) {
                state.windowStartMs = now;
                state.count = 0;
                state.lockedUntilMs = 0L;
            }
            state.count++;
            if (state.count >= loginMaxAttempts) {
                state.lockedUntilMs = now + lockoutWindowMs;
            }
        }
    }

    public void clearLoginFailures(String identifier) {
        if (StringUtils.hasText(identifier)) {
            loginFailureBuckets.remove(normalizeKey(identifier));
        }
    }

    public String resolveClientIp(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        if (trustForwardedHeaders) {
            String xff = request.getHeader("X-Forwarded-For");
            if (StringUtils.hasText(xff)) {
                int comma = xff.indexOf(',');
                return (comma > 0 ? xff.substring(0, comma) : xff).trim();
            }
        }
        return StringUtils.hasText(request.getRemoteAddr()) ? request.getRemoteAddr() : "unknown";
    }

    public void resetAll() {
        ipBuckets.clear();
        loginFailureBuckets.clear();
    }

    private String normalizeKey(String identifier) {
        return identifier.trim().toLowerCase(Locale.ROOT);
    }

    private void evictIfOversized(ConcurrentHashMap<String, WindowState> map, long ttlMs) {
        if (map.size() <= MAX_BUCKETS) {
            return;
        }
        long now = System.currentTimeMillis();
        map.entrySet().removeIf(e -> {
            WindowState s = e.getValue();
            return s == null || (s.lockedUntilMs <= now && now - s.windowStartMs >= ttlMs);
        });
        if (map.size() > MAX_BUCKETS) {
            map.clear();
        }
    }
}
