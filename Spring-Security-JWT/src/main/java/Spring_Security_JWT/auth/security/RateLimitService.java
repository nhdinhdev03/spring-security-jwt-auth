package Spring_Security_JWT.auth.security;

import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import jakarta.servlet.http.HttpServletRequest;

@Service
public class RateLimitService {

    private static final int MAX_BUCKETS = 20_000;
    private static final long ONE_MINUTE_MS = 60_000L;
    private static final String REDIS_RATE_PREFIX = "auth:rl:ip:";
    private static final String REDIS_FAIL_PREFIX = "auth:rl:fail:";
    private static final String REDIS_LOCK_PREFIX = "auth:rl:lock:";
    private static final String REDIS_OTP_REQ_PREFIX = "auth:rl:otpreq:";

    // Atomic fixed-window counter: returns {count, remainingTtlMs}.
    private static final DefaultRedisScript<List> RATE_LIMIT_LUA = new DefaultRedisScript<>(
            "local c = redis.call('INCR', KEYS[1]) "
                    + "if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end "
                    + "local ttl = redis.call('PTTL', KEYS[1]) "
                    + "return {c, ttl}",
            List.class);

    // Atomic login-failure counter + temporary lockout key.
    private static final DefaultRedisScript<Long> LOGIN_FAILURE_LUA = new DefaultRedisScript<>(
            "local c = redis.call('INCR', KEYS[1]) "
                    + "if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end "
                    + "if c >= tonumber(ARGV[2]) then redis.call('SET', KEYS[2], '1', 'PX', ARGV[1]) end "
                    + "return c",
            Long.class);

    @Autowired(required = false)
    private StringRedisTemplate redisTemplate;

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

    @Value("${app.auth.login-global-max-attempts:25}")
    private int loginGlobalMaxAttempts;

    @Value("${app.auth.lockout-minutes:15}")
    private int lockoutMinutes;

    @Value("${app.security.trust-forwarded-headers:false}")
    private boolean trustForwardedHeaders;

    @Value("${app.security.trusted-proxy-hops:1}")
    private int trustedProxyHops;

    private final ConcurrentHashMap<String, WindowState> ipBuckets = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, WindowState> loginFailureBuckets = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, WindowState> otpRequestBuckets = new ConcurrentHashMap<>();

    public RateLimitDecision checkEndpointRate(String clientIp, String endpointKey, boolean otpEndpoint) {
        if (!rateLimitEnabled) {
            return new RateLimitDecision(true, 0L);
        }
        evictIfOversized(ipBuckets, ONE_MINUTE_MS);
        int limit = otpEndpoint ? otpRequestsPerMinute : authRequestsPerMinute;
        String key = (StringUtils.hasText(clientIp) ? clientIp : "unknown") + "|" + endpointKey;
        if (redisTemplate != null) {
            @SuppressWarnings("unchecked")
            List<Object> res = redisTemplate.execute(
                    RATE_LIMIT_LUA,
                    List.of(REDIS_RATE_PREFIX + key),
                    Long.toString(ONE_MINUTE_MS));
            if (res != null && res.size() >= 2) {
                long count = ((Number) res.get(0)).longValue();
                long ttlMs = Math.max(0L, ((Number) res.get(1)).longValue());
                if (count > limit) {
                    return new RateLimitDecision(false, Math.max(1L, (ttlMs + 999L) / 1000L));
                }
                return new RateLimitDecision(true, 0L);
            }
        }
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
        return checkBucketLockout(normalizeKey(identifier));
    }

    public RateLimitDecision checkLoginLockout(String identifier, String clientIp) {
        if (!StringUtils.hasText(identifier)) {
            return new RateLimitDecision(true, 0L);
        }
        String pairKey = buildLoginPairKey(identifier, clientIp);
        RateLimitDecision pairDecision = checkBucketLockout(pairKey);
        if (!pairDecision.allowed()) {
            return pairDecision;
        }
        return checkBucketLockout(normalizeKey(identifier));
    }

    private RateLimitDecision checkBucketLockout(String key) {
        if (redisTemplate != null) {
            String lockKey = REDIS_LOCK_PREFIX + key;
            if (Boolean.TRUE.equals(redisTemplate.hasKey(lockKey))) {
                Long ttlMs = redisTemplate.getExpire(lockKey, TimeUnit.MILLISECONDS);
                long retrySec = ttlMs != null && ttlMs > 0L ? Math.max(1L, (ttlMs + 999L) / 1000L) : lockoutMinutes * 60L;
                return new RateLimitDecision(false, retrySec);
            }
            return new RateLimitDecision(true, 0L);
        }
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
        recordBucketFailure(normalizeKey(identifier), loginMaxAttempts);
    }

    public void recordLoginFailure(String identifier, String clientIp) {
        if (!StringUtils.hasText(identifier)) {
            return;
        }
        recordBucketFailure(buildLoginPairKey(identifier, clientIp), loginMaxAttempts);
        recordBucketFailure(normalizeKey(identifier), Math.max(loginMaxAttempts, loginGlobalMaxAttempts));
    }

    private void recordBucketFailure(String key, int maxAttempts) {
        long lockoutWindowMs = lockoutMinutes * ONE_MINUTE_MS;
        if (redisTemplate != null) {
            redisTemplate.execute(
                    LOGIN_FAILURE_LUA,
                    List.of(REDIS_FAIL_PREFIX + key, REDIS_LOCK_PREFIX + key),
                    Long.toString(lockoutWindowMs),
                    Integer.toString(maxAttempts));
            return;
        }
        evictIfOversized(loginFailureBuckets, lockoutWindowMs);
        long now = System.currentTimeMillis();

        WindowState state = loginFailureBuckets.computeIfAbsent(key, k -> new WindowState(now));
        synchronized (state) {
            if (now - state.windowStartMs >= lockoutWindowMs) {
                state.windowStartMs = now;
                state.count = 0;
                state.lockedUntilMs = 0L;
            }
            state.count++;
            if (state.count >= maxAttempts) {
                state.lockedUntilMs = now + lockoutWindowMs;
            }
        }
    }

    public void clearLoginFailures(String identifier) {
        if (StringUtils.hasText(identifier)) {
            String key = normalizeKey(identifier);
            if (redisTemplate != null) {
                redisTemplate.delete(List.of(REDIS_FAIL_PREFIX + key, REDIS_LOCK_PREFIX + key));
                return;
            }
            loginFailureBuckets.remove(key);
        }
    }

    public void clearLoginFailures(String identifier, String clientIp) {
        if (!StringUtils.hasText(identifier)) {
            return;
        }
        clearLoginFailures(buildLoginPairKey(identifier, clientIp));
        clearLoginFailures(identifier);
    }

    public void clearAllLoginFailuresForAccount(String identifier, String clientIp) {
        if (!StringUtils.hasText(identifier)) {
            return;
        }
        String key = normalizeKey(identifier);
        clearLoginFailures(key);
        if (StringUtils.hasText(clientIp)) {
            clearLoginFailures(buildLoginPairKey(identifier, clientIp));
        }
        String prefix = key + "|ip:";
        loginFailureBuckets.keySet().removeIf(k -> k.startsWith(prefix));
    }

    public boolean tryConsumeOtpRequestSlot(
            String purpose, String accountId, String clientIp, int maxRequests, int windowMinutes) {
        if (!StringUtils.hasText(purpose) || !StringUtils.hasText(accountId)) {
            return false;
        }
        long windowMs = Math.max(1, windowMinutes) * ONE_MINUTE_MS;
        int effectiveLimit = Math.max(1, maxRequests);
        String normalizedIp = StringUtils.hasText(clientIp) ? clientIp.trim() : "unknown";
        String key = purpose.trim().toUpperCase(Locale.ROOT) + "|" + normalizeKey(accountId) + "|ip:" + normalizedIp;

        if (redisTemplate != null) {
            @SuppressWarnings("unchecked")
            List<Object> res = redisTemplate.execute(
                    RATE_LIMIT_LUA,
                    List.of(REDIS_OTP_REQ_PREFIX + key),
                    Long.toString(windowMs));
            if (res != null && !res.isEmpty()) {
                return ((Number) res.get(0)).longValue() <= effectiveLimit;
            }
        }
        evictIfOversized(otpRequestBuckets, windowMs);
        long now = System.currentTimeMillis();
        WindowState state = otpRequestBuckets.computeIfAbsent(key, k -> new WindowState(now));
        synchronized (state) {
            if (now - state.windowStartMs >= windowMs) {
                state.windowStartMs = now;
                state.count = 1;
                return true;
            }
            if (state.count >= effectiveLimit) {
                return false;
            }
            state.count++;
            return true;
        }
    }

    private String buildLoginPairKey(String identifier, String clientIp) {
        String normalizedIp = StringUtils.hasText(clientIp) ? clientIp.trim() : "unknown";
        return normalizeKey(identifier) + "|ip:" + normalizedIp;
    }

    void setRedisTemplateForTesting(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public String resolveClientIp(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        if (trustForwardedHeaders) {
            String xff = request.getHeader("X-Forwarded-For");
            if (StringUtils.hasText(xff)) {
                // Parse from the right by trusted proxy hop count so client-prepended IPs cannot spoof rate limits.
                String[] parts = xff.split(",");
                java.util.List<String> hops = new java.util.ArrayList<>();
                for (String part : parts) {
                    String trimmed = part.trim();
                    if (!trimmed.isEmpty()) {
                        hops.add(trimmed);
                    }
                }
                if (!hops.isEmpty()) {
                    int idx = Math.max(0, hops.size() - Math.max(1, trustedProxyHops));
                    return hops.get(idx);
                }
            }
        }
        return StringUtils.hasText(request.getRemoteAddr()) ? request.getRemoteAddr() : "unknown";
    }

    public void resetAll() {
        ipBuckets.clear();
        loginFailureBuckets.clear();
        otpRequestBuckets.clear();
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
