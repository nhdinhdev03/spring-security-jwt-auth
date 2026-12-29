package Spring_Security_JWT.auth.payload.response;

import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
public class TokenStore {

    private static final int MAX_ENTRIES = 50_000;

    @Value("${app.jwt.expiration-ms:${bezkoder.app.jwtExpirationMs:900000}}")
    private long jwtExpirationMs;

    private final ConcurrentHashMap<String, String> tokenMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Date> expiryMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Date> revokedTokens = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Date> revokedJtis = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicLong> userTokenGenerations = new ConcurrentHashMap<>();

    public void saveNewToken(String userId, String token, Date expiryDate) {
        pruneIfNeeded();
        if (!StringUtils.hasText(userId) || !StringUtils.hasText(token)) {
            return;
        }
        String previous = tokenMap.put(userId, token);
        if (previous != null && !previous.equals(token)) {
            expiryMap.remove(previous);
        }
        expiryMap.put(token, expiryDate != null ? expiryDate : new Date(System.currentTimeMillis() + jwtExpirationMs));
    }

    public void saveNewToken(String userId, String token) {
        saveNewToken(userId, token, new Date(System.currentTimeMillis() + jwtExpirationMs));
    }

    public void revokeToken(String token, Date expiry) {
        pruneIfNeeded();
        if (!StringUtils.hasText(token)) {
            return;
        }
        Date effectiveExpiry = expiry != null ? expiry : new Date(System.currentTimeMillis() + jwtExpirationMs);
        revokedTokens.put(token, effectiveExpiry);
        expiryMap.remove(token);
        tokenMap.entrySet().removeIf(entry -> token.equals(entry.getValue()));
    }

    public void revokeJti(String jti, Date expiry) {
        pruneIfNeeded();
        if (!StringUtils.hasText(jti)) {
            return;
        }
        Date effectiveExpiry = expiry != null ? expiry : new Date(System.currentTimeMillis() + jwtExpirationMs);
        revokedJtis.put(jti, effectiveExpiry);
    }

    public long getUserTokenGeneration(String userId) {
        if (!StringUtils.hasText(userId)) {
            return 0L;
        }
        AtomicLong gen = userTokenGenerations.get(userId);
        return gen != null ? gen.get() : 0L;
    }

    public long revokeAllUserTokens(String userId) {
        if (!StringUtils.hasText(userId)) {
            return 0L;
        }
        String activeToken = tokenMap.remove(userId);
        if (activeToken != null) {
            Date exp = expiryMap.remove(activeToken);
            revokedTokens.put(activeToken, exp != null ? exp : new Date(System.currentTimeMillis() + jwtExpirationMs));
        }
        return userTokenGenerations.computeIfAbsent(userId, k -> new AtomicLong(0L)).incrementAndGet();
    }

    public boolean isAccessClaimsRevoked(String rawToken, String jti, String userId, Long tokenGeneration) {
        if (isTokenRevoked(rawToken)) {
            return true;
        }
        if (StringUtils.hasText(jti) && isActiveEntry(revokedJtis, jti)) {
            return true;
        }
        long currentGen = getUserTokenGeneration(userId);
        if (tokenGeneration == null) {
            return currentGen > 0L;
        }
        return tokenGeneration.longValue() < currentGen;
    }

    public boolean isTokenRevoked(String token) {
        if (!StringUtils.hasText(token)) {
            return true;
        }
        return isActiveEntry(revokedTokens, token);
    }

    public boolean isTokenValid(String token) {
        if (!StringUtils.hasText(token) || isTokenRevoked(token)) {
            return false;
        }
        Date expiryDate = expiryMap.get(token);
        if (expiryDate == null || expiryDate.before(new Date())) {
            if (expiryDate != null) {
                expiryMap.remove(token, expiryDate);
            }
            return false;
        }
        return true;
    }

    public String getUserIdFromToken(String token) {
        return tokenMap.entrySet().stream()
                .filter(entry -> token.equals(entry.getValue()))
                .map(Map.Entry::getKey)
                .findFirst()
                .orElse(null);
    }

    public void resetAll() {
        tokenMap.clear();
        expiryMap.clear();
        revokedTokens.clear();
        revokedJtis.clear();
        userTokenGenerations.clear();
    }

    private boolean isActiveEntry(ConcurrentHashMap<String, Date> map, String key) {
        Date expiry = map.get(key);
        if (expiry == null) {
            return false;
        }
        if (expiry.before(new Date())) {
            map.remove(key, expiry);
            return false;
        }
        return true;
    }

    private void pruneIfNeeded() {
        pruneExpired();
        if (revokedTokens.size() > MAX_ENTRIES) {
            revokedTokens.clear();
        }
        if (revokedJtis.size() > MAX_ENTRIES) {
            revokedJtis.clear();
        }
        if (expiryMap.size() > MAX_ENTRIES) {
            expiryMap.clear();
            tokenMap.clear();
        }
    }

    private void pruneExpired() {
        Date now = new Date();
        expiryMap.entrySet().removeIf(entry -> entry.getValue() == null || entry.getValue().before(now));
        revokedTokens.entrySet().removeIf(entry -> entry.getValue() == null || entry.getValue().before(now));
        revokedJtis.entrySet().removeIf(entry -> entry.getValue() == null || entry.getValue().before(now));
        tokenMap.entrySet().removeIf(entry -> !expiryMap.containsKey(entry.getValue()));
    }
}
