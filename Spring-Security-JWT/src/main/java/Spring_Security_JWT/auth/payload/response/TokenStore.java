package Spring_Security_JWT.auth.payload.response;

import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class TokenStore {

    @Value("${app.jwt.expiration-ms:${bezkoder.app.jwtExpirationMs:900000}}")
    private long jwtExpirationMs;

    private final ConcurrentHashMap<String, String> tokenMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Date> expiryMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Date> revokedTokens = new ConcurrentHashMap<>();

    public void saveNewToken(String userId, String token, Date expiryDate) {
        pruneExpired();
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
        pruneExpired();
        if (token == null) {
            return;
        }
        Date effectiveExpiry = expiry != null ? expiry : new Date(System.currentTimeMillis() + jwtExpirationMs);
        revokedTokens.put(token, effectiveExpiry);
        expiryMap.remove(token);
        tokenMap.entrySet().removeIf(entry -> token.equals(entry.getValue()));
    }

    public boolean isTokenRevoked(String token) {
        if (token == null) {
            return true;
        }
        Date expiry = revokedTokens.get(token);
        if (expiry == null) {
            return false;
        }
        if (expiry.before(new Date())) {
            revokedTokens.remove(token, expiry);
            return false;
        }
        return true;
    }

    public boolean isTokenValid(String token) {
        if (token == null || isTokenRevoked(token)) {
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

    private void pruneExpired() {
        Date now = new Date();
        expiryMap.entrySet().removeIf(entry -> entry.getValue() == null || entry.getValue().before(now));
        revokedTokens.entrySet().removeIf(entry -> entry.getValue() == null || entry.getValue().before(now));
        tokenMap.entrySet().removeIf(entry -> !expiryMap.containsKey(entry.getValue()));
    }
}
