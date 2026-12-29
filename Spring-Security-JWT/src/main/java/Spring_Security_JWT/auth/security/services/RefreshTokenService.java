package Spring_Security_JWT.auth.security.services;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import Spring_Security_JWT.auth.models.RefreshToken;
import Spring_Security_JWT.auth.payload.response.TokenStore;
import Spring_Security_JWT.auth.repository.RefreshTokenRepository;
import Spring_Security_JWT.auth.security.SecurityAuditService;
import Spring_Security_JWT.auth.security.jwt.JwtProperties;
import Spring_Security_JWT.auth.security.jwt.exception.TokenRefreshException;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;

@Service
public class RefreshTokenService {

    private final SecureRandom secureRandom = new SecureRandom();

    @Autowired
    private JwtProperties jwtProperties;

    @Value("${app.auth.require-verification:true}")
    private boolean requireVerification;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private AccountDAO accountDAO;

    @Autowired
    private TokenStore tokenStore;

    @Autowired
    private SecurityAuditService securityAuditService;

    public Optional<RefreshToken> findByToken(String rawToken) {
        if (!StringUtils.hasText(rawToken)) {
            return Optional.empty();
        }
        return refreshTokenRepository.findByToken(hashToken(rawToken.trim()));
    }

    @Transactional
    public RefreshToken createRefreshToken(String userId) {
        refreshTokenRepository.deleteAllExpiredSince(Instant.now());

        Account account = accountDAO.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("Account not found: " + userId));

        refreshTokenRepository.deleteAllByAccountId(account.getId());
        return issueHashedToken(account, UUID.randomUUID().toString());
    }

    @Transactional(noRollbackFor = TokenRefreshException.class)
    public RefreshToken rotateRefreshToken(String requestRawToken) {
        if (!StringUtils.hasText(requestRawToken)) {
            throw new TokenRefreshException("Refresh token is required.");
        }
        String tokenHash = hashToken(requestRawToken.trim());
        RefreshToken existing = refreshTokenRepository.findByToken(tokenHash)
                .orElseThrow(() -> new TokenRefreshException("Refresh token is invalid or not recognized."));

        Account account = existing.getAccount();
        if (existing.isRevoked()) {
            revokeCompromisedAccountSessions(account, existing.getFamilyId(), "Replayed revoked refresh token");
            throw new TokenRefreshException("Refresh token reuse detected. All sessions have been revoked.");
        }

        verifyExpiration(existing);

        if ((account.getStatus() != null && account.getStatus() == 0)
                || (requireVerification && !Boolean.TRUE.equals(account.getVerified()))) {
            refreshTokenRepository.deleteAllByAccountId(account.getId());
            tokenStore.revokeAllUserTokens(account.getId());
            throw new TokenRefreshException("Account is disabled or not verified.");
        }

        if (!jwtProperties.isRefreshRotationEnabled()) {
            existing.setRawToken(requestRawToken.trim());
            return existing;
        }

        int updated = refreshTokenRepository.markRevokedIfActive(existing.getId());
        if (updated != 1) {
            revokeCompromisedAccountSessions(account, existing.getFamilyId(), "Concurrent or duplicate refresh replay");
            throw new TokenRefreshException("Refresh token has already been used.");
        }

        return issueHashedToken(account, existing.getFamilyId());
    }

    @Transactional(noRollbackFor = TokenRefreshException.class)
    public RefreshToken verifyExpiration(RefreshToken token) {
        if (token.getExpiryDate().isBefore(Instant.now())) {
            refreshTokenRepository.delete(token);
            throw new TokenRefreshException("Refresh token has expired. Please sign in again.");
        }
        return token;
    }

    @Transactional
    public int deleteByAccountId(String userId) {
        if (!StringUtils.hasText(userId)) {
            return 0;
        }
        return refreshTokenRepository.deleteAllByAccountId(userId);
    }

    @Transactional
    public Optional<String> revokeByRawToken(String rawToken) {
        if (!StringUtils.hasText(rawToken)) {
            return Optional.empty();
        }
        Optional<RefreshToken> found = refreshTokenRepository.findByToken(hashToken(rawToken.trim()));
        if (found.isEmpty()) {
            return Optional.empty();
        }
        Account account = found.get().getAccount();
        if (account == null) {
            return Optional.empty();
        }
        refreshTokenRepository.revokeAllActiveByAccountId(account.getId());
        tokenStore.revokeAllUserTokens(account.getId());
        return Optional.of(account.getId());
    }

    private RefreshToken issueHashedToken(Account account, String familyId) {
        String raw = generateRawToken();
        RefreshToken next = new RefreshToken();
        next.setAccount(account);
        next.setFamilyId(familyId);
        next.setRevoked(false);
        next.setExpiryDate(Instant.now().plusMillis(jwtProperties.getRefreshExpirationMs()));
        next.setToken(hashToken(raw));
        RefreshToken saved = refreshTokenRepository.save(next);
        saved.setRawToken(raw);
        return saved;
    }

    private void revokeCompromisedAccountSessions(Account account, String familyId, String reason) {
        if (account != null) {
            refreshTokenRepository.revokeAllActiveByAccountId(account.getId());
            tokenStore.revokeAllUserTokens(account.getId());
            securityAuditService.logEvent("REFRESH_TOKEN_REUSE_DETECTED", account.getId(), null,
                    reason + " family=" + familyId);
        }
    }

    private String generateRawToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String hashToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashed);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
