package Spring_Security_JWT.auth.security.services;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import Spring_Security_JWT.auth.models.RefreshToken;
import Spring_Security_JWT.auth.repository.RefreshTokenRepository;
import Spring_Security_JWT.auth.security.jwt.exception.TokenRefreshException;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;

@Service
public class RefreshTokenService {
    @Value("${app.jwt.refresh-expiration-ms:${bezkoder.app.jwtRefreshExpirationMs:604800000}}")
    private Long refreshTokenDurationMs;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private AccountDAO accountDAO;

    public Optional<RefreshToken> findByToken(String token) {
        return refreshTokenRepository.findByToken(token);
    }

    @Transactional
    public RefreshToken createRefreshToken(String userId) {
        Account account = accountDAO.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("Account not found: " + userId));

        RefreshToken refreshToken = refreshTokenRepository.findByAccount(account)
                .orElseGet(RefreshToken::new);

        refreshToken.setAccount(account);
        refreshToken.setExpiryDate(Instant.now().plusMillis(refreshTokenDurationMs));
        refreshToken.setToken(UUID.randomUUID().toString());

        return refreshTokenRepository.save(refreshToken);
    }

    @Transactional(noRollbackFor = TokenRefreshException.class)
    public RefreshToken verifyExpiration(RefreshToken token) {
        if (token.getExpiryDate().isBefore(Instant.now())) {
            refreshTokenRepository.delete(token);
            throw new TokenRefreshException(token.getToken(),
                    "Refresh token has expired. Please sign in again.");
        }
        return token;
    }

    @Transactional
    public int deleteByAccountId(String userId) {
        return accountDAO.findById(userId)
                .map(refreshTokenRepository::deleteByAccount)
                .orElse(0);
    }
}
