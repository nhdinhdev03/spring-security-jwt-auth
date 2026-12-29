package Spring_Security_JWT.auth.security.services;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import Spring_Security_JWT.auth.repository.RefreshTokenRepository;
import Spring_Security_JWT.auth.security.SecurityAuditService;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;
import Spring_Security_JWT.modules.accountRole.AccountRoleDAO;
import Spring_Security_JWT.modules.verification.VerificationsDAO;

/**
 * Periodically removes stale unverified accounts so email pre-registration squatters
 * cannot permanently block legitimate owners from registering or verifying.
 */
@Service
public class UnverifiedAccountCleanupService {

    private static final Logger logger = LoggerFactory.getLogger(UnverifiedAccountCleanupService.class);

    private final AccountDAO accountDAO;
    private final VerificationsDAO verificationsDAO;
    private final RefreshTokenRepository refreshTokenRepository;
    private final AccountRoleDAO accountRoleDAO;
    private final SecurityAuditService securityAuditService;
    private final long unverifiedAccountTtlHours;

    public UnverifiedAccountCleanupService(
            AccountDAO accountDAO,
            VerificationsDAO verificationsDAO,
            RefreshTokenRepository refreshTokenRepository,
            AccountRoleDAO accountRoleDAO,
            SecurityAuditService securityAuditService,
            @Value("${app.auth.unverified-account-ttl-hours:24}") long unverifiedAccountTtlHours) {
        this.accountDAO = accountDAO;
        this.verificationsDAO = verificationsDAO;
        this.refreshTokenRepository = refreshTokenRepository;
        this.accountRoleDAO = accountRoleDAO;
        this.securityAuditService = securityAuditService;
        this.unverifiedAccountTtlHours = Math.max(1L, unverifiedAccountTtlHours);
    }

    @Scheduled(
            fixedDelayString = "${app.auth.unverified-cleanup-interval-ms:3600000}",
            initialDelayString = "${app.auth.unverified-cleanup-interval-ms:3600000}")
    @Transactional
    public int scheduledCleanup() {
        return cleanupExpiredUnverifiedAccounts(unverifiedAccountTtlHours);
    }

    @Transactional
    public int cleanupExpiredUnverifiedAccounts(long ttlHours) {
        Date cutoff = Date.from(Instant.now().minus(Math.max(1L, ttlHours), ChronoUnit.HOURS));
        List<Account> staleAccounts = accountDAO.findUnverifiedCreatedBefore(cutoff);
        if (staleAccounts.isEmpty()) {
            return 0;
        }
        int deleted = 0;
        for (Account account : staleAccounts) {
            String accountId = account.getId();
            refreshTokenRepository.deleteAllByAccountId(accountId);
            verificationsDAO.deleteAllByAccountId(accountId);
            accountRoleDAO.deleteAllByAccountId(accountId);
            accountDAO.delete(account);
            deleted++;
        }
        securityAuditService.logEvent("UNVERIFIED_ACCOUNTS_CLEANED", null, null, "deleted=" + deleted);
        logger.info("Cleaned up {} expired unverified account(s).", deleted);
        return deleted;
    }
}
