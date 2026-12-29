package Spring_Security_JWT.modules.account;

import java.time.LocalDateTime;
import java.util.Date;
import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public interface AccountDAO extends JpaRepository<Account, String> {

    Optional<Account> findByPhone(String phone);

    Optional<Account> findByEmail(String email);

    Optional<Account> findByEmailIgnoreCase(String email);

    boolean existsByEmail(String email);

    boolean existsByEmailIgnoreCase(String email);

    boolean existsByPhone(String phone);

    @Query("SELECT a.tokenGeneration FROM Account a WHERE a.id = :id")
    Optional<Long> findTokenGenerationById(@Param("id") String id);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Account a SET a.tokenGeneration = a.tokenGeneration + 1 WHERE a.id = :id")
    int incrementTokenGeneration(@Param("id") String id);

    @Query("SELECT a FROM Account a WHERE a.verified = false AND a.createdDate < :cutoff")
    List<Account> findUnverifiedCreatedBefore(@Param("cutoff") Date cutoff);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Account a SET a.otpRequestCount = 0, a.otpWindowStart = :now "
            + "WHERE a.id = :id AND (a.otpWindowStart IS NULL OR a.otpWindowStart < :windowCutoff)")
    int resetOtpRequestWindowIfExpired(
            @Param("id") String id,
            @Param("windowCutoff") LocalDateTime windowCutoff,
            @Param("now") LocalDateTime now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Account a SET a.otpRequestCount = a.otpRequestCount + 1, "
            + "a.otpWindowStart = COALESCE(a.otpWindowStart, :now) "
            + "WHERE a.id = :id AND a.otpRequestCount < :maxRequests")
    int incrementOtpRequestCountIfBelowLimit(
            @Param("id") String id,
            @Param("maxRequests") int maxRequests,
            @Param("now") LocalDateTime now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Account a SET a.resetOtpRequestCount = 0, a.resetOtpWindowStart = :now "
            + "WHERE a.id = :id AND (a.resetOtpWindowStart IS NULL OR a.resetOtpWindowStart < :windowCutoff)")
    int resetPasswordOtpRequestWindowIfExpired(
            @Param("id") String id,
            @Param("windowCutoff") LocalDateTime windowCutoff,
            @Param("now") LocalDateTime now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Account a SET a.resetOtpRequestCount = a.resetOtpRequestCount + 1, "
            + "a.resetOtpWindowStart = COALESCE(a.resetOtpWindowStart, :now) "
            + "WHERE a.id = :id AND a.resetOtpRequestCount < :maxRequests")
    int incrementPasswordOtpRequestCountIfBelowLimit(
            @Param("id") String id,
            @Param("maxRequests") int maxRequests,
            @Param("now") LocalDateTime now);
}
