package Spring_Security_JWT.modules.account;

import java.time.LocalDateTime;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface AccountDAO extends JpaRepository<Account, String> {

    Optional<Account> findByPhone(String phone);

    Optional<Account> findByEmail(String email);

    Optional<Account> findByEmailIgnoreCase(String email);

    boolean existsByEmail(String email);

    boolean existsByEmailIgnoreCase(String email);

    boolean existsByPhone(String phone);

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
}
