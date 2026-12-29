package Spring_Security_JWT.modules.verification;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface VerificationsDAO extends JpaRepository<Verifications, Long> {

    List<Verifications> findByAccountId(String accountId);

    Optional<Verifications> findTopByAccountIdAndPurposeAndActiveTrueOrderByCreatedAtDesc(
            String accountId, String purpose);

    List<Verifications> findByAccountIdAndPurposeAndActiveTrueOrderByCreatedAtDesc(
            String accountId, String purpose);

    @Modifying
    @Query("DELETE FROM Verifications v WHERE v.account.id = :accountId")
    int deleteAllByAccountId(@Param("accountId") String accountId);

    @Modifying
    @Query("DELETE FROM Verifications v WHERE v.expiresAt < :now")
    int deleteExpiredSince(@Param("now") LocalDateTime now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Verifications v SET v.attemptCount = v.attemptCount + 1, "
            + "v.active = CASE WHEN v.attemptCount + 1 >= :maxAttempts THEN false ELSE v.active END "
            + "WHERE v.id = :id AND v.active = true AND v.attemptCount < :maxAttempts")
    int incrementAttemptCountAtomically(@Param("id") Long id, @Param("maxAttempts") int maxAttempts);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Verifications v SET v.active = false WHERE v.id = :id AND v.active = true")
    int consumeIfActive(@Param("id") Long id);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Verifications v SET v.active = false "
            + "WHERE v.account.id = :accountId AND v.purpose = :purpose AND v.active = true")
    int deactivateActiveByAccountAndPurpose(
            @Param("accountId") String accountId,
            @Param("purpose") String purpose);
}
