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

    @Modifying
    @Query("DELETE FROM Verifications v WHERE v.expiresAt < :now")
    int deleteExpiredSince(@Param("now") LocalDateTime now);
}
