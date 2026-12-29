package Spring_Security_JWT.auth.repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import Spring_Security_JWT.auth.models.RefreshToken;
import Spring_Security_JWT.modules.account.Account;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    @Query("SELECT r FROM RefreshToken r JOIN FETCH r.account WHERE r.token = :token")
    Optional<RefreshToken> findByToken(@Param("token") String token);

    List<RefreshToken> findAllByAccount(Account account);

    List<RefreshToken> findAllByAccountId(String accountId);

    @Modifying
    @Query("DELETE FROM RefreshToken r WHERE r.account.id = :accountId")
    int deleteAllByAccountId(@Param("accountId") String accountId);

    @Modifying
    int deleteByAccount(Account account);

    @Modifying
    @Query("DELETE FROM RefreshToken r WHERE r.expiryDate < :now")
    int deleteAllExpiredSince(@Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RefreshToken r SET r.revoked = true WHERE r.id = :id AND r.revoked = false")
    int markRevokedIfActive(@Param("id") Long id);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RefreshToken r SET r.revoked = true WHERE r.account.id = :accountId AND r.revoked = false")
    int revokeAllActiveByAccountId(@Param("accountId") String accountId);
}
