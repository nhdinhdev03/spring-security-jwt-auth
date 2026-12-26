package Spring_Security_JWT.modules.verification;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface VerificationsDAO extends JpaRepository<Verifications, Long> {

    List<Verifications> findByAccountId(String accountId);

    Optional<Verifications> findTopByAccountEmailAndCodeOrderByCreatedAtDesc(String email, String code);

    Optional<Verifications> findTopByAccountIdAndCodeOrderByCreatedAtDesc(String accountId, String code);

}
