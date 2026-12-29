package Spring_Security_JWT.modules.accountRole;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import Spring_Security_JWT.auth.models.SecurityRole;
import Spring_Security_JWT.modules.account.Account;

@Repository
public interface AccountRoleDAO extends JpaRepository<AccountRole, AccountRolePK> {

    Optional<AccountRole> findByAccountAndRole(Account account, SecurityRole role);

    @Modifying
    @Query("DELETE FROM AccountRole ar WHERE ar.account.id = :accountId")
    int deleteAllByAccountId(@Param("accountId") String accountId);

}
