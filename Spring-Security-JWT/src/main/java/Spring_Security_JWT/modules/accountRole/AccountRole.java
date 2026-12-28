package Spring_Security_JWT.modules.accountRole;

import com.fasterxml.jackson.annotation.JsonIgnore;

import Spring_Security_JWT.auth.models.SecurityRole;
import Spring_Security_JWT.modules.account.Account;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.MapsId;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;

@Getter
@Setter
@AllArgsConstructor
@NoArgsConstructor
@EqualsAndHashCode(of = "id")
@ToString(exclude = {"account", "role"})
@Entity
@Table(name = "Accounts_Roles")
public class AccountRole {

    @EmbeddedId
    private AccountRolePK id;

    @JsonIgnore
    @ManyToOne
    @MapsId("accountId")
    @JoinColumn(name = "account_id")
    private Account account;

    @JsonIgnore
    @ManyToOne
    @MapsId("roleId")
    @JoinColumn(name = "role_id")
    private SecurityRole role;

}
