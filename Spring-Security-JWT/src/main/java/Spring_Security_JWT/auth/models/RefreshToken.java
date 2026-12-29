package Spring_Security_JWT.auth.models;

import java.time.Instant;

import Spring_Security_JWT.modules.account.Account;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;

@Getter
@Setter
@AllArgsConstructor
@NoArgsConstructor
@Builder
@EqualsAndHashCode(of = "id")
@ToString(exclude = { "account", "token", "rawToken" })
@Entity
@Table(name = "refreshtoken", indexes = {
        @Index(name = "idx_refreshtoken_account", columnList = "account_id"),
        @Index(name = "idx_refreshtoken_expiry", columnList = "expiryDate")
})
public class RefreshToken {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "account_id", referencedColumnName = "id", nullable = false)
    private Account account;

    /**
     * Stores the SHA-256 hex digest of the opaque refresh token (never plaintext).
     */
    @Column(nullable = false, unique = true, length = 128)
    private String token;

    @Column(nullable = false, length = 64)
    private String familyId;

    @Builder.Default
    @Column(nullable = false)
    private boolean revoked = false;

    @Column(nullable = false)
    private Instant expiryDate;

    @Transient
    private String rawToken;
}
