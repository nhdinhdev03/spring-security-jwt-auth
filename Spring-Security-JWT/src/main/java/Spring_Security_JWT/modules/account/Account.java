package Spring_Security_JWT.modules.account;

import java.time.LocalDateTime;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.annotation.JsonIgnore;

import Spring_Security_JWT.auth.models.Gender;
import Spring_Security_JWT.auth.models.SecurityRole;
import Spring_Security_JWT.modules.accountRole.AccountRole;
import Spring_Security_JWT.modules.verification.Verifications;
import jakarta.persistence.CascadeType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinTable;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.OneToMany;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.Temporal;
import jakarta.persistence.TemporalType;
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
@ToString(exclude = {"password", "accountRoles", "verifications", "roles"})
@Entity
@Table(name = "Accounts")
public class Account {

    @Id
    @Column(length = 100)
    private String id;

    @Column(unique = true, nullable = true, length = 15)
    private String phone;

    @Column(nullable = true, length = 100)
    private String fullname;

    @Column(length = 500)
    private String address;

    @Column(nullable = false, unique = true, length = 350)
    private String email;

    @JsonIgnore
    @Column(nullable = false, length = 255)
    private String password;

    @Temporal(TemporalType.DATE)
    private Date birthday;

    @Enumerated(EnumType.STRING)
    @Column(length = 10)
    private Gender gender;

    @Column(length = 1000)
    private String image;

    @Column(nullable = false)
    private Integer status = 1;

    @Temporal(TemporalType.TIMESTAMP)
    @Column(name = "created_date", nullable = false)
    private Date createdDate = new Date();

    @Column(nullable = false)
    private Boolean verified = false;

    @Column(nullable = false)
    private int points = 0;

    @JsonIgnore
    @Column(name = "otp_request_count", nullable = false)
    private int otpRequestCount = 0;

    @JsonIgnore
    @Column(name = "otp_window_start")
    private LocalDateTime otpWindowStart;

    @JsonIgnore
    @Column(name = "reset_otp_request_count", nullable = false)
    private int resetOtpRequestCount = 0;

    @JsonIgnore
    @Column(name = "reset_otp_window_start")
    private LocalDateTime resetOtpWindowStart;

    @JsonIgnore
    @Column(name = "token_generation", nullable = false)
    private long tokenGeneration = 0L;

    @OneToMany(mappedBy = "account", fetch = FetchType.LAZY)
    @JsonIgnore
    private List<AccountRole> accountRoles;

    @OneToMany(mappedBy = "account", cascade = CascadeType.ALL, fetch = FetchType.LAZY)
    @JsonIgnore
    private List<Verifications> verifications;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(name = "Accounts_Roles", joinColumns = @JoinColumn(name = "account_id"), inverseJoinColumns = @JoinColumn(name = "role_id"))
    @JsonIgnore
    private Set<SecurityRole> roles = new HashSet<>();

    public Account(String id, String phone, String fullname, String email, String password) {
        this.id = id;
        this.phone = phone;
        this.fullname = fullname;
        this.email = email;
        this.password = password;
    }

    @PrePersist
    protected void onCreate() {
        if (this.createdDate == null) {
            this.createdDate = new Date();
        }
        if (this.status == null) {
            this.status = 1;
        }
        if (this.verified == null) {
            this.verified = false;
        }
    }
}
