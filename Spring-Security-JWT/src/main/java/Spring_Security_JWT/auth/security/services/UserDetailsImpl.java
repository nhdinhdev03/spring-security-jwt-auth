package Spring_Security_JWT.auth.security.services;

import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import com.fasterxml.jackson.annotation.JsonIgnore;

import Spring_Security_JWT.auth.models.Gender;
import Spring_Security_JWT.modules.account.Account;
import lombok.Getter;

@Getter
public class UserDetailsImpl implements UserDetails {
    private static final long serialVersionUID = 1L;
    private final String id;
    private final String phone;
    private final String fullname;
    private final String image;
    private final String email;
    private final String address;

    @JsonIgnore
    private final String password;

    private final Date birthday;
    private final Gender gender;
    private final Date createdDate;
    private final boolean verified;
    private final boolean accountNonLocked;
    private final boolean enabled;
    private final Collection<? extends GrantedAuthority> authorities;

    public UserDetailsImpl(String id, String phone, String fullname, String image, String email, String address,
            String password, Date birthday, Gender gender, Date createdDate, boolean verified,
            boolean accountNonLocked, boolean enabled, Collection<? extends GrantedAuthority> authorities) {
        this.id = id;
        this.phone = phone;
        this.fullname = fullname;
        this.image = image;
        this.email = email;
        this.address = address;
        this.password = password;
        this.birthday = birthday;
        this.gender = gender;
        this.createdDate = createdDate;
        this.verified = verified;
        this.accountNonLocked = accountNonLocked;
        this.enabled = enabled;
        this.authorities = authorities;
    }

    public static UserDetailsImpl build(Account account) {
        return build(account, true);
    }

    public static UserDetailsImpl build(Account account, boolean requireVerification) {
        List<GrantedAuthority> authorities = account.getRoles().stream()
                .map(role -> {
                    String name = role.getName().name();
                    return new SimpleGrantedAuthority(name.startsWith("ROLE_") ? name : "ROLE_" + name);
                })
                .collect(Collectors.toList());

        boolean isVerified = Boolean.TRUE.equals(account.getVerified());
        boolean nonLocked = account.getStatus() == null || account.getStatus() != 0;
        boolean isEnabled = !requireVerification || isVerified;

        return new UserDetailsImpl(
                account.getId(),
                account.getPhone(),
                account.getFullname(),
                account.getImage(),
                account.getEmail(),
                account.getAddress(),
                account.getPassword(),
                account.getBirthday(),
                account.getGender(),
                account.getCreatedDate(),
                isVerified,
                nonLocked,
                isEnabled,
                authorities);
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return accountNonLocked;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public String getUsername() {
        return id;
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (o == null || getClass() != o.getClass()) {
            return false;
        }
        UserDetailsImpl user = (UserDetailsImpl) o;
        return Objects.equals(id, user.id);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id);
    }
}
