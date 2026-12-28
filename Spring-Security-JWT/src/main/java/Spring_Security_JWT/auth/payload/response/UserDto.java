package Spring_Security_JWT.auth.payload.response;

import java.util.Date;
import java.util.List;

import org.springframework.security.core.GrantedAuthority;

import Spring_Security_JWT.auth.models.Gender;
import Spring_Security_JWT.auth.security.services.UserDetailsImpl;
import Spring_Security_JWT.modules.account.Account;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class UserDto {

    private String id;
    private String phone;
    private String fullname;
    private String email;
    private String address;
    private Date birthday;
    private Gender gender;
    private String image;
    private Boolean verified;
    private List<String> roles;

    public static UserDto from(Account account) {
        List<String> roleNames = account.getRoles() == null ? List.of()
                : account.getRoles().stream()
                        .map(role -> role.getName().name())
                        .toList();
        return new UserDto(
                account.getId(),
                account.getPhone(),
                account.getFullname(),
                account.getEmail(),
                account.getAddress(),
                account.getBirthday(),
                account.getGender(),
                account.getImage(),
                account.getVerified(),
                roleNames);
    }

    public static UserDto from(UserDetailsImpl user) {
        List<String> roleNames = user.getAuthorities() == null ? List.of()
                : user.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .map(auth -> auth.startsWith("ROLE_") ? auth.substring(5) : auth)
                        .toList();
        return new UserDto(
                user.getId(),
                user.getPhone(),
                user.getFullname(),
                user.getEmail(),
                user.getAddress(),
                user.getBirthday(),
                user.getGender(),
                user.getImage(),
                user.isVerified(),
                roleNames);
    }
}
