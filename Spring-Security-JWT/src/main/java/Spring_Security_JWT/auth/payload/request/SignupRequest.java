package Spring_Security_JWT.auth.payload.request;

import java.util.Set;

import Spring_Security_JWT.auth.models.Gender;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SignupRequest {
    @NotBlank
    @Size(max = 100)
    private String id;

    @NotBlank
    @Size(max = 350)
    @Email
    private String email;

    @Size(max = 100)
    private String fullname;

    private Set<String> role;

    @NotBlank
    @Size(min = 8, max = 40)
    private String password;

    private Gender gender;

    @Size(max = 15)
    private String phone;
}
