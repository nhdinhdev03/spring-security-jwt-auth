package Spring_Security_JWT.auth.payload.request;

import java.util.Set;

import Spring_Security_JWT.auth.models.Gender;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SignupRequest {
    @NotBlank
    @Size(min = 3, max = 50)
    @Pattern(regexp = "^[a-zA-Z0-9._-]{3,50}$", message = "Username must be 3-50 characters and contain only letters, digits, dots, underscores, or hyphens.")
    private String id;

    @NotBlank
    @Size(max = 350)
    @Email
    private String email;

    @Size(max = 100)
    private String fullname;

    private Set<String> role;

    @NotBlank
    @Size(min = 8, max = 64)
    @Pattern(regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[^A-Za-z0-9]).{8,64}$", message = "Password must be 8-64 characters and include uppercase, lowercase, digit, and special character.")
    private String password;

    private Gender gender;

    @Size(max = 15)
    @Pattern(regexp = "^$|^[+]?[0-9]{10,15}$", message = "Phone number must be 10 to 15 digits.")
    private String phone;
}
