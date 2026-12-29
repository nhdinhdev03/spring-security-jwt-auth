package Spring_Security_JWT.auth.payload.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
public class ChangePasswordRequest {
    @Size(max = 100)
    private String id;

    @NotBlank
    @Size(max = 128)
    private String oldPassword;

    @NotBlank
    @Size(min = 8, max = 64)
    @Pattern(regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[^A-Za-z0-9]).{8,64}$", message = "Password must be 8-64 characters and include uppercase, lowercase, digit, and special character.")
    private String newPassword;

    @NotBlank
    @Size(max = 128)
    private String confirmNewPassword;
}
