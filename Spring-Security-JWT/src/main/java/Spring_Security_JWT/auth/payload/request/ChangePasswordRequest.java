package Spring_Security_JWT.auth.payload.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
public class ChangePasswordRequest {
    private String id;

    @NotBlank
    private String oldPassword;

    @NotBlank
    @Size(min = 8, max = 40)
    private String newPassword;

    @NotBlank
    private String confirmNewPassword;
}
