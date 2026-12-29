package Spring_Security_JWT.auth.payload.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
public class LoginRequest {
    @NotBlank
    @Size(max = 350)
    private String id;

    @NotBlank
    @Size(max = 128)
    private String password;

    @Size(max = 12)
    private String otp;
}
