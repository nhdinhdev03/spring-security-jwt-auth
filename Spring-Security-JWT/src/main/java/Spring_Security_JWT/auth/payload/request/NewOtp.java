package Spring_Security_JWT.auth.payload.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class NewOtp {
    @NotBlank
    @Email
    private String email;
}
