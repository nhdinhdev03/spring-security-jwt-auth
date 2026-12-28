package Spring_Security_JWT.auth.OTP.util;

import java.security.SecureRandom;

import org.springframework.stereotype.Component;

@Component
public class OtpUtil {

    private final SecureRandom random = new SecureRandom();

    public String generateOtp() {
        int code = 100000 + random.nextInt(900000);
        return Integer.toString(code);
    }
}
