package Spring_Security_JWT.auth.OTP.util;

import org.springframework.security.crypto.password.PasswordEncoder;

import Spring_Security_JWT.modules.account.Account;

public class AccountValidationUtil {

    public static void validateAccount(Account account, String password, PasswordEncoder encoder) {
        validateAccount(account, password, encoder, true);
    }

    public static void validateAccount(Account account, String password, PasswordEncoder encoder,
            boolean requireVerification) {
        // Verify password BEFORE checking lock/verification flags to prevent status enumeration without credentials.
        if (password == null || !encoder.matches(password, account.getPassword())) {
            throw new InvalidCredentialsException("Invalid credentials.");
        }
        if (account.getStatus() != null && account.getStatus() == 0) {
            throw new AccountLockedException("Account is locked. Please contact an administrator.");
        }
        if (requireVerification && !Boolean.TRUE.equals(account.getVerified())) {
            throw new AccountNotVerifiedException("Account is not verified. Please verify your email.");
        }
    }
}
