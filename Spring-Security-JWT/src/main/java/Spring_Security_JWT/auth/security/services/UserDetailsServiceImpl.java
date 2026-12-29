package Spring_Security_JWT.auth.security.services;

import java.util.Locale;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;

@Service
public class UserDetailsServiceImpl implements UserDetailsService {

    @Autowired
    AccountDAO accountDAO;

    @Value("${app.auth.require-verification:true}")
    private boolean requireVerification;

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String identifier) throws UsernameNotFoundException {
        String trimmed = identifier == null ? "" : identifier.trim();
        Account account = accountDAO.findById(trimmed)
                .or(() -> accountDAO.findByPhone(trimmed))
                .or(() -> accountDAO.findByEmailIgnoreCase(trimmed.toLowerCase(Locale.ROOT)))
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        return UserDetailsImpl.build(account, requireVerification);
    }
}
