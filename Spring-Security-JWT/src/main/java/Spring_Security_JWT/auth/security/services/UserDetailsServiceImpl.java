package Spring_Security_JWT.auth.security.services;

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
        Account account = accountDAO.findById(identifier)
                .or(() -> accountDAO.findByPhone(identifier))
                .or(() -> accountDAO.findByEmail(identifier))
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + identifier));

        return UserDetailsImpl.build(account, requireVerification);
    }
}
