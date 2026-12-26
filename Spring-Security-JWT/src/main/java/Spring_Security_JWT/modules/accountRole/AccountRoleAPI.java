package Spring_Security_JWT.modules.accountRole;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/accountRole")
@PreAuthorize("hasRole('ADMIN')")
public class AccountRoleAPI {

    @Autowired
    AccountRoleDAO accountRoleDao;

    @GetMapping("/get/all")
    public ResponseEntity<List<AccountRole>> findAll() {
        List<AccountRole> accountRoles = accountRoleDao.findAll();
        return ResponseEntity.ok(accountRoles);
    }

}
