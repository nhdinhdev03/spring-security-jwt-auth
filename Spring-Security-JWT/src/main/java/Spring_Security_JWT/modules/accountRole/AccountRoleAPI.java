package Spring_Security_JWT.modules.accountRole;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/accountRole")
@PreAuthorize("hasRole('ADMIN')")
public class AccountRoleAPI {

    private static final int MAX_PAGE_SIZE = 200;

    @Autowired
    AccountRoleDAO accountRoleDao;

    @GetMapping("/get/all")
    public ResponseEntity<List<AccountRole>> findAll(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(Math.max(1, size), MAX_PAGE_SIZE);
        return ResponseEntity.ok(accountRoleDao.findAll(PageRequest.of(safePage, safeSize)).getContent());
    }
}
