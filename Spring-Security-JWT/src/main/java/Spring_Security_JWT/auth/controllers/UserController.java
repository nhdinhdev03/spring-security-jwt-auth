package Spring_Security_JWT.auth.controllers;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import Spring_Security_JWT.auth.payload.response.MessageResponse;
import Spring_Security_JWT.auth.payload.response.UserDto;
import Spring_Security_JWT.auth.security.services.UserDetailsImpl;
import Spring_Security_JWT.modules.account.AccountDAO;

@RequestMapping("/users")
@RestController
public class UserController {

    @Autowired
    AccountDAO accountDAO;

    @GetMapping("/me")
    @Transactional(readOnly = true)
    public ResponseEntity<?> authenticatedUser(@AuthenticationPrincipal UserDetailsImpl userDetails) {
        if (userDetails != null) {
            return ResponseEntity.ok(UserDto.from(userDetails));
        }

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(new MessageResponse("Unauthorized"));
        }

        return accountDAO.findById(authentication.getName())
                .<ResponseEntity<?>>map(account -> ResponseEntity.ok(UserDto.from(account)))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(new MessageResponse("Unauthorized")));
    }
}
