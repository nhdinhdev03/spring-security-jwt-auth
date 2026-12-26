package Spring_Security_JWT.auth.controllers;

import java.time.LocalDateTime;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import Spring_Security_JWT.auth.OTP.util.AccountValidationUtil;
import Spring_Security_JWT.auth.OTP.util.EmailUtil;
import Spring_Security_JWT.auth.OTP.util.OtpUtil;
import Spring_Security_JWT.auth.models.RefreshToken;
import Spring_Security_JWT.auth.models.SecurityERole;
import Spring_Security_JWT.auth.models.SecurityRole;
import Spring_Security_JWT.auth.payload.request.ChangePasswordRequest;
import Spring_Security_JWT.auth.payload.request.ForgotPassword;
import Spring_Security_JWT.auth.payload.request.LoginRequest;
import Spring_Security_JWT.auth.payload.request.NewOtp;
import Spring_Security_JWT.auth.payload.request.SignupRequest;
import Spring_Security_JWT.auth.payload.request.TokenRefreshRequest;
import Spring_Security_JWT.auth.payload.response.JwtResponseDTO;
import Spring_Security_JWT.auth.payload.response.MessageResponse;
import Spring_Security_JWT.auth.payload.response.TokenRefreshResponse;
import Spring_Security_JWT.auth.payload.response.TokenStore;
import Spring_Security_JWT.auth.payload.response.UserDto;
import Spring_Security_JWT.auth.repository.RoleRepository;
import Spring_Security_JWT.auth.security.jwt.JwtUtils;
import Spring_Security_JWT.auth.security.jwt.exception.TokenRefreshException;
import Spring_Security_JWT.auth.security.services.RefreshTokenService;
import Spring_Security_JWT.auth.security.services.UserDetailsImpl;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;
import Spring_Security_JWT.modules.verification.Verifications;
import Spring_Security_JWT.modules.verification.VerificationsDAO;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    @Autowired
    AuthenticationManager authenticationManager;

    @Autowired
    AccountDAO accountDAO;

    @Autowired
    RoleRepository roleRepository;

    @Autowired
    VerificationsDAO verificationDAO;

    @Autowired
    PasswordEncoder encoder;

    @Autowired
    JwtUtils jwtUtils;

    @Autowired
    RefreshTokenService refreshTokenService;

    @Autowired
    OtpUtil otpUtil;

    @Autowired
    EmailUtil emailUtil;

    @Autowired
    TokenStore tokenStore;

    @Value("${app.auth.require-verification:true}")
    private boolean requireVerification;

    @Value("${app.auth.otp-expiration-minutes:10}")
    private int otpExpirationMinutes;

    @Value("${app.auth.default-role:USER}")
    private String defaultRoleName;

    @Value("${app.auth.otp-expose-in-dev:false}")
    private boolean otpExposeInDev;

    @PostMapping("/signin")
    public ResponseEntity<?> authenticateUser(@Valid @RequestBody LoginRequest loginRequest) {
        String loginValue = loginRequest.getId().trim();

        Account account = accountDAO.findById(loginValue)
                .or(() -> accountDAO.findByPhone(loginValue))
                .or(() -> accountDAO.findByEmail(loginValue))
                .orElseThrow(() -> new BadCredentialsException("Invalid credentials."));

        AccountValidationUtil.validateAccount(account, loginRequest.getPassword(), encoder, requireVerification);

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(account.getId(), loginRequest.getPassword()));

        UserDetailsImpl userDetails = (UserDetailsImpl) authentication.getPrincipal();
        String jwt = jwtUtils.generateJwtToken(authentication);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(userDetails.getId());

        tokenStore.saveNewToken(userDetails.getId(), jwt, jwtUtils.getExpirationFromJwtToken(jwt));

        List<String> roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        return ResponseEntity.ok(new JwtResponseDTO(
                userDetails.getId(),
                userDetails.getPhone(),
                userDetails.getFullname(),
                userDetails.getEmail(),
                userDetails.getAddress(),
                userDetails.getBirthday(),
                userDetails.getGender(),
                userDetails.getImage(),
                jwt,
                refreshToken.getToken(),
                "Bearer",
                roles));
    }

    @Transactional
    @PostMapping("/signup")
    public ResponseEntity<?> registerUser(@Valid @RequestBody SignupRequest signUpRequest) {
        String id = signUpRequest.getId().trim();
        String email = signUpRequest.getEmail().trim();
        String fullname = StringUtils.hasText(signUpRequest.getFullname()) ? signUpRequest.getFullname().trim() : null;
        String phone = StringUtils.hasText(signUpRequest.getPhone()) ? signUpRequest.getPhone().trim() : null;
        if (phone != null && phone.length() < 10) {
            throw new IllegalArgumentException("Phone number must be between 10 and 15 characters.");
        }

        if (accountDAO.existsById(id)) {
            return ResponseEntity.badRequest().body(new MessageResponse("Username is already taken."));
        }
        if (accountDAO.existsByEmail(email)) {
            return ResponseEntity.badRequest().body(new MessageResponse("Email is already in use."));
        }
        if (phone != null && accountDAO.existsByPhone(phone)) {
            return ResponseEntity.badRequest().body(new MessageResponse("Phone number is already in use."));
        }

        SecurityERole defaultRole = SecurityERole.fromString(defaultRoleName);
        Set<String> strRoles = signUpRequest.getRole();
        Set<SecurityRole> roles = new HashSet<>();

        if (strRoles == null || strRoles.isEmpty()) {
            SecurityRole role = roleRepository.findByName(defaultRole)
                    .orElseThrow(() -> new IllegalStateException("Role not found: " + defaultRole));
            roles.add(role);
        } else {
            Authentication caller = SecurityContextHolder.getContext().getAuthentication();
            boolean isAdmin = caller != null && caller.isAuthenticated()
                    && caller.getAuthorities().stream()
                            .anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));

            for (String roleStr : strRoles) {
                if (!StringUtils.hasText(roleStr)) {
                    throw new IllegalArgumentException("Role must not be blank.");
                }
                SecurityERole roleEnum = SecurityERole.fromString(roleStr.trim());
                if (roleEnum != defaultRole && !isAdmin) {
                    return ResponseEntity.status(HttpStatus.FORBIDDEN)
                            .body(new MessageResponse("Only administrators can assign elevated roles."));
                }
                SecurityRole securityRole = roleRepository.findByName(roleEnum)
                        .orElseThrow(() -> new IllegalStateException("Role not found: " + roleEnum));
                roles.add(securityRole);
            }
        }

        Account account = new Account(
                id,
                phone,
                fullname,
                email,
                encoder.encode(signUpRequest.getPassword()));
        account.setGender(signUpRequest.getGender());
        account.setStatus(1);
        account.setCreatedDate(new Date());
        account.setRoles(roles);

        if (!requireVerification) {
            account.setVerified(true);
            accountDAO.save(account);
            return ResponseEntity.ok(new MessageResponse("User registered successfully."));
        }

        account.setVerified(false);
        accountDAO.save(account);

        String otp = otpUtil.generateOtp();
        createVerification(account, otp);
        boolean sent = emailUtil.sendOtpEmail(email, otp);

        String msg = "User registered successfully. Please check your email to verify your account.";
        return ResponseEntity.ok(otpExposeInDev && !sent ? new MessageResponse(msg, otp) : new MessageResponse(msg));
    }

    @PutMapping("/change-password")
    public ResponseEntity<?> changePassword(
            @AuthenticationPrincipal UserDetailsImpl currentUser,
            @Valid @RequestBody ChangePasswordRequest changePasswordRequest) {
        if (currentUser == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(new MessageResponse("Unauthorized"));
        }

        Account account = accountDAO.findById(currentUser.getId())
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + currentUser.getId()));

        if (!encoder.matches(changePasswordRequest.getOldPassword(), account.getPassword())) {
            return ResponseEntity.badRequest().body(new MessageResponse("Old password is incorrect."));
        }
        if (!changePasswordRequest.getNewPassword().equals(changePasswordRequest.getConfirmNewPassword())) {
            return ResponseEntity.badRequest()
                    .body(new MessageResponse("New password and confirmation do not match."));
        }

        account.setPassword(encoder.encode(changePasswordRequest.getNewPassword()));
        accountDAO.save(account);
        return ResponseEntity.ok(new MessageResponse("Password changed successfully."));
    }

    @Transactional
    @PostMapping("/verify-account")
    public ResponseEntity<?> verifyOtp(@RequestBody LoginRequest verifyRequest) {
        if (!StringUtils.hasText(verifyRequest.getId()) || !StringUtils.hasText(verifyRequest.getOtp())) {
            return ResponseEntity.badRequest()
                    .body(new MessageResponse("Account identifier and OTP are required."));
        }

        String identifier = verifyRequest.getId().trim();
        String otp = verifyRequest.getOtp().trim();

        Account account = accountDAO.findById(identifier)
                .or(() -> accountDAO.findByEmail(identifier))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found."));

        Verifications verification = verificationDAO
                .findTopByAccountIdAndCodeOrderByCreatedAtDesc(account.getId(), otp)
                .orElse(null);

        if (verification == null || !Boolean.TRUE.equals(verification.getActive())) {
            return ResponseEntity.badRequest().body(new MessageResponse("Invalid or inactive OTP."));
        }

        if (verification.getExpiresAt() == null || verification.getExpiresAt().isBefore(LocalDateTime.now())) {
            verification.setActive(false);
            verificationDAO.save(verification);
            return ResponseEntity.badRequest().body(new MessageResponse("OTP has expired. Please request a new code."));
        }

        verification.setActive(false);
        verificationDAO.save(verification);
        account.setVerified(true);
        accountDAO.save(account);

        return ResponseEntity.ok(new MessageResponse("Account verified successfully."));
    }

    @Transactional
    @PutMapping("/regenerate-otp")
    public ResponseEntity<?> regenerateOtp(@Valid @RequestBody NewOtp request) {
        Account account = accountDAO.findByEmail(request.getEmail().trim())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,
                        "Account not found for email: " + request.getEmail()));

        deactivateActiveOtps(account.getId());

        String otp = otpUtil.generateOtp();
        createVerification(account, otp);
        boolean sent = emailUtil.sendOtpEmail(account.getEmail(), otp);

        String msg = "OTP updated. Please verify within " + otpExpirationMinutes + " minute(s).";
        return ResponseEntity.ok(otpExposeInDev && !sent ? new MessageResponse(msg, otp) : new MessageResponse(msg));
    }

    @Transactional
    @PutMapping("/forgot-password")
    public ResponseEntity<?> sendForgotPasswordEmail(@Valid @RequestBody NewOtp newOtp) {
        String genericMsg = "If the email exists, password reset instructions have been sent.";
        Optional<Account> userOpt = accountDAO.findByEmail(newOtp.getEmail().trim());
        if (userOpt.isEmpty()) {
            return ResponseEntity.ok(new MessageResponse(genericMsg));
        }

        Account user = userOpt.get();
        deactivateActiveOtps(user.getId());

        String code = otpUtil.generateOtp();
        createVerification(user, code);
        boolean sent = emailUtil.sendOtpEmail(user.getEmail(), code);

        return ResponseEntity.ok(
                otpExposeInDev && !sent ? new MessageResponse(genericMsg, code) : new MessageResponse(genericMsg));
    }

    @Transactional
    @PutMapping("/reset-password")
    public ResponseEntity<?> resetPassword(@Valid @RequestBody ForgotPassword forgotPassword) {
        Verifications verification = verificationDAO
                .findTopByAccountEmailAndCodeOrderByCreatedAtDesc(
                        forgotPassword.getEmail().trim(), forgotPassword.getCode().trim())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired OTP."));

        if (!Boolean.TRUE.equals(verification.getActive())) {
            return ResponseEntity.badRequest().body(new MessageResponse("OTP has already been used or deactivated."));
        }

        if (verification.getExpiresAt() == null || verification.getExpiresAt().isBefore(LocalDateTime.now())) {
            verification.setActive(false);
            verificationDAO.save(verification);
            return ResponseEntity.badRequest().body(new MessageResponse("OTP has expired."));
        }

        Account user = verification.getAccount();
        if (user == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found.");
        }

        user.setPassword(encoder.encode(forgotPassword.getNewPassword()));
        accountDAO.save(user);

        verification.setActive(false);
        verificationDAO.save(verification);

        return ResponseEntity.ok(new MessageResponse("Password reset successfully."));
    }

    @PostMapping("/refreshtoken")
    public ResponseEntity<?> refreshToken(@Valid @RequestBody TokenRefreshRequest request) {
        String requestRefreshToken = request.getRefreshToken().trim();

        return refreshTokenService.findByToken(requestRefreshToken)
                .map(refreshTokenService::verifyExpiration)
                .map(RefreshToken::getAccount)
                .map(account -> {
                    String token = jwtUtils.generateTokenFromUsername(account.getId());
                    tokenStore.saveNewToken(account.getId(), token, jwtUtils.getExpirationFromJwtToken(token));
                    return ResponseEntity.ok(new TokenRefreshResponse(token, requestRefreshToken));
                })
                .orElseThrow(() -> new TokenRefreshException(requestRefreshToken,
                        "Refresh token is not in database."));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logoutUser(
            HttpServletRequest request,
            @AuthenticationPrincipal UserDetailsImpl currentUser) {
        String jwt = jwtUtils.getJwtFromRequest(request);
        if (StringUtils.hasText(jwt) && jwtUtils.validateJwtToken(jwt)) {
            tokenStore.revokeToken(jwt, jwtUtils.getExpirationFromJwtToken(jwt));
        }
        if (currentUser != null) {
            refreshTokenService.deleteByAccountId(currentUser.getId());
        }
        SecurityContextHolder.clearContext();
        return ResponseEntity.ok(new MessageResponse("Logged out successfully."));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Transactional(readOnly = true)
    @GetMapping("/getAll")
    public ResponseEntity<List<UserDto>> findAll() {
        List<UserDto> users = accountDAO.findAll().stream()
                .map(UserDto::from)
                .toList();
        return ResponseEntity.ok(users);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Transactional(readOnly = true)
    @GetMapping("/{email}")
    public ResponseEntity<UserDto> findByEmail(@PathVariable String email) {
        return accountDAO.findByEmail(email)
                .map(UserDto::from)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    private void deactivateActiveOtps(String accountId) {
        List<Verifications> existing = verificationDAO.findByAccountId(accountId);
        for (Verifications v : existing) {
            if (Boolean.TRUE.equals(v.getActive())) {
                v.setActive(false);
                verificationDAO.save(v);
            }
        }
    }

    private void createVerification(Account account, String otp) {
        LocalDateTime now = LocalDateTime.now();
        Verifications verification = new Verifications();
        verification.setAccount(account);
        verification.setCode(otp);
        verification.setActive(true);
        verification.setCreatedAt(now);
        verification.setExpiresAt(now.plusMinutes(otpExpirationMinutes));
        verificationDAO.save(verification);
    }
}
