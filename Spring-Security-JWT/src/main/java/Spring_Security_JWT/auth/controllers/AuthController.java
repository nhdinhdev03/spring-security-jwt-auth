package Spring_Security_JWT.auth.controllers;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import Spring_Security_JWT.auth.OTP.util.AccountValidationUtil;
import Spring_Security_JWT.auth.OTP.util.EmailUtil;
import Spring_Security_JWT.auth.OTP.util.InvalidCredentialsException;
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
import Spring_Security_JWT.auth.security.RateLimitService;
import Spring_Security_JWT.auth.security.RateLimitService.RateLimitDecision;
import Spring_Security_JWT.auth.security.SecurityAuditService;
import Spring_Security_JWT.auth.security.jwt.JwtUtils;
import Spring_Security_JWT.auth.security.services.RefreshTokenService;
import Spring_Security_JWT.auth.security.services.UserDetailsImpl;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;
import Spring_Security_JWT.modules.verification.Verifications;
import Spring_Security_JWT.modules.verification.VerificationsDAO;
import io.jsonwebtoken.Claims;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final int MAX_ADMIN_PAGE_SIZE = 200;

    private enum OtpVerificationOutcome {
        VALID, INVALID, EXPIRED, LOCKED
    }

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

    @Autowired
    RateLimitService rateLimitService;

    @Autowired
    SecurityAuditService securityAuditService;

    @Autowired
    com.fasterxml.jackson.databind.ObjectMapper objectMapper;

    @Value("${app.auth.require-verification:true}")
    private boolean requireVerification;

    @Value("${app.auth.otp-expiration-minutes:10}")
    private int otpExpirationMinutes;

    @Value("${app.auth.otp-max-attempts:5}")
    private int otpMaxAttempts;

    @Value("${app.auth.otp-max-requests-per-window:5}")
    private int otpMaxRequestsPerWindow;

    @Value("${app.auth.otp-global-max-requests-per-window:15}")
    private int otpGlobalMaxRequestsPerWindow;

    @Value("${app.auth.otp-request-window-minutes:15}")
    private int otpRequestWindowMinutes;

    @Value("${app.auth.otp-pepper:}")
    private String otpPepper;

    @Value("${app.auth.default-role:USER}")
    private String defaultRoleName;

    @Value("${app.auth.otp-expose-in-dev:false}")
    private boolean otpExposeInDev;

    private String dummyPasswordHash;

    @PostConstruct
    void initDummyPasswordHash() {
        this.dummyPasswordHash = encoder.encode("TimingEqualizationDummySecret#2026!");
    }

    @PostMapping("/signin")
    public ResponseEntity<?> authenticateUser(
            @Valid @RequestBody LoginRequest loginRequest,
            HttpServletRequest servletRequest) {
        String loginValue = loginRequest.getId().trim();
        String clientIp = rateLimitService.resolveClientIp(servletRequest);

        RateLimitDecision lockout = rateLimitService.checkLoginLockout(loginValue, clientIp);
        if (!lockout.allowed()) {
            securityAuditService.logEvent("AUTH_LOGIN_LOCKED", loginValue, clientIp, "Temporary login lockout active");
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, Long.toString(lockout.retryAfterSeconds()))
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .body(new MessageResponse("Too many failed login attempts. Please try again later."));
        }

        Optional<Account> accountOpt = accountDAO.findById(loginValue)
                .or(() -> accountDAO.findByPhone(loginValue))
                .or(() -> accountDAO.findByEmailIgnoreCase(loginValue.toLowerCase(Locale.ROOT)));

        if (accountOpt.isEmpty()) {
            encoder.matches(loginRequest.getPassword(), dummyPasswordHash);
            rateLimitService.recordLoginFailure(loginValue, clientIp);
            securityAuditService.logEvent("AUTH_LOGIN_FAILED", loginValue, clientIp, "Unknown principal");
            throw new BadCredentialsException("Invalid credentials.");
        }

        Account account = accountOpt.get();
        RateLimitDecision accountLockout = rateLimitService.checkLoginLockout(account.getId(), clientIp);
        if (!accountLockout.allowed()) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, Long.toString(accountLockout.retryAfterSeconds()))
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .body(new MessageResponse("Too many failed login attempts. Please try again later."));
        }

        try {
            AccountValidationUtil.validateAccount(account, loginRequest.getPassword(), encoder, requireVerification);
        } catch (InvalidCredentialsException ex) {
            rateLimitService.recordLoginFailure(loginValue, clientIp);
            if (!loginValue.equalsIgnoreCase(account.getId())) {
                rateLimitService.recordLoginFailure(account.getId(), clientIp);
            }
            securityAuditService.logEvent("AUTH_LOGIN_FAILED", account.getId(), clientIp, "Bad password");
            throw ex;
        }

        rateLimitService.clearLoginFailures(loginValue, clientIp);
        rateLimitService.clearLoginFailures(account.getId(), clientIp);

        UserDetailsImpl userDetails = UserDetailsImpl.build(account, requireVerification);
        Authentication authentication = new UsernamePasswordAuthenticationToken(
                userDetails, null, userDetails.getAuthorities());

        String jwt = jwtUtils.generateJwtToken(authentication);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(userDetails.getId());
        tokenStore.saveNewToken(userDetails.getId(), jwt, jwtUtils.getExpirationFromJwtToken(jwt));

        securityAuditService.logEvent("AUTH_LOGIN_SUCCESS", userDetails.getId(), clientIp, "JWT issued");

        List<String> roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(new JwtResponseDTO(
                        userDetails.getId(),
                        userDetails.getPhone(),
                        userDetails.getFullname(),
                        userDetails.getEmail(),
                        userDetails.getAddress(),
                        userDetails.getBirthday(),
                        userDetails.getGender(),
                        userDetails.getImage(),
                        jwt,
                        refreshToken.getRawToken(),
                        "Bearer",
                        roles));
    }

    @Transactional
    @PostMapping("/signup")
    public ResponseEntity<?> registerUser(
            @Valid @RequestBody SignupRequest signUpRequest,
            HttpServletRequest servletRequest) {
        String id = signUpRequest.getId().trim();
        String email = signUpRequest.getEmail().trim().toLowerCase(Locale.ROOT);
        String fullname = StringUtils.hasText(signUpRequest.getFullname()) ? signUpRequest.getFullname().trim() : null;
        String phone = StringUtils.hasText(signUpRequest.getPhone()) ? signUpRequest.getPhone().trim() : null;
        String clientIp = rateLimitService.resolveClientIp(servletRequest);

        if (phone != null && phone.length() < 10) {
            throw new IllegalArgumentException("Phone number must be between 10 and 15 digits.");
        }

        if (accountDAO.existsById(id) || accountDAO.existsByPhone(id)) {
            return ResponseEntity.badRequest().body(new MessageResponse("Username is already taken."));
        }
        if (accountDAO.existsByEmailIgnoreCase(email)) {
            return ResponseEntity.badRequest().body(new MessageResponse("Email is already in use."));
        }
        if (phone != null && (accountDAO.existsByPhone(phone) || accountDAO.existsById(phone))) {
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
                    securityAuditService.logEvent("PRIVILEGE_ESCALATION_BLOCKED", id, clientIp,
                            "Requested role=" + roleEnum);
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
            securityAuditService.logEvent("AUTH_SIGNUP_SUCCESS", id, clientIp, "Verification disabled");
            return ResponseEntity.ok(new MessageResponse("User registered successfully."));
        }

        account.setVerified(false);
        account.setOtpRequestCount(1);
        account.setOtpWindowStart(LocalDateTime.now());
        accountDAO.save(account);
        rateLimitService.tryConsumeOtpRequestSlot(
                Verifications.PURPOSE_VERIFY_ACCOUNT, id, clientIp,
                otpMaxRequestsPerWindow, otpRequestWindowMinutes);

        String otp = otpUtil.generateOtp();
        createVerification(account, otp, Verifications.PURPOSE_VERIFY_ACCOUNT);
        boolean sent = emailUtil.sendOtpEmail(email, otp);

        securityAuditService.logEvent("AUTH_SIGNUP_SUCCESS", id, clientIp, "OTP issued");
        String msg = "User registered successfully. Please check your email to verify your account.";
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(otpExposeInDev && !sent ? new MessageResponse(msg, otp) : new MessageResponse(msg));
    }

    @Transactional
    @PutMapping("/change-password")
    public ResponseEntity<?> changePassword(
            @AuthenticationPrincipal UserDetailsImpl currentUser,
            @Valid @RequestBody ChangePasswordRequest changePasswordRequest,
            HttpServletRequest servletRequest) {
        if (currentUser == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(new MessageResponse("Unauthorized"));
        }
        String clientIp = rateLimitService.resolveClientIp(servletRequest);
        if (StringUtils.hasText(changePasswordRequest.getId())
                && !changePasswordRequest.getId().trim().equals(currentUser.getId())) {
            securityAuditService.logEvent("IDOR_ATTEMPT_BLOCKED", currentUser.getId(), clientIp,
                    "Cross-account password change blocked for target=" + changePasswordRequest.getId().trim());
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(new MessageResponse("Access denied: cannot change password for another account."));
        }

        Account account = accountDAO.findById(currentUser.getId())
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        if (!encoder.matches(changePasswordRequest.getOldPassword(), account.getPassword())) {
            return ResponseEntity.badRequest().body(new MessageResponse("Old password is incorrect."));
        }
        if (!changePasswordRequest.getNewPassword().equals(changePasswordRequest.getConfirmNewPassword())) {
            return ResponseEntity.badRequest()
                    .body(new MessageResponse("New password and confirmation do not match."));
        }

        account.setPassword(encoder.encode(changePasswordRequest.getNewPassword()));
        accountDAO.save(account);

        // Invalidate all existing refresh tokens and previously issued access JWTs upon password change.
        refreshTokenService.deleteByAccountId(account.getId());
        tokenStore.revokeAllUserTokens(account.getId());
        securityAuditService.logEvent("PASSWORD_CHANGED", account.getId(),
                rateLimitService.resolveClientIp(servletRequest), "All prior sessions revoked");

        return ResponseEntity.ok(new MessageResponse("Password changed successfully."));
    }

    @Transactional
    @PostMapping("/verify-account")
    public ResponseEntity<?> verifyOtp(
            @RequestBody LoginRequest verifyRequest,
            HttpServletRequest servletRequest) {
        if (!StringUtils.hasText(verifyRequest.getId())
                || !StringUtils.hasText(verifyRequest.getPassword())
                || !StringUtils.hasText(verifyRequest.getOtp())) {
            return ResponseEntity.badRequest()
                    .body(new MessageResponse("Account identifier, password, and OTP are required."));
        }

        String identifier = verifyRequest.getId().trim();
        String password = verifyRequest.getPassword();
        String otp = verifyRequest.getOtp().trim();
        if (identifier.length() > 350 || password.length() > 128 || otp.length() > 12) {
            return ResponseEntity.badRequest()
                    .body(new MessageResponse("Account identifier, password, or OTP exceeds maximum allowed length."));
        }
        String clientIp = rateLimitService.resolveClientIp(servletRequest);

        Optional<Account> accountOpt = accountDAO.findById(identifier)
                .or(() -> accountDAO.findByEmailIgnoreCase(identifier.toLowerCase(Locale.ROOT)));

        if (accountOpt.isEmpty()) {
            encoder.matches(password, dummyPasswordHash);
            securityAuditService.logEvent("AUTH_VERIFY_FAILED", identifier, clientIp, "Unknown principal");
            throw new BadCredentialsException("Invalid credentials.");
        }

        Account account = accountOpt.get();
        // Require matching signup password before touching OTP state to block email pre-registration takeover.
        if (!encoder.matches(password, account.getPassword())) {
            securityAuditService.logEvent("AUTH_VERIFY_FAILED", account.getId(), clientIp, "Bad password");
            throw new BadCredentialsException("Invalid credentials.");
        }

        if (Boolean.TRUE.equals(account.getVerified())) {
            return ResponseEntity.badRequest().body(new MessageResponse("Invalid or expired OTP."));
        }

        OtpVerificationOutcome outcome = verifyAndConsumeOtp(
                account, otp, Verifications.PURPOSE_VERIFY_ACCOUNT, clientIp);

        return switch (outcome) {
            case VALID -> {
                account.setVerified(true);
                accountDAO.save(account);
                securityAuditService.logEvent("ACCOUNT_VERIFIED", account.getId(), clientIp, "Verified via OTP");
                yield ResponseEntity.ok(new MessageResponse("Account verified successfully."));
            }
            case EXPIRED -> ResponseEntity.badRequest()
                    .body(new MessageResponse("OTP has expired. Please request a new code."));
            case LOCKED -> ResponseEntity.badRequest()
                    .body(new MessageResponse("OTP deactivated due to too many failed attempts. Request a new code."));
            case INVALID -> ResponseEntity.badRequest()
                    .body(new MessageResponse("Invalid or inactive OTP."));
        };
    }

    @Transactional
    @PutMapping("/regenerate-otp")
    public ResponseEntity<?> regenerateOtp(@Valid @RequestBody NewOtp request, HttpServletRequest servletRequest) {
        String genericMsg = "If the account exists and requires verification, a new OTP has been sent.";
        String normalizedEmail = request.getEmail().trim().toLowerCase(Locale.ROOT);
        Optional<Account> accountOpt = accountDAO.findByEmailIgnoreCase(normalizedEmail);
        if (accountOpt.isEmpty() || Boolean.TRUE.equals(accountOpt.get().getVerified())) {
            return ResponseEntity.ok(new MessageResponse(genericMsg));
        }

        Account account = accountOpt.get();
        if (!tryReserveOtpRequestSlot(account, rateLimitService.resolveClientIp(servletRequest),
                Verifications.PURPOSE_VERIFY_ACCOUNT)) {
            return ResponseEntity.ok()
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .body(new MessageResponse(genericMsg));
        }

        String otp = otpUtil.generateOtp();
        createVerification(account, otp, Verifications.PURPOSE_VERIFY_ACCOUNT);
        boolean sent = emailUtil.sendOtpEmail(account.getEmail(), otp);

        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(otpExposeInDev && !sent ? new MessageResponse(genericMsg, otp) : new MessageResponse(genericMsg));
    }

    @Transactional
    @PutMapping("/forgot-password")
    public ResponseEntity<?> sendForgotPasswordEmail(@Valid @RequestBody NewOtp newOtp, HttpServletRequest servletRequest) {
        String genericMsg = "If the email exists, password reset instructions have been sent.";
        String normalizedEmail = newOtp.getEmail().trim().toLowerCase(Locale.ROOT);
        Optional<Account> userOpt = accountDAO.findByEmailIgnoreCase(normalizedEmail);
        if (userOpt.isEmpty()) {
            return ResponseEntity.ok(new MessageResponse(genericMsg));
        }

        Account user = userOpt.get();
        if (!tryReserveOtpRequestSlot(user, rateLimitService.resolveClientIp(servletRequest),
                Verifications.PURPOSE_RESET_PASSWORD)) {
            return ResponseEntity.ok()
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .body(new MessageResponse(genericMsg));
        }

        String code = otpUtil.generateOtp();
        createVerification(user, code, Verifications.PURPOSE_RESET_PASSWORD);
        boolean sent = emailUtil.sendOtpEmail(user.getEmail(), code);

        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(otpExposeInDev && !sent ? new MessageResponse(genericMsg, code) : new MessageResponse(genericMsg));
    }

    @Transactional
    @PutMapping("/reset-password")
    public ResponseEntity<?> resetPassword(
            @Valid @RequestBody ForgotPassword forgotPassword,
            HttpServletRequest servletRequest) {
        String normalizedEmail = forgotPassword.getEmail().trim().toLowerCase(Locale.ROOT);
        String submittedCode = forgotPassword.getCode().trim();
        String clientIp = rateLimitService.resolveClientIp(servletRequest);

        Optional<Account> userOpt = accountDAO.findByEmailIgnoreCase(normalizedEmail);
        if (userOpt.isEmpty()) {
            return ResponseEntity.badRequest().body(new MessageResponse("Invalid or expired OTP."));
        }

        Account user = userOpt.get();
        OtpVerificationOutcome outcome = verifyAndConsumeOtp(
                user, submittedCode, Verifications.PURPOSE_RESET_PASSWORD, clientIp);

        if (outcome != OtpVerificationOutcome.VALID) {
            String errMsg = outcome == OtpVerificationOutcome.LOCKED
                    ? "OTP deactivated due to too many failed attempts. Request a new code."
                    : "Invalid or expired OTP.";
            return ResponseEntity.badRequest().body(new MessageResponse(errMsg));
        }

        user.setPassword(encoder.encode(forgotPassword.getNewPassword()));
        // Resetting password via email OTP proves inbox ownership and replaces any squatter password.
        user.setVerified(true);
        accountDAO.save(user);

        // Invalidate any pending account-verification OTPs, all refresh tokens, active JWTs, and login lockouts.
        deactivateActiveOtps(user.getId(), Verifications.PURPOSE_VERIFY_ACCOUNT);
        refreshTokenService.deleteByAccountId(user.getId());
        tokenStore.revokeAllUserTokens(user.getId());
        rateLimitService.clearAllLoginFailuresForAccount(user.getId(), clientIp);
        rateLimitService.clearAllLoginFailuresForAccount(normalizedEmail, clientIp);

        securityAuditService.logEvent("PASSWORD_RESET_SUCCESS", user.getId(), clientIp, "All prior sessions revoked");
        return ResponseEntity.ok(new MessageResponse("Password reset successfully."));
    }

    @PostMapping("/refreshtoken")
    public ResponseEntity<?> refreshToken(@Valid @RequestBody TokenRefreshRequest request) {
        String requestRefreshToken = request.getRefreshToken().trim();
        RefreshToken rotated = refreshTokenService.rotateRefreshToken(requestRefreshToken);
        Account account = rotated.getAccount();

        String token = jwtUtils.generateTokenFromUsername(account.getId());
        tokenStore.saveNewToken(account.getId(), token, jwtUtils.getExpirationFromJwtToken(token));

        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(new TokenRefreshResponse(token, rotated.getRawToken()));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logoutUser(
            HttpServletRequest request,
            @AuthenticationPrincipal UserDetailsImpl currentUser) {
        String jwt = jwtUtils.getJwtFromRequest(request);
        String principalId = currentUser != null ? currentUser.getId() : null;

        if (StringUtils.hasText(jwt)) {
            Claims claims = jwtUtils.parseAccessTokenClaims(jwt);
            if (claims != null) {
                Number ugNum = claims.get(JwtUtils.CLAIM_USER_GENERATION, Number.class);
                Long tokenGen = ugNum != null ? ugNum.longValue() : null;
                boolean alreadyRevoked = tokenStore.isAccessClaimsRevoked(
                        jwt, claims.getId(), claims.getSubject(), tokenGen);
                tokenStore.revokeToken(jwt, claims.getExpiration());
                tokenStore.revokeJti(claims.getId(), claims.getExpiration());
                if (principalId == null && !alreadyRevoked) {
                    principalId = claims.getSubject();
                }
            }
        }
        // Support revoking refresh tokens via JSON body while allowing empty/non-JSON POST logout requests.
        String refreshTokenParam = extractRefreshTokenFromJsonBody(request);
        if (StringUtils.hasText(refreshTokenParam)) {
            Optional<String> revokedAccountId = refreshTokenService.revokeByRawToken(refreshTokenParam);
            if (principalId == null && revokedAccountId.isPresent()) {
                principalId = revokedAccountId.get();
            }
        }
        if (StringUtils.hasText(principalId)) {
            tokenStore.revokeAllUserTokens(principalId);
            refreshTokenService.deleteByAccountId(principalId);
            securityAuditService.logEvent("AUTH_LOGOUT", principalId,
                    rateLimitService.resolveClientIp(request), "Session and refresh tokens revoked");
        }
        SecurityContextHolder.clearContext();
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(new MessageResponse("Logged out successfully."));
    }

    private String extractRefreshTokenFromJsonBody(HttpServletRequest request) {
        String contentType = request.getContentType();
        if (contentType == null || !contentType.toLowerCase(Locale.ROOT).contains("application/json")) {
            return null;
        }
        try {
            byte[] body = request.getInputStream().readAllBytes();
            if (body.length == 0 || body.length > 8192) {
                return null;
            }
            TokenRefreshRequest parsed = objectMapper.readValue(body, TokenRefreshRequest.class);
            return parsed != null ? parsed.getRefreshToken() : null;
        } catch (java.io.IOException ex) {
            return null;
        }
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Transactional(readOnly = true)
    @GetMapping("/getAll")
    public ResponseEntity<List<UserDto>> findAll(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(Math.max(1, size), MAX_ADMIN_PAGE_SIZE);
        List<UserDto> users = accountDAO.findAll(PageRequest.of(safePage, safeSize)).getContent().stream()
                .map(UserDto::from)
                .toList();
        return ResponseEntity.ok(users);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Transactional(readOnly = true)
    @GetMapping("/{email}")
    public ResponseEntity<UserDto> findByEmail(@PathVariable String email) {
        return accountDAO.findByEmailIgnoreCase(email.trim().toLowerCase(Locale.ROOT))
                .map(UserDto::from)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    private OtpVerificationOutcome verifyAndConsumeOtp(
            Account account, String submittedOtp, String purpose, String clientIp) {
        List<Verifications> activeList = verificationDAO
                .findByAccountIdAndPurposeAndActiveTrueOrderByCreatedAtDesc(account.getId(), purpose);
        if (activeList.isEmpty()) {
            return OtpVerificationOutcome.INVALID;
        }

        LocalDateTime now = LocalDateTime.now();
        List<Verifications> validWindowOtps = new java.util.ArrayList<>();
        boolean sawExpired = false;
        for (Verifications v : activeList) {
            if (v.getExpiresAt() == null || v.getExpiresAt().isBefore(now)) {
                v.setActive(false);
                verificationDAO.save(v);
                sawExpired = true;
            } else {
                validWindowOtps.add(v);
            }
        }
        if (validWindowOtps.isEmpty()) {
            return sawExpired ? OtpVerificationOutcome.EXPIRED : OtpVerificationOutcome.INVALID;
        }

        byte[] expectedBytes = hashOtp(purpose, account.getId(), submittedOtp).getBytes(StandardCharsets.UTF_8);
        Verifications matched = null;
        for (Verifications v : validWindowOtps) {
            boolean matches = MessageDigest.isEqual(
                    v.getCode().getBytes(StandardCharsets.UTF_8),
                    expectedBytes);
            if (matches && matched == null) {
                matched = v;
            }
        }

        if (matched == null) {
            boolean anyLocked = false;
            int maxObservedAttempts = 0;
            for (Verifications v : validWindowOtps) {
                int updated = verificationDAO.incrementAttemptCountAtomically(v.getId(), otpMaxAttempts);
                if (updated == 0) {
                    anyLocked = true;
                    continue;
                }
                Verifications reloaded = verificationDAO.findById(v.getId()).orElse(v);
                maxObservedAttempts = Math.max(maxObservedAttempts, reloaded.getAttemptCount());
                if (reloaded.getAttemptCount() >= otpMaxAttempts || !Boolean.TRUE.equals(reloaded.getActive())) {
                    anyLocked = true;
                }
            }
            if (anyLocked) {
                securityAuditService.logEvent("OTP_BRUTEFORCE_LOCKED", account.getId(), clientIp,
                        "purpose=" + purpose + " attempts=" + maxObservedAttempts);
            }
            return anyLocked ? OtpVerificationOutcome.LOCKED : OtpVerificationOutcome.INVALID;
        }

        int consumed = verificationDAO.consumeIfActive(matched.getId());
        if (consumed != 1) {
            return OtpVerificationOutcome.INVALID;
        }
        deactivateActiveOtps(account.getId(), purpose);
        return OtpVerificationOutcome.VALID;
    }

    private void deactivateActiveOtps(String accountId, String purpose) {
        verificationDAO.deactivateActiveByAccountAndPurpose(accountId, purpose);
    }

    private boolean tryReserveOtpRequestSlot(Account account, String clientIp, String purpose) {
        // Per-(purpose, account, IP) limit prevents one attacker IP from draining the owner's OTP quota.
        if (!rateLimitService.tryConsumeOtpRequestSlot(
                purpose, account.getId(), clientIp, otpMaxRequestsPerWindow, otpRequestWindowMinutes)) {
            securityAuditService.logEvent("OTP_REQUEST_LIMIT_EXCEEDED", account.getId(), clientIp,
                    "scope=ip purpose=" + purpose + " limit=" + otpMaxRequestsPerWindow);
            return false;
        }

        int globalLimit = Math.max(otpMaxRequestsPerWindow, otpGlobalMaxRequestsPerWindow);
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime cutoff = now.minusMinutes(otpRequestWindowMinutes);
        int reserved;
        if (Verifications.PURPOSE_RESET_PASSWORD.equals(purpose)) {
            accountDAO.resetPasswordOtpRequestWindowIfExpired(account.getId(), cutoff, now);
            reserved = accountDAO.incrementPasswordOtpRequestCountIfBelowLimit(account.getId(), globalLimit, now);
        } else {
            accountDAO.resetOtpRequestWindowIfExpired(account.getId(), cutoff, now);
            reserved = accountDAO.incrementOtpRequestCountIfBelowLimit(account.getId(), globalLimit, now);
        }
        if (reserved != 1) {
            securityAuditService.logEvent("OTP_REQUEST_LIMIT_EXCEEDED", account.getId(), clientIp,
                    "scope=global purpose=" + purpose + " limit=" + globalLimit);
            return false;
        }
        return true;
    }

    private void createVerification(Account account, String otp, String purpose) {
        verificationDAO.deleteExpiredSince(LocalDateTime.now());
        LocalDateTime now = LocalDateTime.now();
        Verifications verification = new Verifications();
        verification.setAccount(account);
        verification.setCode(hashOtp(purpose, account.getId(), otp));
        verification.setPurpose(purpose);
        verification.setAttemptCount(0);
        verification.setActive(true);
        verification.setCreatedAt(now);
        verification.setExpiresAt(now.plusMinutes(otpExpirationMinutes));
        verificationDAO.save(verification);
    }

    private String hashOtp(String purpose, String accountId, String otp) {
        byte[] keyBytes = StringUtils.hasText(otpPepper)
                ? otpPepper.trim().getBytes(StandardCharsets.UTF_8)
                : jwtUtils.deriveOtpKeyBytes();
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(keyBytes, "HmacSHA256"));
            byte[] digest = mac.doFinal((purpose + ":" + accountId + ":" + otp).getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (java.security.GeneralSecurityException ex) {
            throw new IllegalStateException("HmacSHA256 unavailable", ex);
        }
    }
}
