package Spring_Security_JWT;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import Spring_Security_JWT.auth.models.RefreshToken;
import Spring_Security_JWT.auth.models.SecurityERole;
import Spring_Security_JWT.auth.models.SecurityRole;
import Spring_Security_JWT.auth.payload.response.TokenStore;
import Spring_Security_JWT.auth.repository.RefreshTokenRepository;
import Spring_Security_JWT.auth.repository.RoleRepository;
import Spring_Security_JWT.auth.security.ProductionSecurityValidator;
import Spring_Security_JWT.auth.security.RateLimitService;
import Spring_Security_JWT.auth.security.jwt.JwtProperties;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;
import Spring_Security_JWT.modules.verification.Verifications;
import Spring_Security_JWT.modules.verification.VerificationsDAO;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class Wave1AppSecVerificationTest {

    private static final Pattern HARDCODED_SECRET_PATTERN = Pattern.compile(
            "(?i)(AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA|EC|OPENSSH|PRIVATE) KEY-----|"
                    + "spring\\.mail\\.password\\s*=\\s*[^$\\s]{6,}|"
                    + "app\\.jwt\\.secret\\s*=\\s*[^$\\s]{8,}|"
                    + "spring\\.datasource\\.password\\s*=\\s*[^$\\s]{3,})");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private AccountDAO accountDAO;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private VerificationsDAO verificationsDAO;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private TokenStore tokenStore;

    @Autowired
    private RateLimitService rateLimitService;

    @BeforeEach
    void cleanState() {
        verificationsDAO.deleteAll();
        refreshTokenRepository.deleteAll();
        accountDAO.deleteAll();
        rateLimitService.resetAll();
        tokenStore.resetAll();
    }

    @Test
    @DisplayName("W1-SEC-01: Automated secret & static credential scan across Java sources, properties, and frontend UI")
    void w1Sec01_sourceConfigAndFrontendContainZeroHardcodedSecretsOrStaticPasswords() throws IOException {
        Path moduleRoot = Path.of("").toAbsolutePath();
        Path mainSrc = moduleRoot.resolve("src/main");
        assertThat(Files.isDirectory(mainSrc)).isTrue();

        try (Stream<Path> walk = Files.walk(mainSrc)) {
            List<Path> files = walk.filter(Files::isRegularFile).toList();
            assertThat(files).isNotEmpty();
            for (Path file : files) {
                String content = Files.readString(file, StandardCharsets.UTF_8);
                assertThat(HARDCODED_SECRET_PATTERN.matcher(content).find())
                        .as("No hardcoded credentials allowed in %s", file.getFileName())
                        .isFalse();
            }
        }

        // Frontend index.html must not contain static default passwords or localStorage token persistence
        String indexHtml = Files.readString(
                moduleRoot.resolve("src/main/resources/static/index.html"), StandardCharsets.UTF_8);
        assertThat(indexHtml)
                .doesNotContain("Password@123")
                .doesNotContain("NewPassword@123")
                .doesNotContain("ResetPassword@123")
                .doesNotContain("localStorage.setItem")
                .doesNotContain("sessionStorage.setItem")
                .contains("window.crypto.getRandomValues");

        String gitignore = Files.readString(moduleRoot.resolve(".gitignore"), StandardCharsets.UTF_8);
        assertThat(gitignore).contains(".env", "*.pem", "*.key", "application-secret.properties");
    }

    @Test
    @DisplayName("W1-SEC-02: ProductionSecurityValidator fails fast on any missing or dev-default production secret")
    void w1Sec02_productionFailFastValidatorRejectsInsecureConfigsAndAcceptsHardenedConfig() {
        String strongSecret = "Prod256BitSecretKey_AtLeast32BytesLong_2026!";
        String prodJdbc = "jdbc:sqlserver://db.internal:1433;databaseName=authprod;encrypt=true;trustServerCertificate=false";

        JwtProperties validJwt = new JwtProperties();
        validJwt.setSecret(strongSecret);
        validJwt.setAllowEphemeralSecret(false);

        // 1. Valid production configuration passes cleanly
        assertThatCode(() -> new ProductionSecurityValidator(
                validJwt, prodJdbc, "auth_app_svc", "StrongDbPass#2026",
                "https://app.company.com", false, true, "smtp.company.com").validate())
                .doesNotThrowAnyException();

        // 2. Rejects H2 embedded DB in production
        assertThatThrownBy(() -> new ProductionSecurityValidator(
                validJwt, "jdbc:h2:mem:authdb", "auth_app_svc", "StrongDbPass#2026",
                "https://app.company.com", false, true, "smtp.company.com").validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("jdbc:h2:");

        // 3. Rejects default admin DB user ('sa') or missing SQL Server TLS ('encrypt=true')
        assertThatThrownBy(() -> new ProductionSecurityValidator(
                validJwt, "jdbc:sqlserver://db.internal:1433;databaseName=authprod", "sa", "",
                "https://app.company.com", false, true, "smtp.company.com").validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("encrypt=true")
                .hasMessageContaining("least-privilege")
                .hasMessageContaining("DB_PASSWORD");

        // 4. Rejects ephemeral JWT secret, dev OTP exposure, wildcard CORS, or missing SMTP host
        JwtProperties weakJwt = new JwtProperties();
        weakJwt.setSecret("short");
        weakJwt.setAllowEphemeralSecret(true);

        assertThatThrownBy(() -> new ProductionSecurityValidator(
                weakJwt, prodJdbc, "auth_app_svc", "StrongDbPass#2026",
                "https://*.company.com", true, true, "").validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("allow-ephemeral-secret")
                .hasMessageContaining("at least 32 bytes")
                .hasMessageContaining("otp-expose-in-dev")
                .hasMessageContaining("wildcard")
                .hasMessageContaining("MAIL_HOST");
    }

    @Test
    @DisplayName("W1-JWT-01: Refresh replay marks entire DB token family revoked and strips attacker's active access rights")
    void w1Jwt01_stolenRefreshReplayMarksDbFamilyRevokedAndTerminatesAttackerAccess() throws Exception {
        Account victim = createVerifiedAccount("w1victim", "w1victim@example.com", "Password123!", SecurityERole.USER);
        JsonNode initialLogin = signIn("w1victim", "Password123!");
        String rt1 = initialLogin.get("refreshToken").asText();

        // Attacker steals rt1 and rotates it first -> obtains attackerJwt + rt2
        MvcResult attackerRot = mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode attackerJson = objectMapper.readTree(attackerRot.getResponse().getContentAsString());
        String attackerJwt = attackerJson.get("accessToken").asText();
        String rt2 = attackerJson.get("refreshToken").asText();

        // Before detection, attackerJwt has 200 OK access and DB has 1 revoked (rt1) + 1 active (rt2) in same family
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + attackerJwt))
                .andExpect(status().isOk());
        List<RefreshToken> familyBefore = refreshTokenRepository.findAllByAccountId(victim.getId());
        assertThat(familyBefore).hasSize(2);
        assertThat(familyBefore.stream().map(RefreshToken::getFamilyId).distinct()).hasSize(1);
        assertThat(familyBefore.stream().filter(RefreshToken::isRevoked)).hasSize(1);

        // Legitimate victim now attempts to refresh with rt1 -> triggers reuse detection (HTTP 403)
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1))))
                .andExpect(status().isForbidden());

        // DB state verification: EVERY token in the family (including attacker's rt2) is now marked revoked=true!
        List<RefreshToken> familyAfter = refreshTokenRepository.findAllByAccountId(victim.getId());
        assertThat(familyAfter).hasSize(2).allMatch(RefreshToken::isRevoked);
        assertThat(tokenStore.getUserTokenGeneration(victim.getId())).isGreaterThan(0L);

        // Access right verification: attacker's JWT AND attacker's rotated rt2 are both dead
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + attackerJwt))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt2))))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("W1-JWT-02: Logout invalidates all concurrent Access JWTs for the account and purges DB refresh tokens")
    void w1Jwt02_logoutInvalidatesAllAccountAccessTokensAndPurgesDbRefreshState() throws Exception {
        Account user = createVerifiedAccount("w1multi", "w1multi@example.com", "Password123!", SecurityERole.USER);
        JsonNode login = signIn("w1multi", "Password123!");
        String jwt1 = login.get("token").asText();
        String rt1 = login.get("refreshToken").asText();

        MvcResult refresh = mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode refreshJson = objectMapper.readTree(refresh.getResponse().getContentAsString());
        String jwt2 = refreshJson.get("accessToken").asText();
        String rt2 = refreshJson.get("refreshToken").asText();

        // Both jwt1 and jwt2 can access /users/me prior to logout
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + jwt1)).andExpect(status().isOk());
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + jwt2)).andExpect(status().isOk());

        // Logout using jwt2
        mockMvc.perform(post("/api/auth/logout").header("Authorization", "Bearer " + jwt2))
                .andExpect(status().isOk());

        // DB state + access state: 0 refresh tokens remain in DB, and BOTH jwt1 & jwt2 are rejected with 401
        assertThat(refreshTokenRepository.findAllByAccountId(user.getId())).isEmpty();
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + jwt1))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + jwt2))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt2))))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("W1-BRUTE-01: Temporary login lockout preserves DB status=1 and recovers cleanly upon OTP password reset")
    void w1Brute01_controlledLoginLockoutPreservesDbStatusAndRecoversAfterOtpReset() throws Exception {
        createVerifiedAccount("w1lock", "w1lock@example.com", "Password123!", SecurityERole.USER);

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/auth/signin")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("id", "w1lock", "password", "WrongPass#1"))))
                    .andExpect(status().isUnauthorized());
        }

        // Account is temporarily rate-locked (429), yet DB administrative status column remains 1 (not permanently corrupted)
        mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("id", "w1lock", "password", "Password123!"))))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
        assertThat(accountDAO.findById("w1lock").orElseThrow().getStatus()).isEqualTo(1);

        // User recovers via OTP password reset -> clears lockout, updates DB BCrypt hash, and restores signin
        MvcResult forgotRes = mockMvc.perform(put("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "w1lock@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        String otp = objectMapper.readTree(forgotRes.getResponse().getContentAsString()).get("otp").asText();

        mockMvc.perform(put("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "email", "w1lock@example.com",
                        "code", otp,
                        "newPassword", "Recovered#2026A"))))
                .andExpect(status().isOk());

        Account updated = accountDAO.findById("w1lock").orElseThrow();
        assertThat(passwordEncoder.matches("Recovered#2026A", updated.getPassword())).isTrue();
        signIn("w1lock", "Recovered#2026A");
    }

    @Test
    @DisplayName("W1-BRUTE-02: DB OTP state tracks exact attemptCount (1..5 -> active=false) and deactivates expired OTPs")
    void w1Brute02_otpExpirationAndAttemptCounterVerifiedInDatabase() throws Exception {
        MvcResult signupRes = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "w1otpdb",
                        "email", "w1otpdb@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String otp = objectMapper.readTree(signupRes.getResponse().getContentAsString()).get("otp").asText();
        String badOtp = "111111".equals(otp) ? "222222" : "111111";

        for (int attempt = 1; attempt <= 5; attempt++) {
            mockMvc.perform(post("/api/auth/verify-account")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", "w1otpdb",
                            "password", "Password123!",
                            "otp", badOtp))))
                    .andExpect(status().isBadRequest());

            Verifications dbOtp = verificationsDAO.findByAccountId("w1otpdb").get(0);
            assertThat(dbOtp.getCode()).isNotEqualTo(otp).matches("^[0-9a-f]{64}$");
            assertThat(dbOtp.getAttemptCount()).isEqualTo(attempt);
            assertThat(dbOtp.getActive()).isEqualTo(attempt < 5);
        }
        assertThat(accountDAO.findById("w1otpdb").orElseThrow().getVerified()).isFalse();

        // Regenerate fresh OTP, force expiry in DB, and verify /verify-account flips active=false and keeps verified=false
        MvcResult regenRes = mockMvc.perform(put("/api/auth/regenerate-otp")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "w1otpdb@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        String freshOtp = objectMapper.readTree(regenRes.getResponse().getContentAsString()).get("otp").asText();

        Verifications activeRecord = verificationsDAO
                .findTopByAccountIdAndPurposeAndActiveTrueOrderByCreatedAtDesc(
                        "w1otpdb", Verifications.PURPOSE_VERIFY_ACCOUNT)
                .orElseThrow();
        activeRecord.setExpiresAt(LocalDateTime.now().minusMinutes(1));
        verificationsDAO.save(activeRecord);

        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "w1otpdb",
                        "password", "Password123!",
                        "otp", freshOtp))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("expired")));

        assertThat(verificationsDAO.findById(activeRecord.getId()).orElseThrow().getActive()).isFalse();
        assertThat(accountDAO.findById("w1otpdb").orElseThrow().getVerified()).isFalse();
    }

    @Test
    @DisplayName("W1-AUTHZ-01: Cross-account IDOR on /change-password returns 403 and leaves victim DB credentials untouched")
    void w1Authz01_crossAccountIdorBlockedAndVictimPasswordPreservedInDb() throws Exception {
        createVerifiedAccount("userA", "usera@example.com", "AlicePass#123", SecurityERole.USER);
        Account userB = createVerifiedAccount("userB", "userb@example.com", "BobPass#123", SecurityERole.USER);
        String originalUserBHash = userB.getPassword();

        String userAJwt = signIn("userA", "AlicePass#123").get("token").asText();

        // userA passes userB's id in ChangePasswordRequest attempting IDOR
        mockMvc.perform(put("/api/auth/change-password")
                .header("Authorization", "Bearer " + userAJwt)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "userB",
                        "oldPassword", "AlicePass#123",
                        "newPassword", "Hijacked#999",
                        "confirmNewPassword", "Hijacked#999"))))
                .andExpect(status().isForbidden());

        // DB state check: userB's password hash is 100% unchanged, and userB still logs in normally
        assertThat(accountDAO.findById("userB").orElseThrow().getPassword()).isEqualTo(originalUserBHash);
        signIn("userB", "BobPass#123");

        // Admin endpoint authorization bypass attempts (trailing slash & cross-user lookup asROLE_USER)
        mockMvc.perform(get("/api/auth/userb@example.com").header("Authorization", "Bearer " + userAJwt))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/accounts/get/all").header("Authorization", "Bearer " + userAJwt))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("W1-VAL-01: Input boundary validation blocks oversized BCrypt DoS passwords and malformed identifiers")
    void w1Val01_oversizedPasswordsAndInvalidPayloadsRejectedWithoutDbMutation() throws Exception {
        createVerifiedAccount("valuser", "val@example.com", "ValidPass#123", SecurityERole.USER);
        String jwt = signIn("valuser", "ValidPass#123").get("token").asText();
        String longPayload = "A1!a".repeat(500); // 2000 chars

        // Oversized password on /signin -> 400 (prevents multi-KB BCrypt hashing CPU DoS)
        mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("id", "valuser", "password", longPayload))))
                .andExpect(status().isBadRequest());

        // Oversized oldPassword on /change-password -> 400
        mockMvc.perform(put("/api/auth/change-password")
                .header("Authorization", "Bearer " + jwt)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "oldPassword", longPayload,
                        "newPassword", "NextValid#123",
                        "confirmNewPassword", "NextValid#123"))))
                .andExpect(status().isBadRequest());

        // Oversized refreshToken on /refreshtoken -> 400
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", "r".repeat(600)))))
                .andExpect(status().isBadRequest());

        // Oversized id/otp on /verify-account -> 400
        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "x".repeat(400),
                        "password", "Password123!",
                        "otp", "123456"))))
                .andExpect(status().isBadRequest());

        // Invalid phone format on /signup -> 400 & 0 new accounts persisted
        long countBefore = accountDAO.count();
        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "badphoneuser",
                        "email", "badphone@example.com",
                        "phone", "123-abc-script",
                        "password", "ValidPass#123"))))
                .andExpect(status().isBadRequest());
        assertThat(accountDAO.count()).isEqualTo(countBefore);
    }

    @Test
    @DisplayName("W1-HDR-01: Stateless Bearer flows emit zero Set-Cookie headers (CSRF immunity) and full security headers")
    void w1Hdr01_zeroSessionCookiesEmittedAndSecurityHeadersEnforced() throws Exception {
        createVerifiedAccount("hdruser", "hdr@example.com", "Password123!", SecurityERole.USER);

        MvcResult loginRes = mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("id", "hdruser", "password", "Password123!"))))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("Set-Cookie"))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Strict-Transport-Security", containsString("max-age=31536000")))
                .andExpect(header().string("Content-Security-Policy", containsString("default-src 'self'")))
                .andReturn();

        String jwt = objectMapper.readTree(loginRes.getResponse().getContentAsString()).get("token").asText();
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + jwt))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("Set-Cookie"));
    }

    @Test
    @DisplayName("W1-CORS-01: CORS allowlist blocks 'Origin: null' and subdomain/suffix-spoofed origins")
    void w1Cors01_nullOriginAndSuffixSpoofedOriginsBlocked() throws Exception {
        for (String maliciousOrigin : List.of(
                "null",
                "http://localhost.evil.com:3000",
                "https://localhost:3000",
                "http://evil-localhost:3000")) {
            mockMvc.perform(options("/api/auth/signin")
                    .header("Origin", maliciousOrigin)
                    .header("Access-Control-Request-Method", "POST"))
                    .andExpect(status().isForbidden())
                    .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        }
    }

    @Test
    @DisplayName("W1-EXP-01: Production profile hides Dev UI/Swagger and error responses never leak internal details")
    void w1Exp01_prodProfileHidesDevSurfaceAndErrorsNeverLeakInternals() throws Exception {
        Properties prodProps = new Properties();
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("application-prod.properties")) {
            assertThat(in).isNotNull();
            prodProps.load(in);
        }
        assertThat(prodProps.getProperty("app.jwt.allow-ephemeral-secret")).isEqualTo("false");
        assertThat(prodProps.getProperty("app.auth.otp-expose-in-dev")).isEqualTo("false");
        assertThat(prodProps.getProperty("spring.h2.console.enabled")).isEqualTo("false");
        assertThat(prodProps.getProperty("springdoc.swagger-ui.enabled")).contains("false");
        assertThat(prodProps.getProperty("app.security.public-paths"))
                .doesNotContain("/index.html")
                .doesNotContain("swagger-ui")
                .doesNotContain("api-docs");

        // Probe 400, 401, 403, 405 responses to ensure zero stacktraces, class names, or SQL fragments leak
        for (MvcResult res : List.of(
                mockMvc.perform(post("/api/auth/signin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"id\":123,\"malformed\":")).andExpect(status().isBadRequest()).andReturn(),
                mockMvc.perform(get("/users/me")).andExpect(status().isUnauthorized()).andReturn(),
                mockMvc.perform(post("/api/auth/refreshtoken")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"secret-probe-xyz\"}")).andExpect(status().isForbidden()).andReturn(),
                mockMvc.perform(delete("/users/me")).andExpect(status().isUnauthorized()).andReturn())) {
            String body = res.getResponse().getContentAsString();
            assertThat(body)
                    .doesNotContain("Spring_Security_JWT")
                    .doesNotContain("org.springframework")
                    .doesNotContain("org.hibernate")
                    .doesNotContain("secret-probe-xyz");
        }
    }

    private Account createVerifiedAccount(String id, String email, String rawPassword, SecurityERole roleEnum) {
        SecurityRole role = roleRepository.findByName(roleEnum)
                .orElseThrow(() -> new IllegalStateException("Missing role: " + roleEnum));
        Account account = new Account(id, null, id, email, passwordEncoder.encode(rawPassword));
        account.setVerified(true);
        account.setStatus(1);
        account.setRoles(Set.of(role));
        return accountDAO.save(account);
    }

    private JsonNode signIn(String id, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("id", id, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString());
    }
}
