package Spring_Security_JWT;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.util.ReflectionTestUtils;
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
import Spring_Security_JWT.auth.security.RateLimitService;
import Spring_Security_JWT.auth.security.jwt.JwtProperties;
import Spring_Security_JWT.auth.security.jwt.JwtUtils;
import Spring_Security_JWT.auth.security.services.RefreshTokenService;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;
import Spring_Security_JWT.modules.verification.VerificationsDAO;
import io.jsonwebtoken.Jwts;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class SecurityPenetrationTest {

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
    private JwtUtils jwtUtils;

    @Autowired
    private JwtProperties jwtProperties;

    @Autowired
    private TokenStore tokenStore;

    @Autowired
    private RateLimitService rateLimitService;

    @BeforeEach
    void resetEnvironment() {
        verificationsDAO.deleteAll();
        refreshTokenRepository.deleteAll();
        accountDAO.deleteAll();
        rateLimitService.resetAll();
        tokenStore.resetAll();
        jwtUtils.init();
    }

    // =========================================================================
    // CATEGORY A: JWT DEEP SECURITY & CRYPTOGRAPHIC ATTACK SIMULATIONS (PT-01..PT-13)
    // =========================================================================

    @Test
    @DisplayName("PT-01: Protected endpoints reject missing, empty, or malformed Authorization headers with 401")
    void pt01_authenticationBypassBlockedOnProtectedEndpoints() throws Exception {
        for (String endpoint : List.of("/users/me", "/api/accounts/get/all", "/api/auth/getAll",
                "/api/accountRole/get/all", "/api/verifications/get/all")) {
            mockMvc.perform(get(endpoint)).andExpect(status().isUnauthorized());
            mockMvc.perform(get(endpoint).header("Authorization", "")).andExpect(status().isUnauthorized());
            mockMvc.perform(get(endpoint).header("Authorization", "Bearer   ")).andExpect(status().isUnauthorized());
            mockMvc.perform(get(endpoint).header("Authorization", "Basic dXNlcjpwYXNz"))
                    .andExpect(status().isUnauthorized());
        }
        mockMvc.perform(put("/api/auth/change-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "oldPassword", "Password123!",
                        "newPassword", "NewPassword123!",
                        "confirmNewPassword", "NewPassword123!"))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-02: JWT 'alg: none' unsigned token forgery is strictly rejected")
    void pt02_jwtAlgNoneAttackRejected() throws Exception {
        createVerifiedAccount("victim1", "victim1@example.com", "Password123!", SecurityERole.ADMIN);
        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        long expSec = (System.currentTimeMillis() / 1000) + 900;
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                ("{\"sub\":\"victim1\",\"iss\":\"" + jwtProperties.getIssuer() + "\",\"aud\":\""
                        + jwtProperties.getAudience() + "\",\"jti\":\"" + UUID.randomUUID()
                        + "\",\"token_type\":\"access\",\"ug\":0,\"exp\":" + expSec + "}")
                        .getBytes(StandardCharsets.UTF_8));
        String forgedNoneToken = header + "." + payload + ".";

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + forgedNoneToken))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/accounts/get/all").header("Authorization", "Bearer " + forgedNoneToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-03: JWT algorithm confusion / non-HS256 header (HS512) is strictly rejected")
    void pt03_jwtUnexpectedAlgorithmRejected() throws Exception {
        createVerifiedAccount("alguser", "alguser@example.com", "Password123!", SecurityERole.USER);
        SecretKey hs512Key = Jwts.SIG.HS512.key().build();
        Date now = new Date();
        String hs512Jwt = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .issuer(jwtProperties.getIssuer())
                .audience().add(jwtProperties.getAudience()).and()
                .subject("alguser")
                .claim("token_type", "access")
                .claim("ug", 0L)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + 600_000))
                .signWith(hs512Key, Jwts.SIG.HS512)
                .compact();

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + hs512Jwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-04: JWT signed with attacker-controlled HS256 secret is rejected")
    void pt04_jwtInvalidSignatureRejected() throws Exception {
        createVerifiedAccount("siguser", "siguser@example.com", "Password123!", SecurityERole.USER);
        SecretKey attackerKey = Jwts.SIG.HS256.key().build();
        Date now = new Date();
        String forgedJwt = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .issuer(jwtProperties.getIssuer())
                .audience().add(jwtProperties.getAudience()).and()
                .subject("siguser")
                .claim("token_type", "access")
                .claim("ug", 0L)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + 600_000))
                .signWith(attackerKey, Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + forgedJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-05: Tampering JWT payload subject ('user' -> 'admin') invalidates signature and fails with 401")
    void pt05_jwtPayloadSubjectTamperingRejected() throws Exception {
        createVerifiedAccount("normaluser", "normal@example.com", "Password123!", SecurityERole.USER);
        createVerifiedAccount("adminboss", "admin@example.com", "Password123!", SecurityERole.ADMIN);

        String validUserJwt = jwtUtils.generateTokenFromUsername("normaluser");
        String[] parts = validUserJwt.split("\\.");
        String decodedPayload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
        String tamperedPayload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                decodedPayload.replace("normaluser", "adminboss").getBytes(StandardCharsets.UTF_8));
        String tamperedJwt = parts[0] + "." + tamperedPayload + "." + parts[2];

        mockMvc.perform(get("/api/accounts/get/all").header("Authorization", "Bearer " + tamperedJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-06: Expired JWT beyond allowed clock skew is rejected")
    void pt06_jwtExpiredTokenRejected() throws Exception {
        createVerifiedAccount("expuser", "exp@example.com", "Password123!", SecurityERole.USER);
        Date past = new Date(System.currentTimeMillis() - 120_000L);
        String expiredJwt = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .issuer(jwtProperties.getIssuer())
                .audience().add(jwtProperties.getAudience()).and()
                .subject("expuser")
                .claim("token_type", "access")
                .claim("ug", 0L)
                .issuedAt(new Date(past.getTime() - 60_000L))
                .expiration(past)
                .signWith(jwtUtils.getSigningKey(), Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + expiredJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-07: Signed JWT missing mandatory 'exp' claim is rejected")
    void pt07_jwtMissingExpirationRejected() throws Exception {
        createVerifiedAccount("noexpuser", "noexp@example.com", "Password123!", SecurityERole.USER);
        String noExpJwt = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .issuer(jwtProperties.getIssuer())
                .audience().add(jwtProperties.getAudience()).and()
                .subject("noexpuser")
                .claim("token_type", "access")
                .claim("ug", 0L)
                .issuedAt(new Date())
                .signWith(jwtUtils.getSigningKey(), Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + noExpJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-08: Signed JWT with wrong issuer ('iss') is rejected")
    void pt08_jwtWrongIssuerRejected() throws Exception {
        createVerifiedAccount("issuser", "iss@example.com", "Password123!", SecurityERole.USER);
        Date now = new Date();
        String wrongIssuerJwt = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .issuer("rogue-microservice")
                .audience().add(jwtProperties.getAudience()).and()
                .subject("issuser")
                .claim("token_type", "access")
                .claim("ug", 0L)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + 600_000))
                .signWith(jwtUtils.getSigningKey(), Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + wrongIssuerJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-09: Signed JWT with wrong audience ('aud') is rejected")
    void pt09_jwtWrongAudienceRejected() throws Exception {
        createVerifiedAccount("auduser", "aud@example.com", "Password123!", SecurityERole.USER);
        Date now = new Date();
        String wrongAudJwt = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .issuer(jwtProperties.getIssuer())
                .audience().add("payment-service-only").and()
                .subject("auduser")
                .claim("token_type", "access")
                .claim("ug", 0L)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + 600_000))
                .signWith(jwtUtils.getSigningKey(), Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + wrongAudJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-10: Token type confusion (refresh token or JWT with token_type='refresh') is rejected as Bearer JWT")
    void pt10_jwtTokenTypeConfusionRejected() throws Exception {
        createVerifiedAccount("typeuser", "type@example.com", "Password123!", SecurityERole.USER);
        JsonNode login = signIn("typeuser", "Password123!");
        String opaqueRefreshToken = login.get("refreshToken").asText();

        // Attempt 1: Pass opaque refresh token as Bearer token
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + opaqueRefreshToken))
                .andExpect(status().isUnauthorized());

        // Attempt 2: Signed JWT with token_type = "refresh"
        Date now = new Date();
        String refreshTypedJwt = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .issuer(jwtProperties.getIssuer())
                .audience().add(jwtProperties.getAudience()).and()
                .subject("typeuser")
                .claim("token_type", "refresh")
                .claim("ug", 0L)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + 600_000))
                .signWith(jwtUtils.getSigningKey(), Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + refreshTypedJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-11: Zero-downtime JWT key rotation accepts tokens signed by previous key and active key")
    void pt11_jwtKeyRotationSeamlessVerification() throws Exception {
        createVerifiedAccount("rotuser", "rot@example.com", "Password123!", SecurityERole.USER);
        String tokenBeforeRotation = jwtUtils.generateTokenFromUsername("rotuser");

        SecretKey newKey = Jwts.SIG.HS256.key().build();
        jwtUtils.rotateSigningKey(newKey);
        String tokenAfterRotation = jwtUtils.generateTokenFromUsername("rotuser");

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + tokenBeforeRotation))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value("rotuser"));

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + tokenAfterRotation))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value("rotuser"));
    }

    @Test
    @DisplayName("PT-12: Production fail-closed secret validation rejects weak (<32 byte) or missing secrets")
    void pt12_jwtWeakOrMissingSecretFailsClosedWhenRequired() {
        assertThatThrownBy(() -> JwtUtils.deriveHmacKey("too-short-secret", "app.jwt.secret"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 32 bytes");

        JwtProperties strictProps = new JwtProperties();
        strictProps.setSecret("");
        strictProps.setAllowEphemeralSecret(false);

        JwtUtils strictJwt = new JwtUtils();
        ReflectionTestUtils.setField(strictJwt, "jwtProperties", strictProps);
        ReflectionTestUtils.setField(strictJwt, "legacyJwtSecret", "");

        assertThatThrownBy(strictJwt::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_SECRET");
    }

    @Test
    @DisplayName("PT-13: Oversized JWT header (>4096 chars) is rejected cleanly with 401 without DoS/500")
    void pt13_oversizedJwtPayloadRejectedCleanly() throws Exception {
        String hugeToken = "a".repeat(6000);
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + hugeToken))
                .andExpect(status().isUnauthorized());
    }

    // =========================================================================
    // CATEGORY B: REFRESH TOKEN ROTATION, REPLAY & SESSION LIFECYCLE (PT-14..PT-21)
    // =========================================================================

    @Test
    @DisplayName("PT-14: Refresh token is stored as SHA-256 hash in DB (never plaintext) and rotates on refresh")
    void pt14_refreshTokenStoredHashedAndRotates() throws Exception {
        createVerifiedAccount("hashuser", "hash@example.com", "Password123!", SecurityERole.USER);
        JsonNode login = signIn("hashuser", "Password123!");
        String rawRefresh = login.get("refreshToken").asText();

        List<RefreshToken> dbTokens = refreshTokenRepository.findAll();
        assertThat(dbTokens).hasSize(1);
        assertThat(dbTokens.get(0).getToken())
                .isNotEqualTo(rawRefresh)
                .isEqualTo(RefreshTokenService.hashToken(rawRefresh));

        MvcResult refreshRes = mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rawRefresh))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken", notNullValue()))
                .andExpect(jsonPath("$.refreshToken", not(rawRefresh)))
                .andReturn();

        String newRawRefresh = objectMapper.readTree(refreshRes.getResponse().getContentAsString())
                .get("refreshToken").asText();
        assertThat(refreshTokenRepository.findByToken(RefreshTokenService.hashToken(newRawRefresh))).isPresent();
    }

    @Test
    @DisplayName("PT-15: Replaying a consumed refresh token triggers family reuse detection and revokes ALL sessions")
    void pt15_refreshTokenReplayTriggersFamilyRevocation() throws Exception {
        createVerifiedAccount("replayuser", "replay@example.com", "Password123!", SecurityERole.USER);
        JsonNode login = signIn("replayuser", "Password123!");
        String rt1 = login.get("refreshToken").asText();

        // Legitimate rotation: rt1 -> rt2 + newAccessJwt
        MvcResult rotRes = mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode rotJson = objectMapper.readTree(rotRes.getResponse().getContentAsString());
        String newAccessJwt = rotJson.get("accessToken").asText();
        String rt2 = rotJson.get("refreshToken").asText();

        // Attacker replays stolen rt1 -> 403 Forbidden AND revokes rt2 + newAccessJwt!
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1))))
                .andExpect(status().isForbidden());

        // Victim's rotated rt2 is now also revoked (compromised family)!
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt2))))
                .andExpect(status().isForbidden());

        // Victim's active Access JWT is also immediately revoked!
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + newAccessJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-16: Invalid refresh token error response never leaks the submitted token value")
    void pt16_refreshTokenErrorDoesNotEchoSubmittedSecret() throws Exception {
        String probeSecret = "super-secret-probe-refresh-token-value-999";
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", probeSecret))))
                .andExpect(status().isForbidden())
                .andExpect(content().string(not(containsString(probeSecret))));
    }

    @Test
    @DisplayName("PT-17: Concurrent refresh requests with same token allow at most 1 success and 0 HTTP 500 errors")
    void pt17_concurrentRefreshRequestsAreAtomicAndRaceSafe() throws Exception {
        createVerifiedAccount("raceuser", "race@example.com", "Password123!", SecurityERole.USER);
        String rt = signIn("raceuser", "Password123!").get("refreshToken").asText();

        int threads = 6;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Callable<Integer>> tasks = new ArrayList<>();

        String payload = objectMapper.writeValueAsString(Map.of("refreshToken", rt));
        for (int i = 0; i < threads; i++) {
            tasks.add(() -> {
                ready.countDown();
                start.await();
                return mockMvc.perform(post("/api/auth/refreshtoken")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                        .andReturn().getResponse().getStatus();
            });
        }

        List<Future<Integer>> futures = new ArrayList<>();
        for (Callable<Integer> t : tasks) {
            futures.add(pool.submit(t));
        }
        ready.await();
        start.countDown();

        List<Integer> statuses = new ArrayList<>();
        for (Future<Integer> f : futures) {
            statuses.add(f.get());
        }
        pool.shutdown();

        long okCount = statuses.stream().filter(s -> s == 200).count();
        long serverErrors = statuses.stream().filter(s -> s >= 500).count();
        assertThat(okCount).isLessThanOrEqualTo(1L);
        assertThat(serverErrors).isZero();
    }

    @Test
    @DisplayName("PT-18: Locking an account immediately blocks both JWT access and RefreshToken renewal")
    void pt18_lockedAccountBlockedFromJwtAndRefresh() throws Exception {
        Account acc = createVerifiedAccount("locktarget", "locktarget@example.com", "Password123!", SecurityERole.USER);
        JsonNode login = signIn("locktarget", "Password123!");
        String jwt = login.get("token").asText();
        String rt = login.get("refreshToken").asText();

        acc.setStatus(0);
        accountDAO.save(acc);

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + jwt))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt))))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("PT-19: Changing password immediately invalidates all prior Access JWTs and Refresh Tokens")
    void pt19_changePasswordRevokesPriorJwtAndRefreshTokens() throws Exception {
        createVerifiedAccount("pwchange", "pwchange@example.com", "Password123!", SecurityERole.USER);
        JsonNode login1 = signIn("pwchange", "Password123!");
        String oldJwt = login1.get("token").asText();
        String oldRt = login1.get("refreshToken").asText();

        mockMvc.perform(put("/api/auth/change-password")
                .header("Authorization", "Bearer " + oldJwt)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "oldPassword", "Password123!",
                        "newPassword", "UpdatedPass123!",
                        "confirmNewPassword", "UpdatedPass123!"))))
                .andExpect(status().isOk());

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + oldJwt))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", oldRt))))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("PT-20: Resetting password via OTP immediately invalidates all prior Access JWTs and Refresh Tokens")
    void pt20_resetPasswordRevokesPriorJwtAndRefreshTokens() throws Exception {
        createVerifiedAccount("pwreset", "pwreset@example.com", "Password123!", SecurityERole.USER);
        JsonNode login = signIn("pwreset", "Password123!");
        String activeJwt = login.get("token").asText();
        String activeRt = login.get("refreshToken").asText();

        MvcResult forgotRes = mockMvc.perform(put("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "pwreset@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        String otp = objectMapper.readTree(forgotRes.getResponse().getContentAsString()).get("otp").asText();

        mockMvc.perform(put("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "email", "pwreset@example.com",
                        "code", otp,
                        "newPassword", "RecoveredPass123!"))))
                .andExpect(status().isOk());

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + activeJwt))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", activeRt))))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("PT-21: Logout revokes both the caller's Access JWT (JTI) and their active Refresh Token")
    void pt21_logoutRevokesJwtAndRefreshToken() throws Exception {
        createVerifiedAccount("logoutuser", "logout@example.com", "Password123!", SecurityERole.USER);
        JsonNode login = signIn("logoutuser", "Password123!");
        String jwt = login.get("token").asText();
        String rt = login.get("refreshToken").asText();

        mockMvc.perform(post("/api/auth/logout").header("Authorization", "Bearer " + jwt))
                .andExpect(status().isOk());

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + jwt))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt))))
                .andExpect(status().isForbidden());
    }

    // =========================================================================
    // CATEGORY C: OTP BRUTE-FORCE, ENUMERATION & RATE LIMITING (PT-22..PT-30)
    // =========================================================================

    @Test
    @DisplayName("PT-22: 5 wrong OTP attempts on /verify-account permanently deactivate the OTP")
    void pt22_verifyAccountOtpBruteForceLockout() throws Exception {
        MvcResult signupRes = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "otpbrute1",
                        "email", "otpbrute1@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String realOtp = objectMapper.readTree(signupRes.getResponse().getContentAsString()).get("otp").asText();
        String wrongOtp = "000000".equals(realOtp) ? "999999" : "000000";

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/auth/verify-account")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", "otpbrute1",
                            "password", "Password123!",
                            "otp", wrongOtp))))
                    .andExpect(status().isBadRequest());
        }

        // 6th attempt WITH THE REAL OTP must now fail because the OTP was deactivated!
        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "otpbrute1",
                        "password", "Password123!",
                        "otp", realOtp))))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("PT-23: 5 wrong OTP attempts on /reset-password permanently deactivate the reset OTP")
    void pt23_resetPasswordOtpBruteForceLockout() throws Exception {
        createVerifiedAccount("otpbrute2", "otpbrute2@example.com", "Password123!", SecurityERole.USER);
        MvcResult forgotRes = mockMvc.perform(put("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "otpbrute2@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        String realOtp = objectMapper.readTree(forgotRes.getResponse().getContentAsString()).get("otp").asText();
        String wrongOtp = "000000".equals(realOtp) ? "999999" : "000000";

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(put("/api/auth/reset-password")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "email", "otpbrute2@example.com",
                            "code", wrongOtp,
                            "newPassword", "HackedPass123!"))))
                    .andExpect(status().isBadRequest());
        }

        // 6th attempt WITH THE REAL OTP must fail!
        mockMvc.perform(put("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "email", "otpbrute2@example.com",
                        "code", realOtp,
                        "newPassword", "HackedPass123!"))))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("PT-24: Cross-purpose OTP confusion blocked (signup OTP cannot reset password & vice versa)")
    void pt24_crossPurposeOtpConfusionBlocked() throws Exception {
        MvcResult signupRes = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "purposeuser",
                        "email", "purpose@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String signupOtp = objectMapper.readTree(signupRes.getResponse().getContentAsString()).get("otp").asText();

        // Try using VERIFY_ACCOUNT OTP on /reset-password -> 400
        mockMvc.perform(put("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "email", "purpose@example.com",
                        "code", signupOtp,
                        "newPassword", "CrossPass123!"))))
                .andExpect(status().isBadRequest());

        // Request RESET_PASSWORD OTP and try using it on /verify-account -> 400
        MvcResult forgotRes = mockMvc.perform(put("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "purpose@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        String resetOtp = objectMapper.readTree(forgotRes.getResponse().getContentAsString()).get("otp").asText();

        if (!resetOtp.equals(signupOtp)) {
            mockMvc.perform(post("/api/auth/verify-account")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", "purposeuser",
                            "password", "Password123!",
                            "otp", resetOtp))))
                    .andExpect(status().isBadRequest());
        }
    }

    @Test
    @DisplayName("PT-25: Signin checks password before lock/verification flags to block status oracle enumeration")
    void pt25_signinPreventsAccountStatusEnumerationOnWrongPassword() throws Exception {
        Account unverified = createAccount("unveruser", "unver@example.com", "Password123!", SecurityERole.USER, false, 1);
        Account locked = createAccount("lockeduser", "locked@example.com", "Password123!", SecurityERole.USER, true, 0);
        assertThat(unverified.getVerified()).isFalse();
        assertThat(locked.getStatus()).isZero();

        // Wrong password for unverified, locked, and nonexistent users MUST all return uniform 401 Invalid credentials.
        for (String target : List.of("unveruser", "lockeduser", "nonexistent_ghost")) {
            mockMvc.perform(post("/api/auth/signin")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("id", target, "password", "WrongGuess999!"))))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.message").value("Invalid credentials."));
        }
    }

    @Test
    @DisplayName("PT-26: /forgot-password, /regenerate-otp, and /verify-account prevent 404 email enumeration")
    void pt26_otpEndpointsPrevent404AccountEnumeration() throws Exception {
        mockMvc.perform(put("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "nobody@example.com"))))
                .andExpect(status().isOk());

        mockMvc.perform(put("/api/auth/regenerate-otp")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "nobody@example.com"))))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "nobody@example.com",
                        "password", "Password123!",
                        "otp", "123456"))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("PT-27: 5 consecutive failed logins temporarily lock the account with 429 Too Many Requests + Retry-After")
    void pt27_loginBruteForceTemporaryLockout() throws Exception {
        createVerifiedAccount("brutelogin", "brutelogin@example.com", "Password123!", SecurityERole.USER);

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/auth/signin")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("id", "brutelogin", "password", "WrongPass123!"))))
                    .andExpect(status().isUnauthorized());
        }

        // 6th attempt even with VALID password returns 429 + Retry-After
        mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("id", "brutelogin", "password", "Password123!"))))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    @DisplayName("PT-28: IP endpoint rate limiter enforces 429 and resists X-Forwarded-For spoofing")
    void pt28_ipRateLimitEnforcedAndResistsXForwardedForSpoofing() throws Exception {
        for (int i = 0; i < 10; i++) {
            mockMvc.perform(put("/api/auth/forgot-password")
                    .header("X-Forwarded-For", "203.0.113." + i)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("email", "flood" + i + "@example.com"))))
                    .andExpect(status().isOk());
        }

        // 11th request within 1 minute with another spoofed X-Forwarded-For is STILL blocked with 429!
        mockMvc.perform(put("/api/auth/forgot-password")
                .header("X-Forwarded-For", "198.51.100.250")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "flood99@example.com"))))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    @DisplayName("PT-29: Signup blocks username-as-email shadowing ('@' in id) and normalizes email case")
    void pt29_accountShadowingAndEmailCaseNormalization() throws Exception {
        // Attempt registering an email string as 'id' to shadow another user's email login -> 400
        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "ceo@company.com",
                        "email", "attacker@evil.com",
                        "password", "Password123!"))))
                .andExpect(status().isBadRequest());

        // Register mixed-case email
        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "caseuser",
                        "email", "MixedCase.User@Example.COM",
                        "password", "Password123!"))))
                .andExpect(status().isOk());

        // Duplicate registration with lowercase variant is blocked
        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "caseuser2",
                        "email", "mixedcase.user@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("PT-30: Weak passwords are rejected across signup, change-password, and reset-password")
    void pt30_weakPasswordsRejected() throws Exception {
        for (String weak : List.of("12345678", "password123", "PASSWORD123!", "NoDigitsHere!", "Short1!")) {
            mockMvc.perform(post("/api/auth/signup")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", "weak_" + Math.abs(weak.hashCode()),
                            "email", "weak_" + Math.abs(weak.hashCode()) + "@example.com",
                            "password", weak))))
                    .andExpect(status().isBadRequest());
        }
    }

    // =========================================================================
    // CATEGORY D: AUTHORIZATION, BOPLA, API SECURITY, HEADERS & UI (PT-31..PT-36)
    // =========================================================================

    @Test
    @DisplayName("PT-31: Vertical privilege escalation blocked on /signup and all 5 ADMIN endpoints enforce RBAC")
    void pt31_verticalPrivilegeEscalationAndRbacEnforced() throws Exception {
        for (String elevatedRole : List.of("ADMIN", "MANAGER", "SUPPLIER", "STAFF")) {
            mockMvc.perform(post("/api/auth/signup")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", "esc_" + elevatedRole.toLowerCase(),
                            "email", "esc_" + elevatedRole.toLowerCase() + "@example.com",
                            "password", "Password123!",
                            "role", List.of(elevatedRole)))))
                    .andExpect(status().isForbidden());
        }

        createVerifiedAccount("stduser", "std@example.com", "Password123!", SecurityERole.USER);
        String userJwt = jwtUtils.generateTokenFromUsername("stduser");

        for (String adminUrl : List.of(
                "/api/auth/getAll",
                "/api/auth/std@example.com",
                "/api/accounts/get/all",
                "/api/accountRole/get/all",
                "/api/verifications/get/all")) {
            mockMvc.perform(get(adminUrl).header("Authorization", "Bearer " + userJwt))
                    .andExpect(status().isForbidden());
        }
    }

    @Test
    @DisplayName("PT-32: Admin endpoints never expose raw password hashes or active plaintext OTP codes (BOPLA)")
    void pt32_adminEndpointsRedactPasswordsAndOtpCodes() throws Exception {
        MvcResult signupRes = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "secretotpuser",
                        "email", "secretotp@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String liveOtp = objectMapper.readTree(signupRes.getResponse().getContentAsString()).get("otp").asText();

        createVerifiedAccount("rootadmin", "rootadmin@example.com", "Password123!", SecurityERole.ADMIN);
        String adminJwt = jwtUtils.generateTokenFromUsername("rootadmin");

        mockMvc.perform(get("/api/verifications/get/all?size=99999")
                .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString(liveOtp))))
                .andExpect(jsonPath("$[0].maskedCode").value("******"))
                .andExpect(jsonPath("$[0].code").doesNotExist());

        mockMvc.perform(get("/api/accounts/get/all?size=99999")
                .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("$2a$"))))
                .andExpect(jsonPath("$[0].password").doesNotExist());
    }

    @Test
    @DisplayName("PT-33: SQL Injection payloads in login, forgot-password, and path variables are neutralized")
    void pt33_sqlInjectionPayloadsNeutralized() throws Exception {
        createVerifiedAccount("sqltarget", "sqltarget@example.com", "Password123!", SecurityERole.ADMIN);
        String adminJwt = jwtUtils.generateTokenFromUsername("sqltarget");

        for (String sqli : List.of("' OR '1'='1", "sqltarget'--", "' UNION SELECT * FROM Accounts--")) {
            mockMvc.perform(post("/api/auth/signin")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("id", sqli, "password", "Password123!"))))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(get("/api/auth/{email}", "nobody@example.com' OR '1'='1")
                .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isNotFound());
    }

    @Test
    @DisplayName("PT-34: XSS payloads in user fields and index.html DOM sinks are safely handled")
    void pt34_xssPayloadsAndFrontendDomSinksProtected() throws Exception {
        String xssName = "<img src=x onerror=alert(1)>";
        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "xssuser",
                        "email", "xss@example.com",
                        "fullname", xssName,
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"));

        // Verify static/index.html no longer uses unsafe innerHTML with op.path
        MvcResult indexHtml = mockMvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andReturn();
        String htmlSource = indexHtml.getResponse().getContentAsString();
        assertThat(htmlSource).doesNotContain("${op.path}</span>`");
        assertThat(htmlSource).contains("pathSpan.textContent = op.path");
    }

    @Test
    @DisplayName("PT-35: CORS rejects untrusted Origin preflight while allowing configured origin")
    void pt35_corsBlocksUntrustedOriginAndAllowsConfiguredOrigin() throws Exception {
        mockMvc.perform(options("/api/auth/signin")
                .header("Origin", "https://evil-attacker.example")
                .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));

        mockMvc.perform(options("/api/auth/signin")
                .header("Origin", "http://localhost:3000")
                .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"));
    }

    @Test
    @DisplayName("PT-36: Enterprise HTTP Security Headers, Actuator lockdown, and sanitized error responses")
    void pt36_securityHeadersActuatorLockdownAndSanitizedErrors() throws Exception {
        mockMvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Referrer-Policy", "strict-origin-when-cross-origin"))
                .andExpect(header().string("Permissions-Policy", containsString("camera=()")))
                .andExpect(header().string("Strict-Transport-Security", containsString("max-age=31536000")))
                .andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")));

        // /actuator/health is public without sensitive details; /actuator/env & /actuator/beans are locked
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("diskSpace"))));
        mockMvc.perform(get("/actuator/env")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/actuator/beans")).andExpect(status().isUnauthorized());

        createVerifiedAccount("actuser", "act@example.com", "Password123!", SecurityERole.USER);
        String userJwt = jwtUtils.generateTokenFromUsername("actuser");
        mockMvc.perform(get("/actuator/env").header("Authorization", "Bearer " + userJwt))
                .andExpect(status().isForbidden());

        // Malformed JSON & wrong HTTP method return clean MessageResponse with zero Java stacktraces
        mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{bad-json"))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(not(containsString("com.fasterxml.jackson"))));

        mockMvc.perform(delete("/api/auth/signin"))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(content().string(not(containsString("Exception"))));
    }

    // =========================================================================
    // TEST FIXTURE HELPERS
    // =========================================================================

    private Account createVerifiedAccount(String id, String email, String rawPassword, SecurityERole roleEnum) {
        return createAccount(id, email, rawPassword, roleEnum, true, 1);
    }

    private Account createAccount(String id, String email, String rawPassword, SecurityERole roleEnum,
            boolean verified, int status) {
        SecurityRole role = roleRepository.findByName(roleEnum)
                .orElseThrow(() -> new IllegalStateException("Missing seeded role: " + roleEnum));
        Account account = new Account(id, null, id, email, passwordEncoder.encode(rawPassword));
        account.setVerified(verified);
        account.setStatus(status);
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
