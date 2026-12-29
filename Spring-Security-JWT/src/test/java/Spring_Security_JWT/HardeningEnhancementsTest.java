package Spring_Security_JWT;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import Spring_Security_JWT.auth.payload.response.TokenStore;
import Spring_Security_JWT.auth.repository.RefreshTokenRepository;
import Spring_Security_JWT.auth.security.RateLimitFilter;
import Spring_Security_JWT.auth.security.RateLimitService;
import Spring_Security_JWT.auth.security.services.RefreshTokenService;
import Spring_Security_JWT.auth.security.services.UnverifiedAccountCleanupService;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;
import Spring_Security_JWT.modules.accountRole.AccountRoleDAO;
import Spring_Security_JWT.modules.verification.Verifications;
import Spring_Security_JWT.modules.verification.VerificationsDAO;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
@Transactional
class HardeningEnhancementsTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private AccountDAO accountDAO;

    @Autowired
    private VerificationsDAO verificationsDAO;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private TokenStore tokenStore;

    @Autowired
    private RateLimitService rateLimitService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private UnverifiedAccountCleanupService unverifiedAccountCleanupService;

    @Autowired
    private AccountRoleDAO accountRoleDAO;

    @BeforeEach
    void resetState() {
        refreshTokenRepository.deleteAll();
        verificationsDAO.deleteAll();
        accountDAO.deleteAll();
        tokenStore.resetAll();
        rateLimitService.resetAll();
    }

    @Test
    @DisplayName("H-01: Atomic UPDATE limits OTP requests per account while keeping neutral 200 responses")
    void h01_atomicOtpRequestLimitPerAccount() throws Exception {
        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "otplimit1",
                        "email", "otplimit1@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk());

        // Signup consumes slot 1 of 5; the next 4 regenerate requests succeed with dev OTP.
        for (int i = 0; i < 4; i++) {
            MvcResult res = mockMvc.perform(put("/api/auth/regenerate-otp")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("email", "otplimit1@example.com"))))
                    .andExpect(status().isOk())
                    .andReturn();
            JsonNode body = objectMapper.readTree(res.getResponse().getContentAsString());
            assertThat(body.path("otp").asText()).hasSize(6);
        }

        // 6th OTP request in the same window stays neutral 200 but issues NO OTP and creates NO new DB row.
        int rowsBefore = verificationsDAO.findByAccountId("otplimit1").size();
        MvcResult blockedRes = mockMvc.perform(put("/api/auth/regenerate-otp")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "otplimit1@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode blockedBody = objectMapper.readTree(blockedRes.getResponse().getContentAsString());
        assertThat(blockedBody.path("otp").isMissingNode() || blockedBody.path("otp").isNull()).isTrue();
        assertThat(verificationsDAO.findByAccountId("otplimit1")).hasSize(rowsBefore);
        assertThat(accountDAO.findById("otplimit1").orElseThrow().getOtpRequestCount()).isEqualTo(5);

        // Moving windowStart past cutoff and clearing per-IP bucket simulates window expiry.
        Account acc = accountDAO.findById("otplimit1").orElseThrow();
        acc.setOtpWindowStart(LocalDateTime.now().minusMinutes(20));
        accountDAO.saveAndFlush(acc);
        rateLimitService.resetAll();

        MvcResult afterWindow = mockMvc.perform(put("/api/auth/regenerate-otp")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "otplimit1@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(objectMapper.readTree(afterWindow.getResponse().getContentAsString()).path("otp").asText()).hasSize(6);
    }

    @Test
    @DisplayName("H-02: Atomic UPDATE increments OTP entry attempts and enforces single-use consumption")
    void h02_atomicOtpAttemptCounterAndSingleUseConsume() throws Exception {
        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "otpatomic",
                        "email", "otpatomic@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk());

        Verifications v = verificationsDAO.findByAccountId("otpatomic").get(0);
        for (int i = 1; i <= 5; i++) {
            assertThat(verificationsDAO.incrementAttemptCountAtomically(v.getId(), 5)).isEqualTo(1);
        }
        // 6th atomic increment is rejected and active is already false.
        assertThat(verificationsDAO.incrementAttemptCountAtomically(v.getId(), 5)).isEqualTo(0);
        Verifications locked = verificationsDAO.findById(v.getId()).orElseThrow();
        assertThat(locked.getAttemptCount()).isEqualTo(5);
        assertThat(locked.getActive()).isFalse();
        assertThat(verificationsDAO.consumeIfActive(v.getId())).isEqualTo(0);
    }

    @Test
    @DisplayName("H-03: RateLimitFilter decodes percent-encoding, strips matrix params, normalizes dot-segments, and rejects null bytes")
    void h03_rateLimitUsesDecodedNormalizedPath() throws Exception {
        String[] variants = {
                "/api/auth/%73ignin",
                "/api/auth/%2573ignin",
                "/api/auth/signin;jsessionid=abc123",
                "/api/public/../auth/signin",
                "/api//auth/signin/"
        };
        for (String uri : variants) {
            MockHttpServletRequest req = new MockHttpServletRequest("POST", uri);
            req.setRequestURI(uri);
            String normalized = (String) ReflectionTestUtils.invokeMethod(
                    RateLimitFilter.class, "decodeAndNormalizePath", req);
            assertThat(normalized).as("Failed normalizing %s", uri).isEqualTo("/api/auth/signin");
        }

        // Null byte in path is rejected with 400.
        mockMvc.perform(post("/api/auth/signin%00.txt")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
                .andExpect(status().isBadRequest());

        // Single-encoded OTP path shares the exact same 10 RPM bucket as the decoded route.
        RateLimitFilter filter = new RateLimitFilter(rateLimitService,
                new Spring_Security_JWT.auth.security.SecurityAuditService());
        for (int i = 0; i < 10; i++) {
            String uri = (i % 2 == 0) ? "/api/auth/forgot-password" : "/api/auth/%66orgot-password";
            MockHttpServletRequest req = new MockHttpServletRequest("PUT", uri);
            req.setRequestURI(uri);
            req.setRemoteAddr("192.0.2.55");
            var res = new org.springframework.mock.web.MockHttpServletResponse();
            filter.doFilter(req, res, new org.springframework.mock.web.MockFilterChain());
            assertThat(res.getStatus()).as("Request %d (%s)", i, uri).isEqualTo(200);
        }
        MockHttpServletRequest blockedReq = new MockHttpServletRequest("PUT", "/api/auth/%66orgot-password");
        blockedReq.setRequestURI("/api/auth/%66orgot-password");
        blockedReq.setRemoteAddr("192.0.2.55");
        var blockedRes = new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(blockedReq, blockedRes, new org.springframework.mock.web.MockFilterChain());
        assertThat(blockedRes.getStatus()).isEqualTo(429);
        assertThat(blockedRes.getHeader("Retry-After")).isNotBlank();
    }

    @Test
    @DisplayName("H-04: Logout revokes refresh token supplied in body even without an Authorization JWT header")
    void h04_logoutRevokesRefreshTokenWithoutJwtHeader() throws Exception {
        MvcResult signup = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "logoutref",
                        "email", "logoutref@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String otp = objectMapper.readTree(signup.getResponse().getContentAsString()).path("otp").asText();

        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "logoutref",
                        "password", "Password123!",
                        "otp", otp))))
                .andExpect(status().isOk());

        MvcResult login = mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("id", "logoutref", "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode loginJson = objectMapper.readTree(login.getResponse().getContentAsString());
        String accessJwt = loginJson.path("token").asText();
        String refreshToken = loginJson.path("refreshToken").asText();

        // Logout with ONLY refreshToken in body (simulating expired/missing access JWT).
        mockMvc.perform(post("/api/auth/logout")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken))))
                .andExpect(status().isOk());

        // Both refresh token and previously issued access JWT are now rejected.
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken))))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/users/me")
                .header("Authorization", "Bearer " + accessJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("H-05: Redis backend delegates JWT revocation (hashed key), ug increment, and atomic Lua rate limits")
    @SuppressWarnings("unchecked")
    void h05_redisBackendDelegatesRevocationAndRateLimit() {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ValueOperations<String, String> valueOps = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);

        TokenStore redisTokenStore = new TokenStore();
        ReflectionTestUtils.setField(redisTokenStore, "jwtExpirationMs", 900_000L);
        ReflectionTestUtils.setField(redisTokenStore, "redisTemplate", redis);

        String sampleJwt = "header.payload.signature-value";
        String expectedHashKey = "auth:rev:tok:" + RefreshTokenService.hashToken(sampleJwt);
        redisTokenStore.revokeToken(sampleJwt, new Date(System.currentTimeMillis() + 60_000L));
        verify(valueOps).set(eq(expectedHashKey), eq("1"), any(Duration.class));

        when(redis.hasKey(expectedHashKey)).thenReturn(true);
        assertThat(redisTokenStore.isTokenRevoked(sampleJwt)).isTrue();

        when(valueOps.increment("auth:rev:ug:alice")).thenReturn(3L);
        assertThat(redisTokenStore.revokeAllUserTokens("alice")).isEqualTo(3L);

        when(valueOps.get("auth:rev:ug:alice")).thenReturn("3");
        when(redis.hasKey(argThat((String k) -> k != null && !k.equals(expectedHashKey)))).thenReturn(false);
        assertThat(redisTokenStore.isAccessClaimsRevoked("other.jwt.val", "jti-1", "alice", 2L)).isTrue();
        assertThat(redisTokenStore.isAccessClaimsRevoked("other.jwt.val", "jti-1", "alice", 3L)).isFalse();

        RateLimitService redisRateLimit = new RateLimitService();
        ReflectionTestUtils.setField(redisRateLimit, "rateLimitEnabled", true);
        ReflectionTestUtils.setField(redisRateLimit, "authRequestsPerMinute", 5);
        ReflectionTestUtils.setField(redisRateLimit, "otpRequestsPerMinute", 3);
        ReflectionTestUtils.setField(redisRateLimit, "loginMaxAttempts", 5);
        ReflectionTestUtils.setField(redisRateLimit, "lockoutMinutes", 15);
        ReflectionTestUtils.setField(redisRateLimit, "redisTemplate", redis);

        when(redis.execute(any(RedisScript.class), anyList(), anyString()))
                .thenReturn(List.of(6L, 42_000L));
        var decision = redisRateLimit.checkEndpointRate("10.0.0.1", "/api/auth/signin", false);
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.retryAfterSeconds()).isEqualTo(42L);

        when(redis.hasKey("auth:rl:lock:alice")).thenReturn(true);
        when(redis.getExpire("auth:rl:lock:alice", TimeUnit.MILLISECONDS)).thenReturn(30_000L);
        var lockout = redisRateLimit.checkLoginLockout("Alice");
        assertThat(lockout.allowed()).isFalse();
        assertThat(lockout.retryAfterSeconds()).isEqualTo(30L);

        redisRateLimit.clearLoginFailures("Alice");
        verify(redis).delete(List.of("auth:rl:fail:alice", "auth:rl:lock:alice"));
    }

    @Test
    @DisplayName("H-06: Flyway applies versioned V1, V2, and V3 migrations successfully under Hibernate validate")
    void h06_flywayAppliedV1AndV2Migrations() {
        List<String> versions = jdbcTemplate.queryForList(
                "SELECT \"version\" FROM \"flyway_schema_history\" WHERE \"success\" = TRUE AND \"version\" IS NOT NULL ORDER BY \"installed_rank\"",
                String.class);
        assertThat(versions).containsExactly("1", "2", "3");
    }

    @Test
    @DisplayName("H-07: X-Forwarded-For parses right-most trusted proxy hop instead of spoofable leftmost IP")
    void h07_xffParsesRightMostTrustedHop() {
        RateLimitService svc = new RateLimitService();
        ReflectionTestUtils.setField(svc, "trustForwardedHeaders", true);
        ReflectionTestUtils.setField(svc, "trustedProxyHops", 1);

        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/auth/signin");
        req.setRemoteAddr("10.0.0.10");
        req.addHeader("X-Forwarded-For", "203.0.113.99, 198.51.100.77");
        assertThat(svc.resolveClientIp(req)).isEqualTo("198.51.100.77");

        ReflectionTestUtils.setField(svc, "trustedProxyHops", 2);
        assertThat(svc.resolveClientIp(req)).isEqualTo("203.0.113.99");

        ReflectionTestUtils.setField(svc, "trustForwardedHeaders", false);
        assertThat(svc.resolveClientIp(req)).isEqualTo("10.0.0.10");
    }

    @Test
    @DisplayName("H-08: OTP at rest uses keyed HMAC-SHA256 digest (not raw OTP or unsalted plain SHA-256)")
    void h08_otpUsesKeyedHmacSha256AtRest() throws Exception {
        MvcResult signup = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "otphmac",
                        "email", "otphmac@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String otp = objectMapper.readTree(signup.getResponse().getContentAsString()).path("otp").asText();
        Verifications stored = verificationsDAO.findByAccountId("otphmac").get(0);
        String unsaltedSha256 = RefreshTokenService.hashToken(
                Verifications.PURPOSE_VERIFY_ACCOUNT + ":otphmac:" + otp);
        assertThat(stored.getCode())
                .matches("^[0-9a-f]{64}$")
                .isNotEqualTo(otp)
                .isNotEqualTo(unsaltedSha256);
    }

    @Test
    @DisplayName("H-09: CSP header enforces script-src 'self' without unsafe-inline")
    void h09_cspBlocksUnsafeInlineScripts() throws Exception {
        MvcResult res = mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andReturn();
        String csp = res.getResponse().getHeader("Content-Security-Policy");
        assertThat(csp).isNotNull().contains("script-src 'self';");
        String scriptSrc = java.util.Arrays.stream(csp.split(";"))
                .map(String::trim)
                .filter(d -> d.startsWith("script-src"))
                .findFirst()
                .orElse("");
        assertThat(scriptSrc).isEqualTo("script-src 'self'");
    }

    @Test
    @DisplayName("H-10: ProductionSecurityValidator rejects SQL Server trustServerCertificate=true and missing explicit false")
    void h10_prodValidatorRequiresTrustServerCertificateFalse() {
        var props = new Spring_Security_JWT.auth.security.jwt.JwtProperties();
        props.setAllowEphemeralSecret(false);
        props.setSecret("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=");

        String trustTrue = "jdbc:sqlserver://db.internal:1433;databaseName=auth;encrypt=true;trustServerCertificate=true";
        String trustMissing = "jdbc:sqlserver://db.internal:1433;databaseName=auth;encrypt=true";
        String valid = "jdbc:sqlserver://db.internal:1433;databaseName=auth;encrypt=true;trustServerCertificate=false";

        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                new Spring_Security_JWT.auth.security.ProductionSecurityValidator(
                        props, trustTrue, "auth_app", "StrongPass#1", "https://app.example.com", false, true, "smtp.example.com")
                        .validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("trustServerCertificate=false");

        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                new Spring_Security_JWT.auth.security.ProductionSecurityValidator(
                        props, trustMissing, "auth_app", "StrongPass#1", "https://app.example.com", false, true, "smtp.example.com")
                        .validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("trustServerCertificate=false");

        org.assertj.core.api.Assertions.assertThatCode(() ->
                new Spring_Security_JWT.auth.security.ProductionSecurityValidator(
                        props, valid, "auth_app", "StrongPass#1", "https://app.example.com", false, true, "smtp.example.com")
                        .validate())
                .doesNotThrowAnyException();
    }

    @Test
    @DisplayName("H-11: verify-account requires matching signup password and reset-password marks squatted account verified")
    void h11_blocksEmailPreRegistrationTakeover() throws Exception {
        MvcResult signup = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "squatter",
                        "email", "victim@example.com",
                        "password", "AttackerPass#1"))))
                .andExpect(status().isOk())
                .andReturn();
        String verifyOtp = objectMapper.readTree(signup.getResponse().getContentAsString()).path("otp").asText();

        // Missing password -> 400
        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("id", "victim@example.com", "otp", verifyOtp))))
                .andExpect(status().isBadRequest());

        // Victim enters OTP with their own (non-matching) password -> 401, account stays unverified, OTP attempt untouched
        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "victim@example.com",
                        "password", "VictimPass#1",
                        "otp", verifyOtp))))
                .andExpect(status().isUnauthorized());
        assertThat(accountDAO.findById("squatter").orElseThrow().getVerified()).isFalse();
        assertThat(verificationsDAO.findByAccountId("squatter").get(0).getAttemptCount()).isZero();

        // Victim uses forgot-password -> reset-password -> replaces password, marks verified=true, and deactivates verify OTP
        MvcResult forgot = mockMvc.perform(put("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "victim@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        String resetOtp = objectMapper.readTree(forgot.getResponse().getContentAsString()).path("otp").asText();

        mockMvc.perform(put("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "email", "victim@example.com",
                        "code", resetOtp,
                        "newPassword", "VictimRealPass#2026"))))
                .andExpect(status().isOk());

        Account recovered = accountDAO.findById("squatter").orElseThrow();
        assertThat(recovered.getVerified()).isTrue();
        assertThat(verificationsDAO.findByAccountIdAndPurposeAndActiveTrueOrderByCreatedAtDesc(
                "squatter", Verifications.PURPOSE_VERIFY_ACCOUNT)).isEmpty();

        // Victim can sign in with new password; attacker password fails.
        mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "victim@example.com",
                        "password", "AttackerPass#1"))))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "victim@example.com",
                        "password", "VictimRealPass#2026"))))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("H-12: Expired unverified accounts are cleaned up while fresh unverified and verified accounts remain")
    void h12_cleanupDeletesOnlyExpiredUnverifiedAccounts() throws Exception {
        for (String id : List.of("staleunver", "freshunver", "oldverified")) {
            mockMvc.perform(post("/api/auth/signup")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", id,
                            "email", id + "@example.com",
                            "password", "Password123!"))))
                    .andExpect(status().isOk());
        }
        Date oldDate = Date.from(java.time.Instant.now().minus(java.time.Duration.ofHours(30)));
        Account stale = accountDAO.findById("staleunver").orElseThrow();
        stale.setCreatedDate(oldDate);
        accountDAO.saveAndFlush(stale);

        Account oldVerified = accountDAO.findById("oldverified").orElseThrow();
        oldVerified.setCreatedDate(oldDate);
        oldVerified.setVerified(true);
        accountDAO.saveAndFlush(oldVerified);

        int deleted = unverifiedAccountCleanupService.cleanupExpiredUnverifiedAccounts(24L);
        assertThat(deleted).isEqualTo(1);
        assertThat(accountDAO.findById("staleunver")).isEmpty();
        assertThat(verificationsDAO.findByAccountId("staleunver")).isEmpty();
        assertThat(accountDAO.findById("freshunver")).isPresent();
        assertThat(accountDAO.findById("oldverified")).isPresent();
    }

    @Test
    @DisplayName("H-13: JWT revocation survives in-memory restart without Redis via persisted Accounts.token_generation")
    void h13_jwtRevocationPersistsInDatabaseWithoutRedis() throws Exception {
        MvcResult signup = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "persistug",
                        "email", "persistug@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String otp = objectMapper.readTree(signup.getResponse().getContentAsString()).path("otp").asText();
        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "persistug",
                        "password", "Password123!",
                        "otp", otp))))
                .andExpect(status().isOk());

        MvcResult login = mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "persistug",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String jwt = objectMapper.readTree(login.getResponse().getContentAsString()).path("token").asText();

        assertThat(accountDAO.findTokenGenerationById("persistug").orElse(0L)).isZero();

        mockMvc.perform(post("/api/auth/logout")
                .header("Authorization", "Bearer " + jwt))
                .andExpect(status().isOk());
        assertThat(accountDAO.findTokenGenerationById("persistug").orElse(0L)).isEqualTo(1L);

        // Simulate full application restart with zero in-memory revocation state and no Redis.
        tokenStore.resetAll();

        mockMvc.perform(get("/users/me")
                .header("Authorization", "Bearer " + jwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("H-14: Login lockout scopes to (account, IP) with a higher global aggregate threshold")
    void h14_loginLockoutUsesAccountPlusIpWithGlobalCeiling() {
        ReflectionTestUtils.setField(rateLimitService, "loginMaxAttempts", 5);
        ReflectionTestUtils.setField(rateLimitService, "loginGlobalMaxAttempts", 25);

        // Attacker IP fails 5 times -> attacker IP is locked, legitimate IP is NOT locked.
        for (int i = 0; i < 5; i++) {
            rateLimitService.recordLoginFailure("alice", "203.0.113.10");
        }
        assertThat(rateLimitService.checkLoginLockout("alice", "203.0.113.10").allowed()).isFalse();
        assertThat(rateLimitService.checkLoginLockout("alice", "198.51.100.20").allowed()).isTrue();

        // Distributed spray across 4 more IPs (5 * 5 = 25 total) hits the global ceiling even for a fresh IP.
        for (int ipIdx = 1; ipIdx <= 4; ipIdx++) {
            for (int i = 0; i < 5; i++) {
                rateLimitService.recordLoginFailure("alice", "203.0.113." + (20 + ipIdx));
            }
        }
        assertThat(rateLimitService.checkLoginLockout("alice", "198.51.100.99").allowed()).isFalse();
    }

    @Test
    @DisplayName("H-15: OTP quotas isolate by purpose and IP, and new OTP requests do not invalidate existing valid OTPs")
    void h15_otpQuotasIsolatedAndNonDestructive() throws Exception {
        MvcResult signup = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "otpiso",
                        "email", "otpiso@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String initialVerifyOtp = objectMapper.readTree(signup.getResponse().getContentAsString()).path("otp").asText();

        // Exhaust RESET_PASSWORD quota (5 requests) from default IP.
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(put("/api/auth/forgot-password")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("email", "otpiso@example.com"))))
                    .andExpect(status().isOk());
        }
        assertThat(accountDAO.findById("otpiso").orElseThrow().getResetOtpRequestCount()).isEqualTo(5);
        assertThat(accountDAO.findById("otpiso").orElseThrow().getOtpRequestCount()).isEqualTo(1);

        // VERIFY_ACCOUNT regenerate still works AND does NOT invalidate initialVerifyOtp!
        MvcResult regen = mockMvc.perform(put("/api/auth/regenerate-otp")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "otpiso@example.com"))))
                .andExpect(status().isOk())
                .andReturn();
        String secondVerifyOtp = objectMapper.readTree(regen.getResponse().getContentAsString()).path("otp").asText();
        assertThat(secondVerifyOtp).hasSize(6);

        // First OTP is still accepted, and consuming it deactivates remaining verify OTPs.
        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "otpiso",
                        "password", "Password123!",
                        "otp", initialVerifyOtp))))
                .andExpect(status().isOk());
        assertThat(verificationsDAO.findByAccountIdAndPurposeAndActiveTrueOrderByCreatedAtDesc(
                "otpiso", Verifications.PURPOSE_VERIFY_ACCOUNT)).isEmpty();
    }

    @Test
    @DisplayName("H-16: ProductionSecurityValidator rejects SWAGGER_ENABLED=true / api-docs enabled in production")
    void h16_prodValidatorBlocksSwagger() {
        var props = new Spring_Security_JWT.auth.security.jwt.JwtProperties();
        props.setAllowEphemeralSecret(false);
        props.setSecret("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=");
        String validUrl = "jdbc:sqlserver://db.internal:1433;databaseName=auth;encrypt=true;trustServerCertificate=false";

        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                new Spring_Security_JWT.auth.security.ProductionSecurityValidator(
                        props, validUrl, "auth_app", "StrongPass#1", "https://app.example.com",
                        false, true, "smtp.example.com", true, false).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SWAGGER_ENABLED");

        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                new Spring_Security_JWT.auth.security.ProductionSecurityValidator(
                        props, validUrl, "auth_app", "StrongPass#1", "https://app.example.com",
                        false, true, "smtp.example.com", false, true).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SWAGGER_ENABLED");
    }

    @Test
    @DisplayName("H-17: Empty non-JSON POST /logout revokes JWT (200) and unsupported media types return 415 instead of 500")
    void h17_logoutAcceptsEmptyNonJsonPostAndUnsupportedMediaTypeReturns415() throws Exception {
        MvcResult signup = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "logoutform",
                        "email", "logoutform@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String otp = objectMapper.readTree(signup.getResponse().getContentAsString()).path("otp").asText();

        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "logoutform",
                        "password", "Password123!",
                        "otp", otp))))
                .andExpect(status().isOk());

        MvcResult login = mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "logoutform",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andReturn();
        String jwt = objectMapper.readTree(login.getResponse().getContentAsString()).path("token").asText();

        // Simulate clients that send application/x-www-form-urlencoded with an empty body on POST /logout.
        mockMvc.perform(post("/api/auth/logout")
                .header("Authorization", "Bearer " + jwt)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED))
                .andExpect(status().isOk());

        mockMvc.perform(get("/users/me")
                .header("Authorization", "Bearer " + jwt))
                .andExpect(status().isUnauthorized());

        // Unsupported Content-Type on JSON endpoints returns 415 instead of 500.
        mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.TEXT_PLAIN)
                .content("not-json"))
                .andExpect(status().isUnsupportedMediaType());
    }
}
