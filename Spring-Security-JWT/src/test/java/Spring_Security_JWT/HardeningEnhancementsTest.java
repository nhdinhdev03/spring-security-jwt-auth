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
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;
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

        // Moving windowStart past cutoff allows reset via atomic UPDATE.
        Account acc = accountDAO.findById("otplimit1").orElseThrow();
        acc.setOtpWindowStart(LocalDateTime.now().minusMinutes(20));
        accountDAO.saveAndFlush(acc);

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
                .content(objectMapper.writeValueAsString(Map.of("id", "logoutref", "otp", otp))))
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
    @DisplayName("H-06: Flyway applies versioned V1 and V2 migrations successfully under Hibernate validate")
    void h06_flywayAppliedV1AndV2Migrations() {
        List<String> versions = jdbcTemplate.queryForList(
                "SELECT \"version\" FROM \"flyway_schema_history\" WHERE \"success\" = TRUE AND \"version\" IS NOT NULL ORDER BY \"installed_rank\"",
                String.class);
        assertThat(versions).containsExactly("1", "2");
    }
}
