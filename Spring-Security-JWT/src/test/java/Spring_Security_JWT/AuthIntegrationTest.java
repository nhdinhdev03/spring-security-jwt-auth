package Spring_Security_JWT;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import Spring_Security_JWT.auth.payload.response.TokenStore;
import Spring_Security_JWT.auth.repository.RefreshTokenRepository;
import Spring_Security_JWT.auth.security.RateLimitService;
import Spring_Security_JWT.modules.account.AccountDAO;
import Spring_Security_JWT.modules.verification.VerificationsDAO;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class AuthIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private VerificationsDAO verificationsDAO;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private AccountDAO accountDAO;

    @Autowired
    private RateLimitService rateLimitService;

    @Autowired
    private TokenStore tokenStore;

    @BeforeEach
    void cleanDatabase() {
        verificationsDAO.deleteAll();
        refreshTokenRepository.deleteAll();
        accountDAO.deleteAll();
        rateLimitService.resetAll();
        tokenStore.resetAll();
    }

    @Test
    void minimalSignupRejectsPrivilegeEscalationAndCoversFullAuthLifecycle() throws Exception {
        // 1. Unauthenticated signup attempting ADMIN role escalation (403) and null role (400)
        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "attacker",
                        "email", "attacker@example.com",
                        "password", "Password123!",
                        "role", List.of("ADMIN")))))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"id":"badrole","email":"badrole@example.com","password":"Password123!","role":[null]}
                        """))
                .andExpect(status().isBadRequest());

        // 2. Minimal signup (id, email, password only — no phone/fullname) and blank phone (200)
        MvcResult signupRes = mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "user1",
                        "email", "user1@example.com",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.otp", notNullValue()))
                .andReturn();

        mockMvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "user2",
                        "email", "user2@example.com",
                        "password", "Password123!",
                        "phone", ""))))
                .andExpect(status().isOk());

        String signupOtp = objectMapper.readTree(signupRes.getResponse().getContentAsString()).get("otp").asText();

        // 3. Verify account with OTP + signup password
        mockMvc.perform(post("/api/auth/verify-account")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "user1",
                        "password", "Password123!",
                        "otp", signupOtp))))
                .andExpect(status().isOk());

        // 4. Signin returns JWT token + refreshToken
        MvcResult signinRes = mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "user1",
                        "password", "Password123!"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token", notNullValue()))
                .andExpect(jsonPath("$.refreshToken", notNullValue()))
                .andReturn();

        JsonNode signinJson = objectMapper.readTree(signinRes.getResponse().getContentAsString());
        String accessToken = signinJson.get("token").asText();
        String refreshToken = signinJson.get("refreshToken").asText();

        // 5. /users/me: 200 without password when valid; 401 when missing or tampered
        mockMvc.perform(get("/users/me")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value("user1"))
                .andExpect(jsonPath("$.email").value("user1@example.com"))
                .andExpect(jsonPath("$.password").doesNotExist());

        mockMvc.perform(get("/users/me"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/users/me")
                .header("Authorization", "Bearer " + accessToken + "tampered"))
                .andExpect(status().isUnauthorized());

        // 6. Admin endpoints: 401 unauthenticated, 403 for USER
        mockMvc.perform(get("/api/accounts/get/all"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/auth/getAll"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/accounts/get/all")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/auth/getAll")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isForbidden());

        // 7. Change password returns 200 OK and new password works
        mockMvc.perform(put("/api/auth/change-password")
                .header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "oldPassword", "Password123!",
                        "newPassword", "NewPassword123!",
                        "confirmNewPassword", "NewPassword123!"))))
                .andExpect(status().isOk());

        MvcResult reSigninRes = mockMvc.perform(post("/api/auth/signin")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "id", "user1",
                        "password", "NewPassword123!"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token", notNullValue()))
                .andExpect(jsonPath("$.refreshToken", notNullValue()))
                .andReturn();

        JsonNode reSigninJson = objectMapper.readTree(reSigninRes.getResponse().getContentAsString());
        accessToken = reSigninJson.get("token").asText();
        refreshToken = reSigninJson.get("refreshToken").asText();

        // 8. Refresh token issues a fresh accessToken and rotates the refreshToken
        mockMvc.perform(post("/api/auth/refreshtoken")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "refreshToken", refreshToken))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken", notNullValue()))
                .andExpect(jsonPath("$.refreshToken", notNullValue()))
                .andExpect(jsonPath("$.refreshToken", not(refreshToken)));

        // 9. Forgot password -> reset password requires email, works with email, and cannot reuse OTP
        MvcResult forgotRes = mockMvc.perform(put("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("email", "user1@example.com"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.otp", notNullValue()))
                .andReturn();

        String resetOtp = objectMapper.readTree(forgotRes.getResponse().getContentAsString()).get("otp").asText();

        mockMvc.perform(put("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "code", resetOtp,
                        "newPassword", "ResetPass123!"))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(put("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "email", "user1@example.com",
                        "code", resetOtp,
                        "newPassword", "ResetPass123!"))))
                .andExpect(status().isOk());

        mockMvc.perform(put("/api/auth/reset-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                        "email", "user1@example.com",
                        "code", resetOtp,
                        "newPassword", "ResetPass456!"))))
                .andExpect(status().isBadRequest());

        // 10. Logout revokes JWT so subsequent /users/me returns 401
        mockMvc.perform(post("/api/auth/logout")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk());

        mockMvc.perform(get("/users/me")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void openApiDocsAndSwaggerUiArePubliclyAccessible() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("bearerAuth")))
                .andExpect(content().string(not(containsString("jdbc:"))));

        mockMvc.perform(get("/swagger-ui/index.html"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("API Test Studio")));
    }
}
