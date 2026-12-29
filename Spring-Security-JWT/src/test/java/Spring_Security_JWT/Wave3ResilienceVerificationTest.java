package Spring_Security_JWT;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.domain.Sort;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import Spring_Security_JWT.auth.models.SecurityERole;
import Spring_Security_JWT.auth.models.SecurityRole;
import Spring_Security_JWT.auth.payload.response.TokenStore;
import Spring_Security_JWT.auth.repository.RefreshTokenRepository;
import Spring_Security_JWT.auth.repository.RoleRepository;
import Spring_Security_JWT.auth.security.ProductionSecurityValidator;
import Spring_Security_JWT.auth.security.RateLimitService;
import Spring_Security_JWT.auth.security.SecurityAuditService;
import Spring_Security_JWT.auth.security.jwt.JwtProperties;
import Spring_Security_JWT.auth.security.jwt.JwtUtils;
import Spring_Security_JWT.modules.account.Account;
import Spring_Security_JWT.modules.account.AccountDAO;
import Spring_Security_JWT.modules.verification.VerificationsDAO;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.jsonwebtoken.security.Keys;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class Wave3ResilienceVerificationTest {

    private static final int GCM_IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final byte[] BACKUP_AAD =
            "spring-security-jwt-auth:accounts-backup:v1".getBytes(StandardCharsets.UTF_8);

    public record AccountBackupRecord(
            String id,
            String email,
            String phone,
            String fullname,
            String passwordHash,
            Integer status,
            Boolean verified,
            List<String> roles) {
    }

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
    private TokenStore tokenStore;

    @Autowired
    private RateLimitService rateLimitService;

    @Autowired
    private SecurityAuditService securityAuditService;

    @BeforeEach
    void cleanState() {
        verificationsDAO.deleteAll();
        refreshTokenRepository.deleteAll();
        accountDAO.deleteAll();
        rateLimitService.resetAll();
        tokenStore.resetAll();
    }

    @Test
    @DisplayName("W3-DB-01: ProductionSecurityValidator rejects privileged/unencrypted DB configs and H2 least-privilege user blocks DROP/ALTER DDL")
    void w3Db01_leastPrivilegeDatabaseEnforcementBlocksAdminAccountsUnencryptedJdbcAndDestructiveDdl() throws Exception {
        JwtProperties prodJwt = new JwtProperties();
        prodJwt.setSecret("Wave3Prod256BitJwtSecretKey_Minimum32Bytes_2026!");
        prodJwt.setAllowEphemeralSecret(false);

        String encryptedSqlServerUrl =
                "jdbc:sqlserver://db.private.internal:1433;databaseName=authprod;encrypt=true;trustServerCertificate=false";

        // 1. Reject all privileged/administrative database logins in production
        for (String privilegedDbUser : List.of("sa", "root", "admin", "postgres", "administrator", "dbo")) {
            assertThatThrownBy(() -> new ProductionSecurityValidator(
                    prodJwt,
                    encryptedSqlServerUrl,
                    privilegedDbUser,
                    "StrongProdDbSecret#2026!",
                    "https://auth.enterprise.example",
                    false,
                    true,
                    "smtp.enterprise.example").validate())
                    .as("Production validator must reject privileged DB account '%s'", privilegedDbUser)
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("least-privilege")
                    .hasMessageContaining(privilegedDbUser);
        }

        // 2. Reject unencrypted jdbc:sqlserver: connection URLs
        for (String unencryptedJdbcUrl : List.of(
                "jdbc:sqlserver://db.private.internal:1433;databaseName=authprod",
                "jdbc:sqlserver://db.private.internal:1433;databaseName=authprod;encrypt=false")) {
            assertThatThrownBy(() -> new ProductionSecurityValidator(
                    prodJwt,
                    unencryptedJdbcUrl,
                    "auth_app_svc",
                    "StrongProdDbSecret#2026!",
                    "https://auth.enterprise.example",
                    false,
                    true,
                    "smtp.enterprise.example").validate())
                    .as("Production validator must reject unencrypted SQL Server URL '%s'", unencryptedJdbcUrl)
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("encrypt=true");
        }

        // 3. Dedicated least-privilege user with TLS-encrypted JDBC URL passes validation
        assertThatCode(() -> new ProductionSecurityValidator(
                prodJwt,
                encryptedSqlServerUrl,
                "auth_app_svc",
                "StrongProdDbSecret#2026!",
                "https://auth.enterprise.example",
                false,
                true,
                "smtp.enterprise.example").validate())
                .doesNotThrowAnyException();

        // 4. Live isolated H2 JDBC verification: DML (SELECT/INSERT/UPDATE/DELETE) succeeds, DROP/ALTER throws SQLException
        String isolatedH2Url = "jdbc:h2:mem:leastpriv_test";
        try (Connection adminConn = DriverManager.getConnection(isolatedH2Url, "sa", "");
             Statement adminStmt = adminConn.createStatement()) {
            adminStmt.execute("DROP ALL OBJECTS");
            adminStmt.execute("CREATE TABLE accounts_least_priv ("
                    + "id VARCHAR(100) PRIMARY KEY, "
                    + "email VARCHAR(350) NOT NULL, "
                    + "status INT NOT NULL)");
            adminStmt.execute("CREATE USER auth_app_svc PASSWORD 'LeastPrivRuntime#2026'");
            adminStmt.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON accounts_least_priv TO auth_app_svc");

            try (Connection appConn = DriverManager.getConnection(
                    isolatedH2Url, "auth_app_svc", "LeastPrivRuntime#2026")) {

                try (PreparedStatement ins = appConn.prepareStatement(
                        "INSERT INTO accounts_least_priv (id, email, status) VALUES (?, ?, ?)")) {
                    ins.setString(1, "lp_acct_01");
                    ins.setString(2, "lp_acct_01@example.com");
                    ins.setInt(3, 1);
                    assertThat(ins.executeUpdate()).isEqualTo(1);
                }

                try (PreparedStatement sel = appConn.prepareStatement(
                        "SELECT email, status FROM accounts_least_priv WHERE id = ?")) {
                    sel.setString(1, "lp_acct_01");
                    try (ResultSet rs = sel.executeQuery()) {
                        assertThat(rs.next()).isTrue();
                        assertThat(rs.getString("email")).isEqualTo("lp_acct_01@example.com");
                        assertThat(rs.getInt("status")).isEqualTo(1);
                    }
                }

                try (PreparedStatement upd = appConn.prepareStatement(
                        "UPDATE accounts_least_priv SET status = ? WHERE id = ?")) {
                    upd.setInt(1, 0);
                    upd.setString(2, "lp_acct_01");
                    assertThat(upd.executeUpdate()).isEqualTo(1);
                }

                // Destructive DDL & privilege escalation attempts MUST throw SQLException
                try (Statement ddlAttempt = appConn.createStatement()) {
                    assertThatThrownBy(() -> ddlAttempt.execute("DROP TABLE accounts_least_priv"))
                            .isInstanceOf(SQLException.class);
                    assertThatThrownBy(() -> ddlAttempt.execute(
                            "ALTER TABLE accounts_least_priv ADD COLUMN ransom_note VARCHAR(255)"))
                            .isInstanceOf(SQLException.class);
                    assertThatThrownBy(() -> ddlAttempt.execute(
                            "CREATE USER rogue_dba PASSWORD 'RogueDba#2026' ADMIN"))
                            .isInstanceOf(SQLException.class);
                }

                // Confirm table survived blocked DROP TABLE and authorized DELETE DML still works
                try (PreparedStatement del = appConn.prepareStatement(
                        "DELETE FROM accounts_least_priv WHERE id = ?")) {
                    del.setString(1, "lp_acct_01");
                    assertThat(del.executeUpdate()).isEqualTo(1);
                }
            }
        }
    }

    @Test
    @DisplayName("W3-BKP-01: AES-256-GCM encrypted Account backup + SHA-256 manifest detects 1-byte tampering and restores 100% row/hash integrity")
    void w3Bkp01_encryptedBackupDetectsBitFlipTamperingAndRestoresFullIntegrityInCleanRoomH2(@TempDir Path tempDir)
            throws Exception {
        createVerifiedAccount("w3_admin", "w3_admin@example.com", "0912345678", "AdminPass#2026!", SecurityERole.ADMIN);
        createVerifiedAccount("w3_user", "w3_user@example.com", "0987654321", "UserPass#2026!", SecurityERole.USER);

        // 1. Export real seeded Account rows from AccountDAO (including BCrypt password hashes) to JSON
        List<Account> liveAccounts = accountDAO.findAll(Sort.by(Sort.Direction.ASC, "id"));
        assertThat(liveAccounts).hasSize(2);

        List<AccountBackupRecord> exportedRecords = liveAccounts.stream()
                .map(acct -> new AccountBackupRecord(
                        acct.getId(),
                        acct.getEmail(),
                        acct.getPhone(),
                        acct.getFullname(),
                        acct.getPassword(),
                        acct.getStatus(),
                        acct.getVerified(),
                        acct.getRoles().stream()
                                .map(r -> r.getName().name())
                                .sorted()
                                .toList()))
                .toList();

        String expectedDatasetDigest = computeDatasetIntegrityDigest(exportedRecords);
        byte[] plaintextJson = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(exportedRecords);

        // 2. Encrypt with 256-bit AES/GCM/NoPadding + 12-byte CSPRNG IV and persist SHA-256 manifest in @TempDir
        SecureRandom secureRandom = new SecureRandom();
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256, secureRandom);
        SecretKey aes256Key = keyGen.generateKey();

        byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
        secureRandom.nextBytes(iv);

        Cipher encryptCipher = Cipher.getInstance("AES/GCM/NoPadding");
        encryptCipher.init(Cipher.ENCRYPT_MODE, aes256Key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
        encryptCipher.updateAAD(BACKUP_AAD);
        byte[] ciphertextWithTag = encryptCipher.doFinal(plaintextJson);

        Path encryptedBackupFile = tempDir.resolve("accounts-backup.json.enc");
        Path manifestFile = tempDir.resolve("accounts-backup.manifest.json");
        Files.write(encryptedBackupFile, ciphertextWithTag);

        String ciphertextSha256 = sha256Hex(ciphertextWithTag);
        Map<String, Object> manifest = new LinkedHashMap<>();
        manifest.put("schemaVersion", "1.0");
        manifest.put("cipher", "AES/GCM/NoPadding");
        manifest.put("keyLengthBits", 256);
        manifest.put("ivBase64", Base64.getEncoder().encodeToString(iv));
        manifest.put("rowCount", exportedRecords.size());
        manifest.put("ciphertextBytes", ciphertextWithTag.length);
        manifest.put("ciphertextSha256", ciphertextSha256);
        Files.write(manifestFile, objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(manifest));

        // Ensure ciphertext at rest leaks zero plaintext emails or BCrypt prefixes
        String rawCipherLatin1 = new String(Files.readAllBytes(encryptedBackupFile), StandardCharsets.ISO_8859_1);
        assertThat(rawCipherLatin1)
                .doesNotContain("w3_admin@example.com")
                .doesNotContain("w3_user@example.com")
                .doesNotContain("$2a$");

        // 3. Flip 1 byte in ciphertext -> prove BOTH SHA-256 manifest mismatch AND AEADBadTagException
        byte[] tamperedCiphertext = Files.readAllBytes(encryptedBackupFile).clone();
        tamperedCiphertext[tamperedCiphertext.length / 2] ^= (byte) 0x01;
        assertThat(sha256Hex(tamperedCiphertext)).isNotEqualTo(ciphertextSha256);

        Cipher tamperCheckCipher = Cipher.getInstance("AES/GCM/NoPadding");
        tamperCheckCipher.init(Cipher.DECRYPT_MODE, aes256Key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
        tamperCheckCipher.updateAAD(BACKUP_AAD);
        assertThatThrownBy(() -> tamperCheckCipher.doFinal(tamperedCiphertext))
                .isInstanceOf(AEADBadTagException.class);

        // 4. Verify untouched backup manifest SHA-256, decrypt, restore into isolated H2 scratch DB, and verify 100% integrity
        JsonNode loadedManifest = objectMapper.readTree(Files.readAllBytes(manifestFile));
        byte[] diskCiphertext = Files.readAllBytes(encryptedBackupFile);
        assertThat(sha256Hex(diskCiphertext)).isEqualTo(loadedManifest.get("ciphertextSha256").asText());

        byte[] manifestIv = Base64.getDecoder().decode(loadedManifest.get("ivBase64").asText());
        Cipher decryptCipher = Cipher.getInstance("AES/GCM/NoPadding");
        decryptCipher.init(Cipher.DECRYPT_MODE, aes256Key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, manifestIv));
        decryptCipher.updateAAD(BACKUP_AAD);
        byte[] decryptedJson = decryptCipher.doFinal(diskCiphertext);

        List<AccountBackupRecord> decryptedRecords = objectMapper.readValue(
                decryptedJson, new TypeReference<List<AccountBackupRecord>>() {
                });
        assertThat(decryptedRecords).hasSize(loadedManifest.get("rowCount").asInt());

        String verifyH2Url = "jdbc:h2:mem:backup_restore_verify";
        List<AccountBackupRecord> restoredFromH2 = new ArrayList<>();
        try (Connection verifyConn = DriverManager.getConnection(verifyH2Url, "sa", "");
             Statement stmt = verifyConn.createStatement()) {
            stmt.execute("DROP ALL OBJECTS");
            stmt.execute("CREATE TABLE accounts_restore_verify ("
                    + "id VARCHAR(100) PRIMARY KEY, "
                    + "email VARCHAR(350) NOT NULL, "
                    + "phone VARCHAR(15), "
                    + "fullname VARCHAR(100), "
                    + "password_hash VARCHAR(255) NOT NULL, "
                    + "status INT NOT NULL, "
                    + "verified BOOLEAN NOT NULL, "
                    + "roles_csv VARCHAR(200) NOT NULL)");

            try (PreparedStatement ins = verifyConn.prepareStatement(
                    "INSERT INTO accounts_restore_verify "
                            + "(id, email, phone, fullname, password_hash, status, verified, roles_csv) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
                for (AccountBackupRecord rec : decryptedRecords) {
                    ins.setString(1, rec.id());
                    ins.setString(2, rec.email());
                    ins.setString(3, rec.phone());
                    ins.setString(4, rec.fullname());
                    ins.setString(5, rec.passwordHash());
                    ins.setInt(6, rec.status());
                    ins.setBoolean(7, rec.verified());
                    ins.setString(8, String.join(",", rec.roles()));
                    assertThat(ins.executeUpdate()).isEqualTo(1);
                }
            }

            try (ResultSet rs = stmt.executeQuery(
                    "SELECT id, email, phone, fullname, password_hash, status, verified, roles_csv "
                            + "FROM accounts_restore_verify ORDER BY id ASC")) {
                while (rs.next()) {
                    String rolesCsv = rs.getString("roles_csv");
                    List<String> roles = rolesCsv.isEmpty() ? List.of() : List.of(rolesCsv.split(","));
                    restoredFromH2.add(new AccountBackupRecord(
                            rs.getString("id"),
                            rs.getString("email"),
                            rs.getString("phone"),
                            rs.getString("fullname"),
                            rs.getString("password_hash"),
                            rs.getInt("status"),
                            rs.getBoolean("verified"),
                            roles));
                }
            }
        }

        assertThat(restoredFromH2).isEqualTo(exportedRecords);
        assertThat(computeDatasetIntegrityDigest(restoredFromH2)).isEqualTo(expectedDatasetDigest);
        assertThat(passwordEncoder.matches("AdminPass#2026!", restoredFromH2.get(0).passwordHash())).isTrue();
        assertThat(passwordEncoder.matches("UserPass#2026!", restoredFromH2.get(1).passwordHash())).isTrue();
    }

    @Test
    @DisplayName("W3-AUDIT-01: SECURITY_AUDIT captures masked structured incident telemetry with zero secret leaks and JwtUtils rotates keys cleanly")
    void w3Audit01_securityAuditAppenderCapturesMaskedIncidentSignalsWithoutLeakingSecretsAndRotatesJwtKeys()
            throws Exception {
        String victimRawSecret = "VictimUltraSecret#2026!";
        String wrongRawSecret = "AttackerGuessSecret#999!";
        String actorRawSecret = "ActorSessionSecret#2026!";
        String rogueRawSecret = "RogueAdminSignup#2026!";
        String hijackNewSecret = "HijackAttemptSecret#2026!";

        createVerifiedAccount("auditvictim", "auditvictim@example.com", null, victimRawSecret, SecurityERole.USER);
        createVerifiedAccount("auditactor", "auditactor@example.com", null, actorRawSecret, SecurityERole.USER);

        Logger auditLogger = (Logger) LoggerFactory.getLogger("SECURITY_AUDIT");
        ListAppender<ILoggingEvent> listAppender = new ListAppender<>();
        listAppender.start();
        auditLogger.addAppender(listAppender);

        SecretKey originalSigningKey = jwtUtils.getSigningKey();
        try {
            // 1. Trigger 5 login failures (AUTH_LOGIN_FAILED) followed by temporary lockout (AUTH_LOGIN_LOCKED)
            for (int i = 0; i < 5; i++) {
                mockMvc.perform(post("/api/auth/signin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "id", "auditvictim@example.com",
                                "password", wrongRawSecret))))
                        .andExpect(status().isUnauthorized());
            }
            mockMvc.perform(post("/api/auth/signin")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", "auditvictim@example.com",
                            "password", victimRawSecret))))
                    .andExpect(status().isTooManyRequests());

            // 2. Trigger stolen refresh token replay detection (REFRESH_TOKEN_REUSE_DETECTED)
            JsonNode actorLogin1 = signIn("auditactor", actorRawSecret);
            String initialAccessJwt = actorLogin1.get("token").asText();
            String rt1 = actorLogin1.get("refreshToken").asText();

            MvcResult rotRes = mockMvc.perform(post("/api/auth/refreshtoken")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1))))
                    .andExpect(status().isOk())
                    .andReturn();
            String rt2 = objectMapper.readTree(rotRes.getResponse().getContentAsString())
                    .get("refreshToken").asText();

            mockMvc.perform(post("/api/auth/refreshtoken")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1))))
                    .andExpect(status().isForbidden());

            // 3. Trigger unauthorized signup privilege escalation (PRIVILEGE_ESCALATION_BLOCKED)
            mockMvc.perform(post("/api/auth/signup")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", "rogueadmin",
                            "email", "rogueadmin@example.com",
                            "password", rogueRawSecret,
                            "role", List.of("ADMIN")))))
                    .andExpect(status().isForbidden());

            // 4. Trigger cross-account password-change IDOR attempt (IDOR_ATTEMPT_BLOCKED)
            JsonNode actorLogin2 = signIn("auditactor", actorRawSecret);
            String activeActorJwt = actorLogin2.get("token").asText();
            String rt3 = actorLogin2.get("refreshToken").asText();

            mockMvc.perform(put("/api/auth/change-password")
                    .header("Authorization", "Bearer " + activeActorJwt)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(Map.of(
                            "id", "auditvictim",
                            "oldPassword", actorRawSecret,
                            "newPassword", hijackNewSecret,
                            "confirmNewPassword", hijackNewSecret))))
                    .andExpect(status().isForbidden());

            // 5. Trigger CRLF / quote log-injection probe directly against SecurityAuditService
            securityAuditService.logEvent(
                    "ANOMALY_PROBE\r\nFORGED_EVENT",
                    "auditvictim@example.com",
                    "198.51.100.77\nFAKE_IP",
                    "detail with \"quotes\"\r\nand newline");

            List<String> auditMessages = listAppender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .toList();

            assertThat(auditMessages).isNotEmpty();
            assertThat(auditMessages).anyMatch(m -> m.contains("event=AUTH_LOGIN_FAILED") && m.contains("principal=au***m"));
            assertThat(auditMessages).anyMatch(m -> m.contains("event=AUTH_LOGIN_LOCKED") && m.contains("principal=au***@example.com"));
            assertThat(auditMessages).anyMatch(m -> m.contains("event=REFRESH_TOKEN_REUSE_DETECTED") && m.contains("principal=au***r"));
            assertThat(auditMessages).anyMatch(m -> m.contains("event=PRIVILEGE_ESCALATION_BLOCKED") && m.contains("principal=ro***n"));
            assertThat(auditMessages).anyMatch(m -> m.contains("event=IDOR_ATTEMPT_BLOCKED") && m.contains("principal=au***r"));

            for (String msg : auditMessages) {
                assertThat(msg)
                        .startsWith("event=")
                        .contains(" principal=")
                        .contains(" ip=")
                        .contains(" detail=\"")
                        .doesNotContain("\r")
                        .doesNotContain("\n")
                        .doesNotContain("principal=auditvictim@example.com")
                        .doesNotContain("principal=auditvictim ")
                        .doesNotContain("principal=auditactor ")
                        .doesNotContain("principal=rogueadmin ")
                        .doesNotContain(victimRawSecret)
                        .doesNotContain(wrongRawSecret)
                        .doesNotContain(actorRawSecret)
                        .doesNotContain(rogueRawSecret)
                        .doesNotContain(hijackNewSecret)
                        .doesNotContain(initialAccessJwt)
                        .doesNotContain(activeActorJwt)
                        .doesNotContain(rt1)
                        .doesNotContain(rt2)
                        .doesNotContain(rt3)
                        .doesNotContain("$2a$");
            }

            // 6. Verify zero-downtime & emergency double-rotation of JWT signing keys via JwtUtils.rotateSigningKey
            SecretKey rotatedKey1 = Keys.hmacShaKeyFor(
                    "Wave3RotatedSigningKey_WindowOne_Minimum32Bytes!".getBytes(StandardCharsets.UTF_8));
            SecretKey rotatedKey2 = Keys.hmacShaKeyFor(
                    "Wave3RotatedSigningKey_WindowTwo_Minimum32Bytes!".getBytes(StandardCharsets.UTF_8));

            String preRotationToken = jwtUtils.generateTokenFromUsername("auditactor");
            jwtUtils.rotateSigningKey(rotatedKey1);
            String postRotationToken = jwtUtils.generateTokenFromUsername("auditactor");

            // During single rotation overlap, both pre-rotation (previous key) and post-rotation (active key) validate
            assertThat(jwtUtils.validateJwtToken(preRotationToken)).isTrue();
            assertThat(jwtUtils.validateJwtToken(postRotationToken)).isTrue();
            mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + preRotationToken))
                    .andExpect(status().isOk());
            mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + postRotationToken))
                    .andExpect(status().isOk());

            // Second rotation ages out originalSigningKey completely (emergency compromise eviction)
            jwtUtils.rotateSigningKey(rotatedKey2);
            assertThat(jwtUtils.validateJwtToken(preRotationToken)).isFalse();
            assertThat(jwtUtils.validateJwtToken(postRotationToken)).isTrue();
            mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + preRotationToken))
                    .andExpect(status().isUnauthorized());
        } finally {
            // Double-rotate back to originalSigningKey so shared Spring test context remains clean
            jwtUtils.rotateSigningKey(originalSigningKey);
            jwtUtils.rotateSigningKey(originalSigningKey);
            auditLogger.detachAppender(listAppender);
            listAppender.stop();
        }
    }

    private Account createVerifiedAccount(
            String id, String email, String phone, String rawPassword, SecurityERole roleEnum) {
        SecurityRole role = roleRepository.findByName(roleEnum)
                .orElseThrow(() -> new IllegalStateException("Missing role: " + roleEnum));
        Account account = new Account(id, phone, id, email, passwordEncoder.encode(rawPassword));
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

    private static String sha256Hex(byte[] data) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(digest.digest(data));
    }

    private static String computeDatasetIntegrityDigest(List<AccountBackupRecord> records) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (AccountBackupRecord rec : records) {
            String canonicalRow = String.join("|",
                    rec.id(),
                    rec.email(),
                    rec.phone() != null ? rec.phone() : "",
                    rec.fullname() != null ? rec.fullname() : "",
                    rec.passwordHash(),
                    String.valueOf(rec.status()),
                    String.valueOf(rec.verified()),
                    String.join(",", rec.roles()));
            digest.update(canonicalRow.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) '\n');
        }
        return HexFormat.of().formatHex(digest.digest());
    }
}
