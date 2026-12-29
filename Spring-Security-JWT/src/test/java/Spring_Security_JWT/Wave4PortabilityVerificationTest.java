package Spring_Security_JWT;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Wave 4 portability verification tests for the reusable layered
 * {@code skills/security-engineering} v2.0.0 framework.
 * Runs cross-platform on Windows PowerShell 5.1+ / Git Bash and Linux Bash (CI).
 */
class Wave4PortabilityVerificationTest {

    private static final boolean IS_WINDOWS =
            System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");

    private static final Path GIT_BASH_PATH = Path.of("C:\\Program Files\\Git\\bin\\bash.exe");

    private static final List<String> SCRIPT_BASES = List.of(
            "detect-stack",
            "secret-scan",
            "dependency-audit",
            "static-analysis",
            "security-test",
            "run-all");

    private static final List<String> ADAPTER_FILES = List.of(
            "java-spring-boot.md",
            "nodejs-express-nestjs.md",
            "react.md",
            "sqlserver-postgresql.md",
            "docker.md",
            "github-actions.md");

    private static final List<String> REQUIRED_ADAPTER_SECTIONS = List.of(
            "## 1. Detection",
            "## 2. Security Checklist",
            "## 3. Vulnerability Patterns",
            "## 4. Secure Configuration",
            "## 5. Test Strategy",
            "## 6. Verification Commands");

    private static final List<String> FORBIDDEN_COUPLING_TERMS = List.of(
            "spring-security-jwt-auth",
            "Spring_Security_JWT",
            "nhdinh",
            "authdb",
            "AccountDAO",
            "VerificationsDAO",
            "C:\\Users",
            "HOANG DINH");

    private record CmdResult(int exitCode, String output) {
    }

    private Path resolveRepoRoot() {
        Path cwd = Path.of("").toAbsolutePath().normalize();
        if (Files.isDirectory(cwd.resolve("skills/security-engineering"))) {
            return cwd;
        }
        Path parent = cwd.getParent();
        if (parent != null && Files.isDirectory(parent.resolve("skills/security-engineering"))) {
            return parent;
        }
        throw new IllegalStateException("Unable to locate repository root containing skills/security-engineering from " + cwd);
    }

    private CmdResult runSkillScript(Path repoRoot, String baseName, boolean preferBash, String... args)
            throws IOException, InterruptedException {
        Path scriptsDir = repoRoot.resolve("skills/security-engineering/scripts");
        List<String> command = new ArrayList<>();
        if (!preferBash && IS_WINDOWS) {
            command.add("powershell.exe");
            command.add("-NoProfile");
            command.add("-ExecutionPolicy");
            command.add("Bypass");
            command.add("-File");
            command.add(scriptsDir.resolve(baseName + ".ps1").toString());
        } else {
            String bashExe = IS_WINDOWS ? GIT_BASH_PATH.toString() : "bash";
            command.add(bashExe);
            command.add(scriptsDir.resolve(baseName + ".sh").toString());
        }
        command.addAll(List.of(args));

        ProcessBuilder pb = new ProcessBuilder(command);
        pb.directory(repoRoot.toFile());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        boolean finished = process.waitFor(90, TimeUnit.SECONDS);
        if (!finished) {
            process.destroyForcibly();
            throw new AssertionError("Timed out executing command: " + command);
        }
        return new CmdResult(process.exitValue(), output);
    }

    @Test
    @DisplayName("W4-PORT-01: Current repository stack detection, secret scan, and static analysis report expected layers cleanly")
    void w4Port01_currentRepositoryDetectionAndScans() throws IOException, InterruptedException {
        Path repoRoot = resolveRepoRoot();
        assertThat(Files.isRegularFile(repoRoot.resolve("security.config.yml"))).isTrue();

        CmdResult detect = runSkillScript(repoRoot, "detect-stack", !IS_WINDOWS, repoRoot.toString());
        assertThat(detect.exitCode()).as("detect-stack output:\n%s", detect.output()).isEqualTo(0);
        assertThat(detect.output()).contains("java-spring-boot");
        assertThat(detect.output()).contains("sqlserver-postgresql");
        assertThat(detect.output()).contains("github-actions");
        assertThat(detect.output()).contains("authentication=CONFIGURED");
        assertThat(detect.output()).contains("docker=NOT_CONFIGURED");

        CmdResult secret = runSkillScript(repoRoot, "secret-scan", !IS_WINDOWS, repoRoot.toString());
        assertThat(secret.exitCode()).as("secret-scan output:\n%s", secret.output()).isEqualTo(0);
        assertThat(secret.output()).contains("findings=0");

        CmdResult sast = runSkillScript(repoRoot, "static-analysis", !IS_WINDOWS, repoRoot.toString());
        assertThat(sast.exitCode()).as("static-analysis output:\n%s", sast.output()).isEqualTo(0);
        assertThat(sast.output()).contains("findings=0");
        assertThat(sast.output()).contains("docker=NOT_CONFIGURED");
    }

    @Test
    @DisplayName("W4-PORT-02: Synthetic Node.js (Express) + React fixture enforces missing exclusion reason, detects flaws redacted, and passes when remediated")
    void w4Port02_syntheticNodeReactFixtureDetectionAndRemediation(@TempDir Path tempDir)
            throws IOException, InterruptedException {
        Path repoRoot = resolveRepoRoot();
        Path srcDir = tempDir.resolve("src");
        Files.createDirectories(srcDir);

        Files.writeString(
                tempDir.resolve("package.json"),
                """
                {
                  "name": "synthetic-node-react-fixture",
                  "version": "1.0.0",
                  "dependencies": {
                    "express": "^4.21.2",
                    "react": "^18.3.1",
                    "react-dom": "^18.3.1"
                  }
                }
                """,
                StandardCharsets.UTF_8);

        String probeLiteral = "SYNTH_TEST_SECRET_VALUE_987654";
        Files.writeString(
                srcDir.resolve("server.js"),
                "const express = require('express');\n"
                        + "const apiKey = \"" + probeLiteral + "\";\n"
                        + "module.exports = { apiKey };\n",
                StandardCharsets.UTF_8);

        Files.writeString(
                srcDir.resolve("Profile.jsx"),
                "import React from 'react';\n"
                        + "export function Profile({ html }) {\n"
                        + "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
                        + "}\n",
                StandardCharsets.UTF_8);

        Path cfgFile = tempDir.resolve("security.config.yml");
        Files.writeString(
                cfgFile,
                """
                schema_version: "2.0"
                exclusions:
                  - id: "REACT-INJ-001"
                    target: "src/Profile.jsx"
                    reason: ""
                    approved_by: "qa"
                    expires_at: "2027-12-31"
                """,
                StandardCharsets.UTF_8);

        // Missing mandatory exclusion reason -> exit code 2
        CmdResult badConfig = runSkillScript(repoRoot, "static-analysis", !IS_WINDOWS, tempDir.toString());
        assertThat(badConfig.exitCode()).as("badConfig output:\n%s", badConfig.output()).isEqualTo(2);
        assertThat(badConfig.output()).contains("reason");

        Files.delete(cfgFile);

        // Vulnerable state -> detect adapters, secret-scan exit 1 (redacted), static-analysis exit 1
        CmdResult detect = runSkillScript(repoRoot, "detect-stack", !IS_WINDOWS, tempDir.toString());
        assertThat(detect.exitCode()).isEqualTo(0);
        assertThat(detect.output()).contains("nodejs-express-nestjs");
        assertThat(detect.output()).contains("react");

        CmdResult vulnSecret = runSkillScript(repoRoot, "secret-scan", !IS_WINDOWS, tempDir.toString());
        assertThat(vulnSecret.exitCode()).as("vulnSecret output:\n%s", vulnSecret.output()).isEqualTo(1);
        assertThat(vulnSecret.output()).contains("GEN-SEC-005");
        assertThat(vulnSecret.output()).contains("<REDACTED>");
        assertThat(vulnSecret.output()).doesNotContain(probeLiteral);

        CmdResult vulnSast = runSkillScript(repoRoot, "static-analysis", !IS_WINDOWS, tempDir.toString());
        assertThat(vulnSast.exitCode()).as("vulnSast output:\n%s", vulnSast.output()).isEqualTo(1);
        assertThat(vulnSast.output()).contains("REACT-INJ-001");

        // Remediated clean state -> both exit 0
        Files.writeString(
                srcDir.resolve("server.js"),
                "const express = require('express');\nconst apiKey = process.env.API_KEY;\nmodule.exports = { apiKey };\n",
                StandardCharsets.UTF_8);
        Files.writeString(
                srcDir.resolve("Profile.jsx"),
                "import React from 'react';\nexport function Profile({ text }) { return <div>{text}</div>; }\n",
                StandardCharsets.UTF_8);

        CmdResult cleanSecret = runSkillScript(repoRoot, "secret-scan", !IS_WINDOWS, tempDir.toString());
        assertThat(cleanSecret.exitCode()).as("cleanSecret output:\n%s", cleanSecret.output()).isEqualTo(0);

        CmdResult cleanSast = runSkillScript(repoRoot, "static-analysis", !IS_WINDOWS, tempDir.toString());
        assertThat(cleanSast.exitCode()).as("cleanSast output:\n%s", cleanSast.output()).isEqualTo(0);
    }

    @Test
    @DisplayName("W4-PORT-03: Synthetic minimal fixture without DB or Auth reports NOT_CONFIGURED cleanly and exits 0")
    void w4Port03_minimalFixtureWithoutDbOrAuth(@TempDir Path tempDir)
            throws IOException, InterruptedException {
        Path repoRoot = resolveRepoRoot();
        Path srcDir = tempDir.resolve("src");
        Files.createDirectories(srcDir);

        Files.writeString(
                tempDir.resolve("package.json"),
                "{\"name\":\"synthetic-minimal-utility\",\"version\":\"1.0.0\"}\n",
                StandardCharsets.UTF_8);
        Files.writeString(
                srcDir.resolve("math.js"),
                "export function add(a, b) { return Number(a) + Number(b); }\n",
                StandardCharsets.UTF_8);

        CmdResult detect = runSkillScript(repoRoot, "detect-stack", !IS_WINDOWS, tempDir.toString());
        assertThat(detect.exitCode()).as("detect output:\n%s", detect.output()).isEqualTo(0);
        assertThat(detect.output()).contains("database=NOT_CONFIGURED");
        assertThat(detect.output()).contains("authentication=NOT_CONFIGURED");
        assertThat(detect.output()).contains("docker=NOT_CONFIGURED");

        CmdResult sast = runSkillScript(repoRoot, "static-analysis", !IS_WINDOWS, tempDir.toString());
        assertThat(sast.exitCode()).as("sast output:\n%s", sast.output()).isEqualTo(0);
        assertThat(sast.output()).contains("database=NOT_CONFIGURED");
        assertThat(sast.output()).contains("authentication=NOT_CONFIGURED");
    }

    @Test
    @DisplayName("W4-PORT-04: Cross-platform scripts (LF .sh + .ps1), 6 standardized adapters, and zero repo coupling inside skills/security-engineering")
    void w4Port04_crossPlatformAssetsAdaptersAndZeroCoupling() throws IOException, InterruptedException {
        Path repoRoot = resolveRepoRoot();
        Path skillRoot = repoRoot.resolve("skills/security-engineering");

        // Core files & 12-section template
        assertThat(Files.isRegularFile(skillRoot.resolve("SKILL.md"))).isTrue();
        assertThat(Files.isRegularFile(skillRoot.resolve("README.md"))).isTrue();
        assertThat(Files.isRegularFile(skillRoot.resolve("CHANGELOG.md"))).isTrue();
        assertThat(Files.isRegularFile(skillRoot.resolve("USAGE.md"))).isTrue();
        assertThat(Files.isRegularFile(skillRoot.resolve("core/workflow-12-step.md"))).isTrue();
        assertThat(Files.isRegularFile(skillRoot.resolve("core/security-policies.md"))).isTrue();
        assertThat(Files.isRegularFile(skillRoot.resolve("config/security.config.example.yml"))).isTrue();
        assertThat(Files.isRegularFile(skillRoot.resolve("templates/standardized-12-section-report.md"))).isTrue();

        // 6 adapters with all 6 standardized sections
        for (String adapter : ADAPTER_FILES) {
            Path adapterPath = skillRoot.resolve("adapters").resolve(adapter);
            assertThat(Files.isRegularFile(adapterPath)).as("Missing adapter %s", adapter).isTrue();
            String content = Files.readString(adapterPath, StandardCharsets.UTF_8);
            for (String section : REQUIRED_ADAPTER_SECTIONS) {
                assertThat(content).as("Adapter %s missing section %s", adapter, section).contains(section);
            }
        }

        // Paired .ps1 & .sh scripts with LF line endings on all .sh / .tsv files
        Path scriptsDir = skillRoot.resolve("scripts");
        for (String base : SCRIPT_BASES) {
            assertThat(Files.isRegularFile(scriptsDir.resolve(base + ".ps1"))).isTrue();
            Path shPath = scriptsDir.resolve(base + ".sh");
            assertThat(Files.isRegularFile(shPath)).isTrue();
            byte[] bytes = Files.readAllBytes(shPath);
            for (byte b : bytes) {
                assertThat(b).as("CR byte found in LF-required script %s", shPath.getFileName()).isNotEqualTo((byte) '\r');
            }
        }

        // Cross-platform dry-run via Git Bash on Windows (or Bash on Linux)
        if (!IS_WINDOWS || Files.isRegularFile(GIT_BASH_PATH)) {
            CmdResult bashDry = runSkillScript(repoRoot, "detect-stack", true, repoRoot.toString(), "--dry-run");
            assertThat(bashDry.exitCode()).as("bash dry-run output:\n%s", bashDry.output()).isEqualTo(0);
            assertThat(bashDry.output()).contains("DRY-RUN");
            assertThat(bashDry.output()).contains("java-spring-boot");
        }

        // Zero coupling check across all files under skills/security-engineering/
        try (Stream<Path> walk = Files.walk(skillRoot)) {
            List<Path> allFiles = walk.filter(Files::isRegularFile).toList();
            assertThat(allFiles).isNotEmpty();
            for (Path file : allFiles) {
                String text = Files.readString(file, StandardCharsets.UTF_8);
                for (String forbidden : FORBIDDEN_COUPLING_TERMS) {
                    assertThat(text)
                            .as("Forbidden repo-coupled string '%s' found in %s", forbidden, skillRoot.relativize(file))
                            .doesNotContain(forbidden);
                }
            }
        }
    }

    @Test
    @DisplayName("W4-PORT-05: Skill self-integrity (frontmatter, links, rules.tsv), plain-HTML/API-key detection, and run-all 5-state orchestrator")
    void w4Port05_skillSelfIntegrityAndRunAllOrchestrator(@TempDir Path tempDir)
            throws IOException, InterruptedException {
        Path repoRoot = resolveRepoRoot();
        Path skillRoot = repoRoot.resolve("skills/security-engineering");

        // 1. Validate SKILL.md YAML frontmatter and prompts.md existence
        String skillMd = Files.readString(skillRoot.resolve("SKILL.md"), StandardCharsets.UTF_8);
        assertThat(skillMd).startsWith("---");
        assertThat(skillMd).contains("name: security-engineering");
        assertThat(skillMd).contains("description:");
        assertThat(Files.isRegularFile(skillRoot.resolve("prompts.md"))).isTrue();

        // 2. Validate every relative Markdown link inside skills/security-engineering/
        var linkPattern = java.util.regex.Pattern.compile("\\]\\(([^)#]+)(#[^)]*)?\\)");
        try (Stream<Path> walk = Files.walk(skillRoot)) {
            for (Path md : walk.filter(p -> p.toString().endsWith(".md")).toList()) {
                String content = Files.readString(md, StandardCharsets.UTF_8);
                var matcher = linkPattern.matcher(content);
                while (matcher.find()) {
                    String target = matcher.group(1);
                    if (target.startsWith("http://") || target.startsWith("https://") || target.startsWith("mailto:")) {
                        continue;
                    }
                    Path resolved = md.getParent().resolve(target).normalize();
                    assertThat(Files.exists(resolved))
                            .as("Broken link '%s' in %s", target, skillRoot.relativize(md))
                            .isTrue();
                }
            }
        }

        // 3. Validate rules.tsv format, uniqueness, and regex compilation
        Path rulesPath = skillRoot.resolve("scripts/lib/rules.tsv");
        List<String> ruleLines = Files.readAllLines(rulesPath, StandardCharsets.UTF_8);
        var seenIds = new java.util.HashSet<String>();
        for (String line : ruleLines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            String[] parts = trimmed.split("~", 9);
            assertThat(parts.length).as("Malformed rule row: %s", trimmed).isEqualTo(9);
            assertThat(seenIds.add(parts[1])).as("Duplicate rule ID: %s", parts[1]).isTrue();
            java.util.regex.Pattern.compile(parts[4]);
            java.util.regex.Pattern.compile(parts[6]);
            assertThat(parts[6])
                    .as("Rule %s must avoid \\t inside POSIX-ERE bracket expressions (matches literal 't' in grep -E)", parts[1])
                    .doesNotContain("\\t");
            if (!"-".equals(parts[7])) {
                java.util.regex.Pattern.compile(parts[7]);
            }
        }
        assertThat(seenIds.size()).isGreaterThanOrEqualTo(45);

        // 4. Verify run-all passes on this repository (dry-run prevents nested Maven recursion during tests)
        CmdResult repoRun = runSkillScript(repoRoot, "run-all", !IS_WINDOWS, repoRoot.toString(), "--dry-run");
        assertThat(repoRun.exitCode()).as("run-all repo output:\n%s", repoRun.output()).isEqualTo(0);
        assertThat(repoRun.output()).contains("5-STATE SUMMARY");
        assertThat(repoRun.output()).contains("OVERALL: PASS");

        // 5. Verify run-all catches real plain-HTML DOM XSS, Web Storage JWT, and API key/DB URI literals (redacted)
        String fakeProviderKey = "sk_" + "live_" + "0123456789abcdefghij1234";
        String fakeDbUri = "postgres://" + "appuser:" + "SynthTestPass99@" + "db.example.local/app";
        Files.writeString(
                tempDir.resolve("index.html"),
                "<script>localStorage.setItem('jwt', 'abc'); el.innerHTML = userInput;</script>\n",
                StandardCharsets.UTF_8);
        Files.writeString(
                tempDir.resolve("config.env"),
                "PAYMENT_KEY=" + fakeProviderKey + "\nDATABASE_URL=" + fakeDbUri + "\n",
                StandardCharsets.UTF_8);
        // Common false-positive patterns must NOT trigger GEN-SEC-005 or GEN-SEC-007
        Files.writeString(
                tempDir.resolve("routes.js"),
                "export const RESET_PASSWORD = 'auth/reset-password';\n"
                        + "export const CHANGE_PASSWORD = 'auth/change-password';\n"
                        + "PasswordInput.displayName = 'PasswordInput';\n",
                StandardCharsets.UTF_8);
        Files.writeString(
                tempDir.resolve(".env.example"),
                "DB_PASSWORD=your_db_password\nJWT_SECRET=replace_with_256bit_secret\n",
                StandardCharsets.UTF_8);

        CmdResult vulnRun = runSkillScript(repoRoot, "run-all", !IS_WINDOWS, tempDir.toString());
        assertThat(vulnRun.exitCode()).as("run-all vuln output:\n%s", vulnRun.output()).isEqualTo(1);
        assertThat(vulnRun.output()).contains("GEN-SEC-009");
        assertThat(vulnRun.output()).contains("GEN-SEC-010");
        assertThat(vulnRun.output()).contains("REACT-INJ-002");
        assertThat(vulnRun.output()).contains("REACT-AUTH-001");
        assertThat(vulnRun.output()).doesNotContain("GEN-SEC-005");
        assertThat(vulnRun.output()).doesNotContain("GEN-SEC-007");
        assertThat(vulnRun.output()).doesNotContain(fakeProviderKey);
        assertThat(vulnRun.output()).doesNotContain("SynthTestPass99");
        assertThat(vulnRun.output()).contains("OVERALL: FAIL");
    }

    @Test
    @DisplayName("W4-PORT-06: Modular skills/auth-security package has concise SKILL.md, 4 Pass/Fail checklists, standalone links, and zero repo coupling")
    void w4Port06_modularAuthSecuritySkillIntegrityAndZeroCoupling() throws IOException {
        Path repoRoot = resolveRepoRoot();
        Path authSkillRoot = repoRoot.resolve("skills/auth-security");

        // 1. Validate concise SKILL.md frontmatter & anti-context-dilution cap (<= 120 lines)
        Path skillFile = authSkillRoot.resolve("SKILL.md");
        assertThat(Files.isRegularFile(skillFile)).isTrue();
        List<String> skillLines = Files.readAllLines(skillFile, StandardCharsets.UTF_8);
        assertThat(skillLines.size()).as("auth-security SKILL.md must stay concise").isLessThanOrEqualTo(120);
        String skillText = String.join("\n", skillLines);
        assertThat(skillText).startsWith("---");
        assertThat(skillText).contains("name: auth-security");
        assertThat(skillText).contains("description:");
        assertThat(skillText).contains("Auto-Discovery");
        assertThat(skillText).contains("Safe-Edit");
        assertThat(skillText).contains("MUST PASS Before Finishing");
        assertThat(skillText).contains("Concurrent `/refreshtoken` race");

        // 2. Validate 4 Pass/Fail checklists & standardized audit report template
        var checklistPrefixes = java.util.Map.of(
                "checklists/01-login-audit.md", "LOGIN-01",
                "checklists/02-register-audit.md", "REG-01",
                "checklists/03-reset-password.md", "RST-01",
                "checklists/04-session-jwt.md", "SES-01");
        for (var entry : checklistPrefixes.entrySet()) {
            Path cp = authSkillRoot.resolve(entry.getKey());
            assertThat(Files.isRegularFile(cp)).as("Missing %s", entry.getKey()).isTrue();
            String body = Files.readString(cp, StandardCharsets.UTF_8);
            assertThat(body).contains(entry.getValue());
            assertThat(body).contains("PASS Criteria");
            assertThat(body).contains("FAIL Criteria");
        }
        Path reportTpl = authSkillRoot.resolve("templates/audit-report.md");
        assertThat(Files.isRegularFile(reportTpl)).isTrue();
        String reportText = Files.readString(reportTpl, StandardCharsets.UTF_8);
        assertThat(reportText).contains("Critical").contains("High").contains("Medium");
        assertThat(reportText).contains("Files Modified");
        assertThat(reportText).contains("Verification Results");

        // 3. Validate standalone relative links & zero hardcoded repo coupling
        var linkPattern = java.util.regex.Pattern.compile("\\]\\(([^)#]+)(#[^)]*)?\\)");
        try (Stream<Path> walk = Files.walk(authSkillRoot)) {
            List<Path> allFiles = walk.filter(Files::isRegularFile).toList();
            assertThat(allFiles).hasSize(6);
            for (Path file : allFiles) {
                String text = Files.readString(file, StandardCharsets.UTF_8);
                for (String forbidden : FORBIDDEN_COUPLING_TERMS) {
                    assertThat(text)
                            .as("Forbidden repo-coupled string '%s' found in %s", forbidden, authSkillRoot.relativize(file))
                            .doesNotContain(forbidden);
                }
                if (file.toString().endsWith(".md")) {
                    var m = linkPattern.matcher(text);
                    while (m.find()) {
                        String target = m.group(1);
                        if (target.startsWith("http://") || target.startsWith("https://") || target.startsWith("mailto:")) {
                            continue;
                        }
                        Path resolved = file.getParent().resolve(target).normalize();
                        assertThat(resolved.startsWith(authSkillRoot))
                                .as("Link '%s' in %s escapes skills/auth-security/ (breaks standalone copy)", target, authSkillRoot.relativize(file))
                                .isTrue();
                        assertThat(Files.exists(resolved))
                                .as("Broken link '%s' in %s", target, authSkillRoot.relativize(file))
                                .isTrue();
                    }
                }
            }
        }
    }
}
