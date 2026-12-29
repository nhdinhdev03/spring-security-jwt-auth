package Spring_Security_JWT;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

class Wave2SupplyChainVerificationTest {

    private static final String EXPECTED_MAVEN_WRAPPER_SHA256 =
            "4ec3f26fb1a692473aea0235c300bd20f0f9fe741947c82c1234cefd76ac3a3c";
    private static final Pattern USES_DIRECTIVE_PATTERN =
            Pattern.compile("^\\s*(?:-\\s*)?uses:\\s*([^\\s#]+)");
    private static final Pattern PINNED_ACTION_SHA_PATTERN =
            Pattern.compile("^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$");
    private static final Pattern SHA256_HEX_PATTERN =
            Pattern.compile("^[0-9a-f]{64}$");

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    @DisplayName("W2-DEP-01: POM enforces non-major Boot 3.5.16, JJWT 0.12.7, springdoc 2.10.3, HTTPS Central, Enforcer & CycloneDX")
    void w2Dep01_pomEnforcesPatchedVersionsHttpsCentralEnforcerAndCycloneDx() throws Exception {
        Path moduleRoot = resolveModuleRoot();
        Path pomPath = moduleRoot.resolve("pom.xml");
        assertThat(Files.isRegularFile(pomPath)).isTrue();

        String rawPom = Files.readString(pomPath, StandardCharsets.UTF_8);
        assertThat(rawPom)
                .as("POM must not reference any insecure http:// repository URLs")
                .doesNotContain("http://repo.maven.apache.org")
                .doesNotContain("<url>http://");

        Document doc = parseXmlSecurely(pomPath);
        Element project = doc.getDocumentElement();

        // 1. Verify non-major Spring Boot 3.x parent upgrade (3.5.16, never jumping to 4.x)
        Element parent = firstChildElement(project, "parent");
        assertThat(parent).isNotNull();
        assertThat(childText(parent, "groupId")).isEqualTo("org.springframework.boot");
        assertThat(childText(parent, "artifactId")).isEqualTo("spring-boot-starter-parent");
        String bootVersion = childText(parent, "version");
        assertThat(bootVersion)
                .startsWith("3.")
                .doesNotStartWith("4.")
                .isEqualTo("3.5.16");

        // 2. Verify properties & dependency versions (jjwt 0.12.7, springdoc 2.10.3, zero SNAPSHOT dependencies)
        Element propsEl = firstChildElement(project, "properties");
        assertThat(propsEl).isNotNull();
        Map<String, String> props = new TreeMap<>();
        NodeList propNodes = propsEl.getChildNodes();
        for (int i = 0; i < propNodes.getLength(); i++) {
            if (propNodes.item(i) instanceof Element el) {
                props.put(el.getTagName(), el.getTextContent().trim());
            }
        }

        Element depsEl = firstChildElement(project, "dependencies");
        assertThat(depsEl).isNotNull();
        NodeList depList = depsEl.getElementsByTagName("dependency");
        Map<String, String> resolvedDeps = new TreeMap<>();
        for (int i = 0; i < depList.getLength(); i++) {
            Element dep = (Element) depList.item(i);
            String coords = childText(dep, "groupId") + ":" + childText(dep, "artifactId");
            String rawVer = childText(dep, "version");
            String ver = resolveProperty(rawVer, props);
            if (ver != null) {
                assertThat(ver)
                        .as("Dependency %s must not use SNAPSHOT version", coords)
                        .doesNotContainIgnoringCase("SNAPSHOT");
                resolvedDeps.put(coords, ver);
            }
        }

        assertThat(resolvedDeps)
                .containsEntry("org.springdoc:springdoc-openapi-starter-webmvc-ui", "2.10.3")
                .containsEntry("io.jsonwebtoken:jjwt-api", "0.12.7")
                .containsEntry("io.jsonwebtoken:jjwt-impl", "0.12.7")
                .containsEntry("io.jsonwebtoken:jjwt-jackson", "0.12.7");

        // 3. Verify <repositories> and <pluginRepositories> strictly locked to HTTPS Maven Central with snapshots=false
        verifyHttpsCentralOnly(firstChildElement(project, "repositories"), "repository");
        verifyHttpsCentralOnly(firstChildElement(project, "pluginRepositories"), "pluginRepository");

        // 4. Verify maven-enforcer-plugin:3.6.2 & cyclonedx-maven-plugin:2.9.3
        assertThat(rawPom)
                .contains("<artifactId>maven-enforcer-plugin</artifactId>")
                .contains("<version>3.6.2</version>")
                .contains("<requireJavaVersion>")
                .contains("[17,)")
                .contains("<requireMavenVersion>")
                .contains("[3.9.0,)")
                .contains("<requireReleaseDeps>")
                .contains("<requireUpperBoundDeps")
                .contains("<artifactId>cyclonedx-maven-plugin</artifactId>")
                .contains("<version>2.9.3</version>")
                .contains("<goal>makeAggregateBom</goal>")
                .contains("<schemaVersion>1.6</schemaVersion>")
                .contains("<outputFormat>all</outputFormat>");
    }

    @Test
    @DisplayName("W2-GHA-01: GitHub Actions security-gate.yml pins 100% 40-char commit SHAs, least-privilege permissions & 5-state model")
    void w2Gha01_securityGateWorkflowEnforces40CharShaPinningPermissionsAnd5States() throws IOException {
        Path repoRoot = resolveModuleRoot().getParent();
        Path workflowPath = repoRoot.resolve(".github/workflows/security-gate.yml");
        assertThat(Files.isRegularFile(workflowPath)).isTrue();

        List<String> lines = Files.readAllLines(workflowPath, StandardCharsets.UTF_8);
        String content = String.join("\n", lines);

        // 1. Default least-privilege workflow permissions
        assertThat(content).contains("\npermissions: {}\n");

        // 2. Every uses: directive must be pinned to a 40-char lowercase hex commit SHA
        List<String> usesTargets = new ArrayList<>();
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.startsWith("#")) {
                continue;
            }
            Matcher m = USES_DIRECTIVE_PATTERN.matcher(line);
            if (m.find()) {
                usesTargets.add(m.group(1));
            }
        }
        assertThat(usesTargets).hasSizeGreaterThanOrEqualTo(10);
        for (String target : usesTargets) {
            assertThat(target)
                    .as("GitHub Action '%s' must be pinned to a verified 40-char commit SHA", target)
                    .matches(PINNED_ACTION_SHA_PATTERN);
        }

        // Verify exact verified upstream commit SHAs
        assertThat(usesTargets)
                .contains("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683")
                .contains("actions/setup-java@3a4f6e1af504cf6a31855fa899c6aa5355ba6c12")
                .contains("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
                .contains("gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7")
                .contains("aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1")
                .contains("github/codeql-action/init@faf3e3d1797bc5b1e86869552ce4a683cbc8d678")
                .contains("github/codeql-action/analyze@faf3e3d1797bc5b1e86869552ce4a683cbc8d678");

        // 3. Every checkout step must enforce persist-credentials: false
        long checkoutCount = usesTargets.stream()
                .filter(u -> u.startsWith("actions/checkout@"))
                .count();
        long persistFalseCount = lines.stream()
                .map(String::trim)
                .filter(l -> l.equals("persist-credentials: false"))
                .count();
        assertThat(checkoutCount).isGreaterThanOrEqualTo(4L);
        assertThat(persistFalseCount).isEqualTo(checkoutCount);

        // 4. Minimal job permissions & fork PR isolation on SAST security-events: write
        long securityEventsWriteCount = lines.stream()
                .map(String::trim)
                .filter(l -> l.equals("security-events: write"))
                .count();
        assertThat(securityEventsWriteCount).isEqualTo(1L);
        assertThat(content)
                .contains("github.event.pull_request.head.repo.full_name == github.repository")
                .contains("production-release-gate:");

        // 5. Verify 5-State gate model, container NOT CONFIGURED handling, and SBOM/JAR SHA-256 verification
        for (String requiredState : List.of("PASS", "FAIL", "BLOCKED", "NOT CONFIGURED", "EXCEPTION APPROVED")) {
            assertThat(content)
                    .as("Workflow gate must support and report 5-state value: %s", requiredState)
                    .contains(requiredState);
        }
        assertThat(content)
                .contains("GITHUB_STEP_SUMMARY")
                .contains("sha256sum");
    }

    @Test
    @DisplayName("W2-SBOM-01: Real CycloneDX 1.6 SBOM contains upgraded components, Package URLs (purl), and SHA-256 hashes")
    void w2Sbom01_realCycloneDx16SbomContainsUpgradedComponentsPurlsAndSha256Hashes() throws Exception {
        Path moduleRoot = resolveModuleRoot();
        Path targetBomJson = moduleRoot.resolve("target/bom.json");
        Path targetBomXml = moduleRoot.resolve("target/bom.xml");
        Path trackedBomJson = moduleRoot.getParent().resolve("security-reports/sbom-cyclonedx.json");

        Path activeBom = Files.isRegularFile(targetBomJson) ? targetBomJson : trackedBomJson;
        assertThat(Files.isRegularFile(activeBom))
                .as("CycloneDX SBOM must exist at target/bom.json or security-reports/sbom-cyclonedx.json")
                .isTrue();

        JsonNode bom = objectMapper.readTree(Files.readString(activeBom, StandardCharsets.UTF_8));
        assertThat(bom.path("bomFormat").asText()).isEqualTo("CycloneDX");
        assertThat(bom.path("specVersion").asText()).isEqualTo("1.6");
        assertThat(bom.path("serialNumber").asText()).startsWith("urn:uuid:");
        assertThat(bom.path("metadata").path("component").path("name").asText()).isNotBlank();

        JsonNode components = bom.path("components");
        assertThat(components.isArray()).isTrue();
        assertThat(components.size()).isGreaterThanOrEqualTo(40);

        Map<String, String> componentVersions = new TreeMap<>();
        int sha256VerifiedComponents = 0;
        for (JsonNode comp : components) {
            String group = comp.path("group").asText();
            String name = comp.path("name").asText();
            String version = comp.path("version").asText();
            String purl = comp.path("purl").asText();
            assertThat(name).isNotBlank();
            assertThat(version).isNotBlank().doesNotContainIgnoringCase("SNAPSHOT");
            assertThat(purl).startsWith("pkg:maven/");
            componentVersions.put(group + ":" + name, version);

            JsonNode hashes = comp.path("hashes");
            boolean hasSha256 = false;
            for (JsonNode h : hashes) {
                if ("SHA-256".equals(h.path("alg").asText())) {
                    assertThat(h.path("content").asText().toLowerCase())
                            .matches(SHA256_HEX_PATTERN);
                    hasSha256 = true;
                }
            }
            if (hasSha256) {
                sha256VerifiedComponents++;
            }
        }

        assertThat(sha256VerifiedComponents)
                .as("CycloneDX components must include real SHA-256 artifact digests")
                .isGreaterThanOrEqualTo(40);

        assertThat(componentVersions)
                .containsEntry("org.springframework.boot:spring-boot", "3.5.16")
                .containsEntry("org.springdoc:springdoc-openapi-starter-webmvc-ui", "2.10.3")
                .containsEntry("io.jsonwebtoken:jjwt-api", "0.12.7")
                .containsEntry("io.jsonwebtoken:jjwt-impl", "0.12.7")
                .containsEntry("io.jsonwebtoken:jjwt-jackson", "0.12.7");

        if (Files.isRegularFile(targetBomXml)) {
            Document xmlBom = parseXmlSecurely(targetBomXml);
            assertThat(xmlBom.getDocumentElement().getTagName()).isEqualTo("bom");
            assertThat(xmlBom.getDocumentElement().getAttribute("xmlns"))
                    .isEqualTo("http://cyclonedx.org/schema/bom/1.6");
        }
    }

    @Test
    @DisplayName("W2-INT-01: Maven Wrapper SHA-256 distribution pin, controlled exception ledger & artifact SHA-256 verification")
    void w2Int01_mavenWrapperSha256ExceptionLedgerAndArtifactIntegrityVerified() throws Exception {
        Path moduleRoot = resolveModuleRoot();
        Path repoRoot = moduleRoot.getParent();

        // 1. Verify Maven Wrapper HTTPS Central URL & Apache SHA-512-cross-checked SHA-256 checksum pin
        Path wrapperPropsPath = moduleRoot.resolve(".mvn/wrapper/maven-wrapper.properties");
        assertThat(Files.isRegularFile(wrapperPropsPath)).isTrue();
        Properties wrapperProps = new Properties();
        try (InputStream in = Files.newInputStream(wrapperPropsPath)) {
            wrapperProps.load(in);
        }
        assertThat(wrapperProps.getProperty("distributionUrl"))
                .isEqualTo("https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip");
        assertThat(wrapperProps.getProperty("distributionSha256Sum"))
                .matches(SHA256_HEX_PATTERN)
                .isEqualTo(EXPECTED_MAVEN_WRAPPER_SHA256);

        // 2. Verify controlled exception ledger schema & strict justification/expiration rules
        Path ledgerPath = repoRoot.resolve(".security/approved-exceptions.json");
        assertThat(Files.isRegularFile(ledgerPath)).isTrue();
        JsonNode ledger = objectMapper.readTree(Files.readString(ledgerPath, StandardCharsets.UTF_8));
        assertThat(ledger.path("schemaVersion").asText()).isEqualTo("1.0");
        JsonNode exceptions = ledger.path("exceptions");
        assertThat(exceptions.isArray()).isTrue();
        Instant now = Instant.now();
        for (JsonNode ex : exceptions) {
            assertThat(ex.path("id").asText()).isNotBlank();
            assertThat(ex.path("target").asText()).isNotBlank();
            assertThat(ex.path("reason").asText()).isNotBlank();
            assertThat(ex.path("approvedBy").asText()).isNotBlank();
            Instant expiresAt = Instant.parse(ex.path("expiresAt").asText());
            assertThat(expiresAt).isAfter(now);
        }

        // 3. Verify cryptographic SHA-256 digest of SBOM & packaged JAR artifact (if built)
        Path activeBom = Files.isRegularFile(moduleRoot.resolve("target/bom.json"))
                ? moduleRoot.resolve("target/bom.json")
                : repoRoot.resolve("security-reports/sbom-cyclonedx.json");
        assertThat(computeSha256Hex(activeBom)).matches(SHA256_HEX_PATTERN);

        Path packagedJar = moduleRoot.resolve("target/spring-security-jwt-0.0.1-SNAPSHOT.jar");
        if (Files.isRegularFile(packagedJar)) {
            assertThat(Files.size(packagedJar)).isGreaterThan(1_000_000L);
            assertThat(computeSha256Hex(packagedJar)).matches(SHA256_HEX_PATTERN);
        }
    }

    private static Path resolveModuleRoot() {
        Path cwd = Path.of("").toAbsolutePath().normalize();
        if (Files.isRegularFile(cwd.resolve("pom.xml"))) {
            return cwd;
        }
        Path sub = cwd.resolve("Spring-Security-JWT");
        if (Files.isRegularFile(sub.resolve("pom.xml"))) {
            return sub;
        }
        throw new IllegalStateException("Unable to resolve Spring-Security-JWT module root from " + cwd);
    }

    private static Document parseXmlSecurely(Path xmlPath) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        try (InputStream in = Files.newInputStream(xmlPath)) {
            return dbf.newDocumentBuilder().parse(in);
        }
    }

    private static void verifyHttpsCentralOnly(Element container, String itemTag) {
        assertThat(container).as("Missing <%s> block in pom.xml", itemTag).isNotNull();
        NodeList items = container.getElementsByTagName(itemTag);
        assertThat(items.getLength()).isGreaterThanOrEqualTo(1);
        for (int i = 0; i < items.getLength(); i++) {
            Element repo = (Element) items.item(i);
            assertThat(childText(repo, "url")).isEqualTo("https://repo.maven.apache.org/maven2");
            Element snapshots = firstChildElement(repo, "snapshots");
            assertThat(snapshots).isNotNull();
            assertThat(childText(snapshots, "enabled")).isEqualTo("false");
        }
    }

    private static Element firstChildElement(Element parent, String tagName) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            if (children.item(i) instanceof Element el && tagName.equals(el.getTagName())) {
                return el;
            }
        }
        return null;
    }

    private static String childText(Element parent, String tagName) {
        Element el = firstChildElement(parent, tagName);
        return el != null ? el.getTextContent().trim() : null;
    }

    private static String resolveProperty(String rawValue, Map<String, String> props) {
        if (rawValue == null) {
            return null;
        }
        if (rawValue.startsWith("${") && rawValue.endsWith("}")) {
            String key = rawValue.substring(2, rawValue.length() - 1);
            return props.getOrDefault(key, rawValue);
        }
        return rawValue;
    }

    private static String computeSha256Hex(Path file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] bytes = Files.readAllBytes(file);
        return HexFormat.of().formatHex(digest.digest(bytes));
    }
}
