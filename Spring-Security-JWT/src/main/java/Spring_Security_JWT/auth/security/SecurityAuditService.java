package Spring_Security_JWT.auth.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
public class SecurityAuditService {

    private static final Logger auditLogger = LoggerFactory.getLogger("SECURITY_AUDIT");

    public void logEvent(String event, String principal, String clientIp, String detail) {
        auditLogger.info("event={} principal={} ip={} detail=\"{}\"",
                sanitize(event),
                maskIdentifier(principal),
                sanitize(clientIp),
                sanitize(detail));
    }

    public String maskIdentifier(String value) {
        if (!StringUtils.hasText(value)) {
            return "anonymous";
        }
        String trimmed = value.trim().replaceAll("[\\r\\n\"]", "_");
        int atIdx = trimmed.indexOf('@');
        if (atIdx > 1) {
            return trimmed.substring(0, 2) + "***" + trimmed.substring(atIdx);
        }
        if (trimmed.length() <= 3) {
            return trimmed.charAt(0) + "**";
        }
        return trimmed.substring(0, 2) + "***" + trimmed.substring(trimmed.length() - 1);
    }

    private String sanitize(String input) {
        if (!StringUtils.hasText(input)) {
            return "-";
        }
        return input.replaceAll("[\\r\\n\"]", "_");
    }
}
