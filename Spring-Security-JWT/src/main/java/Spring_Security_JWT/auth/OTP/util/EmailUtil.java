package Spring_Security_JWT.auth.OTP.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ResponseStatusException;

import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;

@Component
public class EmailUtil {

    private static final Logger logger = LoggerFactory.getLogger(EmailUtil.class);

    private final ObjectProvider<JavaMailSender> mailSenderProvider;

    @Value("${spring.mail.host:}")
    private String mailHost;

    @Value("${spring.mail.username:}")
    private String mailUsername;

    @Value("${app.name:Auth Service}")
    private String appName;

    @Value("${app.auth.otp-expiration-minutes:10}")
    private int otpExpirationMinutes;

    @Value("${app.auth.otp-expose-in-dev:false}")
    private boolean otpExposeInDev;

    public EmailUtil(ObjectProvider<JavaMailSender> mailSenderProvider) {
        this.mailSenderProvider = mailSenderProvider;
    }

    public void sendEmail(String to, String subject, String htmlContent) throws MessagingException {
        JavaMailSender mailSender = mailSenderProvider.getIfAvailable();
        if (mailSender == null) {
            throw new IllegalStateException("JavaMailSender is not configured");
        }
        MimeMessage mimeMessage = mailSender.createMimeMessage();
        MimeMessageHelper helper = new MimeMessageHelper(mimeMessage, true, "UTF-8");
        if (StringUtils.hasText(mailUsername)) {
            helper.setFrom(mailUsername);
        }
        helper.setTo(to);
        helper.setSubject(subject);
        helper.setText(htmlContent, true);
        mailSender.send(mimeMessage);
    }

    public boolean sendOtpEmail(String to, String otp) {
        JavaMailSender mailSender = mailSenderProvider.getIfAvailable();
        if (!StringUtils.hasText(mailHost) || mailSender == null) {
            if (otpExposeInDev) {
                logger.info("[DEV-OTP] SMTP not configured for {}. Generated dev OTP (valid {} min).",
                        appName, otpExpirationMinutes);
            } else {
                logger.warn("SMTP host is not configured for {}; OTP email could not be dispatched.", appName);
            }
            return false;
        }
        String subject = appName + " - Verification Code";
        String htmlContent = createHtmlContent("Your verification code is:", otp);
        try {
            sendEmail(to, subject, htmlContent);
            return true;
        } catch (MessagingException | MailException e) {
            logger.error("Failed to send OTP email: {}", e.getClass().getSimpleName());
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Failed to send OTP email.");
        }
    }

    private String createHtmlContent(String message, String otp) {
        return "<!DOCTYPE html>"
                + "<html lang=\"en\"><head><meta charset=\"UTF-8\">"
                + "<style>"
                + "body{font-family:Arial,sans-serif;background:#f4f4f4;margin:0;padding:20px;}"
                + ".box{max-width:520px;margin:auto;background:#fff;border-radius:8px;padding:24px;box-shadow:0 2px 8px rgba(0,0,0,0.08);}"
                + ".code{font-size:28px;font-weight:bold;letter-spacing:4px;color:#0052cc;margin:16px 0;}"
                + ".note{color:#666;font-size:13px;}"
                + "</style></head><body><div class=\"box\">"
                + "<h2>" + escapeHtml(appName) + "</h2>"
                + "<p>" + escapeHtml(message) + "</p>"
                + "<div class=\"code\">" + escapeHtml(otp) + "</div>"
                + "<p class=\"note\">This code expires in " + otpExpirationMinutes + " minute(s). Do not share it.</p>"
                + "</div></body></html>";
    }

    private String escapeHtml(String input) {
        if (input == null) {
            return "";
        }
        return input.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
