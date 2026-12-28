package Spring_Security_JWT.auth.payload.response;

import com.fasterxml.jackson.annotation.JsonInclude;

public class MessageResponse {
    private String message;

    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String otp;

    public MessageResponse(String message) {
        this.message = message;
    }

    public MessageResponse(String message, String otp) {
        this.message = message;
        this.otp = otp;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public String getOtp() {
        return otp;
    }

    public void setOtp(String otp) {
        this.otp = otp;
    }
}
