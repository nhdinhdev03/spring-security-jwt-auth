ALTER TABLE Accounts ADD COLUMN token_generation BIGINT NOT NULL DEFAULT 0;
ALTER TABLE Accounts ADD COLUMN reset_otp_request_count INT NOT NULL DEFAULT 0;
ALTER TABLE Accounts ADD COLUMN reset_otp_window_start TIMESTAMP;
