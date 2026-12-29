ALTER TABLE Accounts ADD token_generation BIGINT NOT NULL CONSTRAINT df_accounts_token_generation DEFAULT 0;
ALTER TABLE Accounts ADD reset_otp_request_count INT NOT NULL CONSTRAINT df_accounts_reset_otp_request_count DEFAULT 0;
ALTER TABLE Accounts ADD reset_otp_window_start DATETIME2 NULL;
