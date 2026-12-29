ALTER TABLE Accounts ADD otp_request_count INT NOT NULL CONSTRAINT df_accounts_otp_request_count DEFAULT 0;
ALTER TABLE Accounts ADD otp_window_start DATETIME2 NULL;
