ALTER TABLE Accounts ADD COLUMN otp_request_count INT NOT NULL DEFAULT 0;
ALTER TABLE Accounts ADD COLUMN otp_window_start TIMESTAMP;
