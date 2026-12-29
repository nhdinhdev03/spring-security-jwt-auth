CREATE TABLE roles (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    name NVARCHAR(20),
    description NVARCHAR(255)
);

CREATE TABLE Accounts (
    id NVARCHAR(100) PRIMARY KEY,
    phone NVARCHAR(15) NULL,
    fullname NVARCHAR(100) NULL,
    address NVARCHAR(500) NULL,
    email NVARCHAR(350) NOT NULL UNIQUE,
    password NVARCHAR(255) NOT NULL,
    birthday DATE NULL,
    gender NVARCHAR(10) NULL,
    image NVARCHAR(1000) NULL,
    status INT NOT NULL,
    created_date DATETIME2 NOT NULL,
    verified BIT NOT NULL,
    points INT NOT NULL
);

CREATE UNIQUE INDEX ux_accounts_phone ON Accounts (phone) WHERE phone IS NOT NULL;

CREATE TABLE Accounts_Roles (
    account_id NVARCHAR(100) NOT NULL,
    role_id BIGINT NOT NULL,
    PRIMARY KEY (account_id, role_id),
    CONSTRAINT fk_accounts_roles_account FOREIGN KEY (account_id) REFERENCES Accounts(id),
    CONSTRAINT fk_accounts_roles_role FOREIGN KEY (role_id) REFERENCES roles(id)
);

CREATE TABLE Verification (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    code NVARCHAR(64) NOT NULL,
    purpose NVARCHAR(32) NOT NULL,
    attempt_count INT NOT NULL,
    created_at DATETIME2 NOT NULL,
    expires_at DATETIME2 NULL,
    active BIT NOT NULL,
    account_id NVARCHAR(100) NOT NULL,
    CONSTRAINT fk_verification_account FOREIGN KEY (account_id) REFERENCES Accounts(id)
);

CREATE INDEX idx_verification_account_active ON Verification (account_id, active);

CREATE TABLE refreshtoken (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    account_id NVARCHAR(100) NOT NULL,
    token NVARCHAR(128) NOT NULL UNIQUE,
    family_id NVARCHAR(64) NOT NULL,
    revoked BIT NOT NULL,
    expiry_date DATETIMEOFFSET NOT NULL,
    CONSTRAINT fk_refreshtoken_account FOREIGN KEY (account_id) REFERENCES Accounts(id)
);

CREATE INDEX idx_refreshtoken_account ON refreshtoken (account_id);
CREATE INDEX idx_refreshtoken_expiry ON refreshtoken (expiry_date);
