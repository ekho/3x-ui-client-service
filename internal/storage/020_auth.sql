CREATE TABLE auth_credentials (
    account_id TEXT PRIMARY KEY,
    salt TEXT NOT NULL,
    pin_hash TEXT NOT NULL,
    pepper_id TEXT NOT NULL
);
CREATE TABLE auth_sessions (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created BIGINT NOT NULL,
    confirmed BIGINT NOT NULL,
    proof_until BIGINT NOT NULL DEFAULT 0,
    last_seen BIGINT NOT NULL,
    expires BIGINT NOT NULL,
    trusted BOOLEAN NOT NULL,
    passkey_id TEXT NOT NULL
);
CREATE INDEX auth_sessions_owner ON auth_sessions(account_id);
CREATE INDEX auth_sessions_expiry ON auth_sessions(expires);
CREATE TABLE auth_attempts (
    account_id TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    last_failure BIGINT NOT NULL,
    retry_after BIGINT NOT NULL
);
CREATE TABLE auth_ip_failures (
    source_hash TEXT NOT NULL,
    failed BIGINT NOT NULL
);
CREATE INDEX auth_ip_history ON auth_ip_failures(source_hash,failed);
CREATE INDEX auth_ip_expiry ON auth_ip_failures(failed);
CREATE TABLE auth_codes (
    account_id TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    digest TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    expires BIGINT NOT NULL
);
