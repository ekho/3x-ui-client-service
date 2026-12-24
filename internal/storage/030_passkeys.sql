CREATE TABLE passkeys (
    credential_id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX passkeys_account ON passkeys(account_id);
