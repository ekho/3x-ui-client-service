CREATE TABLE device_names (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    binding_hash TEXT NOT NULL,
    nickname TEXT NOT NULL,
    PRIMARY KEY (account_id, binding_hash)
);
