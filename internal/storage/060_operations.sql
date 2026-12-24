CREATE TABLE subscription_operations (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('pending','complete')),
    version TEXT NOT NULL,
    payload TEXT NOT NULL,
    confirmed_at BIGINT NOT NULL,
    started_at BIGINT NOT NULL
);
