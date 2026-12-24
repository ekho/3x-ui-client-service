CREATE TABLE accounts (
    id TEXT PRIMARY KEY NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','active','suspended','quarantined','archived')),
    created_at BIGINT NOT NULL,
    resume_state TEXT NOT NULL CHECK(resume_state IN ('pending','active')),
    hold_reason TEXT NOT NULL DEFAULT '',
    missing_since BIGINT NOT NULL DEFAULT 0,
    missing_scans BIGINT NOT NULL DEFAULT 0,
    archived_at BIGINT NOT NULL DEFAULT 0,
    chat_id TEXT NOT NULL UNIQUE
);
CREATE TABLE subscriptions (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    client_id BIGINT NOT NULL,
    client_created_at BIGINT NOT NULL,
    email TEXT NOT NULL,
    sub_id_hash TEXT NOT NULL,
    uuid_hash TEXT NOT NULL,
    synced_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, client_id),
    UNIQUE (client_id)
);
