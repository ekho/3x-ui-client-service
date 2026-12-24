CREATE TABLE protection_history (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protection_status TEXT NOT NULL,
    blocked_at BIGINT NOT NULL,
    blocked_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    rotation_completed_at BIGINT NOT NULL DEFAULT 0,
    last_verified_at BIGINT NOT NULL DEFAULT 0,
    conflict_count BIGINT NOT NULL DEFAULT 0,
    conflict_times TEXT NOT NULL DEFAULT '',
    last_alert_at BIGINT NOT NULL DEFAULT 0,
    restored_at BIGINT NOT NULL DEFAULT 0,
    sub_id_hash TEXT NOT NULL,
    uuid_hash TEXT NOT NULL,
    restore_proof TEXT NOT NULL DEFAULT '',
    restore_since BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX one_active_protection ON protection_history(account_id) WHERE restored_at=0;
CREATE INDEX protection_expiry ON protection_history(restored_at) WHERE restored_at>0;
