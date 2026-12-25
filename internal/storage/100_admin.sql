CREATE TABLE admin_operations (
    operation_id TEXT PRIMARY KEY NOT NULL,
    key_hash TEXT UNIQUE NOT NULL,
    body_hash TEXT NOT NULL,
    account TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    outcome INTEGER NOT NULL DEFAULT 202,
    error_code TEXT NOT NULL DEFAULT '',
    retry_after INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX admin_one_running ON admin_operations(account) WHERE status='running';
CREATE INDEX admin_operations_status ON admin_operations(status,updated_at);
CREATE TABLE admin_events (
    request_id TEXT PRIMARY KEY NOT NULL,
    operation_id TEXT NOT NULL,
    occurred_at BIGINT NOT NULL,
    action TEXT NOT NULL,
    account TEXT NOT NULL,
    initiator TEXT NOT NULL,
    outcome INTEGER NOT NULL
);
CREATE INDEX admin_events_recent ON admin_events(occurred_at,request_id);
