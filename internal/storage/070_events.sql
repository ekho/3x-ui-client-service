CREATE TABLE security_events (
    occurred_at BIGINT NOT NULL,
    event TEXT NOT NULL,
    outcome INTEGER NOT NULL
);
CREATE INDEX security_events_expiry ON security_events(occurred_at);
