-- The highest revision is the active override. Rollback appends a copy.
CREATE TABLE routing_revisions (
    revision BIGINT PRIMARY KEY NOT NULL CHECK (revision >= 0),
    rules TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    operation_id TEXT NOT NULL
);
INSERT INTO routing_revisions(revision,rules,created_at,operation_id) VALUES(0,'{}',0,'');
