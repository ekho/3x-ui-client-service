-- Older binaries can still insert a revision without administrative metadata.
ALTER TABLE routing_revisions ADD COLUMN entry_metadata TEXT NOT NULL DEFAULT '{}';
ALTER TABLE routing_revisions ADD COLUMN initiator TEXT NOT NULL DEFAULT '';
ALTER TABLE routing_revisions ADD COLUMN request_id TEXT NOT NULL DEFAULT '';
ALTER TABLE routing_revisions ADD COLUMN description TEXT NOT NULL DEFAULT '';
-- Replay the original validation failure even after the policy has changed.
ALTER TABLE admin_operations ADD COLUMN error_domain TEXT NOT NULL DEFAULT '';
