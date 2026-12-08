-- Immutable admin audit log table supporting field-level diffing & safe entity revert
CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id BIGSERIAL PRIMARY KEY,
    audit_id VARCHAR(32) NOT NULL UNIQUE,
    actor_user_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    actor_username VARCHAR(150) NOT NULL DEFAULT '',
    actor_role VARCHAR(32) NOT NULL DEFAULT '',
    client_ip VARCHAR(64) NOT NULL DEFAULT '',
    action VARCHAR(24) NOT NULL,
    entity_type VARCHAR(64) NOT NULL,
    entity_id VARCHAR(128) NOT NULL,
    entity_label TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    before_snapshot JSONB NULL,
    after_snapshot JSONB NULL,
    changed_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
    revertible BOOLEAN NOT NULL DEFAULT FALSE,
    reverted_from_audit_id VARCHAR(32) NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_admin_audit_logs_action CHECK (action IN ('create', 'update', 'delete', 'revert'))
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created_at
    ON admin_audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_entity
    ON admin_audit_logs(entity_type, entity_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_actor
    ON admin_audit_logs(actor_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_action
    ON admin_audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_audit_id
    ON admin_audit_logs(audit_id);
