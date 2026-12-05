-- Centralized database error logging & RBAC-enforced admin diagnostics table
CREATE TABLE IF NOT EXISTS system_error_logs (
    id BIGSERIAL PRIMARY KEY,
    error_id VARCHAR(32) NOT NULL UNIQUE,
    severity VARCHAR(16) NOT NULL DEFAULT 'error',
    subsystem VARCHAR(64) NOT NULL,
    http_method VARCHAR(16) NOT NULL DEFAULT '',
    request_path TEXT NOT NULL DEFAULT '',
    status_code SMALLINT NOT NULL DEFAULT 500,
    user_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    username VARCHAR(150) NOT NULL DEFAULT '',
    client_ip VARCHAR(64) NOT NULL DEFAULT '',
    user_message TEXT NOT NULL,
    admin_detail TEXT NOT NULL,
    diagnostics_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_resolved BOOLEAN NOT NULL DEFAULT FALSE,
    resolved_by BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    resolved_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_system_error_logs_severity CHECK (severity IN ('warning', 'error', 'critical'))
);

CREATE INDEX IF NOT EXISTS idx_system_error_logs_created_at
    ON system_error_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_system_error_logs_subsystem_severity
    ON system_error_logs(subsystem, severity);
CREATE INDEX IF NOT EXISTS idx_system_error_logs_user_created
    ON system_error_logs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_system_error_logs_error_id
    ON system_error_logs(error_id);
