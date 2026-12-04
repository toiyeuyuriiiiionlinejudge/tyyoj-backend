-- Idempotent Live IDE Cloud Code Storage table and composite indexes.

CREATE TABLE IF NOT EXISTS ide_cloud_files (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder VARCHAR(80) NOT NULL DEFAULT '',
    filename VARCHAR(120) NOT NULL,
    language VARCHAR(32) NOT NULL,
    source_code TEXT NOT NULL DEFAULT '',
    testcases_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_pinned BOOLEAN NOT NULL DEFAULT FALSE,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ide_cloud_files_user_pinned_updated
    ON ide_cloud_files(user_id, is_pinned DESC, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_ide_cloud_files_user_folder
    ON ide_cloud_files(user_id, folder);
