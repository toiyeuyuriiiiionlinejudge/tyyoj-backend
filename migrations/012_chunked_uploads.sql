-- Migration: 012_chunked_uploads.sql
-- Description: Resumable chunked upload session state and security hardening columns

CREATE TABLE IF NOT EXISTS upload_sessions (
    id UUID PRIMARY KEY,
    uploader_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose VARCHAR(32) NOT NULL CHECK (purpose IN ('media', 'problem_data')),
    target_code VARCHAR(64) NULL,
    filename TEXT NOT NULL,
    content_type VARCHAR(255) NOT NULL DEFAULT 'application/octet-stream',
    total_size BIGINT NOT NULL CHECK (total_size >= 0),
    chunk_size INTEGER NOT NULL CHECK (chunk_size >= 1048576 AND chunk_size <= 10485760),
    total_chunks INTEGER NOT NULL CHECK (total_chunks >= 1),
    received_chunks INTEGER[] NOT NULL DEFAULT '{}',
    expected_sha256 CHAR(64) NULL,
    archive_format VARCHAR(32) NOT NULL DEFAULT 'auto',
    auto_populate BOOLEAN NOT NULL DEFAULT TRUE,
    status VARCHAR(16) NOT NULL DEFAULT 'uploading' CHECK (status IN ('uploading', 'completed', 'canceled', 'expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_upload_sessions_uploader_status
    ON upload_sessions (uploader_id, status, expires_at);

-- Track monotonic WebAuthn sign_count and TOTP replay time-step
ALTER TABLE user_webauthn_credentials
    ADD COLUMN IF NOT EXISTS sign_count BIGINT NOT NULL DEFAULT 0;

ALTER TABLE user_2fa
    ADD COLUMN IF NOT EXISTS last_totp_step BIGINT NULL;
