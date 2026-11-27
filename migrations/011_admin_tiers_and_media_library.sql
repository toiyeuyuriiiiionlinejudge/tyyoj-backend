-- Migration: 011_admin_tiers_and_media_library.sql
-- Description: Multi-tier admin hierarchy, storage quotas on users, and universal Media Library schema

-- 1. Admin tier and per-user storage quota on users table
ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_tier VARCHAR(32) NOT NULL DEFAULT 'none';
ALTER TABLE users ADD COLUMN IF NOT EXISTS media_quota_bytes BIGINT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'users_admin_tier_check'
    ) THEN
        ALTER TABLE users
            ADD CONSTRAINT users_admin_tier_check
            CHECK (admin_tier IN ('owner', 'super_admin', 'content_admin', 'curator', 'none'));
    END IF;
END $$;

-- Bootstrap initial owner accounts (unlimited storage) and legacy staff tiers idempotently
UPDATE users
SET admin_tier = 'owner',
    media_quota_bytes = NULL,
    is_staff = TRUE,
    is_superuser = TRUE
WHERE (username IN ('admin', 'nmkdeveloper') OR is_superuser = TRUE)
  AND admin_tier = 'none';

UPDATE users
SET admin_tier = 'content_admin',
    media_quota_bytes = COALESCE(media_quota_bytes, 2147483648)
WHERE is_staff = TRUE
  AND is_superuser = FALSE
  AND admin_tier = 'none';

UPDATE users
SET media_quota_bytes = 0
WHERE admin_tier = 'none'
  AND is_staff = FALSE
  AND is_superuser = FALSE
  AND media_quota_bytes IS NULL;

-- 2. Cryptographically addressed Media Library table
CREATE TABLE IF NOT EXISTS media_files (
    id CHAR(64) PRIMARY KEY,
    uploader_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    content_type VARCHAR(255) NOT NULL DEFAULT 'application/octet-stream',
    file_size BIGINT NOT NULL CHECK (file_size >= 0),
    sha256_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT media_files_id_hex_check CHECK (id ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS idx_media_files_uploader_created
    ON media_files (uploader_id, created_at DESC);

-- 3. Persistent misc_config table for configurable site keys (media_base_url)
CREATE TABLE IF NOT EXISTS misc_config (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO misc_config (key, value)
VALUES ('media_base_url', '')
ON CONFLICT (key) DO NOTHING;
