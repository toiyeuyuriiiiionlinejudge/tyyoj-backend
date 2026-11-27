-- Migration: 014_user_avatars.sql
-- Description: User avatar persistence columns on profiles and avatar metadata audit table

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS avatar_id CHAR(64) NULL;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS avatar_url TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS user_avatars (
    id CHAR(64) PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    width INTEGER NOT NULL CHECK (width > 0 AND width <= 512),
    height INTEGER NOT NULL CHECK (height > 0 AND height <= 512),
    file_size BIGINT NOT NULL CHECK (file_size >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT user_avatars_id_hex_check CHECK (id ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS idx_user_avatars_user_created
    ON user_avatars (user_id, created_at DESC);
