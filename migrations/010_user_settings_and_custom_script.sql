-- Migration: 010_user_settings_and_custom_script.sql
-- Description: User settings columns (language, themes, math engine, timezone, custom script) and WebAuthn keys

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS language VARCHAR(10) NOT NULL DEFAULT 'vi';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS site_theme VARCHAR(16) NOT NULL DEFAULT 'system';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS ace_theme VARCHAR(64) NOT NULL DEFAULT 'github-light';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS math_engine VARCHAR(20) NOT NULL DEFAULT 'katex';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Ho_Chi_Minh';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS default_language VARCHAR(16) NOT NULL DEFAULT 'CPP14';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS about TEXT NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS custom_script TEXT NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS custom_script_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS current_organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL;

ALTER TABLE profiles ALTER COLUMN language SET DEFAULT 'vi';
ALTER TABLE profiles ALTER COLUMN site_theme SET DEFAULT 'system';
ALTER TABLE profiles ALTER COLUMN timezone TYPE VARCHAR(64);
ALTER TABLE profiles ALTER COLUMN timezone SET DEFAULT 'Asia/Ho_Chi_Minh';

CREATE TABLE IF NOT EXISTS user_2fa (
    id SERIAL PRIMARY KEY,
    user_id INT UNIQUE REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    totp_secret VARCHAR(64),
    enabled BOOLEAN DEFAULT FALSE NOT NULL,
    backup_codes TEXT
);

CREATE TABLE IF NOT EXISTS user_webauthn_credentials (
    id BIGSERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id VARCHAR(255) NOT NULL,
    label VARCHAR(100) NOT NULL,
    public_key TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(user_id, credential_id)
);
