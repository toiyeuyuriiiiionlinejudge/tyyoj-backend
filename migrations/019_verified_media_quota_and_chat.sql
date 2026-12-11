-- Idempotent schema extension: Verified User role, 50 MiB lossless WebP media quota,
-- SMTP verification placeholder, contest chat locks, and 5-channel realtime chat system.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS verified_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS verified_method VARCHAR(24) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS storage_quota_bytes BIGINT NULL,
    ADD COLUMN IF NOT EXISTS chat_allow_dm VARCHAR(16) NOT NULL DEFAULT 'everyone',
    ADD COLUMN IF NOT EXISTS chat_muted_until TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS chat_mute_reason TEXT NOT NULL DEFAULT '';

ALTER TABLE media_files
    ADD COLUMN IF NOT EXISTS owner_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS source_context VARCHAR(24) NOT NULL DEFAULT 'admin',
    ADD COLUMN IF NOT EXISTS original_size_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS size_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS width INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS height INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS is_animated BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS mime_type VARCHAR(64) NOT NULL DEFAULT 'image/webp';

UPDATE media_files
SET owner_user_id = uploader_id
WHERE owner_user_id IS NULL AND uploader_id IS NOT NULL;

UPDATE media_files
SET original_size_bytes = file_size
WHERE original_size_bytes = 0 AND file_size > 0;

UPDATE media_files
SET size_bytes = file_size
WHERE size_bytes = 0 AND file_size > 0;

UPDATE media_files
SET mime_type = LEFT(content_type, 64)
WHERE mime_type = 'image/webp' AND content_type <> '' AND content_type <> 'image/webp';

ALTER TABLE media_files DROP CONSTRAINT IF EXISTS chk_media_files_source_context;
ALTER TABLE media_files
    ADD CONSTRAINT chk_media_files_source_context CHECK (source_context IN ('admin', 'public_vault', 'chat'));

CREATE INDEX IF NOT EXISTS idx_media_files_owner_created
    ON media_files(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_media_files_context_created
    ON media_files(source_context, created_at DESC);

ALTER TABLE contests
    ADD COLUMN IF NOT EXISTS lock_external_chat BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS contest_chat_mode VARCHAR(24) NOT NULL DEFAULT 'clarification_only';

ALTER TABLE contests DROP CONSTRAINT IF EXISTS chk_contests_chat_mode;
ALTER TABLE contests
    ADD CONSTRAINT chk_contests_chat_mode CHECK (contest_chat_mode IN ('clarification_only', 'open'));

CREATE TABLE IF NOT EXISTS chat_channels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_type VARCHAR(24) NOT NULL,
    channel_key VARCHAR(128) NOT NULL UNIQUE,
    title VARCHAR(160) NOT NULL DEFAULT '',
    organization_id INTEGER NULL REFERENCES organizations(id) ON DELETE CASCADE,
    contest_id INTEGER NULL REFERENCES contests(id) ON DELETE CASCADE,
    pvp_match_id UUID NULL REFERENCES pvp_matches(id) ON DELETE CASCADE,
    is_locked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_message_at TIMESTAMPTZ NULL,
    CONSTRAINT chk_chat_channels_type CHECK (channel_type IN ('global', 'dm', 'org', 'pvp', 'contest'))
);

CREATE TABLE IF NOT EXISTS chat_channel_members (
    channel_id UUID NOT NULL REFERENCES chat_channels(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    last_read_message_id BIGINT NOT NULL DEFAULT 0,
    muted_until TIMESTAMPTZ NULL,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (channel_id, user_id)
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id BIGSERIAL PRIMARY KEY,
    channel_id UUID NOT NULL REFERENCES chat_channels(id) ON DELETE CASCADE,
    sender_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    visibility VARCHAR(24) NOT NULL DEFAULT 'public',
    clarification_owner_id INTEGER NULL REFERENCES users(id) ON DELETE CASCADE,
    reply_to_message_id BIGINT NULL REFERENCES chat_messages(id) ON DELETE SET NULL,
    content TEXT NOT NULL DEFAULT '',
    attachment_media_id VARCHAR(128) NULL,
    attachment_url TEXT NULL,
    attachment_width INTEGER NOT NULL DEFAULT 0,
    attachment_height INTEGER NOT NULL DEFAULT 0,
    attachment_is_animated BOOLEAN NOT NULL DEFAULT FALSE,
    is_pinned BOOLEAN NOT NULL DEFAULT FALSE,
    pinned_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    edited_at TIMESTAMPTZ NULL,
    deleted_at TIMESTAMPTZ NULL,
    deleted_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_chat_messages_visibility CHECK (visibility IN ('public', 'announcement', 'clarification'))
);

CREATE TABLE IF NOT EXISTS chat_message_reactions (
    message_id BIGINT NOT NULL REFERENCES chat_messages(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    emoji VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (message_id, user_id, emoji)
);

CREATE TABLE IF NOT EXISTS chat_user_blocks (
    blocker_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (blocker_user_id, blocked_user_id),
    CONSTRAINT chk_chat_blocks_no_self CHECK (blocker_user_id <> blocked_user_id)
);

CREATE TABLE IF NOT EXISTS chat_mutes (
    id BIGSERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel_id UUID NULL REFERENCES chat_channels(id) ON DELETE CASCADE,
    muted_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    reason TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NULL,
    lifted_at TIMESTAMPTZ NULL,
    lifted_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_chat_channels_type_last_msg
    ON chat_channels(channel_type, last_message_at DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS idx_chat_channel_members_user
    ON chat_channel_members(user_id, channel_id);
CREATE INDEX IF NOT EXISTS idx_chat_messages_channel_id_desc
    ON chat_messages(channel_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_chat_messages_pinned
    ON chat_messages(channel_id, is_pinned) WHERE is_pinned = TRUE;
CREATE INDEX IF NOT EXISTS idx_chat_messages_clarification
    ON chat_messages(channel_id, clarification_owner_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_chat_mutes_active
    ON chat_mutes(user_id, lifted_at, expires_at);

INSERT INTO misc_config (key, value)
VALUES
    ('verified_storage_quota_bytes', '52428800'),
    ('smtp_verification_status', 'in_development'),
    ('chat_enabled', 'true'),
    ('chat_global_enabled', 'true'),
    ('chat_dm_enabled', 'true'),
    ('chat_org_enabled', 'true'),
    ('chat_pvp_enabled', 'true'),
    ('chat_contest_enabled', 'true'),
    ('chat_max_message_len', '4000'),
    ('chat_rate_limit_count', '5'),
    ('chat_rate_limit_window_secs', '5')
ON CONFLICT (key) DO NOTHING;

INSERT INTO chat_channels (channel_type, channel_key, title)
VALUES ('global', 'global:lobby', 'Global Lobby')
ON CONFLICT (channel_key) DO NOTHING;
