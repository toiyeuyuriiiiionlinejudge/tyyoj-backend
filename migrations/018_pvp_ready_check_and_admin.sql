-- Idempotent schema extension: 15s PvP ready-check, daily linear dodge penalty,
-- priority requeue boost, and configurable check-in/ready-check settings.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS pvp_ready_miss_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS pvp_ready_miss_date DATE NULL,
    ADD COLUMN IF NOT EXISTS pvp_queue_ban_until TIMESTAMPTZ NULL;

ALTER TABLE pvp_queue_entries
    ADD COLUMN IF NOT EXISTS priority_boost INTEGER NOT NULL DEFAULT 0;

ALTER TABLE pvp_matches DROP CONSTRAINT IF EXISTS chk_pvp_matches_finish_reason;
ALTER TABLE pvp_matches
    ADD CONSTRAINT chk_pvp_matches_finish_reason CHECK (
        finish_reason IS NULL OR finish_reason IN (
            'ac',
            'timeout_tiebreak',
            'draw_timeout',
            'forfeit_disconnect',
            'draw_both_disconnect',
            'surrender',
            'admin_cancelled'
        )
    );

CREATE TABLE IF NOT EXISTS pvp_ready_checks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mode VARCHAR(24) NOT NULL DEFAULT '1v1',
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    user1_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user2_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user1_rating INTEGER NOT NULL DEFAULT 0,
    user2_rating INTEGER NOT NULL DEFAULT 0,
    user1_queued_at TIMESTAMPTZ NOT NULL,
    user2_queued_at TIMESTAMPTZ NOT NULL,
    user1_status VARCHAR(16) NOT NULL DEFAULT 'pending',
    user2_status VARCHAR(16) NOT NULL DEFAULT 'pending',
    expires_at TIMESTAMPTZ NOT NULL,
    match_id UUID NULL REFERENCES pvp_matches(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ NULL,
    CONSTRAINT chk_pvp_ready_checks_status CHECK (status IN ('pending', 'accepted', 'cancelled')),
    CONSTRAINT chk_pvp_ready_checks_u1 CHECK (user1_status IN ('pending', 'ready', 'declined', 'timeout')),
    CONSTRAINT chk_pvp_ready_checks_u2 CHECK (user2_status IN ('pending', 'ready', 'declined', 'timeout'))
);

DROP INDEX IF EXISTS idx_pvp_queue_entries_mode_queued;
CREATE INDEX IF NOT EXISTS idx_pvp_queue_entries_mode_queued
    ON pvp_queue_entries(mode, priority_boost DESC, queued_at ASC);
CREATE INDEX IF NOT EXISTS idx_pvp_ready_checks_status_expires
    ON pvp_ready_checks(status, expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS uidx_pvp_ready_checks_pending_user1
    ON pvp_ready_checks(user1_id) WHERE status = 'pending';
CREATE UNIQUE INDEX IF NOT EXISTS uidx_pvp_ready_checks_pending_user2
    ON pvp_ready_checks(user2_id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_pvp_ready_checks_user1_status
    ON pvp_ready_checks(user1_id, status);
CREATE INDEX IF NOT EXISTS idx_pvp_ready_checks_user2_status
    ON pvp_ready_checks(user2_id, status);

INSERT INTO misc_config (key, value)
VALUES
    ('checkin_enabled', 'true'),
    ('pvp_ready_check_secs', '15'),
    ('pvp_ready_penalty_base_secs', '15'),
    ('pvp_ready_penalty_max_secs', '86400')
ON CONFLICT (key) DO NOTHING;
