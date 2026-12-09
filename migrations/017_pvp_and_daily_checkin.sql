-- Idempotent PvP Arena (1v1 Mode) & Daily Check-In Streak schema migration

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS pvp_points INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS pvp_wins INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS pvp_losses INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS pvp_draws INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS checkin_streak INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS checkin_best_streak INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_checkin_date DATE NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_users_pvp_points_non_negative') THEN
        ALTER TABLE users
            ADD CONSTRAINT chk_users_pvp_points_non_negative
            CHECK (pvp_points >= 0);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS user_daily_checkins (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    checkin_date DATE NOT NULL,
    streak_day INTEGER NOT NULL,
    cycle_day INTEGER NOT NULL CHECK (cycle_day BETWEEN 1 AND 7),
    points_awarded INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(user_id, checkin_date)
);

CREATE TABLE IF NOT EXISTS pvp_point_ledger (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    delta INTEGER NOT NULL,
    balance_after INTEGER NOT NULL CHECK (balance_after >= 0),
    reason VARCHAR(40) NOT NULL,
    match_id UUID NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS pvp_queue_entries (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    mode VARCHAR(24) NOT NULL DEFAULT '1v1',
    effective_rating INTEGER NOT NULL DEFAULT 0,
    queued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS pvp_matches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mode VARCHAR(24) NOT NULL DEFAULT '1v1',
    status VARCHAR(24) NOT NULL DEFAULT 'active',
    problem_id BIGINT NOT NULL REFERENCES problems(id),
    target_rating INTEGER NULL,
    stake_points INTEGER NOT NULL,
    draw_penalty_points INTEGER NOT NULL,
    wrong_sub_penalty_secs INTEGER NOT NULL DEFAULT 300,
    duration_secs INTEGER NOT NULL DEFAULT 3600,
    disconnect_grace_secs INTEGER NOT NULL DEFAULT 300,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ NULL,
    winner_user_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    finish_reason VARCHAR(32) NULL,
    settlement_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT chk_pvp_matches_status CHECK (status IN ('active', 'finished', 'cancelled')),
    CONSTRAINT chk_pvp_matches_finish_reason CHECK (
        finish_reason IS NULL OR finish_reason IN (
            'ac',
            'timeout_tiebreak',
            'draw_timeout',
            'forfeit_disconnect',
            'draw_both_disconnect',
            'surrender'
        )
    )
);

CREATE TABLE IF NOT EXISTS pvp_match_participants (
    match_id UUID NOT NULL REFERENCES pvp_matches(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    slot SMALLINT NOT NULL,
    effective_rating INTEGER NOT NULL DEFAULT 0,
    best_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    best_score_at TIMESTAMPTZ NULL,
    ac_at TIMESTAMPTZ NULL,
    submission_count INTEGER NOT NULL DEFAULT 0,
    wrong_subs_before_best INTEGER NOT NULL DEFAULT 0,
    penalty_secs INTEGER NOT NULL DEFAULT 0,
    is_connected BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disconnected_at TIMESTAMPTZ NULL,
    forfeit_deadline TIMESTAMPTZ NULL,
    surrendered BOOLEAN NOT NULL DEFAULT FALSE,
    points_delta INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (match_id, user_id)
);

ALTER TABLE submissions
    ADD COLUMN IF NOT EXISTS pvp_match_id UUID NULL REFERENCES pvp_matches(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_users_pvp_leaderboard
    ON users(pvp_points DESC, pvp_wins DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_user_daily_checkins_user_date
    ON user_daily_checkins(user_id, checkin_date DESC);
CREATE INDEX IF NOT EXISTS idx_pvp_point_ledger_user_created
    ON pvp_point_ledger(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_pvp_queue_entries_mode_queued
    ON pvp_queue_entries(mode, queued_at ASC);
CREATE INDEX IF NOT EXISTS idx_pvp_matches_status_expires
    ON pvp_matches(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_pvp_matches_finished_at
    ON pvp_matches(finished_at DESC) WHERE finished_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_pvp_match_participants_user
    ON pvp_match_participants(user_id, match_id);
CREATE INDEX IF NOT EXISTS idx_pvp_match_participants_forfeit
    ON pvp_match_participants(forfeit_deadline) WHERE forfeit_deadline IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_submissions_pvp_match_user_submitted
    ON submissions(pvp_match_id, user_id, submitted_at) WHERE pvp_match_id IS NOT NULL;

INSERT INTO misc_config (key, value)
VALUES
    ('pvp_enabled', 'true'),
    ('pvp_1v1_stake_points', '20'),
    ('pvp_1v1_draw_penalty_points', '5'),
    ('pvp_1v1_duration_secs', '3600'),
    ('pvp_disconnect_grace_secs', '300'),
    ('pvp_wrong_sub_penalty_secs', '300'),
    ('daily_checkin_rewards', '[10, 15, 20, 25, 30, 40, 60]')
ON CONFLICT (key) DO NOTHING;
