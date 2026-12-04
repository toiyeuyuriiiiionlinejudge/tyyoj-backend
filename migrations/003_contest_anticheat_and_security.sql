-- ============================================================================
-- TYYOJ Incremental Migration 003:
--   1. Contest Anti-Cheat Config Columns on `contests`
--   2. Contest Anti-Cheat Flags, Bans & Client Security Telemetry Tables
--   3. Composite Lookup Indexes
-- ============================================================================

-- 1. Contest Anti-Cheat Configuration Columns
ALTER TABLE contests ADD COLUMN IF NOT EXISTS anticheat_enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS anticheat_auto_ban BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS anticheat_similarity_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.85;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS anticheat_flag_threshold INTEGER NOT NULL DEFAULT 3;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS anticheat_ban_duration_minutes INTEGER NOT NULL DEFAULT 60;

-- 2. Contest Anti-Cheat & Security Tables
CREATE TABLE IF NOT EXISTS contest_anticheat_flags (
    id SERIAL PRIMARY KEY,
    contest_id INTEGER NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    problem_id INTEGER NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    submission_id INTEGER NOT NULL REFERENCES submissions(id) ON DELETE CASCADE,
    matched_submission_id INTEGER NOT NULL REFERENCES submissions(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    matched_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    language VARCHAR(32) NOT NULL DEFAULT '',
    similarity DOUBLE PRECISION NOT NULL CHECK (similarity >= 0.0 AND similarity <= 1.0),
    matched_fingerprints INTEGER NOT NULL DEFAULT 0,
    status VARCHAR(24) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'dismissed', 'confirmed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ NULL,
    reviewed_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS contest_anticheat_bans (
    id SERIAL PRIMARY KEY,
    contest_id INTEGER NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reason TEXT NOT NULL DEFAULT '',
    flag_count INTEGER NOT NULL DEFAULT 0,
    banned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    banned_until TIMESTAMPTZ NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    unbanned_at TIMESTAMPTZ NULL,
    unbanned_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS contest_security_events (
    id SERIAL PRIMARY KEY,
    contest_id INTEGER NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    problem_id INTEGER NULL REFERENCES problems(id) ON DELETE SET NULL,
    event_type VARCHAR(64) NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Scale & Lookup Indexes
CREATE INDEX IF NOT EXISTS idx_contest_anticheat_flags_contest_status
    ON contest_anticheat_flags(contest_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_contest_anticheat_flags_contest_user
    ON contest_anticheat_flags(contest_id, user_id, status);
CREATE INDEX IF NOT EXISTS idx_contest_anticheat_flags_submission
    ON contest_anticheat_flags(submission_id, matched_submission_id);

CREATE INDEX IF NOT EXISTS idx_contest_anticheat_bans_active
    ON contest_anticheat_bans(contest_id, user_id, is_active, banned_until DESC);
CREATE INDEX IF NOT EXISTS idx_contest_anticheat_bans_contest_banned
    ON contest_anticheat_bans(contest_id, banned_at DESC);

CREATE INDEX IF NOT EXISTS idx_contest_security_events_contest_created
    ON contest_security_events(contest_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_contest_security_events_contest_user
    ON contest_security_events(contest_id, user_id, created_at DESC);
