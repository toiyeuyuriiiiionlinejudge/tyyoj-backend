-- Migration: 013_full_contest_system.sql
-- Description: Full contest subsystem tables and columns (rules, participations, roles, bans, announcements, clarifications)

-- 1. Extend contests table safely & idempotently
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'contests' AND column_name = 'is_public'
    ) THEN
        ALTER TABLE contests ADD COLUMN is_public BOOLEAN NOT NULL DEFAULT FALSE;
        UPDATE contests SET is_public = TRUE WHERE COALESCE(is_private, FALSE) = FALSE;
    END IF;
END $$;

ALTER TABLE contests ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS contest_lock TIMESTAMPTZ NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS registration_start TIMESTAMPTZ NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS registration_end TIMESTAMPTZ NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS time_limit_seconds DOUBLE PRECISION NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'contests' AND column_name = 'format_name'
    ) THEN
        ALTER TABLE contests ADD COLUMN format_name VARCHAR(32) NOT NULL DEFAULT 'default';
        UPDATE contests
        SET format_name = COALESCE(NULLIF(LOWER(TRIM(format)), ''), 'default');
    END IF;
END $$;

ALTER TABLE contests ADD COLUMN IF NOT EXISTS format_config JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS frozen_last_minutes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS points_precision SMALLINT NOT NULL DEFAULT 3;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS run_pretests_only BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS show_resource_usage BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS use_clarifications BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS enable_team_formation BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS allow_list_participants BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS scoreboard_visibility VARCHAR(16) NOT NULL DEFAULT 'contest';
ALTER TABLE contests ADD COLUMN IF NOT EXISTS scoreboard_cache_duration INTEGER NOT NULL DEFAULT 0;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS hide_problem_tags BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS hide_problem_authors BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS show_short_display BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS use_rating_floor BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS rating_floor INTEGER NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS rate_all BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS rate_exclude_after_window BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS rate_disqualified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS is_private_users BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS is_organization_private BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS is_official BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS official_ranking_csv TEXT NOT NULL DEFAULT '';
ALTER TABLE contests ADD COLUMN IF NOT EXISTS ranking_access_code VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE contests ADD COLUMN IF NOT EXISTS og_image TEXT NOT NULL DEFAULT '';
ALTER TABLE contests ADD COLUMN IF NOT EXISTS logo_override_image TEXT NOT NULL DEFAULT '';
ALTER TABLE contests ADD COLUMN IF NOT EXISTS summary TEXT NOT NULL DEFAULT '';
ALTER TABLE contests ADD COLUMN IF NOT EXISTS tags TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE contests ADD COLUMN IF NOT EXISTS pinned BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS locked_after TIMESTAMPTZ NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS disallow_common_name BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS max_team_size INTEGER NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS disallow_virtual BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE contests ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

UPDATE contests SET access_code = '' WHERE access_code IS NULL;
ALTER TABLE contests ALTER COLUMN access_code TYPE VARCHAR(64);
ALTER TABLE contests ALTER COLUMN access_code SET DEFAULT '';
ALTER TABLE contests ALTER COLUMN access_code SET NOT NULL;

-- Replace global UNIQUE(key) with partial unique index so soft-deleted contests do not block reusing key
ALTER TABLE contests DROP CONSTRAINT IF EXISTS contests_key_key;
CREATE UNIQUE INDEX IF NOT EXISTS contests_key_active_uidx ON contests(key) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_contests_active_start ON contests(deleted_at, start_time DESC);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_contests_scoreboard_visibility') THEN
        ALTER TABLE contests
            ADD CONSTRAINT chk_contests_scoreboard_visibility
            CHECK (scoreboard_visibility IN ('contest', 'public', 'users'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_contests_points_precision') THEN
        ALTER TABLE contests
            ADD CONSTRAINT chk_contests_points_precision
            CHECK (points_precision >= 0 AND points_precision <= 6);
    END IF;
END $$;

-- 2. Extend contest_problems
ALTER TABLE contest_problems ADD COLUMN IF NOT EXISTS order_index INTEGER NOT NULL DEFAULT 0;
ALTER TABLE contest_problems ADD COLUMN IF NOT EXISTS label VARCHAR(16) NOT NULL DEFAULT '';
ALTER TABLE contest_problems ADD COLUMN IF NOT EXISTS partial BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE contest_problems ADD COLUMN IF NOT EXISTS is_pretested BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contest_problems ADD COLUMN IF NOT EXISTS max_submissions INTEGER NULL;
ALTER TABLE contest_problems ADD COLUMN IF NOT EXISTS output_prefix_override INTEGER NOT NULL DEFAULT 0;

ALTER TABLE contest_problems ALTER COLUMN points TYPE DOUBLE PRECISION USING points::double precision;
ALTER TABLE contest_problems ALTER COLUMN points SET DEFAULT 100.0;

UPDATE contest_problems
SET label = letter
WHERE label = '' AND letter IS NOT NULL AND letter <> '';

-- 3. Extend contest_registrations & expose contest_participations view for full compatibility
ALTER TABLE contest_registrations ADD COLUMN IF NOT EXISTS spectate BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contest_registrations ADD COLUMN IF NOT EXISTS is_disqualified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE contest_registrations ADD COLUMN IF NOT EXISTS rating_delta INTEGER NULL;
ALTER TABLE contest_registrations ADD COLUMN IF NOT EXISTS organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'contest_registrations' AND column_name = 'participation_start_time'
    ) THEN
        ALTER TABLE contest_registrations ADD COLUMN participation_start_time TIMESTAMPTZ NULL;
        UPDATE contest_registrations
        SET participation_start_time = COALESCE(virtual_start_time, registered_at);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_contest_registrations_contest ON contest_registrations(contest_id, user_id);
CREATE OR REPLACE VIEW contest_participations AS SELECT * FROM contest_registrations;

-- 4. Contest Role & Restriction Join Tables
CREATE TABLE IF NOT EXISTS contest_authors (
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (contest_id, user_id)
);

CREATE TABLE IF NOT EXISTS contest_curators (
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (contest_id, user_id)
);

CREATE TABLE IF NOT EXISTS contest_testers (
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (contest_id, user_id)
);

CREATE TABLE IF NOT EXISTS contest_private_users (
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (contest_id, user_id)
);

CREATE TABLE IF NOT EXISTS contest_scoreboard_viewers (
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (contest_id, user_id)
);

CREATE TABLE IF NOT EXISTS contest_excluded_ratings (
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (contest_id, user_id)
);

CREATE TABLE IF NOT EXISTS contest_banned_users (
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (contest_id, user_id)
);

CREATE TABLE IF NOT EXISTS contest_banned_judges (
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    judge_id BIGINT NOT NULL REFERENCES judge_judge(id) ON DELETE CASCADE,
    PRIMARY KEY (contest_id, judge_id)
);

-- 5. Contest Announcements
CREATE TABLE IF NOT EXISTS contest_announcements (
    id BIGSERIAL PRIMARY KEY,
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    author_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_contest_announcements_cid ON contest_announcements(contest_id, date DESC);

-- 6. Contest Clarifications
CREATE TABLE IF NOT EXISTS contest_clarifications (
    id BIGSERIAL PRIMARY KEY,
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    problem_id BIGINT NULL REFERENCES problems(id) ON DELETE SET NULL,
    author_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    question TEXT NOT NULL,
    answer TEXT NULL,
    answered_by BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    is_public BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    answered_at TIMESTAMPTZ NULL
);
CREATE INDEX IF NOT EXISTS idx_contest_clarifications_cid ON contest_clarifications(contest_id, created_at DESC);
