-- ============================================================================
-- TYYOJ Consolidated PostgreSQL Baseline Schema (001_consolidated_schema.sql)
-- Consolidates legacy 001..018 migrations, cleans unused schema/duplicates,
-- and enforces numeric problem difficulty_rating (0..4000, default 800).
-- Safe for both fresh/isolated databases and pre-existing live installations.
-- ============================================================================

-- ============================================================================
-- 1. Core Identity, Sessions, 2FA/WebAuthn, API Tokens, RBAC & Admin Tiers
-- ============================================================================

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(150) UNIQUE NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    is_staff BOOLEAN DEFAULT FALSE NOT NULL,
    is_superuser BOOLEAN DEFAULT FALSE NOT NULL,
    is_banned BOOLEAN DEFAULT FALSE NOT NULL,
    is_muted BOOLEAN DEFAULT FALSE NOT NULL,
    admin_tier VARCHAR(32) NOT NULL DEFAULT 'none',
    media_quota_bytes BIGINT NULL,
    pvp_points INTEGER NOT NULL DEFAULT 0 CHECK (pvp_points >= 0),
    pvp_wins INTEGER NOT NULL DEFAULT 0,
    pvp_losses INTEGER NOT NULL DEFAULT 0,
    pvp_draws INTEGER NOT NULL DEFAULT 0,
    checkin_streak INTEGER NOT NULL DEFAULT 0,
    checkin_best_streak INTEGER NOT NULL DEFAULT 0,
    last_checkin_date DATE NULL,
    pvp_ready_miss_count INTEGER NOT NULL DEFAULT 0,
    pvp_ready_miss_date DATE NULL,
    pvp_queue_ban_until TIMESTAMPTZ NULL,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ NULL,
    verified_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    verified_method VARCHAR(24) NOT NULL DEFAULT '',
    storage_quota_bytes BIGINT NULL,
    chat_allow_dm VARCHAR(16) NOT NULL DEFAULT 'everyone',
    chat_muted_until TIMESTAMPTZ NULL,
    chat_mute_reason TEXT NOT NULL DEFAULT '',
    date_joined TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_admin_tier_check') THEN
        ALTER TABLE users
            ADD CONSTRAINT users_admin_tier_check
            CHECK (admin_tier IN ('owner', 'super_admin', 'content_admin', 'curator', 'none'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS organizations (
    id SERIAL PRIMARY KEY,
    slug VARCHAR(100) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    short_name VARCHAR(32) NOT NULL DEFAULT '',
    about TEXT DEFAULT '' NOT NULL,
    notice TEXT NOT NULL DEFAULT '',
    logo_override_image TEXT NOT NULL DEFAULT '',
    access_code VARCHAR(64) NOT NULL DEFAULT '',
    is_open BOOLEAN NOT NULL DEFAULT FALSE,
    is_unlisted BOOLEAN NOT NULL DEFAULT FALSE,
    max_size INTEGER NULL,
    max_members INT DEFAULT 100 NOT NULL,
    max_problems INT DEFAULT 50 NOT NULL,
    max_monthly_submissions INT DEFAULT 1000 NOT NULL,
    paid_credit DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    current_consumed_credit DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    id SERIAL PRIMARY KEY,
    user_id INT UNIQUE REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    display_rank VARCHAR(50) DEFAULT 'user' NOT NULL,
    points DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    performance_points DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    rating INTEGER DEFAULT 0 NOT NULL,
    about TEXT DEFAULT '' NOT NULL,
    timezone VARCHAR(64) DEFAULT 'Asia/Ho_Chi_Minh' NOT NULL,
    language VARCHAR(10) DEFAULT 'vi' NOT NULL,
    site_theme VARCHAR(20) DEFAULT 'system' NOT NULL,
    ace_theme VARCHAR(64) NOT NULL DEFAULT 'github-light',
    math_engine VARCHAR(20) NOT NULL DEFAULT 'katex',
    default_language VARCHAR(16) NOT NULL DEFAULT 'CPP14',
    custom_script TEXT NOT NULL DEFAULT '',
    custom_script_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    current_organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL,
    avatar_id CHAR(64) NULL,
    avatar_url TEXT NOT NULL DEFAULT '',
    background_url TEXT NOT NULL DEFAULT '',
    background_opacity SMALLINT NOT NULL DEFAULT 78 CHECK (background_opacity BETWEEN 20 AND 95),
    background_blur SMALLINT NOT NULL DEFAULT 6 CHECK (background_blur BETWEEN 0 AND 24)
);

CREATE TABLE IF NOT EXISTS user_tokens (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    token VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(100) NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS user_2fa (
    id SERIAL PRIMARY KEY,
    user_id INT UNIQUE REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    totp_secret VARCHAR(64),
    enabled BOOLEAN DEFAULT FALSE NOT NULL,
    backup_codes TEXT,
    last_totp_step BIGINT NULL
);

CREATE TABLE IF NOT EXISTS user_webauthn_credentials (
    id BIGSERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id VARCHAR(255) NOT NULL,
    label VARCHAR(100) NOT NULL,
    public_key TEXT NOT NULL DEFAULT '',
    sign_count BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(user_id, credential_id)
);

CREATE TABLE IF NOT EXISTS permissions (
    id SERIAL PRIMARY KEY,
    codename VARCHAR(100) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL
);

CREATE TABLE IF NOT EXISTS user_permissions (
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    permission_id INT REFERENCES permissions(id) ON DELETE CASCADE NOT NULL,
    PRIMARY KEY(user_id, permission_id)
);

INSERT INTO permissions (codename, name) VALUES
    ('edit_all_post', 'Edit all posts'),
    ('create_blog_post', 'Create blog posts'),
    ('edit_own_blog_post', 'Edit own blog posts'),
    ('edit_all_blog_post', 'Edit all blog posts'),
    ('change_blogpost', 'Change blog posts'),
    ('override_comment_lock', 'Override comment lock'),
    ('view_all_user_comment', 'View all user comments'),
    ('see_private_contest', 'See private contests'),
    ('edit_own_contest', 'Edit own contests'),
    ('edit_all_contest', 'Edit all contests'),
    ('clone_contest', 'Clone contest'),
    ('moss_contest', 'MOSS contest'),
    ('contest_rating', 'Rate contests'),
    ('contest_access_code', 'Contest access codes'),
    ('create_private_contest', 'Create private contest'),
    ('contest_balloons', 'Access balloons'),
    ('change_user', 'Change user details'),
    ('view_organization', 'View organizations'),
    ('edit_all_organization', 'Edit all organizations'),
    ('change_submission', 'Rejudge/edit submissions'),
    ('see_private_submission', 'See private submissions'),
    ('view_all_submission', 'View all submissions'),
    ('rejudge_submission', 'Rejudge submission'),
    ('abort_submission', 'Abort submission'),
    ('resubmit_other', 'Resubmit other user code'),
    ('see_all_submission', 'See all submissions in contest'),
    ('see_private_problem', 'See private problems'),
    ('edit_own_problem', 'Edit own problems'),
    ('edit_all_problem', 'Edit all problems'),
    ('change_public_visibility', 'Change public visibility'),
    ('create_org_problem', 'Create org problem'),
    ('pdf_statement', 'Generate PDF statements'),
    ('view_signals', 'View system signals'),
    ('test_problem', 'Test problem testcases'),
    ('download_problem', 'Download problem data'),
    ('clone_problem', 'Clone problems'),
    ('ban_user', 'Ban user'),
    ('mute_user', 'Mute user'),
    ('change_user_notes', 'Edit user notes'),
    ('impersonate_user', 'Impersonate user'),
    ('admin_impersonate', 'Staff user impersonation'),
    ('post_ticket', 'Create help tickets'),
    ('view_ticket', 'View help tickets'),
    ('reply_ticket', 'Reply to help tickets'),
    ('manage_ticket', 'Manage and assign tickets'),
    ('manage_api_tokens', 'Manage API tokens'),
    ('view_judge', 'View judge status'),
    ('change_judge', 'Manage judge servers'),
    ('manage_judges', 'Manage judge daemon connections'),
    ('can_upload_image', 'Upload media')
ON CONFLICT (codename) DO NOTHING;

-- ============================================================================
-- 2. Problems, Translations, Testcases, Numeric Difficulty Rating & Judges
-- ============================================================================

CREATE TABLE IF NOT EXISTS problem_groups (
    id SERIAL PRIMARY KEY,
    name VARCHAR(128) UNIQUE NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);

INSERT INTO problem_groups (name, description) VALUES
    ('Introductory', 'Beginner and warm-up problems'),
    ('Algorithms', 'Core algorithmic challenges'),
    ('Data Structures', 'Trees, heaps, segment trees, and Fenwick trees'),
    ('Dynamic Programming', 'DP state design and optimizations'),
    ('Graph Theory', 'Shortest paths, flows, matching, and traversal'),
    ('Mathematics', 'Number theory, combinatorics, and linear algebra'),
    ('Olympiad', 'National and international olympiad tasks'),
    ('Contest Archive', 'Past rated contest problems')
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS problems (
    id SERIAL PRIMARY KEY,
    code VARCHAR(50) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    description TEXT NOT NULL,
    time_limit DOUBLE PRECISION DEFAULT 1.0 NOT NULL,
    memory_limit INT DEFAULT 65536 NOT NULL,
    points INT DEFAULT 100 NOT NULL,
    is_public BOOLEAN DEFAULT TRUE NOT NULL,
    author_id INT REFERENCES users(id) ON DELETE SET NULL,
    difficulty_rating INTEGER NULL DEFAULT NULL,
    is_manually_managed BOOLEAN NOT NULL DEFAULT FALSE,
    publish_date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_organization_private BOOLEAN NOT NULL DEFAULT FALSE,
    organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL,
    allow_source_access BOOLEAN DEFAULT TRUE NOT NULL,
    submission_source_visibility VARCHAR(32) NOT NULL DEFAULT 'global',
    testcase_visibility VARCHAR(32) NOT NULL DEFAULT 'authors',
    testcase_result_visibility VARCHAR(32) NOT NULL DEFAULT 'all',
    allow_view_feedback BOOLEAN NOT NULL DEFAULT TRUE,
    allow_full_markdown BOOLEAN NOT NULL DEFAULT FALSE,
    pdf_url TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    license VARCHAR(64) NOT NULL DEFAULT '',
    partial_points BOOLEAN NOT NULL DEFAULT TRUE,
    short_circuit BOOLEAN NOT NULL DEFAULT FALSE,
    problem_group VARCHAR(128) NOT NULL DEFAULT '',
    problem_types TEXT[] NOT NULL DEFAULT '{}',
    problem_tags TEXT[] NOT NULL DEFAULT '{}',
    allowed_languages TEXT[] NOT NULL DEFAULT '{"CPP14","C11","PAS","PP","PY3","JAVA"}',
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

-- Idempotent upgrade path for pre-existing databases converting legacy stars (1..5 -> 800..2400)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'problems' AND column_name = 'difficulty_rating'
    ) THEN
        ALTER TABLE problems ADD COLUMN difficulty_rating INTEGER NULL DEFAULT NULL;
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'problems' AND column_name = 'difficulty'
    ) THEN
        UPDATE problems
        SET difficulty_rating = CASE difficulty
            WHEN 1 THEN 800
            WHEN 2 THEN 1200
            WHEN 3 THEN 1600
            WHEN 4 THEN 2000
            WHEN 5 THEN 2400
            ELSE NULL
        END
        WHERE difficulty IS NOT NULL;
        ALTER TABLE problems DROP CONSTRAINT IF EXISTS problems_difficulty_check;
        ALTER TABLE problems DROP COLUMN IF EXISTS difficulty;
    END IF;

    UPDATE problems SET difficulty_rating = NULL WHERE difficulty_rating IS NOT NULL AND difficulty_rating <= 0;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_problems_difficulty_rating') THEN
        ALTER TABLE problems
            ADD CONSTRAINT chk_problems_difficulty_rating
            CHECK (difficulty_rating IS NULL OR (difficulty_rating BETWEEN 1 AND 4000));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'problems_sub_source_vis_check') THEN
        ALTER TABLE problems
            ADD CONSTRAINT problems_sub_source_vis_check
            CHECK (submission_source_visibility IN ('global', 'always', 'after_ac', 'hidden'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'problems_tc_vis_check') THEN
        ALTER TABLE problems
            ADD CONSTRAINT problems_tc_vis_check
            CHECK (testcase_visibility IN ('authors', 'everyone', 'hidden'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'problems_tc_res_vis_check') THEN
        ALTER TABLE problems
            ADD CONSTRAINT problems_tc_res_vis_check
            CHECK (testcase_result_visibility IN ('all', 'summary', 'hidden'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS problem_authors (
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (problem_id, user_id)
);

CREATE TABLE IF NOT EXISTS problem_curators (
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (problem_id, user_id)
);

CREATE TABLE IF NOT EXISTS problem_testers (
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (problem_id, user_id)
);

CREATE TABLE IF NOT EXISTS problem_banned_users (
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (problem_id, user_id)
);

CREATE TABLE IF NOT EXISTS judge_problemtranslation (
    id SERIAL PRIMARY KEY,
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    lang VARCHAR(10) NOT NULL CHECK (lang IN ('vi', 'en')),
    name VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    input_format TEXT NOT NULL DEFAULT '',
    output_format TEXT NOT NULL DEFAULT '',
    constraints TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    editorial TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_problem_lang UNIQUE (problem_id, lang)
);

CREATE TABLE IF NOT EXISTS testcases (
    id SERIAL PRIMARY KEY,
    problem_id INT REFERENCES problems(id) ON DELETE CASCADE NOT NULL,
    order_num INT NOT NULL,
    input_data TEXT NOT NULL,
    output_data TEXT NOT NULL,
    points INT DEFAULT 10 NOT NULL,
    is_pretest BOOLEAN DEFAULT FALSE NOT NULL
);

CREATE TABLE IF NOT EXISTS problem_data (
    problem_id BIGINT PRIMARY KEY REFERENCES problems(id) ON DELETE CASCADE,
    zip_filename TEXT NOT NULL DEFAULT '',
    zip_size BIGINT NOT NULL DEFAULT 0,
    archive_format VARCHAR(32) NOT NULL DEFAULT 'auto',
    grader VARCHAR(32) NOT NULL DEFAULT 'standard',
    io_method VARCHAR(32) NOT NULL DEFAULT 'standard',
    io_input_file VARCHAR(128) NOT NULL DEFAULT '',
    io_output_file VARCHAR(128) NOT NULL DEFAULT '',
    checker VARCHAR(64) NOT NULL DEFAULT 'standard',
    checker_args TEXT NOT NULL DEFAULT '',
    custom_checker_file TEXT NOT NULL DEFAULT '',
    checker_status VARCHAR(32) NOT NULL DEFAULT 'none',
    checker_compile_log TEXT NOT NULL DEFAULT '',
    checker_updated_at TIMESTAMPTZ NULL,
    output_limit_length BIGINT NULL,
    archive_files TEXT[] NOT NULL DEFAULT '{}',
    generated_yaml TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_problem_data_archive_format CHECK (archive_format IN ('auto', 'themis', 'codeforces')),
    CONSTRAINT chk_problem_data_grader CHECK (grader IN ('standard', 'interactive', 'communication', 'signature', 'output_only', 'bridged')),
    CONSTRAINT chk_problem_data_io_method CHECK (io_method IN ('standard', 'file')),
    CONSTRAINT chk_problem_data_checker CHECK (checker IN ('standard', 'floats', 'floatsabs', 'floatsrel', 'identical', 'bridged', 'themis', 'custom')),
    CONSTRAINT chk_problem_data_checker_status CHECK (checker_status IN ('none', 'compiled', 'error', 'pending'))
);

CREATE TABLE IF NOT EXISTS problem_testcases (
    id BIGSERIAL PRIMARY KEY,
    problem_id BIGINT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    order_index INTEGER NOT NULL,
    case_type VARCHAR(16) NOT NULL DEFAULT 'normal',
    input_file TEXT NOT NULL DEFAULT '',
    output_file TEXT NOT NULL DEFAULT '',
    points DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    is_pretest BOOLEAN NOT NULL DEFAULT FALSE,
    batch_number INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT chk_problem_testcases_case_type CHECK (case_type IN ('normal', 'batch_start', 'batch_end'))
);

CREATE TABLE IF NOT EXISTS judge_judge (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL,
    auth_key VARCHAR(100) NOT NULL,
    auth_key_hash CHAR(64) NULL,
    auth_key_prefix VARCHAR(16) NOT NULL DEFAULT '',
    is_blocked BOOLEAN DEFAULT FALSE NOT NULL,
    online BOOLEAN DEFAULT FALSE NOT NULL,
    start_time TIMESTAMPTZ DEFAULT NOW(),
    ping_ms DOUBLE PRECISION DEFAULT 1.2 NOT NULL,
    load DOUBLE PRECISION DEFAULT 0.05 NOT NULL,
    description TEXT DEFAULT 'Primary Linux Sandbox Judge (ptrace/seccomp)' NOT NULL,
    storage_roots TEXT DEFAULT '/var/problems' NOT NULL,
    grading_slots INT DEFAULT 2 NOT NULL,
    languages JSONB DEFAULT '["c", "cpp", "python3", "rust", "go", "java"]'::jsonb NOT NULL,
    auto_start BOOLEAN NOT NULL DEFAULT FALSE,
    container_name VARCHAR(128) NOT NULL DEFAULT '',
    auto_start_disabled_by_crash BOOLEAN NOT NULL DEFAULT FALSE,
    last_auto_start_at TIMESTAMPTZ NULL,
    last_crash_at TIMESTAMPTZ NULL,
    last_crash_reason TEXT NOT NULL DEFAULT '',
    last_crash_error_id VARCHAR(32) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_judge_judge_auto_start
    ON judge_judge (auto_start)
    WHERE auto_start = TRUE;

INSERT INTO judge_judge (name, auth_key, is_blocked, online, ping_ms, load, description, storage_roots, grading_slots, languages)
VALUES ('tyyoj-judge-1', 'judge-secret-key-tyyoj', FALSE, TRUE, 1.2, 0.05, 'Primary Linux Sandbox Judge (ptrace/seccomp)', '/var/problems', 2, '["c", "cpp", "python3", "rust", "go", "java"]'::jsonb)
ON CONFLICT (name) DO UPDATE SET
    online = TRUE,
    ping_ms = 1.2,
    load = 0.05,
    description = 'Primary Linux Sandbox Judge (ptrace/seccomp)',
    storage_roots = '/var/problems',
    grading_slots = 2,
    languages = '["c", "cpp", "python3", "rust", "go", "java"]'::jsonb;

-- ============================================================================
-- 3. Contests, Registrations, Roles, Bans, Clarifications & Announcements
-- ============================================================================

CREATE TABLE IF NOT EXISTS contests (
    id SERIAL PRIMARY KEY,
    key VARCHAR(50) NOT NULL,
    name VARCHAR(255) NOT NULL,
    description TEXT DEFAULT '' NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    tags TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    start_time TIMESTAMPTZ NOT NULL,
    end_time TIMESTAMPTZ NOT NULL,
    time_limit_seconds DOUBLE PRECISION NULL,
    format VARCHAR(50) DEFAULT 'tyyoj' NOT NULL,
    format_name VARCHAR(32) NOT NULL DEFAULT 'default',
    format_config JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_frozen BOOLEAN DEFAULT FALSE NOT NULL,
    frozen_last_minutes INTEGER NOT NULL DEFAULT 0,
    freeze_time TIMESTAMPTZ NULL,
    points_precision SMALLINT NOT NULL DEFAULT 3,
    is_rated BOOLEAN DEFAULT TRUE NOT NULL,
    run_pretests_only BOOLEAN NOT NULL DEFAULT FALSE,
    enable_pretests BOOLEAN NOT NULL DEFAULT FALSE,
    auto_system_test BOOLEAN NOT NULL DEFAULT TRUE,
    system_test_pretest_passed_only BOOLEAN NOT NULL DEFAULT TRUE,
    count_pretest_points BOOLEAN NOT NULL DEFAULT TRUE,
    system_test_status VARCHAR(24) NOT NULL DEFAULT 'idle',
    system_test_started_at TIMESTAMPTZ NULL,
    system_test_finished_at TIMESTAMPTZ NULL,
    system_test_total INTEGER NOT NULL DEFAULT 0,
    system_test_completed INTEGER NOT NULL DEFAULT 0,
    show_resource_usage BOOLEAN NOT NULL DEFAULT TRUE,
    use_clarifications BOOLEAN NOT NULL DEFAULT TRUE,
    enable_team_formation BOOLEAN NOT NULL DEFAULT FALSE,
    allow_list_participants BOOLEAN NOT NULL DEFAULT FALSE,
    scoreboard_visibility VARCHAR(16) NOT NULL DEFAULT 'contest',
    scoreboard_cache_duration INTEGER NOT NULL DEFAULT 0,
    hide_problem_tags BOOLEAN NOT NULL DEFAULT FALSE,
    hide_problem_authors BOOLEAN NOT NULL DEFAULT FALSE,
    show_short_display BOOLEAN NOT NULL DEFAULT FALSE,
    use_rating_floor BOOLEAN NOT NULL DEFAULT FALSE,
    rating_floor INTEGER NULL,
    rate_all BOOLEAN NOT NULL DEFAULT FALSE,
    rate_exclude_after_window BOOLEAN NOT NULL DEFAULT FALSE,
    rate_disqualified BOOLEAN NOT NULL DEFAULT FALSE,
    is_public BOOLEAN NOT NULL DEFAULT FALSE,
    is_private BOOLEAN DEFAULT FALSE NOT NULL,
    is_private_users BOOLEAN NOT NULL DEFAULT FALSE,
    is_organization_private BOOLEAN NOT NULL DEFAULT FALSE,
    organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL,
    access_code VARCHAR(64) NOT NULL DEFAULT '',
    ranking_access_code VARCHAR(64) NOT NULL DEFAULT '',
    is_official BOOLEAN NOT NULL DEFAULT FALSE,
    official_ranking_csv TEXT NOT NULL DEFAULT '',
    og_image TEXT NOT NULL DEFAULT '',
    logo_override_image TEXT NOT NULL DEFAULT '',
    pinned BOOLEAN NOT NULL DEFAULT FALSE,
    disallow_common_name BOOLEAN NOT NULL DEFAULT FALSE,
    max_team_size INTEGER NULL,
    disallow_virtual BOOLEAN NOT NULL DEFAULT FALSE,
    contest_lock TIMESTAMPTZ NULL,
    locked_after TIMESTAMPTZ NULL,
    registration_start TIMESTAMPTZ NULL,
    registration_end TIMESTAMPTZ NULL,
    lock_external_chat BOOLEAN NOT NULL DEFAULT TRUE,
    contest_chat_mode VARCHAR(24) NOT NULL DEFAULT 'clarification_only',
    deleted_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_contests_scoreboard_visibility CHECK (scoreboard_visibility IN ('contest', 'public', 'users')),
    CONSTRAINT chk_contests_points_precision CHECK (points_precision >= 0 AND points_precision <= 6),
    CONSTRAINT chk_contests_system_test_status CHECK (system_test_status IN ('idle', 'pending', 'running', 'completed', 'failed')),
    CONSTRAINT chk_contests_chat_mode CHECK (contest_chat_mode IN ('clarification_only', 'open'))
);

CREATE TABLE IF NOT EXISTS judge_contesttranslation (
    id SERIAL PRIMARY KEY,
    contest_id INT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    lang VARCHAR(10) NOT NULL CHECK (lang IN ('vi', 'en')),
    name VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    rules TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_contest_lang UNIQUE (contest_id, lang)
);

CREATE TABLE IF NOT EXISTS contest_problems (
    contest_id INT REFERENCES contests(id) ON DELETE CASCADE NOT NULL,
    problem_id INT REFERENCES problems(id) ON DELETE CASCADE NOT NULL,
    letter VARCHAR(10) NOT NULL,
    label VARCHAR(16) NOT NULL DEFAULT '',
    order_index INTEGER NOT NULL DEFAULT 0,
    points DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    partial BOOLEAN NOT NULL DEFAULT TRUE,
    is_pretested BOOLEAN NOT NULL DEFAULT FALSE,
    max_submissions INTEGER NULL,
    output_prefix_override INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(contest_id, problem_id)
);

CREATE TABLE IF NOT EXISTS contest_registrations (
    id SERIAL PRIMARY KEY,
    contest_id INT REFERENCES contests(id) ON DELETE CASCADE NOT NULL,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    is_virtual BOOLEAN DEFAULT FALSE NOT NULL,
    virtual_start_time TIMESTAMPTZ,
    participation_start_time TIMESTAMPTZ NULL,
    spectate BOOLEAN NOT NULL DEFAULT FALSE,
    is_disqualified BOOLEAN NOT NULL DEFAULT FALSE,
    rating_delta INTEGER NULL,
    organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL,
    registered_at TIMESTAMPTZ DEFAULT NOW() NOT NULL,
    UNIQUE(contest_id, user_id)
);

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

CREATE TABLE IF NOT EXISTS contest_announcements (
    id BIGSERIAL PRIMARY KEY,
    contest_id BIGINT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    author_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL
);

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

-- ============================================================================
-- 3b. Daily Check-In Streak & PvP Arena Matches / Queue / Ledger
-- ============================================================================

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
    priority_boost INTEGER NOT NULL DEFAULT 0,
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
            'surrender',
            'admin_cancelled'
        )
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

-- ============================================================================
-- 4. Submissions & Per-Testcase Judge Execution Results
-- ============================================================================

CREATE TABLE IF NOT EXISTS submissions (
    id SERIAL PRIMARY KEY,
    public_id VARCHAR(64) NOT NULL DEFAULT encode(
        sha256(('tyyoj-sub:' || gen_random_uuid()::text || ':' || clock_timestamp()::text)::bytea),
        'hex'
    ),
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    problem_id INT REFERENCES problems(id) ON DELETE CASCADE NOT NULL,
    contest_id INT REFERENCES contests(id) ON DELETE SET NULL,
    pvp_match_id UUID NULL REFERENCES pvp_matches(id) ON DELETE SET NULL,
    language VARCHAR(50) NOT NULL,
    source_code TEXT NOT NULL,
    verdict VARCHAR(10) DEFAULT 'QU' NOT NULL,
    points DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    time_taken DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    memory_taken INT DEFAULT 0 NOT NULL,
    grading_phase VARCHAR(16) NOT NULL DEFAULT 'full',
    pretest_passed BOOLEAN NULL,
    include_pretest_points BOOLEAN NOT NULL DEFAULT TRUE,
    is_virtual BOOLEAN NOT NULL DEFAULT FALSE,
    submitted_at TIMESTAMPTZ DEFAULT NOW() NOT NULL,
    CONSTRAINT chk_submissions_grading_phase CHECK (grading_phase IN ('pretest', 'full'))
);

CREATE TABLE IF NOT EXISTS submission_testcases (
    id SERIAL PRIMARY KEY,
    submission_id INT REFERENCES submissions(id) ON DELETE CASCADE NOT NULL,
    testcase_id INT,
    verdict VARCHAR(10) NOT NULL,
    points DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    time_taken DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    memory_taken INT DEFAULT 0 NOT NULL,
    is_pretest BOOLEAN NOT NULL DEFAULT FALSE,
    stdout TEXT,
    stderr TEXT
);

CREATE TABLE IF NOT EXISTS languages (
    id SERIAL PRIMARY KEY,
    key VARCHAR(50) UNIQUE NOT NULL,
    name VARCHAR(100) NOT NULL,
    short_name VARCHAR(50) NOT NULL,
    common_name VARCHAR(50) NOT NULL,
    ace_mode VARCHAR(50) DEFAULT 'c_cpp' NOT NULL
);

-- ============================================================================
-- 5. Organizations, Editorial Blog, Tags, Comments, Tickets & Media/Avatars
-- ============================================================================

CREATE TABLE IF NOT EXISTS organization_members (
    id SERIAL PRIMARY KEY,
    organization_id INT REFERENCES organizations(id) ON DELETE CASCADE NOT NULL,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    is_admin BOOLEAN DEFAULT FALSE NOT NULL,
    joined_at TIMESTAMPTZ DEFAULT NOW() NOT NULL,
    UNIQUE(organization_id, user_id)
);

CREATE TABLE IF NOT EXISTS organization_admins (
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (organization_id, user_id)
);

CREATE TABLE IF NOT EXISTS organization_join_requests (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message TEXT NOT NULL DEFAULT '',
    status VARCHAR(16) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_by BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ NULL
);

CREATE TABLE IF NOT EXISTS organization_quota_grants (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    start_date DATE NOT NULL,
    end_date DATE NOT NULL,
    additional_problems INTEGER NOT NULL DEFAULT 0,
    additional_storage_gb DOUBLE PRECISION NOT NULL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS organization_problem_tags (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(64) NOT NULL,
    slug VARCHAR(64) NOT NULL,
    UNIQUE(organization_id, slug)
);

CREATE TABLE IF NOT EXISTS judge_organizationtranslation (
    id SERIAL PRIMARY KEY,
    organization_id INT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    lang VARCHAR(10) NOT NULL CHECK (lang IN ('vi', 'en')),
    name VARCHAR(255) NOT NULL,
    about TEXT NOT NULL DEFAULT '',
    notice TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_organization_lang UNIQUE (organization_id, lang)
);

CREATE TABLE IF NOT EXISTS blogs (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    slug VARCHAR(160) UNIQUE NOT NULL,
    title VARCHAR(255) NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL,
    is_public BOOLEAN NOT NULL DEFAULT TRUE,
    is_global BOOLEAN NOT NULL DEFAULT FALSE,
    is_sticky BOOLEAN NOT NULL DEFAULT FALSE,
    is_pinned BOOLEAN DEFAULT FALSE NOT NULL,
    publish_after TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    og_image TEXT NOT NULL DEFAULT '',
    deleted_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS blog_post_authors (
    blog_id INT NOT NULL REFERENCES blogs(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    author_order INT NOT NULL DEFAULT 0,
    PRIMARY KEY (blog_id, user_id)
);

CREATE TABLE IF NOT EXISTS blog_tags (
    id SERIAL PRIMARY KEY,
    slug VARCHAR(100) UNIQUE NOT NULL,
    name VARCHAR(100) NOT NULL,
    name_vi VARCHAR(100) NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS blog_post_tags (
    blog_id INT NOT NULL REFERENCES blogs(id) ON DELETE CASCADE,
    tag_id INT NOT NULL REFERENCES blog_tags(id) ON DELETE CASCADE,
    PRIMARY KEY (blog_id, tag_id)
);

INSERT INTO blog_tags (slug, name, name_vi, description) VALUES
    ('problem-editorials', 'Problem Editorials', 'Lời Giải Chi Tiết', 'Detailed algorithmic solutions and complexity analyses for TYYOJ problems.'),
    ('contest-recaps', 'Contest Recaps', 'Tổng Kết Kỳ Thi', 'Contest recaps, standout performances, and post-round breakdowns.'),
    ('olympiad-announcements', 'Olympiad Announcements', 'Thông Báo Kỳ Thi', 'Official schedules, announcements, and platform updates.')
ON CONFLICT (slug) DO NOTHING;

CREATE TABLE IF NOT EXISTS judge_blogposttranslation (
    id SERIAL PRIMARY KEY,
    blogpost_id INT NOT NULL REFERENCES blogs(id) ON DELETE CASCADE,
    lang VARCHAR(10) NOT NULL CHECK (lang IN ('vi', 'en')),
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_blogpost_lang UNIQUE (blogpost_id, lang)
);

CREATE TABLE IF NOT EXISTS comments (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    problem_id INT REFERENCES problems(id) ON DELETE CASCADE,
    blog_id INT REFERENCES blogs(id) ON DELETE CASCADE,
    target_type VARCHAR(32) NOT NULL DEFAULT 'blog',
    target_id INT NULL,
    parent_id INT REFERENCES comments(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    score INT DEFAULT 0 NOT NULL,
    is_locked BOOLEAN DEFAULT FALSE NOT NULL,
    deleted_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tickets (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(20) DEFAULT 'open' NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS ticket_messages (
    id SERIAL PRIMARY KEY,
    ticket_id INT REFERENCES tickets(id) ON DELETE CASCADE NOT NULL,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    message TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS short_urls (
    id SERIAL PRIMARY KEY,
    code VARCHAR(32) UNIQUE NOT NULL,
    target_url TEXT NOT NULL,
    clicks INT DEFAULT 0 NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    actor_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(50) NOT NULL,
    target_id INT,
    details JSONB DEFAULT '{}'::jsonb NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS media_files (
    id CHAR(64) PRIMARY KEY,
    uploader_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    owner_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    source_context VARCHAR(24) NOT NULL DEFAULT 'admin',
    original_filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    content_type VARCHAR(255) NOT NULL DEFAULT 'application/octet-stream',
    mime_type VARCHAR(64) NOT NULL DEFAULT 'image/webp',
    file_size BIGINT NOT NULL CHECK (file_size >= 0),
    original_size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (original_size_bytes >= 0),
    size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    width INTEGER NOT NULL DEFAULT 0 CHECK (width >= 0),
    height INTEGER NOT NULL DEFAULT 0 CHECK (height >= 0),
    is_animated BOOLEAN NOT NULL DEFAULT FALSE,
    sha256_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT media_files_id_hex_check CHECK (id ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_media_files_source_context CHECK (source_context IN ('admin', 'public_vault', 'chat'))
);

CREATE TABLE IF NOT EXISTS user_avatars (
    id CHAR(64) PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    width INTEGER NOT NULL CHECK (width > 0 AND width <= 512),
    height INTEGER NOT NULL CHECK (height > 0 AND height <= 512),
    file_size BIGINT NOT NULL CHECK (file_size >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT user_avatars_id_hex_check CHECK (id ~ '^[0-9a-f]{64}$')
);

-- ============================================================================
-- 6. Platform Configuration, Cloudflared Tunnel, Upload Sessions & Scale Indexes
-- ============================================================================

CREATE TABLE IF NOT EXISTS navbar (
    id SERIAL PRIMARY KEY,
    key VARCHAR(50) NOT NULL,
    label VARCHAR(100) NOT NULL,
    path VARCHAR(255) NOT NULL,
    order_num INT NOT NULL
);

CREATE TABLE IF NOT EXISTS misc_config (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO misc_config (key, value)
VALUES
    ('media_base_url', ''),
    ('pvp_enabled', 'true'),
    ('pvp_1v1_stake_points', '20'),
    ('pvp_1v1_draw_penalty_points', '5'),
    ('pvp_1v1_duration_secs', '3600'),
    ('pvp_disconnect_grace_secs', '300'),
    ('pvp_wrong_sub_penalty_secs', '300'),
    ('pvp_ready_check_secs', '15'),
    ('pvp_ready_penalty_base_secs', '15'),
    ('pvp_ready_penalty_max_secs', '86400'),
    ('checkin_enabled', 'true'),
    ('daily_checkin_rewards', '[10, 15, 20, 25, 30, 40, 60]'),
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

CREATE TABLE IF NOT EXISTS cloudflared_config (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    auth_mode VARCHAR(16) NOT NULL DEFAULT 'token' CHECK (auth_mode IN ('token', 'credentials')),
    tunnel_token_encrypted TEXT NOT NULL DEFAULT '',
    credentials_json_encrypted TEXT NOT NULL DEFAULT '',
    tunnel_id VARCHAR(128) NOT NULL DEFAULT '',
    protocol VARCHAR(16) NOT NULL DEFAULT 'auto' CHECK (protocol IN ('auto', 'quic', 'http2')),
    edge_ip_version VARCHAR(8) NOT NULL DEFAULT 'auto' CHECK (edge_ip_version IN ('auto', '4', '6')),
    ha_connections SMALLINT NOT NULL DEFAULT 4 CHECK (ha_connections BETWEEN 1 AND 8),
    loglevel VARCHAR(16) NOT NULL DEFAULT 'info' CHECK (loglevel IN ('debug', 'info', 'warn', 'error', 'fatal')),
    transport_loglevel VARCHAR(16) NOT NULL DEFAULT 'warn' CHECK (transport_loglevel IN ('debug', 'info', 'warn', 'error', 'fatal')),
    metrics_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    metrics_port INTEGER NOT NULL DEFAULT 2000 CHECK (metrics_port BETWEEN 1024 AND 65535),
    no_autoupdate BOOLEAN NOT NULL DEFAULT TRUE,
    grace_period_seconds INTEGER NOT NULL DEFAULT 30 CHECK (grace_period_seconds BETWEEN 1 AND 300),
    retries INTEGER NOT NULL DEFAULT 5 CHECK (retries BETWEEN 0 AND 100),
    warp_routing_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    connect_timeout_seconds INTEGER NOT NULL DEFAULT 30 CHECK (connect_timeout_seconds BETWEEN 1 AND 300),
    tls_timeout_seconds INTEGER NOT NULL DEFAULT 10 CHECK (tls_timeout_seconds BETWEEN 1 AND 120),
    tcp_keepalive_seconds INTEGER NOT NULL DEFAULT 30 CHECK (tcp_keepalive_seconds BETWEEN 1 AND 600),
    keepalive_connections INTEGER NOT NULL DEFAULT 100 CHECK (keepalive_connections BETWEEN 1 AND 10000),
    keepalive_timeout_seconds INTEGER NOT NULL DEFAULT 90 CHECK (keepalive_timeout_seconds BETWEEN 1 AND 600),
    no_tls_verify BOOLEAN NOT NULL DEFAULT FALSE,
    origin_server_name VARCHAR(255) NOT NULL DEFAULT '',
    http_host_header VARCHAR(255) NOT NULL DEFAULT '',
    disable_chunked_encoding BOOLEAN NOT NULL DEFAULT FALSE,
    proxy_address VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
    ingress_rules JSONB NOT NULL DEFAULT '[{"hostname":"","path":"","service":"http://tyyoj-nginx:7729"}]'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO cloudflared_config (id)
VALUES (1)
ON CONFLICT (id) DO NOTHING;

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

-- Clean up legacy unused schema artifacts & redundant indexes idempotently
ALTER TABLE profiles DROP COLUMN IF EXISTS language_id;
ALTER TABLE comments DROP COLUMN IF EXISTS contest_id;
DROP VIEW IF EXISTS contest_participations;
DROP INDEX IF EXISTS idx_organization_members_org_user;
DROP INDEX IF EXISTS idx_contest_registrations_contest;
ALTER TABLE contests DROP CONSTRAINT IF EXISTS contests_key_key;

-- Active Non-Duplicate Lookup & Scale Composite Indexes
CREATE INDEX IF NOT EXISTS idx_problems_difficulty_rating ON problems(difficulty_rating);
CREATE INDEX IF NOT EXISTS idx_problems_public_code ON problems(is_public, is_organization_private, code);
CREATE INDEX IF NOT EXISTS idx_problem_testcases_pid ON problem_testcases(problem_id, order_index);
CREATE INDEX IF NOT EXISTS idx_submission_testcases_sub_id ON submission_testcases(submission_id);
CREATE INDEX IF NOT EXISTS idx_testcases_problem_pretest ON testcases(problem_id, is_pretest DESC, order_num ASC, id ASC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_submissions_public_id ON submissions(public_id);
CREATE INDEX IF NOT EXISTS idx_submissions_public_id_prefix ON submissions(public_id text_pattern_ops);
CREATE INDEX IF NOT EXISTS idx_submissions_user_problem_verdict ON submissions(user_id, problem_id, verdict);
CREATE INDEX IF NOT EXISTS idx_submissions_problem_submitted ON submissions(problem_id, submitted_at DESC);
CREATE INDEX IF NOT EXISTS idx_submissions_contest_submitted ON submissions(contest_id, submitted_at ASC) WHERE contest_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_submissions_verdict_id ON submissions(verdict, id DESC);
CREATE INDEX IF NOT EXISTS idx_submissions_submitted_id_desc ON submissions(submitted_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_submissions_user_submitted ON submissions(user_id, submitted_at DESC);

CREATE INDEX IF NOT EXISTS idx_profiles_points_desc ON profiles(points DESC, user_id ASC);
CREATE INDEX IF NOT EXISTS idx_profiles_rating_desc ON profiles(rating DESC, user_id ASC);

CREATE INDEX IF NOT EXISTS idx_org_join_requests_org_status ON organization_join_requests(organization_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_org_quota_grants_org_id ON organization_quota_grants(organization_id, start_date);

CREATE INDEX IF NOT EXISTS idx_contests_org_id ON contests(organization_id);
CREATE UNIQUE INDEX IF NOT EXISTS contests_key_active_uidx ON contests(key) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_contests_active_start ON contests(deleted_at, start_time DESC);
CREATE INDEX IF NOT EXISTS idx_contests_auto_system_test
    ON contests(end_time, system_test_status)
    WHERE deleted_at IS NULL AND enable_pretests = TRUE AND auto_system_test = TRUE;
CREATE INDEX IF NOT EXISTS idx_submissions_contest_sys_test
    ON submissions(contest_id, is_virtual, grading_phase, pretest_passed)
    WHERE contest_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_contest_announcements_cid ON contest_announcements(contest_id, date DESC);
CREATE INDEX IF NOT EXISTS idx_contest_clarifications_cid ON contest_clarifications(contest_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_blogs_org_id ON blogs(organization_id);
CREATE INDEX IF NOT EXISTS idx_blogs_feed_order ON blogs(is_sticky DESC, is_pinned DESC, publish_after DESC, id DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_blogs_global_feed ON blogs(is_global, is_public, publish_after DESC) WHERE deleted_at IS NULL AND is_global = TRUE;
CREATE INDEX IF NOT EXISTS idx_blogs_slug_active ON blogs(slug) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_blog_post_authors_user ON blog_post_authors(user_id);
CREATE INDEX IF NOT EXISTS idx_blog_post_tags_tag ON blog_post_tags(tag_id, blog_id);

CREATE INDEX IF NOT EXISTS idx_comments_blog_created ON comments(blog_id, created_at ASC) WHERE blog_id IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_comments_target_created ON comments(target_type, target_id, created_at ASC) WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_media_files_uploader_created ON media_files(uploader_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_avatars_user_created ON user_avatars(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_uploader_status ON upload_sessions(uploader_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_ide_cloud_files_user_pinned_updated ON ide_cloud_files(user_id, is_pinned DESC, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_ide_cloud_files_user_folder ON ide_cloud_files(user_id, folder);

-- Immutable Admin Audit Log, Diff Snapshots & Revert Trail
CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id BIGSERIAL PRIMARY KEY,
    audit_id VARCHAR(32) NOT NULL UNIQUE,
    actor_user_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    actor_username VARCHAR(150) NOT NULL DEFAULT '',
    actor_role VARCHAR(32) NOT NULL DEFAULT '',
    client_ip VARCHAR(64) NOT NULL DEFAULT '',
    action VARCHAR(24) NOT NULL,
    entity_type VARCHAR(64) NOT NULL,
    entity_id VARCHAR(128) NOT NULL,
    entity_label TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    before_snapshot JSONB NULL,
    after_snapshot JSONB NULL,
    changed_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
    revertible BOOLEAN NOT NULL DEFAULT FALSE,
    reverted_from_audit_id VARCHAR(32) NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_admin_audit_logs_action CHECK (action IN ('create', 'update', 'delete', 'revert'))
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created_at
    ON admin_audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_entity
    ON admin_audit_logs(entity_type, entity_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_actor
    ON admin_audit_logs(actor_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_action
    ON admin_audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_audit_id
    ON admin_audit_logs(audit_id);

CREATE INDEX IF NOT EXISTS idx_users_pvp_leaderboard
    ON users(pvp_points DESC, pvp_wins DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_user_daily_checkins_user_date
    ON user_daily_checkins(user_id, checkin_date DESC);
CREATE INDEX IF NOT EXISTS idx_pvp_point_ledger_user_created
    ON pvp_point_ledger(user_id, created_at DESC);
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

CREATE INDEX IF NOT EXISTS idx_media_files_owner_created
    ON media_files(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_media_files_context_created
    ON media_files(source_context, created_at DESC);

-- 5-Channel Realtime Chat, Anti-Cheat Isolation & Moderation Tables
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

INSERT INTO chat_channels (channel_type, channel_key, title)
VALUES ('global', 'global:lobby', 'Global Lobby')
ON CONFLICT (channel_key) DO NOTHING;
