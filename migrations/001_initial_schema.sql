-- Migration: 001_initial_schema.sql
-- Description: Initial TYYOJ PostgreSQL schema (derived from VNOI Online Judge and DMOJ Contributors)

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(150) UNIQUE NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    is_staff BOOLEAN DEFAULT FALSE NOT NULL,
    is_superuser BOOLEAN DEFAULT FALSE NOT NULL,
    date_joined TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    id SERIAL PRIMARY KEY,
    user_id INT UNIQUE REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    display_rank VARCHAR(50) DEFAULT 'user' NOT NULL,
    points DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    rating INT DEFAULT 1500 NOT NULL,
    about TEXT DEFAULT '' NOT NULL,
    timezone VARCHAR(50) DEFAULT 'Asia/Ho_Chi_Minh' NOT NULL,
    language_id INT DEFAULT 1 NOT NULL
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
    backup_codes TEXT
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
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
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

CREATE TABLE IF NOT EXISTS contests (
    id SERIAL PRIMARY KEY,
    key VARCHAR(50) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    description TEXT DEFAULT '' NOT NULL,
    start_time TIMESTAMPTZ NOT NULL,
    end_time TIMESTAMPTZ NOT NULL,
    format VARCHAR(50) DEFAULT 'tyyoj' NOT NULL,
    is_frozen BOOLEAN DEFAULT FALSE NOT NULL,
    is_rated BOOLEAN DEFAULT TRUE NOT NULL,
    access_code VARCHAR(50)
);

CREATE TABLE IF NOT EXISTS contest_problems (
    contest_id INT REFERENCES contests(id) ON DELETE CASCADE NOT NULL,
    problem_id INT REFERENCES problems(id) ON DELETE CASCADE NOT NULL,
    letter VARCHAR(10) NOT NULL,
    points INT DEFAULT 100 NOT NULL,
    PRIMARY KEY(contest_id, problem_id)
);

CREATE TABLE IF NOT EXISTS submissions (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    problem_id INT REFERENCES problems(id) ON DELETE CASCADE NOT NULL,
    contest_id INT REFERENCES contests(id) ON DELETE SET NULL,
    language VARCHAR(50) NOT NULL,
    source_code TEXT NOT NULL,
    verdict VARCHAR(10) DEFAULT 'QU' NOT NULL,
    points DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    time_taken DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    memory_taken INT DEFAULT 0 NOT NULL,
    submitted_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS languages (
    id SERIAL PRIMARY KEY,
    key VARCHAR(50) UNIQUE NOT NULL,
    name VARCHAR(100) NOT NULL,
    short_name VARCHAR(50) NOT NULL,
    common_name VARCHAR(50) NOT NULL,
    ace_mode VARCHAR(50) DEFAULT 'c_cpp' NOT NULL
);

CREATE TABLE IF NOT EXISTS navbar (
    id SERIAL PRIMARY KEY,
    key VARCHAR(50) NOT NULL,
    label VARCHAR(100) NOT NULL,
    path VARCHAR(255) NOT NULL,
    order_num INT NOT NULL
);

-- Seed all 33 canonical RBAC permissions
INSERT INTO permissions (codename, name) VALUES
('edit_all_post', 'Edit all posts'),
('override_comment_lock', 'Override comment lock'),
('see_private_contest', 'See private contests'),
('edit_own_contest', 'Edit own contests'),
('edit_all_contest', 'Edit all contests'),
('clone_contest', 'Clone contest'),
('moss_contest', 'MOSS contest'),
('contest_rating', 'Rate contests'),
('contest_access_code', 'Contest access codes'),
('create_private_contest', 'Create private contest'),
('change_user', 'Change user details'),
('view_organization', 'View organizations'),
('edit_all_organization', 'Edit all organizations'),
('change_submission', 'Rejudge/edit submissions'),
('see_private_submission', 'See private submissions'),
('resubmit_other', 'Resubmit other user code'),
('see_all_submission', 'See all submissions in contest'),
('edit_own_problem', 'Edit own problems'),
('edit_all_problem', 'Edit all problems'),
('see_private_problem', 'See private problems'),
('change_public_visibility', 'Change public visibility'),
('pdf_statement', 'Generate PDF statements'),
('view_signals', 'View system signals'),
('test_problem', 'Test problem testcases'),
('download_problem', 'Download problem data'),
('clone_problem', 'Clone problems'),
('post_ticket', 'Create help tickets'),
('view_ticket', 'View help tickets'),
('reply_ticket', 'Reply to help tickets'),
('manage_ticket', 'Manage and assign tickets'),
('admin_impersonate', 'Staff user impersonation'),
('manage_api_tokens', 'Manage API tokens'),
('manage_judges', 'Manage judge daemon connections')
ON CONFLICT (codename) DO NOTHING;
