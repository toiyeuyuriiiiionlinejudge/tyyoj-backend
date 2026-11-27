-- Migration: 002_remediation_schema.sql
-- Description: Adds full RBAC, object-level columns, organizations, community, tickets, and audit tables

-- 1. User flags
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_banned BOOLEAN DEFAULT FALSE NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_muted BOOLEAN DEFAULT FALSE NOT NULL;

-- 2. Organizations
CREATE TABLE IF NOT EXISTS organizations (
    id SERIAL PRIMARY KEY,
    slug VARCHAR(100) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    about TEXT DEFAULT '' NOT NULL,
    access_code VARCHAR(50),
    max_members INT DEFAULT 100 NOT NULL,
    max_problems INT DEFAULT 50 NOT NULL,
    max_monthly_submissions INT DEFAULT 1000 NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

CREATE TABLE IF NOT EXISTS organization_members (
    id SERIAL PRIMARY KEY,
    organization_id INT REFERENCES organizations(id) ON DELETE CASCADE NOT NULL,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    is_admin BOOLEAN DEFAULT FALSE NOT NULL,
    joined_at TIMESTAMPTZ DEFAULT NOW() NOT NULL,
    UNIQUE(organization_id, user_id)
);

-- 3. Problems object-level flags
ALTER TABLE problems ADD COLUMN IF NOT EXISTS is_organization_private BOOLEAN DEFAULT FALSE NOT NULL;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS organization_id INT REFERENCES organizations(id) ON DELETE SET NULL;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS allow_source_access BOOLEAN DEFAULT TRUE NOT NULL;

-- 4. Contests object-level flags & registrations
ALTER TABLE contests ADD COLUMN IF NOT EXISTS is_private BOOLEAN DEFAULT FALSE NOT NULL;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS freeze_time TIMESTAMPTZ;
ALTER TABLE contests ADD COLUMN IF NOT EXISTS organization_id INT REFERENCES organizations(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS contest_registrations (
    id SERIAL PRIMARY KEY,
    contest_id INT REFERENCES contests(id) ON DELETE CASCADE NOT NULL,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    is_virtual BOOLEAN DEFAULT FALSE NOT NULL,
    virtual_start_time TIMESTAMPTZ,
    registered_at TIMESTAMPTZ DEFAULT NOW() NOT NULL,
    UNIQUE(contest_id, user_id)
);

-- 5. Blogs & Announcements
CREATE TABLE IF NOT EXISTS blogs (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL,
    is_pinned BOOLEAN DEFAULT FALSE NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

-- 6. Threaded Comments & Comment Locks
CREATE TABLE IF NOT EXISTS comments (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    problem_id INT REFERENCES problems(id) ON DELETE CASCADE,
    contest_id INT REFERENCES contests(id) ON DELETE CASCADE,
    blog_id INT REFERENCES blogs(id) ON DELETE CASCADE,
    parent_id INT REFERENCES comments(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    score INT DEFAULT 0 NOT NULL,
    is_locked BOOLEAN DEFAULT FALSE NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

-- 7. Help & Support Tickets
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

-- 8. URL Shortener
CREATE TABLE IF NOT EXISTS short_urls (
    id SERIAL PRIMARY KEY,
    code VARCHAR(32) UNIQUE NOT NULL,
    target_url TEXT NOT NULL,
    clicks INT DEFAULT 0 NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

-- 9. Audit Logs (Impersonation, staff actions, rejudges)
CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    actor_id INT REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(50) NOT NULL,
    target_id INT,
    details JSONB DEFAULT '{}'::jsonb NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

-- 10. Ensure all 33 canonical RBAC permissions are populated
INSERT INTO permissions (codename, name) VALUES
('edit_all_post', 'Edit all posts'),
('override_comment_lock', 'Override comment lock'),
('view_all_user_comment', 'View all user comments'),
('see_private_contest', 'See private contests'),
('edit_own_contest', 'Edit own contests'),
('edit_all_contest', 'Edit all contests'),
('clone_contest', 'Clone contest'),
('moss_contest', 'MOSS contest'),
('contest_rating', 'Rate contest'),
('contest_balloons', 'Access balloons'),
('see_private_problem', 'See private problems'),
('edit_own_problem', 'Edit own problems'),
('edit_all_problem', 'Edit all problems'),
('clone_problem', 'Clone problem'),
('moss_problem', 'MOSS problem'),
('change_public_visibility', 'Change problem visibility'),
('create_org_problem', 'Create org problem'),
('view_all_submission', 'View all submissions'),
('rejudge_submission', 'Rejudge submission'),
('abort_submission', 'Abort submission'),
('ban_user', 'Ban user'),
('mute_user', 'Mute user'),
('change_user_notes', 'Edit user notes'),
('impersonate_user', 'Impersonate user'),
('view_judge', 'View judge status'),
('change_judge', 'Manage judge servers'),
('can_upload_image', 'Upload media'),
('view_signals', 'View system signals'),
('test_problem', 'Test problem testcases'),
('download_problem', 'Download problem data'),
('post_ticket', 'Create help tickets'),
('view_ticket', 'View help tickets'),
('reply_ticket', 'Reply to help tickets'),
('manage_ticket', 'Manage and assign tickets'),
('manage_api_tokens', 'Manage API tokens')
ON CONFLICT (codename) DO NOTHING;
