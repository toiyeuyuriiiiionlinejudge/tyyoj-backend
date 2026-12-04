-- ============================================================================
-- TYYOJ Incremental Migration 002:
--   1. Administrative Account & Extended Profile / Moderation Columns
--   2. RBAC Permission Groups (`auth_groups`, `group_permissions`, `user_groups`)
--   3. One-Time Initial Owner Bootstrap Backfill Lock (`misc_config`)
-- ============================================================================

-- 1. Extended User Identity & Telemetry Columns
ALTER TABLE users ADD COLUMN IF NOT EXISTS first_name VARCHAR(150) NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_name VARCHAR(150) NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login TIMESTAMPTZ NULL;

-- 2. Extended Profile, Preferences, Moderation & Security Columns
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS display_name_override VARCHAR(150) NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS badges TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS display_badge VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS last_access_time TIMESTAMPTZ NULL;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS last_ip VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS comment_mute BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS is_unlisted BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS allow_tagging BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS internal_notes TEXT NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS ban_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS ip_allowlist TEXT NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS current_contest_id BIGINT NULL REFERENCES contests(id) ON DELETE SET NULL;

-- Backfill profiles.comment_mute from legacy users.is_muted
UPDATE profiles p
SET comment_mute = TRUE
FROM users u
WHERE p.user_id = u.id
  AND u.is_muted = TRUE
  AND p.comment_mute = FALSE;

-- 3. RBAC Groups & Group Permissions
CREATE TABLE IF NOT EXISTS auth_groups (
    id SERIAL PRIMARY KEY,
    name VARCHAR(150) UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS group_permissions (
    group_id INT NOT NULL REFERENCES auth_groups(id) ON DELETE CASCADE,
    permission_id INT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_groups (
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id INT NOT NULL REFERENCES auth_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);

-- 4. Granular User/Profile/Group Permissions
INSERT INTO permissions (codename, name) VALUES
    ('view_user', 'View user details'),
    ('add_user', 'Add user'),
    ('delete_user', 'Delete user'),
    ('change_profile', 'Change user profile'),
    ('view_group', 'View RBAC groups'),
    ('add_group', 'Add RBAC group'),
    ('change_group', 'Change RBAC group'),
    ('delete_group', 'Delete RBAC group')
ON CONFLICT (codename) DO NOTHING;

-- 5. Backfill One-Time Initial Owner Bootstrap Lock for existing DBs
INSERT INTO misc_config (key, value)
SELECT 'initial_owner_bootstrapped', 'true'
WHERE EXISTS (SELECT 1 FROM users WHERE admin_tier = 'owner')
ON CONFLICT (key) DO NOTHING;

-- 6. Scale Indexes
CREATE INDEX IF NOT EXISTS idx_profiles_unlisted ON profiles(is_unlisted);
CREATE INDEX IF NOT EXISTS idx_users_admin_tier ON users(admin_tier);
CREATE INDEX IF NOT EXISTS idx_user_groups_user ON user_groups(user_id);
CREATE INDEX IF NOT EXISTS idx_group_permissions_group ON group_permissions(group_id);
