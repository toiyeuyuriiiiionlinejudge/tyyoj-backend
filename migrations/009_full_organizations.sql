-- Migration: 009_full_organizations.sql
-- Description: Complete organization subsystem (admins, members, join requests, quota grants, and tags)

-- 1. Extend organizations table
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS short_name VARCHAR(32) NOT NULL DEFAULT '';
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS is_open BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS is_unlisted BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS paid_credit DOUBLE PRECISION NOT NULL DEFAULT 0.0;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS current_consumed_credit DOUBLE PRECISION NOT NULL DEFAULT 0.0;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS notice TEXT NOT NULL DEFAULT '';
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS logo_override_image TEXT NOT NULL DEFAULT '';
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS max_size INTEGER NULL;

UPDATE organizations SET access_code = '' WHERE access_code IS NULL;
ALTER TABLE organizations ALTER COLUMN access_code TYPE VARCHAR(64);
ALTER TABLE organizations ALTER COLUMN access_code SET DEFAULT '';
ALTER TABLE organizations ALTER COLUMN access_code SET NOT NULL;

-- 2. Organization Administrators
CREATE TABLE IF NOT EXISTS organization_admins (
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (organization_id, user_id)
);

-- Backfill existing organization_members.is_admin rows into organization_admins
INSERT INTO organization_admins (organization_id, user_id)
SELECT organization_id, user_id
FROM organization_members
WHERE is_admin = TRUE
ON CONFLICT (organization_id, user_id) DO NOTHING;

-- 3. Organization Members (created in 002, ensure joined_at & PK/unique constraint)
ALTER TABLE organization_members ADD COLUMN IF NOT EXISTS joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
CREATE INDEX IF NOT EXISTS idx_organization_members_org_user ON organization_members(organization_id, user_id);

-- 4. Organization Join Requests
CREATE TABLE IF NOT EXISTS organization_join_requests (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message TEXT NOT NULL DEFAULT '',
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_by BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ NULL
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_org_join_requests_status') THEN
        ALTER TABLE organization_join_requests
            ADD CONSTRAINT chk_org_join_requests_status
            CHECK (status IN ('pending', 'approved', 'rejected'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_org_join_requests_org_status ON organization_join_requests(organization_id, status, created_at DESC);

-- 5. Organization Quota Grants
CREATE TABLE IF NOT EXISTS organization_quota_grants (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    start_date DATE NOT NULL,
    end_date DATE NOT NULL,
    additional_problems INTEGER NOT NULL DEFAULT 0,
    additional_storage_gb DOUBLE PRECISION NOT NULL DEFAULT 0.0
);

CREATE INDEX IF NOT EXISTS idx_org_quota_grants_org_id ON organization_quota_grants(organization_id, start_date);

-- 6. Organization Problem Tags
CREATE TABLE IF NOT EXISTS organization_problem_tags (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(64) NOT NULL,
    slug VARCHAR(64) NOT NULL,
    UNIQUE(organization_id, slug)
);

-- 7. Link contests & blogs optionally to organizations
ALTER TABLE contests ADD COLUMN IF NOT EXISTS organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL;
ALTER TABLE blogs ADD COLUMN IF NOT EXISTS organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_contests_org_id ON contests(organization_id);
CREATE INDEX IF NOT EXISTS idx_blogs_org_id ON blogs(organization_id);
