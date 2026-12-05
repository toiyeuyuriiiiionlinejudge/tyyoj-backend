-- ============================================================================
-- TYYOJ Incremental Migration 011:
--   1. Profile school & website_url columns + wider default_language (VARCHAR(32))
--   2. Dynamic BASE_URL setting in misc_config
-- ============================================================================

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS school VARCHAR(160) NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS website_url VARCHAR(512) NOT NULL DEFAULT '';
ALTER TABLE profiles ALTER COLUMN default_language TYPE VARCHAR(32);

INSERT INTO misc_config (key, value)
VALUES ('base_url', '')
ON CONFLICT (key) DO NOTHING;
