-- ============================================================================
-- TYYOJ Incremental Migration 005:
--   Add Custom User Background Wallpaper Columns on `profiles`
-- ============================================================================

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS background_url TEXT NOT NULL DEFAULT '';
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS background_opacity SMALLINT NOT NULL DEFAULT 78;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS background_blur SMALLINT NOT NULL DEFAULT 6;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_profiles_background_opacity'
    ) THEN
        ALTER TABLE profiles
            ADD CONSTRAINT chk_profiles_background_opacity
            CHECK (background_opacity BETWEEN 20 AND 95);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_profiles_background_blur'
    ) THEN
        ALTER TABLE profiles
            ADD CONSTRAINT chk_profiles_background_blur
            CHECK (background_blur BETWEEN 0 AND 24);
    END IF;
END $$;
