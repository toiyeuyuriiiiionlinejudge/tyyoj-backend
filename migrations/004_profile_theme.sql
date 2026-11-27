-- Migration: 004_profile_theme.sql
-- Description: Persists preferred UI site_theme on user profiles
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS site_theme VARCHAR(20) DEFAULT 'system' NOT NULL;
