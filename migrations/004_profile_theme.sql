-- Migration 004: Add site_theme column to user profiles for theme preference persistence
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS site_theme VARCHAR(20) DEFAULT 'system' NOT NULL;
