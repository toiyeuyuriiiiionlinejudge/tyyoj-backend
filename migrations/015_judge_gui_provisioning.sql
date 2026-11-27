-- Migration: 015_judge_gui_provisioning.sql
-- Description: SHA-256 auth key verifier columns on judge_judge for GUI creation & rotation

ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS auth_key_hash CHAR(64) NULL;
ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS auth_key_prefix VARCHAR(16) NOT NULL DEFAULT '';
