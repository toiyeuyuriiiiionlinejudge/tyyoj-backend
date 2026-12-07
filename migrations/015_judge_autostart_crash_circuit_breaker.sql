-- Idempotent migration: per-judge auto-start watchdog configuration & crash circuit breaker tracking

ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS auto_start BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS container_name VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS auto_start_disabled_by_crash BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS last_auto_start_at TIMESTAMPTZ NULL;
ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS last_crash_at TIMESTAMPTZ NULL;
ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS last_crash_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE judge_judge ADD COLUMN IF NOT EXISTS last_crash_error_id VARCHAR(32) NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_judge_judge_auto_start
    ON judge_judge (auto_start)
    WHERE auto_start = TRUE;
