ALTER TABLE public.profiles
    ADD COLUMN IF NOT EXISTS holiday_effects_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS priority_contest_id INTEGER NULL REFERENCES public.contests(id) ON DELETE SET NULL;

ALTER TABLE public.contests
    ADD COLUMN IF NOT EXISTS is_official BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_contests_official_active
    ON public.contests (start_time, end_time)
    WHERE is_official = TRUE;

CREATE INDEX IF NOT EXISTS idx_profiles_priority_contest
    ON public.profiles (priority_contest_id)
    WHERE priority_contest_id IS NOT NULL;

ALTER TABLE public.upload_sessions
    ADD COLUMN IF NOT EXISTS received_chunk_meta JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS staging_path TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

ALTER TABLE public.upload_sessions
    DROP CONSTRAINT IF EXISTS upload_sessions_chunk_size_check,
    ADD CONSTRAINT upload_sessions_chunk_size_check CHECK (chunk_size >= 65536 AND chunk_size <= 16777216);

ALTER TABLE public.upload_sessions
    DROP CONSTRAINT IF EXISTS upload_sessions_purpose_check,
    ADD CONSTRAINT upload_sessions_purpose_check CHECK (purpose IN ('media', 'problem_data', 'problem_testdata', 'generic'));

ALTER TABLE public.upload_sessions
    DROP CONSTRAINT IF EXISTS upload_sessions_status_check,
    ADD CONSTRAINT upload_sessions_status_check CHECK (status IN ('uploading', 'completed', 'canceled', 'expired', 'failed'));

CREATE INDEX IF NOT EXISTS idx_upload_sessions_expires_at
    ON public.upload_sessions (expires_at)
    WHERE status = 'uploading';
