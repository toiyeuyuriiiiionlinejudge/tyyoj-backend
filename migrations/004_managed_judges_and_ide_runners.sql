-- Additive schema for 1-to-1 managed Podman Judges and Live Code IDE Runners.
-- Removes unprovisioned baseline placeholder judge so fresh installs start at 0 judges and 0 IDE runners.

ALTER TABLE public.judge_judge
    ADD COLUMN IF NOT EXISTS concurrency INTEGER NOT NULL DEFAULT 2,
    ADD COLUMN IF NOT EXISTS memory_limit_mb INTEGER NOT NULL DEFAULT 2048,
    ADD COLUMN IF NOT EXISTS cpu_limit DOUBLE PRECISION NOT NULL DEFAULT 2.0,
    ADD COLUMN IF NOT EXISTS pids_limit INTEGER NOT NULL DEFAULT 256,
    ADD COLUMN IF NOT EXISTS managed_container BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS desired_state VARCHAR(16) NOT NULL DEFAULT 'running',
    ADD COLUMN IF NOT EXISTS image_ref VARCHAR(255) NOT NULL DEFAULT 'localhost/tyyoj-judge:latest';

UPDATE public.judge_judge
SET concurrency = GREATEST(1, LEAST(32, COALESCE(grading_slots, 2)))
WHERE concurrency = 2 AND COALESCE(grading_slots, 2) <> 2;

DO $$
BEGIN
    ALTER TABLE public.judge_judge
        ADD CONSTRAINT chk_judge_desired_state
        CHECK (desired_state IN ('running', 'stopped'));
EXCEPTION
    WHEN duplicate_object THEN NULL;
END $$;

DELETE FROM public.judge_judge
WHERE name = 'tyyoj-judge-1'
  AND auth_key = 'judge-secret-key-tyyoj'
  AND auth_key_hash IS NULL
  AND COALESCE(container_name, '') = ''
  AND COALESCE(auto_start, FALSE) = FALSE;

CREATE TABLE IF NOT EXISTS public.ide_runners (
    id SERIAL PRIMARY KEY,
    name VARCHAR(64) NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    auth_token VARCHAR(128) NOT NULL,
    container_name VARCHAR(128) NOT NULL UNIQUE,
    endpoint_url VARCHAR(255) NOT NULL,
    concurrency INTEGER NOT NULL DEFAULT 2,
    memory_limit_mb INTEGER NOT NULL DEFAULT 1024,
    cpu_limit DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    pids_limit INTEGER NOT NULL DEFAULT 128,
    auto_start BOOLEAN NOT NULL DEFAULT TRUE,
    desired_state VARCHAR(16) NOT NULL DEFAULT 'running'
        CHECK (desired_state IN ('running', 'stopped')),
    is_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    is_online BOOLEAN NOT NULL DEFAULT FALSE,
    active_jobs INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_at TIMESTAMPTZ NULL,
    last_ping_ms DOUBLE PRECISION NULL,
    last_autostart_attempt_at TIMESTAMPTZ NULL,
    autostart_crash_error_id VARCHAR(64) NULL,
    autostart_crash_reason TEXT NULL,
    autostart_crashed_at TIMESTAMPTZ NULL,
    image_ref VARCHAR(255) NOT NULL DEFAULT 'localhost/tyyoj-ide-runner:latest',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_judge_managed_state
    ON public.judge_judge (managed_container, desired_state, online);

CREATE INDEX IF NOT EXISTS idx_ide_runners_pool
    ON public.ide_runners (is_blocked, is_online, active_jobs, id);
