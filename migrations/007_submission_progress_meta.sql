-- Add idempotent submission progress & summary telemetry columns.

ALTER TABLE submissions
    ADD COLUMN IF NOT EXISTS total_cases INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS passed_cases INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_points DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    ADD COLUMN IF NOT EXISTS compile_error TEXT NOT NULL DEFAULT '';
