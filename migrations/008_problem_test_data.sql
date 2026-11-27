-- Migration: 008_problem_test_data.sql
-- Description: Problem test-data archive metadata, YAML configuration, and ordered test case records
CREATE TABLE IF NOT EXISTS problem_data (
    problem_id BIGINT PRIMARY KEY REFERENCES problems(id) ON DELETE CASCADE,
    zip_filename TEXT NOT NULL DEFAULT '',
    zip_size BIGINT NOT NULL DEFAULT 0,
    archive_format VARCHAR(32) NOT NULL DEFAULT 'auto',
    grader VARCHAR(32) NOT NULL DEFAULT 'standard',
    io_method VARCHAR(32) NOT NULL DEFAULT 'standard',
    io_input_file VARCHAR(128) NOT NULL DEFAULT '',
    io_output_file VARCHAR(128) NOT NULL DEFAULT '',
    checker VARCHAR(64) NOT NULL DEFAULT 'standard',
    checker_args TEXT NOT NULL DEFAULT '',
    custom_checker_file TEXT NOT NULL DEFAULT '',
    output_limit_length BIGINT NULL,
    archive_files TEXT[] NOT NULL DEFAULT '{}',
    generated_yaml TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_problem_data_archive_format') THEN
        ALTER TABLE problem_data
            ADD CONSTRAINT chk_problem_data_archive_format
            CHECK (archive_format IN ('auto', 'themis', 'codeforces'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_problem_data_grader') THEN
        ALTER TABLE problem_data
            ADD CONSTRAINT chk_problem_data_grader
            CHECK (grader IN ('standard', 'interactive', 'communication', 'signature', 'output_only', 'bridged'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_problem_data_io_method') THEN
        ALTER TABLE problem_data
            ADD CONSTRAINT chk_problem_data_io_method
            CHECK (io_method IN ('standard', 'file'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_problem_data_checker') THEN
        ALTER TABLE problem_data
            ADD CONSTRAINT chk_problem_data_checker
            CHECK (checker IN ('standard', 'floats', 'floatsabs', 'floatsrel', 'identical', 'bridged', 'themis'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS problem_testcases (
    id BIGSERIAL PRIMARY KEY,
    problem_id BIGINT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    order_index INTEGER NOT NULL,
    case_type VARCHAR(16) NOT NULL DEFAULT 'normal',
    input_file TEXT NOT NULL DEFAULT '',
    output_file TEXT NOT NULL DEFAULT '',
    points DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    is_pretest BOOLEAN NOT NULL DEFAULT FALSE,
    batch_number INTEGER NOT NULL DEFAULT 0
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_problem_testcases_case_type') THEN
        ALTER TABLE problem_testcases
            ADD CONSTRAINT chk_problem_testcases_case_type
            CHECK (case_type IN ('normal', 'batch_start', 'batch_end'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_problem_testcases_pid ON problem_testcases(problem_id, order_index);
