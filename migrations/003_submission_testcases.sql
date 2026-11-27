-- Migration: 003_submission_testcases.sql
-- Description: Per-testcase verdicts, points, runtime, memory, and feedback telemetry table
CREATE TABLE IF NOT EXISTS submission_testcases (
    id SERIAL PRIMARY KEY,
    submission_id INT REFERENCES submissions(id) ON DELETE CASCADE NOT NULL,
    testcase_id INT,
    verdict VARCHAR(10) NOT NULL,
    points DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    time_taken DOUBLE PRECISION DEFAULT 0.0 NOT NULL,
    memory_taken INT DEFAULT 0 NOT NULL,
    stdout TEXT,
    stderr TEXT
);

CREATE INDEX IF NOT EXISTS idx_submission_testcases_sub_id ON submission_testcases(submission_id);
