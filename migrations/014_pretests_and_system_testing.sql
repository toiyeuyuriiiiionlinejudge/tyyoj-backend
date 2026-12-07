-- Idempotently add Pretest judging configuration on contests, pretest/phase/virtual
-- tracking on submissions and submission_testcases, and pretest indexes.

-- 1. Problem testcase pretest columns (defensive idempotent guard)
ALTER TABLE problem_testcases ADD COLUMN IF NOT EXISTS is_pretest BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE testcases ADD COLUMN IF NOT EXISTS is_pretest BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. Contest pretest & automatic/manual system-test columns
ALTER TABLE contests
    ADD COLUMN IF NOT EXISTS enable_pretests BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS auto_system_test BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS system_test_pretest_passed_only BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS count_pretest_points BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS system_test_status VARCHAR(24) NOT NULL DEFAULT 'idle',
    ADD COLUMN IF NOT EXISTS system_test_started_at TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS system_test_finished_at TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS system_test_total INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS system_test_completed INTEGER NOT NULL DEFAULT 0;

UPDATE contests
SET enable_pretests = TRUE
WHERE run_pretests_only = TRUE AND enable_pretests = FALSE;

ALTER TABLE contests DROP CONSTRAINT IF EXISTS chk_contests_system_test_status;
ALTER TABLE contests ADD CONSTRAINT chk_contests_system_test_status
    CHECK (system_test_status IN ('idle', 'pending', 'running', 'completed', 'failed'));

CREATE INDEX IF NOT EXISTS idx_contests_auto_system_test
    ON contests(end_time, system_test_status)
    WHERE deleted_at IS NULL AND enable_pretests = TRUE AND auto_system_test = TRUE;

-- 3. Submission grading phase, pretest outcome & virtual flag
ALTER TABLE submissions
    ADD COLUMN IF NOT EXISTS grading_phase VARCHAR(16) NOT NULL DEFAULT 'full',
    ADD COLUMN IF NOT EXISTS pretest_passed BOOLEAN NULL,
    ADD COLUMN IF NOT EXISTS include_pretest_points BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS is_virtual BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE submissions DROP CONSTRAINT IF EXISTS chk_submissions_grading_phase;
ALTER TABLE submissions ADD CONSTRAINT chk_submissions_grading_phase
    CHECK (grading_phase IN ('pretest', 'full'));

UPDATE submissions s
SET is_virtual = TRUE
FROM contest_registrations cr
WHERE s.contest_id IS NOT NULL
  AND cr.contest_id = s.contest_id
  AND cr.user_id = s.user_id
  AND cr.is_virtual = TRUE
  AND s.is_virtual = FALSE;

CREATE INDEX IF NOT EXISTS idx_submissions_contest_sys_test
    ON submissions(contest_id, is_virtual, grading_phase, pretest_passed)
    WHERE contest_id IS NOT NULL;

-- 4. Per-testcase pretest attribution
ALTER TABLE submission_testcases
    ADD COLUMN IF NOT EXISTS is_pretest BOOLEAN NOT NULL DEFAULT FALSE;
