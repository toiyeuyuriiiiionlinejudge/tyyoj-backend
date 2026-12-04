-- Add explicit short_circuit flag default, configurable submission detail
-- testcase visibility on problems and contests, rejudge metadata, and
-- per-testcase diagnostic preview/checker feedback columns.

ALTER TABLE problems
    ADD COLUMN IF NOT EXISTS short_circuit BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS testcase_visibility VARCHAR(32) NOT NULL DEFAULT 'case_verdict_only';

ALTER TABLE problems
    ALTER COLUMN short_circuit SET DEFAULT FALSE,
    ALTER COLUMN testcase_visibility SET DEFAULT 'case_verdict_only';

ALTER TABLE problems DROP CONSTRAINT IF EXISTS problems_tc_vis_check;
ALTER TABLE problems
    ADD CONSTRAINT problems_tc_vis_check
    CHECK (testcase_visibility IN (
        'summary_only',
        'subtask_only',
        'case_verdict_only',
        'full_detail',
        'authors',
        'everyone',
        'hidden'
    ));

-- Upgrade existing default 'authors' visibility problems to 'case_verdict_only'
-- (preserving 'hidden' result visibility if explicitly configured).
UPDATE problems
SET testcase_visibility = CASE
    WHEN testcase_result_visibility = 'hidden' THEN 'summary_only'
    WHEN testcase_result_visibility = 'summary' THEN 'subtask_only'
    ELSE 'case_verdict_only'
END
WHERE testcase_visibility = 'authors';

ALTER TABLE contests
    ADD COLUMN IF NOT EXISTS testcase_visibility VARCHAR(32) NOT NULL DEFAULT 'inherit';

ALTER TABLE contests
    ALTER COLUMN testcase_visibility SET DEFAULT 'inherit';

ALTER TABLE contests DROP CONSTRAINT IF EXISTS chk_contests_testcase_visibility;
ALTER TABLE contests
    ADD CONSTRAINT chk_contests_testcase_visibility
    CHECK (testcase_visibility IN (
        'inherit',
        'summary_only',
        'subtask_only',
        'case_verdict_only',
        'full_detail'
    ));

ALTER TABLE submissions
    ADD COLUMN IF NOT EXISTS judge_name VARCHAR(100) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rejudged_at TIMESTAMPTZ NULL;

ALTER TABLE submission_testcases
    ADD COLUMN IF NOT EXISTS case_number INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS batch_id INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_points DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    ADD COLUMN IF NOT EXISTS checker_feedback TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS input_preview TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS expected_preview TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS output_preview TEXT NOT NULL DEFAULT '';
