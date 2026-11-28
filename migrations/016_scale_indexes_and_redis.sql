-- Migration: 016_scale_indexes_and_redis.sql
-- Description: Composite indexes for high-concurrency submission, scoreboard, testcase, and ranking queries.

CREATE INDEX IF NOT EXISTS idx_submissions_user_problem_verdict
    ON submissions(user_id, problem_id, verdict);

CREATE INDEX IF NOT EXISTS idx_submissions_problem_submitted
    ON submissions(problem_id, submitted_at DESC);

CREATE INDEX IF NOT EXISTS idx_submissions_contest_submitted
    ON submissions(contest_id, submitted_at ASC)
    WHERE contest_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_submissions_verdict_id
    ON submissions(verdict, id DESC);

CREATE INDEX IF NOT EXISTS idx_submissions_submitted_id_desc
    ON submissions(submitted_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_submissions_user_submitted
    ON submissions(user_id, submitted_at DESC);

CREATE INDEX IF NOT EXISTS idx_testcases_problem_pretest
    ON testcases(problem_id, is_pretest DESC, order_num ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_profiles_points_desc
    ON profiles(points DESC, user_id ASC);

CREATE INDEX IF NOT EXISTS idx_profiles_rating_desc
    ON profiles(rating DESC, user_id ASC);

CREATE INDEX IF NOT EXISTS idx_problems_public_code
    ON problems(is_public, is_organization_private, code);
