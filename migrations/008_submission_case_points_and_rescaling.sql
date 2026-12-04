-- Separate raw judge testcase points (case_points, case_total) from problem-scaled
-- scores (submissions.points, max_points = problems.points) and reconcile existing rows.

ALTER TABLE submissions
    ADD COLUMN IF NOT EXISTS case_points DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    ADD COLUMN IF NOT EXISTS case_total DOUBLE PRECISION NOT NULL DEFAULT 0.0;

WITH raw_totals AS (
    SELECT p.id AS problem_id,
           p.points::double precision AS problem_points,
           p.partial_points,
           COALESCE(
               NULLIF((
                   SELECT SUM(CASE
                       WHEN pt.case_type = 'batch_start' THEN GREATEST(pt.points, 0.0)
                       WHEN pt.case_type = 'normal' AND pt.batch_number = 0 THEN GREATEST(pt.points, 0.0)
                       ELSE 0.0
                   END)
                   FROM problem_testcases pt
                   WHERE pt.problem_id = p.id
               ), 0.0),
               NULLIF((
                   SELECT SUM(GREATEST(tc.points::double precision, 0.0))
                   FROM testcases tc
                   WHERE tc.problem_id = p.id
               ), 0.0),
               p.points::double precision
           ) AS resolved_case_total
    FROM problems p
),
sub_case_earned AS (
    SELECT st.submission_id,
           SUM(GREATEST(st.points, 0.0)) AS earned_case_points,
           COUNT(*) AS evaluated_cases,
           SUM(CASE WHEN st.verdict = 'AC' THEN 1 ELSE 0 END) AS ac_cases
    FROM submission_testcases st
    GROUP BY st.submission_id
),
computed AS (
    SELECT s.id AS sub_id,
           rt.problem_points AS new_max_points,
           CASE
               WHEN s.verdict IN ('QU', 'AB', 'CI') THEN COALESCE(NULLIF(s.case_total, 0.0), rt.resolved_case_total)
               WHEN sce.submission_id IS NOT NULL THEN rt.resolved_case_total
               ELSE COALESCE(NULLIF(s.case_total, 0.0), rt.problem_points)
           END AS new_case_total,
           CASE
               WHEN s.verdict IN ('QU', 'AB', 'CI', 'CE') THEN 0.0
               WHEN sce.submission_id IS NOT NULL THEN sce.earned_case_points
               WHEN s.case_points > 0.0 THEN s.case_points
               ELSE s.points
           END AS new_case_points,
           CASE
               WHEN sce.submission_id IS NOT NULL AND s.total_cases <= 0 THEN sce.evaluated_cases::integer
               ELSE s.total_cases
           END AS new_total_cases,
           CASE
               WHEN sce.submission_id IS NOT NULL AND s.passed_cases = 0 AND sce.ac_cases > 0 THEN sce.ac_cases::integer
               ELSE s.passed_cases
           END AS new_passed_cases,
           CASE
               WHEN s.verdict IN ('QU', 'AB', 'CI', 'CE') THEN 0.0
               WHEN NOT rt.partial_points THEN CASE WHEN s.verdict = 'AC' THEN rt.problem_points ELSE 0.0 END
               WHEN sce.submission_id IS NOT NULL AND rt.resolved_case_total > 0.0 THEN
                   ROUND((LEAST(GREATEST(sce.earned_case_points / rt.resolved_case_total, 0.0), 1.0) * rt.problem_points)::numeric, 2)::double precision
               WHEN s.case_total > 0.0 AND s.case_points >= 0.0 THEN
                   ROUND((LEAST(GREATEST(s.case_points / s.case_total, 0.0), 1.0) * rt.problem_points)::numeric, 2)::double precision
               WHEN s.verdict = 'AC' THEN rt.problem_points
               ELSE LEAST(GREATEST(s.points, 0.0), rt.problem_points)
           END AS new_points
    FROM submissions s
    JOIN raw_totals rt ON rt.problem_id = s.problem_id
    LEFT JOIN sub_case_earned sce ON sce.submission_id = s.id
)
UPDATE submissions s
SET max_points = c.new_max_points,
    case_total = c.new_case_total,
    case_points = c.new_case_points,
    total_cases = c.new_total_cases,
    passed_cases = c.new_passed_cases,
    points = c.new_points
FROM computed c
WHERE s.id = c.sub_id;

WITH best_per_problem AS (
    SELECT s.user_id,
           s.problem_id,
           MAX(LEAST(GREATEST(s.points, 0.0), p.points::double precision)) AS best_pts
    FROM submissions s
    JOIN problems p ON p.id = s.problem_id
    WHERE s.verdict NOT IN ('QU', 'AB', 'CI')
      AND p.is_public = TRUE
      AND p.is_organization_private = FALSE
    GROUP BY s.user_id, s.problem_id
),
ranked_scores AS (
    SELECT user_id,
           best_pts,
           ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY best_pts DESC, problem_id ASC) - 1 AS idx
    FROM best_per_problem
),
user_totals AS (
    SELECT user_id,
           ROUND(SUM(best_pts)::numeric, 2)::double precision AS total_points,
           ROUND(SUM(best_pts * POWER(0.95::double precision, idx))::numeric, 2)::double precision AS perf_points
    FROM ranked_scores
    GROUP BY user_id
)
UPDATE profiles pr
SET points = ut.total_points,
    performance_points = ut.perf_points
FROM user_totals ut
WHERE pr.user_id = ut.user_id;
