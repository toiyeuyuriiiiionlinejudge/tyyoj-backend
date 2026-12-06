-- Idempotently support nullable/unrated problem difficulty_rating (NULL | 1..4000),
-- custom checker compilation metadata, and 64-char SHA-256 submission public_id hashes.

-- 1. Nullable problems.difficulty_rating (Unrated = NULL)
ALTER TABLE problems DROP CONSTRAINT IF EXISTS chk_problems_difficulty_rating;
ALTER TABLE problems ALTER COLUMN difficulty_rating DROP NOT NULL;
ALTER TABLE problems ALTER COLUMN difficulty_rating SET DEFAULT NULL;
UPDATE problems SET difficulty_rating = NULL WHERE difficulty_rating IS NOT NULL AND difficulty_rating <= 0;
ALTER TABLE problems ADD CONSTRAINT chk_problems_difficulty_rating
    CHECK (difficulty_rating IS NULL OR (difficulty_rating BETWEEN 1 AND 4000));

-- 2. Custom checker compile validation columns + 'custom' checker value on problem_data
ALTER TABLE problem_data DROP CONSTRAINT IF EXISTS chk_problem_data_checker;
ALTER TABLE problem_data ADD CONSTRAINT chk_problem_data_checker
    CHECK (checker IN ('standard', 'floats', 'floatsabs', 'floatsrel', 'identical', 'bridged', 'themis', 'custom'));
ALTER TABLE problem_data ADD COLUMN IF NOT EXISTS checker_status VARCHAR(32) NOT NULL DEFAULT 'none';
ALTER TABLE problem_data ADD COLUMN IF NOT EXISTS checker_compile_log TEXT NOT NULL DEFAULT '';
ALTER TABLE problem_data ADD COLUMN IF NOT EXISTS checker_updated_at TIMESTAMPTZ NULL;
ALTER TABLE problem_data DROP CONSTRAINT IF EXISTS chk_problem_data_checker_status;
ALTER TABLE problem_data ADD CONSTRAINT chk_problem_data_checker_status
    CHECK (checker_status IN ('none', 'compiled', 'error', 'pending'));

-- 3. 64-character lowercase hex public_id on submissions (GitHub-style 7-char prefix + full hash lookup)
ALTER TABLE submissions ADD COLUMN IF NOT EXISTS public_id VARCHAR(64);
UPDATE submissions
SET public_id = encode(
    sha256(('tyyoj-sub:' || id::text || ':' || submitted_at::text || ':' || gen_random_uuid()::text)::bytea),
    'hex'
)
WHERE public_id IS NULL OR length(public_id) <> 64;
ALTER TABLE submissions ALTER COLUMN public_id SET NOT NULL;
ALTER TABLE submissions ALTER COLUMN public_id SET DEFAULT encode(
    sha256(('tyyoj-sub:' || gen_random_uuid()::text || ':' || clock_timestamp()::text)::bytea),
    'hex'
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_submissions_public_id ON submissions(public_id);
CREATE INDEX IF NOT EXISTS idx_submissions_public_id_prefix ON submissions(public_id text_pattern_ops);
