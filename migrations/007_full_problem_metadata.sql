-- Migration: 007_full_problem_metadata.sql
-- Description: Full admin problem metadata, difficulty stars, visibility policies, roles, bans, and taxonomy

ALTER TABLE problems ADD COLUMN IF NOT EXISTS difficulty SMALLINT NOT NULL DEFAULT 1;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS is_manually_managed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS publish_date TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE problems ADD COLUMN IF NOT EXISTS is_organization_private BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS organization_id BIGINT NULL REFERENCES organizations(id) ON DELETE SET NULL;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS submission_source_visibility VARCHAR(32) NOT NULL DEFAULT 'global';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS testcase_visibility VARCHAR(32) NOT NULL DEFAULT 'authors';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS testcase_result_visibility VARCHAR(32) NOT NULL DEFAULT 'all';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS allow_view_feedback BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS allow_full_markdown BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS pdf_url TEXT NOT NULL DEFAULT '';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS license VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS partial_points BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS short_circuit BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE problems ADD COLUMN IF NOT EXISTS problem_group VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS problem_types TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS problem_tags TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE problems ADD COLUMN IF NOT EXISTS allowed_languages TEXT[] NOT NULL DEFAULT '{"CPP14","C11","PAS","PP","PY3","JAVA"}';

DO $$
BEGIN
    ALTER TABLE problems ALTER COLUMN organization_id TYPE BIGINT;
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
    ALTER TABLE problems ADD CONSTRAINT problems_difficulty_check CHECK (difficulty BETWEEN 1 AND 5);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
    ALTER TABLE problems ADD CONSTRAINT problems_sub_source_vis_check CHECK (submission_source_visibility IN ('global', 'always', 'after_ac', 'hidden'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
    ALTER TABLE problems ADD CONSTRAINT problems_tc_vis_check CHECK (testcase_visibility IN ('authors', 'everyone', 'hidden'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$
BEGIN
    ALTER TABLE problems ADD CONSTRAINT problems_tc_res_vis_check CHECK (testcase_result_visibility IN ('all', 'summary', 'hidden'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS problem_groups (
    id SERIAL PRIMARY KEY,
    name VARCHAR(128) UNIQUE NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);

INSERT INTO problem_groups (name, description) VALUES
('Introductory', 'Beginner and warm-up problems'),
('Algorithms', 'Core algorithmic challenges'),
('Data Structures', 'Trees, heaps, segment trees, and Fenwick trees'),
('Dynamic Programming', 'DP state design and optimizations'),
('Graph Theory', 'Shortest paths, flows, matching, and traversal'),
('Mathematics', 'Number theory, combinatorics, and linear algebra'),
('Olympiad', 'National and international olympiad tasks'),
('Contest Archive', 'Past rated contest problems')
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS problem_authors (
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (problem_id, user_id)
);

CREATE TABLE IF NOT EXISTS problem_curators (
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (problem_id, user_id)
);

CREATE TABLE IF NOT EXISTS problem_testers (
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (problem_id, user_id)
);

CREATE TABLE IF NOT EXISTS problem_banned_users (
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (problem_id, user_id)
);

INSERT INTO problem_authors (problem_id, user_id)
SELECT id, author_id FROM problems WHERE author_id IS NOT NULL
ON CONFLICT DO NOTHING;
