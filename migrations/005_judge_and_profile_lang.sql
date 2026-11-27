-- Migration: 005_judge_and_profile_lang.sql
-- Description: Judge node registry table (judge_judge) and profile language/performance fields
CREATE TABLE IF NOT EXISTS judge_judge (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL,
    auth_key VARCHAR(100) NOT NULL,
    is_blocked BOOLEAN DEFAULT FALSE NOT NULL,
    online BOOLEAN DEFAULT FALSE NOT NULL,
    start_time TIMESTAMPTZ DEFAULT NOW(),
    ping_ms DOUBLE PRECISION DEFAULT 1.2 NOT NULL,
    load DOUBLE PRECISION DEFAULT 0.05 NOT NULL,
    description TEXT DEFAULT 'Primary Linux Sandbox Judge (ptrace/seccomp)' NOT NULL,
    storage_roots TEXT DEFAULT '/var/problems' NOT NULL,
    grading_slots INT DEFAULT 2 NOT NULL,
    languages JSONB DEFAULT '["c", "cpp", "python3", "rust", "go", "java"]'::jsonb NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

INSERT INTO judge_judge (name, auth_key, is_blocked, online, ping_ms, load, description, storage_roots, grading_slots, languages)
VALUES ('tyyoj-judge-1', 'judge-secret-key-tyyoj', FALSE, TRUE, 1.2, 0.05, 'Primary Linux Sandbox Judge (ptrace/seccomp)', '/var/problems', 2, '["c", "cpp", "python3", "rust", "go", "java"]'::jsonb)
ON CONFLICT (name) DO UPDATE SET
    online = TRUE,
    ping_ms = 1.2,
    load = 0.05,
    description = 'Primary Linux Sandbox Judge (ptrace/seccomp)',
    storage_roots = '/var/problems',
    grading_slots = 2,
    languages = '["c", "cpp", "python3", "rust", "go", "java"]'::jsonb;

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS language VARCHAR(10) DEFAULT 'vi' NOT NULL;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS performance_points DOUBLE PRECISION DEFAULT 0.0 NOT NULL;
