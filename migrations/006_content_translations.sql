-- Migration: 006_content_translations.sql
-- Description: Normalized bilingual VI/EN translation tables for problems, contests, organizations, and blogs
ALTER TABLE blogs ADD COLUMN IF NOT EXISTS slug VARCHAR(100) UNIQUE;

-- 1. Problem Translations
CREATE TABLE IF NOT EXISTS judge_problemtranslation (
    id SERIAL PRIMARY KEY,
    problem_id INT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    lang VARCHAR(10) NOT NULL CHECK (lang IN ('vi', 'en')),
    name VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    input_format TEXT NOT NULL DEFAULT '',
    output_format TEXT NOT NULL DEFAULT '',
    constraints TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    editorial TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_problem_lang UNIQUE (problem_id, lang)
);

-- 2. Contest Translations
CREATE TABLE IF NOT EXISTS judge_contesttranslation (
    id SERIAL PRIMARY KEY,
    contest_id INT NOT NULL REFERENCES contests(id) ON DELETE CASCADE,
    lang VARCHAR(10) NOT NULL CHECK (lang IN ('vi', 'en')),
    name VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    rules TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_contest_lang UNIQUE (contest_id, lang)
);

-- 3. Organization Translations
CREATE TABLE IF NOT EXISTS judge_organizationtranslation (
    id SERIAL PRIMARY KEY,
    organization_id INT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    lang VARCHAR(10) NOT NULL CHECK (lang IN ('vi', 'en')),
    name VARCHAR(255) NOT NULL,
    about TEXT NOT NULL DEFAULT '',
    notice TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_organization_lang UNIQUE (organization_id, lang)
);

-- 4. Blog Post Translations
CREATE TABLE IF NOT EXISTS judge_blogposttranslation (
    id SERIAL PRIMARY KEY,
    blogpost_id INT NOT NULL REFERENCES blogs(id) ON DELETE CASCADE,
    lang VARCHAR(10) NOT NULL CHECK (lang IN ('vi', 'en')),
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_blogpost_lang UNIQUE (blogpost_id, lang)
);
