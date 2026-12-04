# ADR 0002: Consolidated SQLx Migrations and Operator Rebaseline

## Status
Accepted

## Context
Incremental SQL migration files `001` through `018` accumulated superseded columns, redundant constraints/indexes, and unused database objects (`profiles.language_id`, `comments.contest_id`, view `contest_participations`, `idx_organization_members_org_user`, `idx_contest_registrations_contest`, inline `contests_key_key`, and legacy `problems.difficulty`). Maintaining 18 layered files complicated fresh environment initialization and obscured the authoritative schema.

## Decision
1. Consolidate `001`–`018` into a single compile-time embedded migration at `tyyoj-backend/migrations/001_consolidated_schema.sql`, invoked via `sqlx::migrate!("./migrations")`.
2. Remove the unused and redundant schema artifacts (`profiles.language_id`, `comments.contest_id`, `contest_participations`, `idx_organization_members_org_user`, `idx_contest_registrations_contest`, `contests_key_key`, and `problems.difficulty`) from the baseline schema.
3. Provide `tyyoj-infra/scripts/rebaseline_sqlx_migrations.sh --yes` so operators upgrading existing databases previously tracking `001`–`018` can clean up removed artifacts and rebaseline `_sqlx_migrations` cleanly onto `001_consolidated_schema.sql`.

## Consequences
- Fresh deployments and isolated `tyyoj_test` runs initialize cleanly from one authoritative SQL file with zero drift.
- Existing production/staging databases upgrading from `001`–`018` must take a backup and run `rebaseline_sqlx_migrations.sh --yes` once before starting the consolidated backend.
- Future schema changes build cleanly from `002_*` onward on top of `001_consolidated_schema.sql`.
