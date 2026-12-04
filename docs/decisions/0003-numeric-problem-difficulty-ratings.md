# ADR 0003: Numeric Problem Difficulty Ratings and Canonical Tiers

## Status
Accepted

## Context
Legacy `problems.difficulty` stored a coarse `1..=5` integer star rating, which lacked sufficient granularity for competitive programming problem progression and user solved-problem analytics.

## Decision
1. Replace `problems.difficulty` with `problems.difficulty_rating` (`INTEGER`, `0..=4000`, default `800`) in `001_consolidated_schema.sql`.
2. Define 7 canonical difficulty tiers in `tyyoj-shared/src/difficulty.rs`:
   - `< 1200`: Newbie (Gray)
   - `1200–1399`: Pupil (Green)
   - `1400–1599`: Specialist (Cyan)
   - `1600–1899`: Expert (Blue)
   - `1900–2099`: Candidate Master (Violet)
   - `2100–2399`: Master (Orange)
   - `2400+`: Grandmaster (Red)
3. Support numeric filtering and sorting on `GET /api/v2/problems?min_rating=&max_rating=&sort=rating_asc|rating_desc`, automatically converting legacy `1..=5` star payloads/filters to `800, 1200, 1600, 2000, 2400`.
4. Return `rating_brackets` across 8 solved-problem brackets (`<1000`, `1000-1199`, `1200-1399`, `1400-1599`, `1600-1899`, `1900-2099`, `2100-2399`, `2400+`) from `GET /api/v2/user/:username`.

## Consequences
- Problem difficulty aligns directly with competitive rating scales while preserving backwards compatibility for legacy `1..=5` star inputs/filters.
- Shared tier definitions in `tyyoj-shared/src/difficulty.rs` keep backend validation, API filtering, and frontend rendering consistent.
