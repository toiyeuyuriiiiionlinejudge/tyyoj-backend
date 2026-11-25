# TYYOJ Route Security & Authorization Audit Matrix

This document provides an exhaustive security and authorization classification of 100% of the API endpoints exposed by **Toi Yêu Yuri Online Judge (`TYYOJ` / `toiyeuyuriiiiionlinejudge`)**. Every route enforces declarative role-based permissions (`src/permissions/`) and strict object-level access controls.

---

## 1. Complete Route Security Matrix

| Endpoint | Method | Required Role / Extractor | Permissions Enforced | Object-Level Access Control Rules |
|---|---|---|---|---|
| `/api/auth/login` | `POST` | Public | None | Password verification (Argon2id + PBKDF2). Rejects `is_banned = true` accounts. |
| `/api/auth/register` | `POST` | Public | None | Two-stage credential hardening. |
| `/api/auth/activate/{key}` | `GET` | Public | None | Validates cryptographically signed activation token. |
| `/api/auth/logout` | `POST` | `AuthUser` | None | Revokes active session token in `user_tokens`. |
| `/api/auth/tokens` | `GET` | `AuthUser` | `manage_api_tokens` (or self) | Restricted to token owner or staff with token management rights. |
| `/api/auth/tokens` | `POST` | `AuthUser` | `manage_api_tokens` (or self) | Generates high-entropy `tyyoj_<hex>` bearer token. |
| `/api/auth/totp/setup` | `POST` | `AuthUser` | None | Generates RFC 6238 TOTP secret. |
| `/api/auth/totp/verify` | `POST` | `AuthUser` | None | Validates TOTP challenge with Redis replay cache to prevent code reuse. |
| `/api/v2/auth/me` | `GET` | `AuthUser` | None | Returns caller identity, flags (`is_staff`, `is_superuser`, `is_banned`), and effective permission set. |
| `/api/v2/users` | `GET` | Public | None | Returns public leaderboard and user ranks. |
| `/api/v2/user/{username}` | `GET` | Public | None | Returns public user profile, rating, and points. |
| `/api/v2/problems` | `GET` | `OptionalAuthUser` | `see_private_problem` / `edit_all_problem` | Filters out private problems (`is_public = false`) unless caller has permission or is author. |
| `/api/v2/problems` | `POST` | `AuthUser` | `edit_own_problem` or `edit_all_problem` | Creates new problem statement with default author assignment. |
| `/api/v2/problem/{code}` | `GET` | `OptionalAuthUser` | `see_private_problem` / `edit_all_problem` | Returns 403 Forbidden for private problems unless caller is author, curator, or holds permission. |
| `/api/problems/import/polygon` | `POST` | `AuthUser` | `edit_all_problem` or `is_staff` | Parses and imports Codeforces Polygon ZIP package into testcases and problem. |
| `/api/v2/contests` | `GET` | `OptionalAuthUser` | `see_private_contest` / `edit_all_contest` | Filters out private contests (`is_private = true`) unless caller holds permission. |
| `/api/v2/contest/{key}` | `GET` | `OptionalAuthUser` | `see_private_contest` / `edit_all_contest` | Returns 403 Forbidden for private contests unless caller holds permission or valid registration. |
| `/api/v2/contest/{key}/scoreboard` | `GET` | `OptionalAuthUser` | `see_private_contest` (for unmasking) | Computes rankings under 6 engines. During freeze, masks post-freeze verdicts as `?` for non-curators. |
| `/api/v2/contest/{key}/register` | `POST` | `AuthUser` | None (access code verified) | Validates optional `access_code`. Supports virtual contest participation. |
| `/api/v2/contest/{key}/rate` | `POST` | `AuthUser` | `contest_rating` or `is_superuser` | Recalculates participant Elo/MMR using Bayesian formula (`BETA2 = 328.33^2`). Logs audit trail. |
| `/api/v2/submissions` | `GET` | Public | None | Paginated submission stream. |
| `/api/v2/submissions` | `POST` | `AuthUser` | None (checks `!is_banned`) | Validates problem access, writes `QU` submission, and queues for judge evaluation. |
| `/api/v2/submission/{id}` | `GET` | Public | None | Returns public submission metadata (verdict, time, memory, points). Does not expose source code. |
| `/api/v2/submission/{id}/source` | `GET` | `OptionalAuthUser` | `view_all_submission` | `SubmissionSourceAccess`: Allowed ONLY if caller is author, holds permission, is staff, or has AC on public problem. Returns 403 otherwise. |
| `/api/v2/organizations` | `GET` | Public | None | Lists public organizations. |
| `/api/v2/organizations` | `POST` | `AuthUser` | `create_org_problem` or auth | Creates new organization with quota defaults. |
| `/api/v2/organization/{slug}` | `GET` | Public | None | Returns organization profile and member roster. |
| `/api/v2/organization/{slug}/join` | `POST` | `AuthUser` | None (access code verified) | Verifies optional `access_code` and adds user to organization membership. |
| `/api/v2/comments` | `GET` | Public | None | Threaded discussion comments. |
| `/api/v2/comments` | `POST` | `AuthUser` | `override_comment_lock` | Blocks muted users. If thread is locked, requires `override_comment_lock`. |
| `/api/v2/blogs` | `GET` | Public | None | Community blogs and announcements. |
| `/api/v2/blogs` | `POST` | `AuthUser` | `edit_all_post` (for pin) | Authored blog posts. Sticky pinning requires staff or `edit_all_post`. |
| `/api/v2/blog/{id}` | `GET` | Public | None | Blog post content with MathMarkdown rendering. |
| `/api/v2/tickets` | `GET` | `AuthUser` | `view_ticket` / `manage_ticket` | Regular users see only their own tickets; staff with permission see all tickets. |
| `/api/v2/tickets` | `POST` | `AuthUser` | `post_ticket` | Creates support ticket and initial message. |
| `/api/v2/ticket/{id}` | `GET` | `AuthUser` | `view_ticket` | Restricted to ticket author or staff with `view_ticket`. Returns 403 otherwise. |
| `/api/v2/ticket/{id}/reply` | `POST` | `AuthUser` | `reply_ticket` | Restricted to ticket author or staff with `reply_ticket`. |
| `/api/v2/shorten` | `POST` | Public / Auth | None | Creates short URL code. |
| `/api/v2/s/{code}` | `GET` | Public | None | Resolves target URL and increments click statistics. |
| `/api/v2/languages` | `GET` | Public | None | Compiler configurations and language limits. |
| `/api/v2/navbar` | `GET` | Public | None | Navigation menu definitions. |
| `/api/admin/impersonate` | `POST` | `AuthUser` | `impersonate_user` or `is_superuser` | Strict guard: Target cannot be staff or superuser. Records `actor_id` in `audit_logs`. |
| `/api/admin/stop-impersonate` | `POST` | `AuthUser` | None | Terminates impersonation session. Records entry in `audit_logs`. |
| `/api/admin/rejudge/{id}` | `POST` | `AuthUser` | `rejudge_submission` or `is_superuser` | Resets submission to `QU`. Records audit trail. |
| `/api/admin/abort/{id}` | `POST` | `AuthUser` | `abort_submission` or `is_superuser` | Forces submission verdict to `AB` (Aborted). Records audit trail. |
| `/api/admin/ban` | `POST` | `AuthUser` | `ban_user` or `is_superuser` | Sets `is_banned = true`. Cannot ban staff or superuser. Records audit trail. |
| `/api/admin/mute` | `POST` | `AuthUser` | `mute_user` or `is_superuser` | Sets `is_muted = true`. Prevents commenting and ticketing. Records audit trail. |
| `/api/admin/judges` | `GET` | `RequireStaff` | `view_judge` or staff | Returns connected judge instances, pings, and load factors. |
| `/api/admin/users` | `GET` | `RequireStaff` | Staff role | Admin user list including active, banned, and staff flags. |
| `/api/admin/system` | `GET` | `RequireStaff` | Staff role | Diagnostics, runtime version, and sandbox configuration. |
| `/api/media/math/svg` | `GET` | Public | None | Server-side KaTeX rendering to SVG/MathML for RSS and PDF consumers. |
| `/api/media/tex/render` | `POST` | Public | None | Server-side TeX/TikZ diagram rendering. |
| `/api/media/upload` | `POST` | `AuthUser` | `can_upload_image` | Accepts image uploads and writes to local asset volume. |
| `/camo/{digest}/{hex_url}` | `GET` | Public | None | HMAC-SHA1 verified SSL image proxying to prevent mixed content and IP leakage. |

---

## 2. Superseding Hierarchy

The system applies VNOI Online Judge superseding rules:
- `edit_all_contest` supersedes `see_private_contest` and `edit_own_contest`.
- `edit_all_problem` supersedes `see_private_problem` and `edit_own_problem`.
- `change_judge` supersedes `view_judge`.
- `is_superuser` supersedes all 33 permissions globally.
