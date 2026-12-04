# TYYOJ System Architecture Specification

## 1. High-Level Ingress and Routing Topology (Port 7729)

```
                            [ Client Browser / Cloudflared ]
                                           │
                               Port 7729 (HTTP / WebSocket)
                                           ▼
                           ┌───────────────────────────────┐
                           │      Nginx Reverse Proxy      │
                           │         (tyyoj-infra)         │
                           └───────┬───────┬───────┬───────┘
                                   │       │       │
                     /api/         │/socket.io/    │ / & /docs/
                   ┌───────────────┘       │       └───────────────┐
                   ▼                       ▼                       ▼
           ┌───────────────┐       ┌───────────────┐       ┌───────────────┐
           │ tyyoj-backend │       │tyyoj-realtime │       │tyyoj-frontend │
           │  (Axum/Rust)  │       │  (Socket.IO)  │       │  + tyyoj-docs │
           └───────┬───────┘       └───────┬───────┘       └───────────────┘
                   │                       │
             TCP   │ :9999                 │ Redis-First
            Bridge │                       ▼
                   │               ┌───────────────┐
                   │               │   Redis 7.4   │
                   ▼               │  Cache / RL   │
           ┌───────────────┐       └───────────────┘
           │  tyyoj-judge  │
           │ (Linux ptrace │
           │   Sandbox)    │
           └───────────────┘
```

## 2. Ingress Port 7729 Mapping
- `/` -> `tyyoj-frontend` (Static SPA `index.html` + hashed zero-CDN assets + `/logo.webp`)
- `/docs/` -> `tyyoj-docs` (Bilingual offline Docsify portal)
- `/api/...` & `/avatars/...` -> `tyyoj-backend` (REST API v2, Auth, Admin, WebP Avatars, Cloudflared, Chunk Uploads)
- `/socket.io/...` -> `tyyoj-realtime` (Live submission updates, scoreboards)
- `/api/media/...` & `/camo/...` -> `tyyoj-media` (Offline KaTeX SVG renderer + HMAC Camo SSL image proxy)
- `/static/...` & `/media/...` -> Cached static & asset routes

## 3. Consolidated PostgreSQL Schema (`001_consolidated_schema.sql`)
All incremental migrations (`001`–`018`) are consolidated into `migrations/001_consolidated_schema.sql`, embedded at compile time via `sqlx::migrate!("./migrations")`, and applied idempotently at backend startup (`IF NOT EXISTS`, guarded constraints).

| Domain | Scope & Key Objects |
|---|---|
| **Identity, Auth & RBAC** | `users` (4-tier `admin_tier`, `first_name`, `last_name`, `last_login`, ban/mute flags), `profiles` (`display_name_override`, `badges`, `display_badge`, `site_theme`, `language`, `performance_points`, editor/math/timezone preferences, moderation/allowlist fields, `last_access_time`, `last_ip`, `current_contest_id`, sandboxed `custom_script`, `avatar_id`/`avatar_url`), `user_tokens`, `user_2fa` (TOTP `last_totp_step`), WebAuthn credentials (`sign_count`), `user_avatars`, `permissions` / `user_permissions`, `auth_groups` / `group_permissions` / `user_groups`, `navbar`, `misc_config` (`initial_owner_bootstrapped` lock). |
| **Problems & Testdata** | `problems` (`difficulty_rating INTEGER` `0..=4000` default `800`, visibility policies, license/source/tags/types, language allowlist), `problem_translations`, `testcases`, `problem_data` archive/YAML/checker metadata, `problem_testcases`, `problem_groups`, `problem_authors`, `problem_curators`, `problem_testers`, `problem_banned_users`. |
| **Judging & Submissions** | `judge_judge` (`auth_key_hash`, `auth_key_prefix`, load, ping, slots, languages), `languages`, `submissions`, `submission_testcases`. |
| **Contests** | `contests` (partial active-key unique index, freeze, 6 formats, rating, visibility), `contest_translations`, `contest_problems`, `contest_registrations`, contest roles/bans, private users, scoreboard viewers, rating exclusions, announcements, clarifications. |
| **Organizations** | `organizations`, `organization_translations`, `organization_members`, `organization_admins`, `organization_join_requests`, `organization_quota_grants`, `organization_problem_tags`. |
| **Editorial, Media & Ops** | `blogs`, `blog_translations`, `blog_post_authors`, `blog_tags`, `blog_post_tags`, polymorphic `comments` (`target_type`/`target_id`), `tickets`/`ticket_messages`, `short_urls`, `audit_logs`, `media_files` (SHA-256 id), `upload_sessions`, singleton `cloudflared_config` (`id = 1`), composite scale indexes. |

### 3.1 Removed Legacy Artifacts
Schema consolidation pruned unused and redundant database objects:
- `profiles.language_id` (unused column)
- `comments.contest_id` (replaced by polymorphic `target_type` / `target_id`)
- `contest_participations` view (unused view)
- Redundant indexes `idx_organization_members_org_user` and `idx_contest_registrations_contest`
- Redundant inline `contests_key_key` constraint (superseded by soft-delete partial unique index)
- Legacy `problems.difficulty` (`1..=5` stars, replaced by `problems.difficulty_rating`)

### 3.2 Upgrading Existing Databases (`001`–`018`)
Databases previously migrated with the incremental `001`–`018` SQL files must be rebaselined **once** before running the consolidated backend:
```bash
cd "$TYYOJ_ROOT/tyyoj-infra/scripts"
./rebaseline_sqlx_migrations.sh --yes
```
This aligns `_sqlx_migrations` with `001_consolidated_schema.sql` and safely drops the removed legacy artifacts. Fresh databases initialize directly via `sqlx::migrate!("./migrations")`.

### 3.3 Admin Account & Profile Management Schema (`002_admin_user_profile_management.sql`)
Migration `migrations/002_admin_user_profile_management.sql` layers cleanly on top of `001_consolidated_schema.sql`:
- **`users` additions**: `first_name`, `last_name`, `last_login`.
- **`profiles` additions**: `display_name_override`, `badges`, `display_badge`, `last_access_time`, `last_ip`, `comment_mute`, `is_unlisted`, `allow_tagging`, `internal_notes`, `ban_reason`, `ip_allowlist`, `current_contest_id`.
- **Group RBAC tables**: `auth_groups`, `group_permissions`, and `user_groups`.
- **One-time bootstrap lock**: `misc_config('initial_owner_bootstrapped')`, evaluated atomically alongside `EXISTS(SELECT 1 FROM users WHERE admin_tier = 'owner')` inside `src/db/seeder.rs`.

## 4. Redis Key Namespaces
Redis 7.4 is the first-choice layer for caching, throttling, and coordination; helpers live in `src/utils/redis_cache.rs` and `src/middleware/rate_limit.rs`.

| Namespace | Purpose |
|-----------|---------|
| `tyyoj:rl:{policy}:u\|ip:{id}` | Sliding-window rate limits (`auth`, `reg`, `authset`, `avatar`, `submit`, `ide`, `upload`, `api`). |
| `tyyoj:lock:fail:{username}` / `tyyoj:lock:blocked:{username}` | Login failure counters and temporary account lockout. |
| `tyyoj:lock:rating:{contest_id}` | Distributed `SET NX PX` lock guarding contest rating recalculation. |
| `tyyoj:cache:prob:v1:{code}:{lang}` / `tyyoj:cache:probs:v1:*` | Jittered JSON caches for problem detail and directory pages. |
| `tyyoj:cache:ranks:v1:*` / `tyyoj:cache:sb:v1:{key}:*` | Leaderboard and contest scoreboard caches. |
| `tyyoj:revoked:{sha256(token)}` | Revoked API bearer-token blacklist. |
| `tyyoj:cloudflared:enc:v1:` / `tyyoj:cloudflared:mac:v1:` | Domain-separation labels for Cloudflared secret encryption/MAC (not cache keys). |

Cache reads use single-flight coalescing to prevent stampedes, and the rate limiter falls back to in-memory counters when Redis is unavailable. The `tyyoj-realtime` service attaches the Socket.IO Redis adapter on its own connection.

## 5. Business-Logic Architecture
- **Entrypoint** (`src/main.rs` & `src/db/seeder.rs`): applies the embedded `sqlx::migrate!("./migrations")` schema (`001_consolidated_schema.sql` and `002_admin_user_profile_management.sql`), runs transactional seeding with a strict one-time `.env` initial owner bootstrap lock (`misc_config('initial_owner_bootstrapped') = 'true'` or existing `admin_tier = 'owner'`), spawns the TCP judge bridge and chunk-cleanup worker, then serves the Axum router under `/api`.
- **Routing** (`src/api/mod.rs`): composes auth, public REST v2, admin (including `/api/v2/admin/users*` and `/api/v2/admin/groups`), problem metadata/test-data, polygon, organizations, contests, media, uploads, avatars, user settings, and Cloudflared handlers.
- **Authentication** (`src/auth/`): Argon2id hashing with legacy `pbkdf2_sha256` verification, HIBP k-anonymity password policy, `tyyoj_<hex>` bearer tokens, and RFC 6238 TOTP with single-use replay protection.
- **Authorization** (`src/permissions/`): `AuthUser`/`OptionalAuthUser`/`RequireStaff` extractors combining direct `user_permissions` with `user_groups` -> `group_permissions`, strict `owner` protection (`403` to non-owners editing/deleting owners or assigning `admin_tier = 'owner'`), immediate Redis token revocation on deactivation/ban, plus object-level checks for problem and contest roles, bans, and visibility.
- **Problems** (`src/problems/`, `tyyoj-shared/src/difficulty.rs`): safe ZIP/Themis/Codeforces archive parsing (`Zip Slip` and resource-bomb guarded), `init.yml` synthesis, numeric `difficulty_rating` (`0..=4000`, default `800`) across 7 canonical tiers (`Newbie`..`Grandmaster`), `min_rating`/`max_rating`/`sort=rating_asc|rating_desc` queries, automatic legacy `1..=5` star conversion (`800, 1200, 1600, 2000, 2400`), and 8-bracket profile `rating_brackets`.
- **Judge bridge** (`src/bridge/`): asynchronous authenticated TCP server that dispatches jobs to `tyyoj-judge` workers and broadcasts problem/telemetry updates.
- **Real-time** (`src/realtime.rs`): forwards domain events to the Socket.IO broadcaster over a secret-authenticated internal HTTP call.
- **Media & storage**: SHA-256-addressed `media_files`, resumable chunked uploads, WebP avatars, and the offline KaTeX/Camo media service behind Nginx.
- **Data integrity** (`src/utils/sanitize.rs`, `src/security.rs`): script-injection rejection, `ammonia` HTML allowlisting, SSRF guards, and constant-time comparison for secrets.
