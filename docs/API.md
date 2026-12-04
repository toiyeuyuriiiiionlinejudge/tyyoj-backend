# `tyyoj-backend` API & Security Implementation Reference

All REST endpoints are mounted under `/api/v2/` (with legacy auth compatibility under `/api/auth/`), reverse-proxied by Nginx on **Port `7729`**.

## 1. Environment, CLI Flags & Health Telemetry

- `GET /api/health` and `GET /api/v2/health`: Probes `SELECT 1` on PostgreSQL, `PING` on Redis, active online judge count, and `environment` (`development`, `test`, or `production`).
  - Returns `200 OK` with `"status": "ok"` when both PostgreSQL and Redis are up.
  - Returns `200 OK` with `"status": "degraded"` when PostgreSQL is up and Redis is unreachable (fail-open degraded mode).
  - Returns `503 Service Unavailable` with `"status": "error"` when PostgreSQL is unreachable.
- `TYYOJ_ENV=test` guard in `src/main.rs`: Resolves `TYYOJ_DATABASE_URL` (fallback `DATABASE_URL`) and automatically refuses process startup if the target database name is `tyyoj` instead of `tyyoj_test`.
- CLI bootstrap flags in `src/main.rs`:
  - `--migrate-only`: Applies the embedded SQLx migrations (`migrations/001_consolidated_schema.sql` and `migrations/002_admin_user_profile_management.sql`, embedded via `sqlx::migrate!("./migrations")`), ensures `TYYOJ_AVATARS_DIR` exists, and exits without starting the bridge or HTTP server.
  - `--seed-only`: Applies the embedded SQLx migrations (`001_consolidated_schema.sql` and `002_admin_user_profile_management.sql`), runs `db::seed_database`, and exits without starting the bridge or HTTP server.
- Structured logging: Set `TYYOJ_LOG_FORMAT=json` for single-line JSON log records (`timestamp`, `level`, `target`, `fields`).
- Production seeding (`TYYOJ_ENV=production`) & **Strict One-Time `.env` Initial Owner Bootstrap Lock** (`002_admin_user_profile_management.sql` + `src/db/seeder.rs`):
  - Inside an atomic database transaction, `seeder.rs` checks `misc_config('initial_owner_bootstrapped') = 'true'` OR `EXISTS(SELECT 1 FROM users WHERE admin_tier = 'owner')`.
  - Only when neither condition holds are `INITIAL_OWNER_USERNAME`, `INITIAL_OWNER_EMAIL`, and `INITIAL_OWNER_PASSWORD` (`>= 12` chars, never `'admin'` or placeholder text; plus legacy `ADMIN_*` fallbacks) evaluated to create the single initial `owner` account and atomically set `misc_config('initial_owner_bootstrapped') = 'true'`.
  - Subsequent `--seed-only` runs or container restarts skip `.env` owner evaluation completely — never recreating deleted or renamed `.env` accounts and never resetting changed owner passwords. Operators can safely clear `INITIAL_OWNER_*` from `.env.production` after initial setup.
  - Production seeding installs only supported `languages` and idempotent baseline `navbar` items alongside that one-time `owner` account — never demo users, problems, contests, organizations, or blogs.

## 2. Redis-First Caching & Concurrency (`src/utils/redis_cache.rs`)

- **Configuration**: Uses `TYYOJ_REDIS_URL` with fallback `REDIS_URL` (default `redis://127.0.0.1:6379/0`).
- **Single-flight coalescing (`coalesce_cached`)**: Prevents stampedes on hot problem details, problem listings, user rankings, and contest scoreboards.
- **Prefix Invalidation (`invalidate_problem_cache`, `invalidate_scoreboard_cache`, `invalidate_rankings_cache`)**: Cleans cached views immediately on testcase uploads, submission grading, translations (`PUT`/`DELETE`), and contest edits.
- **Token Revocation (`revoke_token`, `is_token_revoked`)**: Wired into `POST /api/auth/logout` (and `/api/v2/auth/logout`), `DELETE /api/v2/settings/tokens/{id}`, and `authenticate_parts` in `src/permissions/mod.rs` to reject revoked bearer/cookie tokens immediately with `401 Unauthorized`.
- **Distributed Locking (`try_acquire_lock`, `release_lock`)**: Wired into `apply_rating_for_contest_id` (`tyyoj:lock:rating:{contest_id}`, 120s TTL) to serialize Elo rating recalculations and guarantee lock release on both success and failure.

## 3. Security Endpoints & Guards

- **Active Script Injection (`src/utils/sanitize.rs`)**: Rejects `<script>`, active containers (`<iframe>`, `<object>`, `<embed>`, `<svg onload=...>`), inline JS handlers (`onclick=`, etc.), and `javascript:`/`vbscript:`/`data:text/html` URI schemes with `400 Bad Request` across comments, blogs, tickets, bios, and clarifications.
- **Avatars (`src/api/avatars.rs`)**: Decodes raster bytes strictly, performs center 1:1 square crop + downscale `min(dim, 512)`, encodes cleanly to WebP, and serves `GET /avatars/{id}.webp` with `Cache-Control: public, max-age=604800, immutable`.
- **Cloudflared (`src/api/cloudflared.rs`)**: `RequireOwner` (`admin_tier == 'owner'`) manages singleton table `cloudflared_config`, derives encryption/MAC keys from `TYYOJ_CLOUDFLARED_ENCRYPTION_KEY` (with fallbacks, failing closed in `production` if missing), validates ingress URLs (default `http://tyyoj-nginx:7729`), writes `0600` files, resolves Podman networks (`TYYOJ_CLOUDFLARED_NETWORK`, then `tyyoj-net-prod`, `tyyoj-net`, `tyyoj_net`), and runs rootless `podman` commands.
- **Judge Container Auto-Provisioning (`src/api/admin_routes.rs` & `src/api/podman_util.rs`)**: `POST /api/v2/admin/judges` accepts `auto_start_container` (default `true`), inspects `localhost/tyyoj-judge:latest` (auto-tagging matching `tyyoj-judge:latest` images), live Compose bridge network (`tyyoj-backend:9999` vs `--network=host` + `127.0.0.1`), and `problems_data` volume/storage names, spawns `tyyoj-judge-<name>` best-effort with `--pull=never` (`{ container_provisioned, container_name, container_error }`), and returns a copy-paste-safe `--pull=never --network=host` + `localhost/tyyoj-judge:latest` command. `POST /api/v2/admin/judges/{id}/provision-container` supports retrying provisioning (`auth_key` verification or automatic key rotation when omitted), and `DELETE /api/v2/admin/judges/{id}` removes any matching container best-effort.

## 4. Blog & Editorial System

### 4.1 Database Schema (Consolidated in `001_consolidated_schema.sql`)

The complete blog system schema (consolidated from the prior incremental migrations into `migrations/001_consolidated_schema.sql`) defines and normalizes the blog and comment models:

**Extended `blogs` table**

| Column | Type | Notes |
|---|---|---|
| `id` | SERIAL PRIMARY KEY | |
| `slug` | VARCHAR(128) UNIQUE NOT NULL | Human-readable identifier used in URLs |
| `summary` | TEXT | Brief excerpt displayed in listings |
| `organization_id` | INTEGER REFERENCES `organizations(id)` | Nullable; blogs may belong to an organization |
| `is_public` | BOOLEAN DEFAULT true | Whether the blog is visible to anonymous visitors |
| `is_global` | BOOLEAN DEFAULT false | When true, appears in homepage global announcements regardless of organization |
| `is_sticky` | BOOLEAN DEFAULT false | When true, pinned at the top of blog listings |
| `publish_after` | TIMESTAMP WITH TIME ZONE | Scheduling; post becomes visible at this time |
| `og_image` | VARCHAR(255) | Open Graph image URL; SSRF-validated to `http(s)://`, `/media/`, `/avatars/` only |
| `deleted_at` | TIMESTAMP WITH TIME ZONE | Soft-delete timestamp; `NULL` when active |
| `updated_at` | TIMESTAMP WITH TIME ZONE | Auto-updated on row modification |

**`blog_post_authors` table (normalized many-to-many)**

| Column | Type | Notes |
|---|---|---|
| `blog_id` | INTEGER REFERENCES `blogs(id)` ON DELETE CASCADE | |
| `user_id` | INTEGER REFERENCES `users(id)` ON DELETE CASCADE | |
| PRIMARY KEY (`blog_id`, `user_id`) | | A blog may have multiple authors; a user may author many blogs |

**`blog_tags` table (tag registry)**

| Column | Type | Notes |
|---|---|---|
| `id` | SERIAL PRIMARY KEY | |
| `name` | VARCHAR(64) UNIQUE NOT NULL | Lowercased tag name |
| `slug` | VARCHAR(64) UNIQUE NOT NULL | URL-safe tag slug |

**`blog_post_tags` table (many-to-many linking)**

| Column | Type | Notes |
|---|---|---|
| `blog_id` | INTEGER REFERENCES `blogs(id)` ON DELETE CASCADE | |
| `tag_id` | INTEGER REFERENCES `blog_tags(id)` ON DELETE CASCADE | |

**Normalized `comments` table**

| Column | Type | Notes |
|---|---|---|
| `id` | SERIAL PRIMARY KEY | |
| `blog_id` | INTEGER REFERENCES `blogs(id)` ON DELETE CASCADE | |
| `target_type` | VARCHAR(32) NOT NULL | e.g. `"blog"`, `"problem"`, `"contest"` — polymorphic target (legacy `comments.contest_id` removed) |
| `target_id` | INTEGER NOT NULL | The ID of the targeted object |
| `author_id` | INTEGER REFERENCES `users(id)` | |
| `content` | TEXT NOT NULL | Sanitized via `ammonia` + `src/utils/sanitize.rs` |
| `created_at` | TIMESTAMP WITH TIME ZONE DEFAULT now() | |
| `updated_at` | TIMESTAMP WITH TIME ZONE DEFAULT now() | |

**RBAC permissions**

| Permission | Description |
|---|---|
| `create_blog_post` | Create new blog posts; requires `admin_tier ∈ {'content_admin', 'curator', 'owner'}` |
| `edit_own_blog_post` | Edit only one's own blog posts; scoped by `user.id = blogs.author_id` |
| `edit_all_blog_post` | Edit any blog post; requires `admin_tier ∈ {'super_admin', 'owner'}` |
| `change_blogpost` | Toggle `is_public`/`is_global`/`is_sticky`/`publish_after`; requires `admin_tier ∈ {'super_admin', 'owner'}` |

### 4.2 Backend REST API (`tyyoj-backend/src/api/blog.rs`)

- **Public / Author**

  - `GET /api/v2/blog` (`/blogs`) — List blog posts with server-side pagination

    Query parameters: `?page`, `?per_page`, `?tag`, `?org`, `?q` (full-text search on title/summary), `?global_only`, `?lang` (locale for translated fields)

    - Redis single-flight caching keyed as `tyyoj:cache:blog:v1:{page}:{per_page}:{tag}:{org}:{q}:{global_only}:{lang}` with jittered TTL to prevent stampedes

  - `GET /api/v2/blog/meta` — Return general blog metadata (total counts, tag list, etc.)

  - `GET /api/v2/blog/authors-lookup` — Map `blog_id → [user_id, ...]` for author sidebar widgets

  - `GET/POST /api/v2/blog-tags` — List or create tags (public read; write requires `create_blog_post`)

  - `GET/PUT/DELETE /api/v2/blog/:slug` — Retrieve, update, or delete a specific blog by slug

    - `PUT`/`DELETE` require `edit_own_blog_post` or `edit_all_blog_post` depending on ownership

    - SSRF validation on `og_image`: must match `^(https?://|/media/|/avatars/)`; `ammonia` script-injection rejection on all user-editable text fields

  - `GET/POST /api/v2/blog/:slug/comments` —

    - Comments are **Redis rate-limited** (sliding window per IP + authenticated user)

    - `POST` creates a comment; requires authentication for authenticated users

    - `DELETE /api/v2/blog/:slug/comments/:id` — Delete own comment (author) or moderator comment

  - `PUT/DELETE /api/v2/blog/:slug/translations/:lang` — Manage bilingual post translations (`vi`/`en`)

    - Requires `edit_own_blog_post` or `edit_all_blog_post`

    - Both language variants are stored symmetrically; missing translations render fallback

- **Admin Studio**

  - `GET/POST /api/v2/admin/blogs` — List all blogs (admin) or create a new blog; filters by `is_public`, `is_global`, `is_sticky`, `organization_id`

  - `GET/PUT/DELETE /api/v2/admin/blogs/:id` — Retrieve, update, or delete a blog by internal ID; full CRUD including `og_image` SSRF validation

  - `GET/POST /api/v2/admin/blog-tags` — Admin-managed tag registry: create, rename, delete tags

  - `DELETE /api/v2/admin/blog-tags/:id` — Delete a tag; cascades: reassigns or removes `blog_post_tags` entries

### 4.3 Caching & Concurrency

- **Single-flight coalescing**: `coalesce_cached` on `GET /api/v2/blog` prevents concurrent stampedes under high load, using the same Redis token-based coalesce pattern established in `src/utils/redis_cache.rs`
- **Token revocation**: Comment deletion and translation updates check `revoked` tokens via `is_token_revoked` before side-effects

## 5. Problem Difficulty Ratings & User Rating Brackets

Problems store a numeric `problems.difficulty_rating` (`INTEGER`, valid range `0..=4000`, default `800`), replacing legacy `problems.difficulty` (`1..=5` stars). Tier mapping and bracket helpers live in `tyyoj-shared/src/difficulty.rs`.

### 5.1 Canonical Difficulty Tiers

| Rating Range | Tier | Color |
|---|---|---|
| `< 1200` | Newbie | Gray |
| `1200–1399` | Pupil | Green |
| `1400–1599` | Specialist | Cyan |
| `1600–1899` | Expert | Blue |
| `1900–2099` | Candidate Master | Violet |
| `2100–2399` | Master | Orange |
| `2400+` | Grandmaster | Red |

### 5.2 Problem Filtering, Sorting & Legacy Star Compatibility

- **`GET /api/v2/problems`**:
  - `?min_rating=<int>&max_rating=<int>` filters problems by numeric `difficulty_rating`.
  - `?sort=rating_asc` or `?sort=rating_desc` sorts the problem catalog by `difficulty_rating`.
- **Legacy `1..=5` conversion**: Legacy `1..=5` star payloads and filter values automatically convert to `800`, `1200`, `1600`, `2000`, and `2400`.

### 5.3 User Profile Rating Brackets

- **`GET /api/v2/user/:username`** returns `rating_brackets` aggregating solved problems across 8 brackets:
  - `<1000`, `1000-1199`, `1200-1399`, `1400-1599`, `1600-1899`, `1900-2099`, `2100-2399`, `2400+`.

## 6. Admin Account, Profile & Group Management (`002_admin_user_profile_management.sql`)

All endpoints under `/api/v2/admin/users*` and `/api/v2/admin/groups` require staff authentication (`RequireStaff`) and enforce strict `owner`-tier isolation and audit logging (`audit_logs`).

### 6.1 Database Schema (`migrations/002_admin_user_profile_management.sql`)

| Table | Additions |
|---|---|
| `users` | `first_name`, `last_name`, `last_login` |
| `profiles` | `display_name_override`, `badges`, `display_badge`, `last_access_time`, `last_ip`, `comment_mute`, `is_unlisted`, `allow_tagging`, `internal_notes`, `ban_reason`, `ip_allowlist`, `current_contest_id` |
| `auth_groups` | Reusable RBAC permission groups |
| `group_permissions` | Many-to-many link between `auth_groups` and `permissions` |
| `user_groups` | Many-to-many assignment of `users` to `auth_groups` |
| `misc_config` | `initial_owner_bootstrapped` one-time `.env` bootstrap lock marker |

### 6.2 Endpoints

| Method & Path | Purpose | Security & Side Effects |
|---|---|---|
| `GET /api/v2/admin/users` | Paginated, filterable admin user directory | Supports search/status/tier filters and pagination |
| `POST /api/v2/admin/users` | Create a new user account and profile | Validates password policy (HIBP + strength), validates `ip_allowlist` IPv4/IPv6 CIDR entries, hashes via Argon2id; returns `403` if a non-owner attempts to assign `admin_tier = 'owner'` |
| `GET /api/v2/admin/users/{id}` | Retrieve full account, profile, group, WebAuthn, and 2FA state plus picker options | Returns picker lists (`permissions`, `auth_groups`, organizations, contests) alongside `effective_permissions` |
| `PUT /api/v2/admin/users/{id}` | Update account, tier/quota, direct permissions, `user_groups`, profile fields, preferences, moderation, and security | Enforces `owner` protection (`403` for non-owners); validates `ip_allowlist` CIDRs and sanitizes rich text; deactivating (`is_active = false`), banning (`is_banned = true`), or setting a `ban_reason` revokes active bearer tokens in Redis (`revoke_token`) and `user_tokens` |
| `DELETE /api/v2/admin/users/{id}` | Delete user account | Enforces `owner` protection (`403` for non-owners), revokes active sessions, and prevents deleting self or the sole remaining `owner` |
| `POST /api/v2/admin/users/{id}/password` | Administrative password reset | Validates policy, updates Argon2id `password_hash`, and revokes all active `user_tokens` + Redis tokens; `403` for non-owners targeting an `owner` |
| `POST /api/v2/admin/users/{id}/reset-2fa` | Disable/reset TOTP 2FA (`user_2fa`) | `403` for non-owners targeting an `owner` |
| `DELETE /api/v2/admin/users/{id}/webauthn/{cred_id}` | Remove an enrolled WebAuthn credential | Deletes from `user_webauthn_credentials`; `403` for non-owners targeting an `owner` |
| `DELETE /api/v2/admin/users/{id}/avatar` | Remove user's WebP avatar | Clears `profiles.avatar_id`/`avatar_url`; `403` for non-owners targeting an `owner` |
| `GET /api/v2/admin/groups` | List RBAC groups and their assigned permissions | Returns `auth_groups` + `group_permissions`, plus `permissions`, `organizations`, and `contests` pickers |
| `POST /api/v2/admin/groups` | Create a new RBAC group with initial permissions | Inserts into `auth_groups` and `group_permissions` |

### 6.3 Strict `owner` Protection, Full-Site RBAC & Object-Level Capability Flags

- **No Generic `is_staff`/`curator` Bypass:** Holding `is_staff = true` or `admin_tier = 'curator'` without explicit RBAC permissions, object ownership/role, or organization admin membership no longer grants access to problems, polygon imports, contests, submissions, blogs, tickets, site config, judge telemetry, or admin user endpoints (`403 Forbidden`). Unauthenticated callers (`Option<AuthUser> == None`) receive `false` for all `can_*` / `is_*` flags and `401 Unauthorized` on mutating or private endpoints.
- **Explicit Server Capability Flags (`can_*`):** `GET /api/v2/organization/{slug}`, `GET /api/v2/contest/{key}`, and `GET /api/v2/problem/{code}` compute exact server-side capability flags (`is_authenticated`, `can_edit`, `can_manage`, `can_create_problem`, `can_create_contest`, `can_post_blog`, `can_manage_tags`, `can_manage_translations`, `can_clone`, `can_rate`, `can_submit`, etc.).
- **Organization RBAC & Admin Promotion:** `POST/DELETE /api/v2/organization/{slug}/admins*` and `GET /api/v2/organization/{slug}/billing` enforce org-admin / site-admin checks alongside transactional sole-admin leave/demotion locks, `max_members` capacity enforcement, and cross-organization IDOR checks on problem, contest, and blog creation.
- **Contests, Submissions, Realtime & Camo:** Pre-`start_time` contest problems/scoreboards/stats/cloning are blocked; running contest editorials for unpublished problems stay hidden; frozen contest submissions are masked (`?`) in REST listings, user profiles, and Socket.IO public feeds; `POST /contest/{key}/virtual` cannot reset an active virtual timer; `tyyoj-realtime` rejects invalid handshake tokens and locks `admin`, `judge_status_admin`, and numeric `user:{id}` rooms; `tyyoj-media` `/camo/` rejects unsigned `?url=` bypasses (`403`) and caps proxied remote bodies at `10 MiB`.
- Non-owner accounts (`admin_tier != 'owner'`) receive `403 Forbidden` if they attempt to edit or delete any `owner` account (including password reset, 2FA reset, WebAuthn removal, or avatar removal) or assign `admin_tier = 'owner'`; `change_profile` alone no longer implies `change_user`.
- Sole-owner safeguards reject demoting or deleting the final remaining `admin_tier = 'owner'` account.
- **IP Allowlist & Login Tracking:** Non-empty `profiles.ip_allowlist` CIDR/IP entries are enforced on both `POST /api/auth/login` and authenticated API requests (`authenticate_parts`); successful logins update `users.last_login`, `profiles.last_access_time`, and `profiles.last_ip`.
- **Public Visibility & Privacy:** `GET /api/v2/users` excludes inactive (`is_active = false`), banned (`is_banned = true`), and unlisted (`is_unlisted = true`) accounts, while `GET /api/v2/user/{username}` returns public identity/badges (`first_name`, `last_name`, `display_name_override`, `display_badge`, `badges`) and visibility-filtered public solves/submissions without exposing `internal_notes`, `ban_reason`, `ip_allowlist`, private problem solves, or frozen contest verdicts.
