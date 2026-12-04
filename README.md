# `tyyoj-backend` — Axum REST API v2, SQLx PostgreSQL & TCP Bridge

High-concurrency asynchronous Rust backend for **Toi Yêu Yuri Online Judge (`TYYOJ`)**, listening internally on HTTP `:8000` (proxied behind Nginx on Port `7729`) and Judge TCP Bridge `:9999`.

---

## 🧩 Architecture & Source Map

| Area | Files (`src/`) | Highlights |
|---|---|---|
| **Server Boot & Safety** | `main.rs`, `error.rs`, `security.rs` | `TYYOJ_ENV` guard (refuses `test` mode against primary `tyyoj` DB), SQLx pool (`TYYOJ_DB_MAX_CONNS`, default `50`), constant-time SHA-256 comparison, sanitized JSON errors |
| **Auth & 2FA** | `auth/{password,password_policy,tokens,totp}.rs`, `api/auth_routes.rs` | Argon2id + Django PBKDF2 auto-upgrade, `HttpOnly; SameSite=Lax` sessions, TOTP step anti-replay (`last_totp_step`), WebAuthn monotonic `sign_count` |
| **RBAC & Tiers** | `permissions/mod.rs` | 33 granular permissions, 4-tier admin hierarchy (`owner`, `super_admin`, `content_admin`, `curator`), `RequireOwner` extractor |
| **Core REST API v2** | `api/{v2_routes,contests,organizations,problem_meta,problem_data,polygon_routes,admin_routes}.rs` | Bilingual `?lang=vi\|en`, real problem `samples` extraction, pagination (`page`, `limit`, `has_next`), WPAdmin contest/problem/org CRUD |
| **Media, Avatars & Uploads** | `api/{avatars,media,uploads}.rs`, `problems/archive_parser.rs` | 1:1 WebP avatar crop + `min(dim, 512)` resize (`014`), 64-char hex media IDs + quotas (`011`), 2 MB SHA-256 chunk uploads (`012`), Zip Slip/bomb defense |
| **Cloudflared (Owner)** | `api/cloudflared.rs` | Encrypted secrets at rest (`017`), `config.yml` `0600`, automated hardened `tyyoj-cloudflared` Podman lifecycle targeting `http://tyyoj-nginx:7729` |
| **Redis-First & Security** | `utils/{redis_cache,sanitize}.rs`, `middleware/rate_limit.rs` | Single-flight cache coalescing, jittered TTLs, `SCAN` invalidation, token revocation, active `reject_script_injection` (`400 Bad Request`), sliding-window rate limits |
| **Execution & Real-time** | `bridge/server.rs`, `ide_runner.rs`, `realtime.rs` | TCP Bridge `:9999`, ephemeral Podman `--network=none --read-only` Live IDE runner, internal HTTP broadcast to `tyyoj-realtime` |

---

## 🗄️ Database Migrations (`migrations/`)

All **17** idempotent SQLx migrations (`001_initial_schema.sql` through `017_cloudflared_tunnel.sql`) execute automatically at boot alongside demo seeding (`src/db/seeder.rs`).

---

## ⚙️ Environment Variables

| Variable | Default | Description |
|---|---|---|
| `TYYOJ_ENV` | `development` | `development` \| `test` \| `production` (exposed at `GET /api/health`) |
| `TYYOJ_API_PORT` | `8000` | Internal Axum HTTP listen port |
| `TYYOJ_BRIDGE_PORT` | `9999` | Internal TCP Bridge port for `tyyoj-judge` workers |
| `TYYOJ_DATABASE_URL` | `postgres://tyyoj:tyyoj@localhost:5432/tyyoj` | PostgreSQL 17 connection URI (`tyyoj_test` required when `TYYOJ_ENV=test`) |
| `TYYOJ_REDIS_URL` | `redis://127.0.0.1:6379/0` | Redis 7.4 cache, lock & rate-limit backend (DB `1` in test mode) |
| `TYYOJ_PROBLEMS_DIR` | `/var/problems` | Problem statement & testcase data directory |
| `TYYOJ_MEDIA_DIR` / `TYYOJ_AVATARS_DIR` | `assets/media_files` / `/var/media/avatars` | Universal media and 1:1 WebP avatar directories |
| `TYYOJ_CLOUDFLARED_DIR` / `TYYOJ_CLOUDFLARED_CONTAINER` | `/var/cloudflared` / `tyyoj-cloudflared` | Host config directory (`0700`/`0600`) & Podman container name |
| `TYYOJ_SESSION_SECRET` | *(dev fallback)* | Master entropy used for encrypted `cloudflared` secrets & session signing |

---

## ✅ Build & Verification

```bash
cargo build --release
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --quiet
```

See also [Backend API & Security Reference](docs/API.md) and [System Architecture](docs/architecture.md).
