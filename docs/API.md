# `tyyoj-backend` API & Security Implementation Reference

All REST endpoints are mounted under `/api/v2/` (with legacy auth compatibility under `/api/auth/`), reverse-proxied by Nginx on **Port `7729`**.

## 1. Environment & Health Telemetry

- `GET /api/health` and `GET /api/v2/health`: Probes `SELECT 1` on PostgreSQL, `PING` on Redis, active online judge count, and `environment` (`development`, `test`, or `production`). Returns `503` when DB or Redis is down.
- `TYYOJ_ENV=test` guard in `src/main.rs`: Automatically refuses process startup if `TYYOJ_DATABASE_URL` ends with `/tyyoj` instead of `/tyyoj_test`.

## 2. Redis-First Caching & Concurrency (`src/utils/redis_cache.rs`)

- **Single-flight coalescing (`coalesce_cached`)**: Prevents stampedes on hot problem details, problem listings, user rankings, and contest scoreboards.
- **Prefix Invalidation (`invalidate_problem_cache`, `invalidate_contest_scoreboard_cache`)**: Cleans cached views immediately on testcase uploads, submission grading, translations (`PUT`/`DELETE`), and contest edits.
- **Revocation & Locking**: Supports per-token revocation (`revoke_token`, `is_token_revoked`) and distributed lock acquisition.

## 3. Security Endpoints & Guards

- **Active Script Injection (`src/utils/sanitize.rs`)**: Rejects `<script>`, active containers (`<iframe>`, `<object>`, `<embed>`, `<svg onload=...>`), inline JS handlers (`onclick=`, etc.), and `javascript:`/`vbscript:`/`data:text/html` URI schemes with `400 Bad Request` across comments, blogs, tickets, bios, and clarifications.
- **Avatars (`src/api/avatars.rs`)**: Decodes raster bytes strictly, performs center 1:1 square crop + downscale `min(dim, 512)`, encodes cleanly to WebP, and serves `GET /avatars/{id}.webp` with `Cache-Control: public, max-age=604800, immutable`.
- **Cloudflared (`src/api/cloudflared.rs`)**: `RequireOwner` (`admin_tier == 'owner'`) manages singleton table `cloudflared_config`, encrypts tokens/credentials via domain-separated HMAC-SHA256 CTR + MAC, validates ingress URLs (default `http://tyyoj-nginx:7729`), writes `0600` files, and runs rootless `podman` commands.
