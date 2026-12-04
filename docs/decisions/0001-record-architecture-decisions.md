# ADR 0001: Multi-Repository Partitioning Strategy and Boundary Rationale

## Status
Accepted

## Context
The legacy competitive programming judge ecosystem coupled web UI, synchronous backend handlers, Python/Cython execution daemons, WebSocket brokers, and standalone docs tightly together.
To achieve sub-millisecond execution safety, modern modular ergonomics, independent scalability, and strict sandboxing, we partition TYYOJ into cohesive, decoupled repositories under a shared workspace root (`$TYYOJ_ROOT`).

## Decision
We partition Toi Yêu Yuri Online Judge across specialized repositories under `toiyeuyuriiiiionlinejudge`:

1. `tyyoj` & `tyyoj-docs`:
   - Master overview + offline bilingual (`vi`/`en`) Docsify portal served at `/docs/`.

2. `tyyoj-shared`:
   - Responsibilities: Core domain entities, wire framing protocol (`!I` + zlib JSON), 14 standard verdicts, 6 contest scoring engines, Elo/MMR rating math, SSRF scheme/host validators.

3. `tyyoj-backend`:
   - Responsibilities: Rust Axum HTTP API (`/api/v2/...`), consolidated PostgreSQL SQLx schema (`001_consolidated_schema.sql`, superseding the initial incremental migrations; see [ADR 0002](0002-consolidate-sqlx-migrations-and-rebaseline.md)), Argon2id/PBKDF2 auth, TOTP/WebAuthn 2FA, 33-permission RBAC + 4 admin tiers, TCP bridge (`:9999`), Redis-first single-flight caching/rate-limiting/locking, 1:1 WebP avatars, active script-injection rejection, Owner-only `cloudflared` Podman provisioning.

4. `tyyoj-judge`:
   - Responsibilities: Standalone Rust execution daemon, TCP bridge client (`:9999`), Linux `ptrace`/`wait4` resource enforcement, custom checkers (`testlib.h`), interactive graders.

5. `tyyoj-realtime`:
   - Responsibilities: Socket.IO gateway (`/socket.io/`), Redis pub-sub adapter, authenticated room multiplexing & staff-only telemetry protection.

6. `tyyoj-frontend`:
   - Responsibilities: React 19 + TypeScript + Vite + Tailwind CSS SPA, 100% offline/local assets (zero CDN), CodeMirror 6, KaTeX, Command Palette (`Ctrl+K`), WebP assets, bilingual `vi`/`en` UI.

7. `tyyoj-media`:
   - Responsibilities: SSRF-hardened HMAC Camo proxy (`/camo/`) and offline KaTeX SVG renderer with in-memory LRU + Redis caching.

8. `tyyoj-infra`:
   - Responsibilities: Nginx reverse proxy on **Port 7729**, rootless Podman Compose & systemd Quadlets, deployment automation (`deploy_port7729.sh`, `deploy_prod_podman.sh`), and production-isolated automated verification (`run_isolated_tests.sh`, `test_all.sh`).

## Consequences
- Independent build, clippy, and test verification per component.
- Clean security isolation between untrusted sandbox execution, `tyyoj-cloudflared`, and core DB services.
- Unified Port 7729 ingress eliminates cross-origin latency and keeps test execution strictly isolated on `:17729` + `tyyoj_test`.
