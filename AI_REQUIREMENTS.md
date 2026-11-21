# AI REQUIREMENTS — tyyoj-backend (TYYOJ / toiyeuyuriiiiionlinejudge)

## PROJECT CONTEXT
- **Project**: Toi Yêu Yuriiiii Online Judge (`TYYOJ` - `toiyeuyuriiiiionlinejudge`)
- **Nature**: Full-stack multi-repository Rust + React/Vite + Socket.IO + PostgreSQL + Nginx (:80) + Podman rewrite of the Vietnam Online Judge / DMOJ architecture.
- **Multi-Repository Partitioning Strategy** (NO artificial cap on repository count):
  - Analyze the architecture in `~/reports/vietnamonlinejudge/*` and `~/workspaces` and partition `~/projects/tyyoj/` into the cleanest, most cohesive set of standalone Git repositories (recommended baseline: `tyyoj-shared`, `tyyoj-backend`, `tyyoj-judge`, `tyyoj-frontend`, `tyyoj-realtime` [Socket.IO server], `tyyoj-media` [Camo/Mathoid/Texoid/Pdfoid], and `tyyoj-infra` [Nginx `:80` + Podman compose + E2E verification], or further split/refine if cleaner; document the exact multi-repo boundary rationale in `docs/decisions/0001-record-architecture-decisions.md`).
  - Every sub-directory under `~/projects/tyyoj/` MUST be an independent Git repository mapped to its own SSH GitHub repository under organization `toiyeuyuriiiiionlinejudge` (`git@github.com:toiyeuyuriiiiionlinejudge/<repo>.git`).
- **Authoritative Reference Inputs** (MUST read exhaustively before coding):
  1. Technical blueprint reports at `~/reports/vietnamonlinejudge/*` (`00-INDEX-AND-SYSTEM-ARCHITECTURE.md` through `11-END-TO-END-REBUILD-ROADMAP.md`).
  2. Legacy upstream repositories and fixtures under `~/workspaces` (specifically `dmoj/urls.py`, `judge/views/*`, `templates/**` [all ~251 templates], `judge/fixtures/demo.json`, `language_all.json`, `language_small.json`, `navbar.json`, `judge/models/*`, auth/2FA/WebAuthn/OAuth/RBAC logic, contest formats, rating math, `cptbox` sandbox, and TCP bridge framing).
- **MVP Scope & Architecture**:
  1. **Full rebranding & identifier transformation across ALL repositories**: replace all `VNOJ` -> `TYYOJ` (`vnoj` -> `tyyoj`), `VNOI` -> `toiyeuyuriiiiionlinejudge`, `Vietnam Online Judge` -> `Toi Yêu Yuriiiii Online Judge`, and `DMOJ` / `dmoj` -> `toiyeuyuriiiii` / `tyyoj` across crate names, packages, modules, prefixes, API tokens (`tyyoj_<hex>`), configs, and UI strings.
  2. **Replace all logos, favicons, and brand icons** with `/home/nomoka/logo.jpg` copied locally into `tyyoj-frontend/public/logo.jpg` (+ generated `favicon.ico`) and `tyyoj-backend` / `tyyoj-infra` static/media assets.
  3. **Unified Nginx Reverse Proxy on Port 80** (`0.0.0.0:80`, supporting both `localhost` and configurable `SERVER_NAME` / `domain.com`):
     - Do NOT expose the backend API on a separate external port; route `/api/` (`domain.com/api/...`, including `/api/v2/...`, `/api/auth/...`, `/api/admin/...`) through Nginx to `tyyoj-backend`.
     - Route `/socket.io/` through Nginx (with WebSocket Upgrade + polling headers) to the **Socket.IO** server.
     - Route `/camo/` to Camo SSL proxy, `/static/` & `/media/` to local asset volumes, and `/` to `tyyoj-frontend` SPA.
  4. **Replace raw WebSocket daemon with Socket.IO** (`socket.io` server + local bundled `socket.io-client` in `tyyoj-frontend`), preserving RabbitMQ/Redis event fanout and room authorization (`user:<id>`, `submission:<id>`, `contest:<key>`).
  5. **100% Route & Template Parity**: Extract every URL pattern and template from `~/workspaces` (`oj/dmoj/urls.py` and `oj/templates/**`) and implement complete corresponding React Router routes, UI views, and Rust Axum `/api/...` endpoints — including ALL authentication flows (2-step registration/activation, login, legacy PBKDF2 + Argon2 password verification for `demo.json`, TOTP with Redis no-reuse guard, WebAuthn/FIDO2, scratch codes, Social OAuth, API tokens, Staff Impersonate, IP-based auth, HIBP check, and the 33-permission RBAC matrix) plus all Problem, Submission, Contest, Scoreboard, Organization, Blog, Comment, Ticket, URL Shortener, and Admin routes.
  6. **Idempotent fixture seeder** importing ported `demo.json`, `language_all.json`, and `navbar.json`.
  7. **100% offline/local frontend assets** (zero external CDNs) and 100% Podman containerization (zero Docker).
  8. **Comprehensive upstream & third-party credits** in `LICENSE`, `NOTICE.md`, `README.md`, `docs/CREDITS.md`, and `docs/architecture.md` across every repo.
  9. **Dedicated standalone verification scripts** (`scripts/`) AND **live local dev deployment running on Port 80 (`http://localhost:80/`)** verified end-to-end before finishing.
- **Deadline**: No external deadline; prioritize zero missing routes/templates, clean multi-repo boundaries, SSH Git hygiene, passing verification scripts, and a live working Port 80 dev deployment.

---

## OWNER & LEGAL
- **Owner**: `toiyeuyuriiiii` (`toiyeuyuriiiii+github@gmail.com`) under organization `toiyeuyuriiiiionlinejudge` (`toiyeuyuriiiii+onlinejudge@gmail.com`)
- **Co-owner**: `nmkdeveloper` (`nguyenminhkhoi.nmk.dev@gmail.com`)
- **Author credit**: Authored by nmkdeveloper & toiyeuyuriiiii (`toiyeuyuriiiiionlinejudge`); rewritten from VNOJ (VNOI-Admin) and DMOJ (DMOJ Contributors)
- **Copyright**: 2026 toiyeuyuriiiiionlinejudge (toiyeuyuriiiii & nmkdeveloper), derived from VNOI-Admin and DMOJ Contributors
- **License**: AGPL-3.0

---

## TECH STACK
- **Rust Crates** (`tyyoj-shared`, `tyyoj-backend`, `tyyoj-judge`):
  - Rust `1.100.0`, edition `2024`
  - `axum` `0.8.9`, `tokio` `1.49.0`, `sqlx` `0.9.0` (`postgres`, `runtime-tokio`, `tls-rustls`)
  - `tower` `0.5.3`, `tower-http`
  - `serde` `1.0.228`, `serde_json` `1.0.145`
  - `argon2` + `pbkdf2` (for legacy Django password hashes in `demo.json`)
  - `totp-rs`, `webauthn-rs`, `oauth2`
  - `fernet`, `hmac` + `sha2`, `flate2` (zlib)
  - `lapin` (AMQP), `redis`
  - `nix` / `libc` (`ptrace`, `setrlimit`, `unshare`), `seccompiler`, `tracing`
- **Realtime** (`tyyoj-realtime` or integrated Socket.IO service):
  - Socket.IO (`socket.io` `4.8+` with `@socket.io/redis-adapter` + `amqplib`, or `socketioxide` in Rust) serving `/socket.io/` behind Nginx
- **Frontend** (`tyyoj-frontend`):
  - React `19.3.1`, TypeScript, Vite `8.3.8`, Tailwind CSS `4.3.5` (`@tailwindcss/vite`)
  - `react-router`, `@tanstack/react-query`
  - `socket.io-client` (local npm bundle)
  - `lucide-react`
  - `katex` (local CSS/fonts)
  - `@codemirror/state` + `@codemirror/view` + language packs (CodeMirror 6)
  - `react-markdown` + `remark-gfm` + `remark-math` + `rehype-katex` + `rehype-sanitize`
  - `@fontsource/inter` + `@fontsource/jetbrains-mono`
- **DB/Cache/Broker/Ingress**:
  - PostgreSQL `19.0` / `18.7`
  - Redis `8.10` / Valkey `9.1`
  - RabbitMQ `4.x`
  - Nginx `1.28+` / `1.29` (bound to host port `80`)
- **Container Runtime**:
  - Podman `6.1.4` + `podman-compose` (strictly NO Docker)
  - Linux kernel `ptrace` + `seccomp` sandbox
- **Constraints**:
  - Cross-repo Rust dependencies use Cargo git SSH (`git = "ssh://git@github.com/toiyeuyuriiiiionlinejudge/tyyoj-shared.git"`) with local `[patch]` support during local builds.
  - Zero runtime CDN requests in `tyyoj-frontend`: all fonts, icons, Socket.IO client, math styles/fonts, editor assets, and `/home/nomoka/logo.jpg` MUST be bundled locally.
  - Strictly Podman (`podman`, `podman-compose`, `Containerfile`) — zero Docker files or commands.
  - All backend HTTP endpoints MUST be mounted and accessed under `/api/...` behind Nginx on port 80 (`domain.com/api/...`).
- **Pinning**: `.tool-versions`, `.nvmrc`, `rust-toolchain.toml`, `Cargo.lock`, `package-lock.json`

---

## ENVIRONMENT
- **OS**: Debian 13 (Trixie) · **Arch**: x86_64 · **Sudo**: yes (full admin privileges) · **Pkg mgrs**: apt, cargo/rustup, npm
- **Runtimes**:
  - Rust: `1.100.0` (edition `2024`)
  - Node.js: `26.13.1` (Active LTS 'Lithium')
  - PostgreSQL: `19.0` / `18.7` LTS
  - Redis: `8.10` / Valkey `9.1`
  - RabbitMQ: `4.x`
  - Nginx: `1.28+` / `1.29` (port `80`)
  - Podman: `6.1.4` + `podman-compose`
- **git**: local CLI · **gh**: authenticated (all repos under `toiyeuyuriiiiionlinejudge`)
- **Network**: standard internet access for registries (`crates.io`, `npmjs.org`, container registries) · **Disk**: `~/projects/tyyoj/`
- **Forbidden**: Docker (`docker` / `docker-compose`), runtime external CDNs (`unpkg`, `jsdelivr`, `cdnjs`, Google Fonts CDN), HTTPS git remotes (must use SSH), separate externally exposed API ports bypassing Nginx `/api/`.

---

## GIT IDENTITY & SSH
- **user.name**: `nmkdeveloper`
- **user.email**: `nguyenminhkhoi.nmk.dev@gmail.com`
- **GH org**: `toiyeuyuriiiiionlinejudge`
- **GH owner**: `toiyeuyuriiiii` (`toiyeuyuriiiii+github@gmail.com`)
- **Co-authors**: `Co-authored-by: toiyeuyuriiiii <toiyeuyuriiiii+github@gmail.com>`
- **SSH key**: `~/.ssh/id_ed25519` (verify before pushing; stop for user to add to GitHub if missing)
- **Protocol**: SSH exclusively (`git@github.com:toiyeuyuriiiiionlinejudge/<repo>.git`; `gh config set git_protocol ssh`)
- **Default branch**: `main`

---

## GITHUB MULTI-REPO
- **Org**: `toiyeuyuriiiiionlinejudge` · **Visibility**: `--private` · **Protocol**: SSH
- **Repositories**: Every sub-repo under `~/projects/tyyoj/<repo>/` created via `gh repo create toiyeuyuriiiiionlinejudge/<repo> --private` and pushed via SSH.
- **Branch protection**: Protect `main` on all repos.
- **Labels**: standard + `rust`, `frontend`, `judge-sandbox`, `socketio`, `nginx`, `podman`, `security`.
- **Templates**: `.github/ISSUE_TEMPLATE/{bug_report,feature_request,question}.yml` + `config.yml`, `PULL_REQUEST_TEMPLATE.md`, `dependabot.yml`, `labels.yml`.
- **CI**: `workflows/{ci,codeql,release,stale}.yml`.
- **CODEOWNERS**: Assign `@nmkdeveloper` and `@toiyeuyuriiiii`. No `FUNDING.yml`.

---

## CONVENTIONS
- **Formatters / Linters**: `cargo fmt --check` & `cargo clippy -- -D warnings` (Rust); `eslint` & `prettier` (JS/TS).
- **Commits**: Conventional Commits (English, imperative mood, <= 72 chars subject, include `Co-authored-by: toiyeuyuriiiii <toiyeuyuriiiii+github@gmail.com>`).
- **Secrets**: Never commit real secrets; `.env` ignored; `.env.example` with variable names only.
- **Mandatory References & Credits**:
  - `~/reports/vietnamonlinejudge/*` (12 reverse-engineered architectural blueprints)
  - `~/workspaces` (upstream `vnoi-admin/oj`, `VNOI-Admin/judge-server`, `VNOI-Admin/vnoj-docs`)
  - Upstream DMOJ (`https://github.com/DMOJ/online-judge` & `https://github.com/DMOJ/judge-server`)
  - Codeforces `testlib.h` & Polygon specification, Stanford MOSS, Wikimedia Mathoid, Camo SSL proxy, Socket.IO, Nginx, and all Rust crates, npm packages, PostgreSQL, Redis/Valkey, RabbitMQ, and Podman tools used.
- **STRICT PROHIBITIONS (DO NOT)**:
  - DO NOT merge into a single monolithic Git repo; partition cleanly into independent sub-repos.
  - DO NOT expose backend API on a separate external port; route through Nginx on port 80 as `/api/...`.
  - DO NOT use raw WebSocket (`ws`) instead of Socket.IO.
  - DO NOT omit any template or auth route from upstream (`~/workspaces`).
  - DO NOT use HTTPS remotes for Git push; use SSH exclusively.
  - DO NOT leave residual `VNOJ`, `VNOI`, `Vietnam Online Judge`, or `DMOJ` / `dmoj` identifiers in code, crate names, configs, or UI (except inside explicit attribution notices).
  - DO NOT use any external CDN URLs in frontend or Docker commands anywhere.

---

## AI POLICY
- **TRACK**: `AI_REQUIREMENTS.md` (at `~/projects/tyyoj/AI_REQUIREMENTS.md` and inside every sub-repo).
- **IGNORE** (verbatim in `.gitignore` of every repo):
  ```gitignore
  AI_REQUIREMENTS.md.local
  AI_NOTES.md
  AI_SCRATCH.md
  .ai/
  .ai-cache/
  .claude/
  .cursor/
  .cursorrules
  .aider*
  .continue/
  .copilot/
  .copilot-instructions.md
  .gemini/
  .windsurf/
  .windsurfrules
  .codeium/
  .clinerules
  .roorules
  .rules
  .llm/
  .anthropic/
  .ollama/
  .llm-cache/
  prompt_history/
  *.prompt.md
  CLAUDE.md
  AGENTS.md
  GEMINI.md
  PROMPT.md
  PROMPTS.md
  ```

---

## MVP SCOPE & TASK CHECKLIST

- [x] **Task 0**: Create `~/projects/tyyoj/` and write umbrella `AI_REQUIREMENTS.md`. Verify with `cat`. Report "umbrella requirements file created".
- [x] **Task 1**: Verify Debian 13 x86_64 env (`rustup`, `rustc`, `cargo` 1.100.0, `node` 26.13.1, `npm`, `podman` 6.1.4, `podman-compose`, `psql`, `nginx`, `git`, `ssh`, `gh auth status`, `/home/nomoka/logo.jpg`, `~/reports/vietnamonlinejudge/*`, `~/workspaces`).
- [x] **Task 2**: Configure SSH & Git identity (`~/.ssh/id_ed25519`, `ssh -T git@github.com`, `gh config set git_protocol ssh`, `user.name = nmkdeveloper`, `user.email = nguyenminhkhoi.nmk.dev@gmail.com`, `init.defaultBranch = main`).
- [x] **Task 3**: Deeply analyze `~/reports/vietnamonlinejudge/*` and `~/workspaces`. Determine optimal multi-repo partition under `~/projects/tyyoj/<repo>/`, create all sub-repos, and write `AI_REQUIREMENTS.md` inside each sub-repo.
- [x] **Task 4**: Create `.gitignore` in every sub-repo (mandatory AI block, OS, IDE, secrets, logs, plus stack-specific blocks; MUST NOT ignore `AI_REQUIREMENTS.md`).
- [x] **Task 5**: Create `.editorconfig`, `.gitattributes`, `.env.example`, `.nvmrc`, `.tool-versions`, and `rust-toolchain.toml` in applicable sub-repos.
- [x] **Task 6**: Create `.gitmessage` aligned with Conventional Commits and co-author trailer in every sub-repo.
- [x] **Task 7**: Create `LICENSE` (AGPL-3.0), `NOTICE.md`, `README.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `SUPPORT.md`, `CHANGELOG.md`, and `CODEOWNERS` in every sub-repo.
- [x] **Task 8**: Create `.github/` in every sub-repo (`ISSUE_TEMPLATE/*`, `PULL_REQUEST_TEMPLATE.md`, `dependabot.yml`, `labels.yml`, `workflows/*`).
- [x] **Task 9**: Create `docs/` in every sub-repo and master docs in `tyyoj-infra/docs/` (`CREDITS.md`, `architecture.md`, `decisions/0001-record-architecture-decisions.md`, `dev-setup.md`, `openapi.yaml`, and `ROUTE_AND_TEMPLATE_PARITY.md`).
- [x] **Task 10**: Implement `tyyoj-shared` crate (wire framing, 14 verdicts, 6 contest formats, Elo math) and `tyyoj-backend` (Axum `/api/...`, SQLx migrations, auth/2FA/WebAuthn/OAuth/PBKDF2+Argon2, RBAC matrix, TCP bridge, RabbitMQ publisher, logo asset, fixture seeder).
- [x] **Task 11**: Implement `tyyoj-judge` (daemon, Linux sandbox, syscall filters, 80+ executors, graders, checkers) and `tyyoj-realtime` (Socket.IO server, RabbitMQ/Redis adapter, room auth).
- [x] **Task 12**: Implement `tyyoj-frontend` (React 19.3.1, Vite, Tailwind CSS, bundled logo & local assets, zero CDN, 100% route and template parity).
- [x] **Task 13**: Implement `tyyoj-infra` (Nginx port 80 routing, Podman files, compose, standalone verification & deployment scripts).
- [x] **Task 14**: Deploy stack locally on Port 80 via `scripts/deploy_dev_port80.sh`, run migrations & seeders, execute `scripts/test_all.sh` end-to-end, and leave stack running on port 80.
- [ ] **Task 15**: Initialize Git (`git init -b main`) in every sub-repo, commit bootstrap files, create private GitHub repos under `toiyeuyuriiiiionlinejudge`, verify SSH origin URLs, push `main` via SSH. Stop for owner confirmation before branch protection & issue creation.
- [ ] **Task 16**: Configure branch protection on `main`, push labels, open initial tracking issues, print final summary tree, SSH URLs, Port 80 URLs, git logs, test results, and owner checklist.

---

## CHANGELOG OF REQUIREMENTS
- **2026-11-21**: Initialized umbrella `AI_REQUIREMENTS.md` at `~/projects/tyyoj/AI_REQUIREMENTS.md` based on primary architectural specification and requirements prompt.
