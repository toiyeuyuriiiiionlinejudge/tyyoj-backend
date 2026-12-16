# Exhaustive Credits & Attribution Notice

Toi Yêu Yuri Online Judge (TYYOJ / toiyeuyuriiiiionlinejudge) is an open-source, full-stack multi-repository competitive programming platform.

Authored by **nmkdeveloper** and **toiyeuyuriiiii** (`toiyeuyuriiiiionlinejudge`), 2026.
Licensed under **AGPL-3.0**.

TYYOJ stands on the shoulders of giants and owes its architectural foundation, algorithmic rigor, and protocol compatibility to the following upstream projects and third-party libraries:

## 1. Core Upstream Codebases & Architectures
- **VNOI Online Judge (VNOJ)**
  - Authors: VNOI-Admin and the Vietnam Olympiad in Informatics Community.
  - Upstream Repository: `https://github.com/vnoi-admin/oj`
  - Attribution: Core database schema, Vietnamese localization, contest management rules, rating calculations, and pedagogical problem taxonomy.
- **DMOJ Online Judge & Judge Server**
  - Authors: DMOJ Contributors (Xinyu Zhou, Jason Lynch, and contributors).
  - Upstream Repositories: `https://github.com/DMOJ/online-judge` and `https://github.com/DMOJ/judge-server`
  - Attribution: Foundation judge execution architecture, TCP bridge wire protocol (`!I` length-prefix + zlib compressed JSON), `cptbox` Linux ptrace sandbox design, and grading workflows.

## 2. Contest Ecosystem & Problem Standard
- **Codeforces / Mike Mirzayanov**: `testlib.h` problem format, Polygon platform package specification, and interactive problem communication design.
- **Stanford MOSS (Measure of Software Similarity)**: Alex Aiken's plagiarism detection algorithms.
- **Wikimedia Mathoid & KaTeX**: LaTeX equation parsing, SVG/MathML caching, and rendering.
- **Camo (GitHub)**: SSL image proxying and sanitization.

## 3. Real-Time & Networking
- **Socket.IO**: Guillermo Rauch and Socket.IO contributors for real-time WebSocket / HTTP long-polling abstraction and room clustering.
- **Nginx**: Igor Sysoev and Nginx Inc. for high-performance reverse proxy routing on port 7729.
- **Redis / Valkey**: High-speed in-memory cache, sliding-window limiter, and pub/sub adapter infrastructure.

## 4. Systems, Compilers & Rust Crates
- **Rust Language Team**: Safe systems programming foundation.
- **Tokio & Axum**: Async runtime and ergonomic HTTP routing.
- **SQLx**: Compile-time checked asynchronous SQL for PostgreSQL.
- **Nix & Libc Crates**: Linux ptrace, cgroups, namespaces, and seccomp bindings.
- **Argon2 & PBKDF2**: Password hashing algorithms.
- **Totp-rs & WebAuthn-rs**: Two-factor and FIDO2 authentication standards.

## 5. Modern Frontend Ecosystem
- **React Team**: UI component library.
- **Vite & Tailwind CSS**: Build toolchain and modern utility-first styling.
- **CodeMirror 6**: In-browser source code editing.
- **Lucide Icons**: Clean, open-source iconography.
