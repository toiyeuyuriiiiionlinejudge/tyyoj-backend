# ADR 0001: Multi-Repository Partitioning Strategy and Boundary Rationale

## Status
Accepted

## Context
The legacy Vietnam Online Judge / DMOJ platform consists of tightly coupled Django applications (`oj`), Python/Cython execution daemons (`judge-server`), raw WebSocket daemons (`wsevent`), and standalone doc repositories.
To achieve sub-millisecond execution safety, modern modular developer ergonomics, independent scalability, and strict security sandboxing, we must partition the system into clean, decoupled repositories under `~/projects/tyyoj/` with clear responsibilities.

## Decision
We partition Toi Yêu Yuriiiii Online Judge into 7 independent repositories:

1. `tyyoj-shared`:
   - Responsibilities: Core domain entities, wire framing protocol (`!I` + zlib JSON), 14 standard verdicts, 6 contest scoring engines (TYYOJ, ICPC, IOI, Legacy IOI, AtCoder, ECOO), Elo/MMR rating math, error definitions.
   - Boundaries: Zero IO dependencies; pure types and algorithms shared across backend and judge.

2. `tyyoj-backend`:
   - Responsibilities: Rust Axum HTTP API (`/api/...`), PostgreSQL SQLx migrations, comprehensive auth (2-step registration, PBKDF2+Argon2 legacy support, TOTP, WebAuthn, OAuth, impersonation), 33-permission RBAC, TCP bridge server (`:9999`), RabbitMQ publisher, fixture seeder.
   - Boundaries: All HTTP endpoints mounted strictly under `/api/...` behind Nginx.

3. `tyyoj-judge`:
   - Responsibilities: Standalone Rust execution daemon, TCP bridge client to backend, Linux sandbox (`ptrace`, namespaces, cgroups v2, seccomp-bpf), 80+ language compilers/interpreters, custom checkers (`testlib.h`), interactive graders.
   - Boundaries: No direct database access; communicates strictly via TCP Bridge.

4. `tyyoj-realtime`:
   - Responsibilities: Socket.IO server serving `/socket.io/` behind Nginx, AMQP/Redis event consumer, authenticated room subscription multiplexing (`user:<id>`, `submission:<id>`, `contest:<key>`).
   - Boundaries: Stateless horizontal scaling backed by Redis adapter.

5. `tyyoj-frontend`:
   - Responsibilities: React 19 + TypeScript + Vite + Tailwind CSS SPA, 100% offline/local assets (zero CDN), local bundled `@fontsource/*`, `katex`, `lucide-react`, CodeMirror 6, `socket.io-client`, branded with local `/home/nomoka/logo.jpg`.
   - Boundaries: 100% URL route and template parity with legacy upstream.

6. `tyyoj-media`:
   - Responsibilities: Camo image proxying (`/camo/`), Mathoid/KaTeX equation rendering, PDF statement/editorial generator.

7. `tyyoj-infra`:
   - Responsibilities: Nginx host port 80 routing, Podman compose orchestration, health checks, deployment automation (`deploy_dev_port80.sh`), and end-to-end verification test suite (`test_all.sh`).

## Consequences
- Independent build, test, and release cycles per component.
- Clear security isolation between untrusted sandbox judging and the API/database layer.
- Zero external CDNs and unified port 80 routing eliminates CORS and asset latency.
