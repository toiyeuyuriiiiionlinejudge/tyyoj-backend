# Contributing to TYYOJ

We welcome contributions to Toi Yêu Yuriiiii Online Judge!

## Development Workflow

1. Fork or branch from `main`.
2. Follow our commit conventions:
   - Conventional Commits (`feat:`, `fix:`, `docs:`, etc.)
   - Max 72 chars subject.
   - Include trailer: `Co-authored-by: toiyeuyuriiiii <toiyeuyuriiiii+github@gmail.com>`
3. Run linting and tests:
   - Rust: `cargo fmt --check && cargo clippy -- -D warnings && cargo test`
   - Node: `npm run lint && npm test`
4. Submit a Pull Request targeting `main`.

