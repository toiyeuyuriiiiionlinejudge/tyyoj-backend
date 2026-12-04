# Development Setup Guide

## Prerequisites
- Debian 13 (Trixie) or Linux x86_64
- Rust toolchain (`rustup default stable`)
- Node.js 26 LTS & npm
- Podman & `podman-compose`
- PostgreSQL 17 client (`psql`), `libpq-dev`, and Redis 7.4 (`redis-cli`)

## Quickstart Deployment (Port 7729)
Run the unified deployment script from `tyyoj-infra` (`$TYYOJ_ROOT` is auto-detected dynamically):
```bash
cd /path/to/tyyoj/tyyoj-infra
./scripts/deploy_port7729.sh
```
Verify the live platform at `http://localhost:7729/` and docs at `http://localhost:7729/docs/`.

## Production-Isolated Verification Tests
```bash
cd /path/to/tyyoj/tyyoj-infra
./scripts/test_all.sh
```
All automated test suites run strictly inside `run_isolated_tests.sh` (`tyyoj_test` database, Redis DB `1`, port `17729`) and abort automatically if production variables or databases are targeted.
