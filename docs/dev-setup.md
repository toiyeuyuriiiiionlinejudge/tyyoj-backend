# Development Setup Guide

## Prerequisites
- Debian 13 (Trixie) or Linux x86_64
- Rust 1.100.0 (`rustup default stable`)
- Node.js 26.13.1 LTS & npm
- Podman & podman-compose
- PostgreSQL client (`psql`) & `libpq-dev`
- Port 80 binding permission (`net.ipv4.ip_unprivileged_port_start=80`)

## Quickstart Deployment
Run the unified dev deployment script from `tyyoj-infra`:
```bash
cd ~/projects/tyyoj/tyyoj-infra
./scripts/deploy_dev_port80.sh
```
Verify the live platform at `http://localhost:80/`.
