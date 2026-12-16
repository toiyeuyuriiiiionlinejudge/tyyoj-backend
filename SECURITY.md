# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Security Architecture & Runbooks

Toi Yêu Yuri Online Judge (`TYYOJ` / `toiyeuyuriiiiionlinejudge`) enforces defense-in-depth controls across edge rate limiting (Nginx + Redis sliding window), strict sandbox isolation (Podman rootless containers with `--network=none`, `--read-only`, `--cap-drop=ALL`, `--pids-limit=32`), Argon2id + `HttpOnly`/`SameSite=Lax` sessions, TOTP anti-replay, WebAuthn monotonic `sign_count`, SSRF filtering, and integrity-verified chunked uploads:

- Threat Model & Security Architecture: `/docs/#/security/THREAT_MODEL_AND_ARCHITECTURE.md` (`tyyoj-docs`)
- Rate Limiting & Abuse Prevention: `/docs/#/security/RATE_LIMITING_AND_ABUSE_PREVENTION.md`
- Podman & Host Hardening Guide: `/docs/#/security/PODMAN_AND_HOST_HARDENING.md`
- Incident Response Runbook: `/docs/#/security/INCIDENT_RESPONSE_RUNBOOK.md`

## Reporting a Vulnerability

The Toi Yêu Yuri Online Judge (`TYYOJ`) team takes the security of our platform and sandbox execution engine seriously.

If you believe you have found a security vulnerability (such as a sandbox escape, privilege escalation, SSRF, or unauthorized data access):

1. **Do NOT open a public GitHub issue.**
2. Email full vulnerability details, reproduction steps, and proof-of-concept steps to:
   - `toiyeuyuriiiii+onlinejudge@gmail.com`
   - `nguyenminhkhoi.nmk.dev@gmail.com`
3. We will acknowledge receipt within 24 hours and coordinate remediation per the Incident Response Runbook.
