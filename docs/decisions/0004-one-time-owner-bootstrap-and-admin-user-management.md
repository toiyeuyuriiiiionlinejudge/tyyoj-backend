# ADR 0004: Strict One-Time Owner Bootstrap Lock and Admin Account/Profile Management

## Status
Accepted

## Context
Previously, production seeding (`src/db/seeder.rs`) checked only whether any `admin_tier = 'owner'` row existed, without an irreversible `misc_config` bootstrap marker, and development/legacy seeding could re-upsert `.env`-defined credentials on restart. Meanwhile, `/api/v2/admin/users` provided only an unpaginated directory, tier updates, and quick moderation/permission toggles rather than full user account, profile, group RBAC, and security credential management.

## Decision
1. **Incremental Schema Migration (`002_admin_user_profile_management.sql`)**:
   Building on `001_consolidated_schema.sql` (see [ADR 0002](0002-consolidate-sqlx-migrations-and-rebaseline.md)):
   - Extend `users` with `first_name`, `last_name`, and `last_login`.
   - Extend `profiles` with `display_name_override`, `badges`, `display_badge`, `last_access_time`, `last_ip`, `comment_mute`, `is_unlisted`, `allow_tagging`, `internal_notes`, `ban_reason`, `ip_allowlist`, and `current_contest_id`.
   - Add group-based RBAC tables `auth_groups`, `group_permissions`, and `user_groups`.
2. **Strict One-Time `.env` Initial Owner Bootstrap Lock (`src/db/seeder.rs`)**:
   - Evaluate `INITIAL_OWNER_USERNAME`, `INITIAL_OWNER_EMAIL`, and `INITIAL_OWNER_PASSWORD` (and legacy `ADMIN_*` environment variables) **strictly once** inside a PostgreSQL transaction guarded by `misc_config('initial_owner_bootstrapped') = 'true'` OR `EXISTS(SELECT 1 FROM users WHERE admin_tier = 'owner')`.
   - When creating the initial `owner`, atomically persist `misc_config('initial_owner_bootstrapped') = 'true'` in the same transaction.
   - Subsequent `--seed-only` invocations and container restarts skip `.env` owner credential evaluation completely, never recreating deleted or renamed `.env` accounts and never resetting modified owner passwords. Operators can clear `INITIAL_OWNER_*` from `.env.production` after initial setup.
3. **Admin Account, Profile & Group Management APIs (`/api/v2/admin/*`)**:
   - `GET/POST /api/v2/admin/users` — paginated, filterable user directory and account creation.
   - `GET/PUT/DELETE /api/v2/admin/users/{id}` — full user/profile detail with picker metadata, comprehensive updates (with immediate Redis token revocation on deactivate or ban), and account deletion.
   - `POST /api/v2/admin/users/{id}/password` — administrative password reset.
   - `POST /api/v2/admin/users/{id}/reset-2fa` — reset/disable TOTP two-factor authentication.
   - `DELETE /api/v2/admin/users/{id}/webauthn/{cred_id}` — revoke an enrolled WebAuthn credential.
   - `DELETE /api/v2/admin/users/{id}/avatar` — remove a user's stored WebP avatar.
   - `GET/POST /api/v2/admin/groups` — list and create RBAC permission groups (`auth_groups`).
4. **Strict `owner` Protection**:
   - Return `403 Forbidden` to non-owners attempting to edit or delete an `owner` account (including password, 2FA, WebAuthn, and avatar operations) or assign `admin_tier = 'owner'`, alongside sole-owner safeguards preventing demotion or deletion of the last remaining owner.

## Consequences
- Production owner credentials and account renames/deletions remain durable across restarts, upgrades, and `--seed-only` executions even after clearing `INITIAL_OWNER_*` from `.env.production`.
- Administrators manage accounts, extended profiles, permission groups, moderation state, and credential resets through one transactional, audited REST control plane.
