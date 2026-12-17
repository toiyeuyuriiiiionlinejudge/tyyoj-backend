//! Comprehensive Admin User, Profile, Group, Moderation & Security endpoints
//! (`/api/v2/admin/users*`, `/api/v2/admin/groups`).

use crate::auth::{hash_password, validate_password};
use crate::error::{AppJson, sanitized_error};
use crate::permissions::{AuthUser, RequireStaff};
use crate::utils::sanitize::{reject_and_sanitize_rich, reject_script_injection};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::{PgPool, Row};
use std::collections::HashSet;
use std::net::IpAddr;

/// Query parameters for `GET /api/v2/admin/users`.
#[derive(Debug, Default, Deserialize)]
pub struct AdminUsersQuery {
    pub q: Option<String>,
    pub tier: Option<String>,
    pub status: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

/// Request body for `POST /api/v2/admin/users`.
#[derive(Debug, Deserialize)]
pub struct AdminCreateUserPayload {
    pub username: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default = "default_true")]
    pub is_active: bool,
    pub admin_tier: Option<String>,
    pub media_quota_bytes: Option<i64>,
    pub is_verified: Option<bool>,
    #[serde(default)]
    pub use_default_quota: bool,
    #[serde(default)]
    pub group_ids: Vec<i32>,
    #[serde(default)]
    pub permission_ids: Vec<i32>,
    #[serde(default)]
    pub organization_ids: Vec<i32>,
    pub display_rank: Option<String>,
    pub display_name_override: Option<String>,
    pub badges: Option<Vec<String>>,
    pub display_badge: Option<String>,
    pub about: Option<String>,
    pub rating: Option<i32>,
    pub timezone: Option<String>,
    pub language: Option<String>,
    pub default_language: Option<String>,
    pub ace_theme: Option<String>,
    pub math_engine: Option<String>,
    pub comment_mute: Option<bool>,
    pub is_unlisted: Option<bool>,
    pub allow_tagging: Option<bool>,
    pub internal_notes: Option<String>,
    pub ban_reason: Option<String>,
    pub ip_allowlist: Option<String>,
}

/// Request body for `PUT /api/v2/admin/users/{id}`.
#[derive(Debug, Deserialize)]
pub struct AdminUpdateUserPayload {
    pub username: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
    pub is_active: Option<bool>,
    pub is_banned: Option<bool>,
    pub is_staff: Option<bool>,
    pub admin_tier: Option<String>,
    pub media_quota_bytes: Option<i64>,
    pub is_verified: Option<bool>,
    #[serde(default)]
    pub use_default_quota: bool,
    pub group_ids: Option<Vec<i32>>,
    pub permission_ids: Option<Vec<i32>>,
    pub organization_ids: Option<Vec<i32>>,
    // Extended Profile, Preferences, Moderation & Security fields
    pub display_rank: Option<String>,
    pub display_name_override: Option<String>,
    pub badges: Option<Vec<String>>,
    pub display_badge: Option<String>,
    pub about: Option<String>,
    pub points: Option<f64>,
    pub rating: Option<i32>,
    pub timezone: Option<String>,
    pub language: Option<String>,
    pub default_language: Option<String>,
    pub ace_theme: Option<String>,
    pub math_engine: Option<String>,
    pub comment_mute: Option<bool>,
    pub is_unlisted: Option<bool>,
    pub allow_tagging: Option<bool>,
    pub internal_notes: Option<String>,
    pub ban_reason: Option<String>,
    pub ip_allowlist: Option<String>,
    pub custom_script_enabled: Option<bool>,
    pub current_contest_id: Option<i64>,
    #[serde(default)]
    pub clear_current_contest: bool,
    pub current_organization_id: Option<i64>,
    #[serde(default)]
    pub clear_current_organization: bool,
}

/// Request body for `POST /api/v2/admin/users/{id}/password`.
#[derive(Debug, Deserialize)]
pub struct AdminResetPasswordPayload {
    pub new_password: String,
}

/// Request body for `POST /api/v2/admin/groups`.
#[derive(Debug, Deserialize)]
pub struct AdminCreateGroupPayload {
    pub name: String,
    #[serde(default)]
    pub permission_ids: Vec<i32>,
}

fn default_true() -> bool {
    true
}

/// Revokes all active API/session tokens for `user_id` across both PostgreSQL and Redis.
pub async fn revoke_all_user_sessions(pool: &PgPool, user_id: i32) {
    let rows = sqlx::query("DELETE FROM user_tokens WHERE user_id = $1 RETURNING token")
        .bind(user_id)
        .fetch_all(pool)
        .await
        .unwrap_or_default();

    for row in rows {
        let token: String = row.get("token");
        crate::utils::redis_cache::revoke_token(&token, 86400 * 30).await;
    }
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

fn has_user_mgmt_perm(actor: &AuthUser, perm: &str) -> bool {
    actor.is_owner()
        || actor.is_superuser
        || actor.admin_tier == "super_admin"
        || actor.has_perm(perm)
        || (perm == "view_user"
            && (actor.has_perm("change_user") || actor.has_perm("change_profile")))
}

fn can_manage_user_privileges(actor: &AuthUser) -> bool {
    actor.is_owner() || actor.is_superuser || actor.admin_tier == "super_admin"
}

fn ensure_user_perm(actor: &AuthUser, perm: &str) -> Result<(), Box<Response>> {
    if has_user_mgmt_perm(actor, perm) {
        Ok(())
    } else {
        Err(Box::new(
            sanitized_error(
                StatusCode::FORBIDDEN,
                "Insufficient permissions for admin user management",
            )
            .into_response(),
        ))
    }
}

fn enforce_owner_guard(
    actor: &AuthUser,
    target_tier: &str,
    requested_tier: Option<&str>,
) -> Result<(), Box<Response>> {
    if target_tier == "owner" && !actor.is_owner() {
        return Err(Box::new(
            sanitized_error(
                StatusCode::FORBIDDEN,
                "Non-owner denied modification of owner account",
            )
            .into_response(),
        ));
    }
    if requested_tier == Some("owner") && !actor.is_owner() {
        return Err(Box::new(
            sanitized_error(
                StatusCode::FORBIDDEN,
                "Only an owner can assign admin_tier = 'owner'",
            )
            .into_response(),
        ));
    }
    Ok(())
}

/// Validates and normalizes a username (`1..=150`, safe identifier characters).
pub fn validate_username(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 150 {
        return Err("Username must be between 1 and 150 characters.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '+' | '@'))
    {
        return Err("Username contains unsupported characters.");
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an email address.
pub fn validate_email(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() < 3
        || trimmed.len() > 254
        || trimmed.chars().any(char::is_whitespace)
        || !trimmed.contains('@')
    {
        return Err("Invalid email address.");
    }
    Ok(trimmed.to_string())
}

/// Normalizes and validates an `admin_tier` string, returning `(tier, is_staff, is_superuser)`.
pub fn parse_admin_tier(raw: &str) -> Result<(String, bool, bool), &'static str> {
    let tier = raw.trim().to_ascii_lowercase();
    let (staff, su) = match tier.as_str() {
        "owner" => (true, true),
        "super_admin" | "content_admin" | "curator" => (true, false),
        "none" => (false, false),
        _ => {
            return Err(
                "Invalid admin_tier. Allowed values: owner, super_admin, content_admin, curator, none",
            );
        }
    };
    Ok((tier, staff, su))
}

/// Validates a comma/newline-separated list of IPv4/IPv6 addresses or CIDR ranges.
pub fn validate_ip_allowlist(raw: &str) -> Result<String, &'static str> {
    let tokens: Vec<String> = raw
        .split([',', '\n', ';', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    for entry in &tokens {
        if let Some((addr_part, prefix_part)) = entry.split_once('/') {
            let Ok(ip) = addr_part.trim().parse::<IpAddr>() else {
                return Err("Invalid IP CIDR address in allowlist.");
            };
            let Ok(prefix) = prefix_part.trim().parse::<u32>() else {
                return Err("Invalid CIDR prefix length in allowlist.");
            };
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix > max_prefix {
                return Err("CIDR prefix length exceeds IP address bit width.");
            }
        } else if entry.parse::<IpAddr>().is_err() {
            return Err("Invalid IP address in allowlist.");
        }
    }

    Ok(tokens.join(", "))
}

fn mask_credential_id(cred_id: &str) -> String {
    let chars: Vec<char> = cred_id.chars().collect();
    if chars.len() <= 16 {
        return cred_id.to_string();
    }
    let prefix: String = chars[..10].iter().collect();
    let suffix: String = chars[chars.len() - 6..].iter().collect();
    format!("{}...{}", prefix, suffix)
}

fn password_algorithm_label(hash: &str) -> &'static str {
    if hash.starts_with("$argon2") {
        "argon2id"
    } else if hash.starts_with("pbkdf2_") {
        "pbkdf2_sha256"
    } else if hash.is_empty() {
        "none"
    } else {
        "custom"
    }
}

async fn load_pickers(pool: &PgPool) -> Result<serde_json::Value, sqlx::Error> {
    let group_rows = sqlx::query(
        r#"
        SELECT g.id, g.name,
               COALESCE(array_agg(gp.permission_id) FILTER (WHERE gp.permission_id IS NOT NULL), '{}') AS permission_ids
        FROM auth_groups g
        LEFT JOIN group_permissions gp ON g.id = gp.group_id
        GROUP BY g.id
        ORDER BY g.name ASC
        "#,
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let groups: Vec<_> = group_rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i32, _>("id"),
                "name": r.get::<String, _>("name"),
                "permission_ids": r.get::<Vec<i32>, _>("permission_ids"),
            })
        })
        .collect();

    let perm_rows = sqlx::query("SELECT id, codename, name FROM permissions ORDER BY codename ASC")
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    let permissions: Vec<_> = perm_rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i32, _>("id"),
                "codename": r.get::<String, _>("codename"),
                "name": r.get::<String, _>("name"),
            })
        })
        .collect();

    let org_rows = sqlx::query("SELECT id, slug, name FROM organizations ORDER BY name ASC")
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    let organizations: Vec<_> = org_rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i32, _>("id"),
                "slug": r.get::<String, _>("slug"),
                "name": r.get::<String, _>("name"),
            })
        })
        .collect();

    let contest_rows = sqlx::query(
        "SELECT id, key, name FROM contests WHERE deleted_at IS NULL ORDER BY start_time DESC LIMIT 100",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let contests: Vec<_> = contest_rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i32, _>("id"),
                "key": r.get::<String, _>("key"),
                "name": r.get::<String, _>("name"),
            })
        })
        .collect();

    Ok(serde_json::json!({
        "groups": groups,
        "permissions": permissions,
        "organizations": organizations,
        "contests": contests,
    }))
}

async fn load_user_detail_json(
    pool: &PgPool,
    target_id: i32,
) -> Result<Option<serde_json::Value>, sqlx::Error> {
    let row = sqlx::query(
        r#"
        SELECT u.id, u.username, u.first_name, u.last_name, u.email, u.password_hash,
               u.is_active, u.is_staff, u.is_superuser, u.is_banned, u.is_muted,
               u.is_verified, u.verified_at, COALESCE(u.verified_method, '') AS verified_method,
               COALESCE(u.admin_tier, 'none') AS admin_tier,
               u.media_quota_bytes, u.storage_quota_bytes, u.last_login, u.date_joined,
               COALESCE((SELECT SUM(COALESCE(NULLIF(m.size_bytes, 0), m.file_size))::bigint FROM media_files m WHERE COALESCE(m.owner_user_id, m.uploader_id::int) = u.id), 0)::bigint AS media_used_bytes,
               COALESCE(p.avatar_url, '') AS avatar_url,
               COALESCE(p.display_rank, 'user') AS display_rank,
               COALESCE(p.display_name_override, '') AS display_name_override,
               COALESCE(p.badges, '{}') AS badges,
               COALESCE(p.display_badge, '') AS display_badge,
               COALESCE(p.about, '') AS about,
               COALESCE(p.points, 0.0) AS points,
               COALESCE(p.rating, 0) AS rating,
               COALESCE(p.timezone, 'Asia/Ho_Chi_Minh') AS timezone,
               COALESCE(p.language, 'vi') AS language,
               COALESCE(p.default_language, 'CPP14') AS default_language,
               COALESCE(p.ace_theme, 'github-light') AS ace_theme,
               COALESCE(p.math_engine, 'katex') AS math_engine,
               p.last_access_time,
               COALESCE(p.last_ip, '') AS last_ip,
               COALESCE(p.comment_mute, FALSE) AS comment_mute,
               COALESCE(p.is_unlisted, FALSE) AS is_unlisted,
               COALESCE(p.allow_tagging, TRUE) AS allow_tagging,
               COALESCE(p.internal_notes, '') AS internal_notes,
               COALESCE(p.ban_reason, '') AS ban_reason,
               COALESCE(p.ip_allowlist, '') AS ip_allowlist,
               COALESCE(p.custom_script, '') AS custom_script,
               COALESCE(p.custom_script_enabled, FALSE) AS custom_script_enabled,
               p.current_contest_id,
               p.current_organization_id,
               COALESCE(u2fa.enabled, FALSE) AS totp_enabled
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        LEFT JOIN user_2fa u2fa ON u.id = u2fa.user_id
        WHERE u.id = $1
        "#,
    )
    .bind(target_id)
    .fetch_optional(pool)
    .await?;

    let Some(u) = row else {
        return Ok(None);
    };

    let group_ids: Vec<i32> = sqlx::query_scalar(
        "SELECT group_id FROM user_groups WHERE user_id = $1 ORDER BY group_id ASC",
    )
    .bind(target_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let direct_perm_rows = sqlx::query(
        r#"
        SELECT p.id, p.codename
        FROM user_permissions up
        JOIN permissions p ON up.permission_id = p.id
        WHERE up.user_id = $1
        ORDER BY p.codename ASC
        "#,
    )
    .bind(target_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let permission_ids: Vec<i32> = direct_perm_rows.iter().map(|r| r.get("id")).collect();
    let permissions: Vec<String> = direct_perm_rows.iter().map(|r| r.get("codename")).collect();

    let effective_permissions: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT p.codename
        FROM user_permissions up
        JOIN permissions p ON up.permission_id = p.id
        WHERE up.user_id = $1
        UNION
        SELECT p.codename
        FROM user_groups ug
        JOIN group_permissions gp ON ug.group_id = gp.group_id
        JOIN permissions p ON gp.permission_id = p.id
        WHERE ug.user_id = $1
        ORDER BY 1 ASC
        "#,
    )
    .bind(target_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let organization_ids: Vec<i32> = sqlx::query_scalar(
        "SELECT organization_id FROM organization_members WHERE user_id = $1 ORDER BY organization_id ASC",
    )
    .bind(target_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let webauthn_rows = sqlx::query(
        r#"
        SELECT id, credential_id, label, public_key, sign_count, created_at
        FROM user_webauthn_credentials
        WHERE user_id = $1
        ORDER BY id DESC
        "#,
    )
    .bind(target_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let webauthn_credentials: Vec<_> = webauthn_rows
        .into_iter()
        .map(|w| {
            let cred_id: String = w.get("credential_id");
            let label: String = w.get("label");
            let pub_key: String = w.get("public_key");
            serde_json::json!({
                "id": w.get::<i64, _>("id"),
                "device_name": label,
                "label": label,
                "credential_id": cred_id,
                "credential_id_preview": mask_credential_id(&cred_id),
                "public_key": pub_key,
                "sign_counter": w.get::<i64, _>("sign_count"),
                "created_at": w.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            })
        })
        .collect();

    let pickers = load_pickers(pool).await?;
    let pw_hash: String = u.get("password_hash");
    let admin_tier: String = u.get("admin_tier");
    let db_quota: Option<i64> = u.get("media_quota_bytes");
    let storage_ov: Option<i64> = u.get("storage_quota_bytes");
    let is_staff: bool = u.get("is_staff");
    let is_superuser: bool = u.get("is_superuser");
    let is_verified: bool = u.get("is_verified");
    let configured_verified_quota = super::media::get_verified_storage_quota_bytes(pool).await;
    let effective_quota = super::media::effective_storage_quota_for_user(
        &admin_tier,
        storage_ov,
        db_quota,
        is_staff,
        is_superuser,
        is_verified,
        configured_verified_quota,
    );

    Ok(Some(serde_json::json!({
        "user": {
            "id": target_id,
            "username": u.get::<String, _>("username"),
            "first_name": u.get::<String, _>("first_name"),
            "last_name": u.get::<String, _>("last_name"),
            "email": u.get::<String, _>("email"),
            "is_active": u.get::<bool, _>("is_active"),
            "is_staff": is_staff,
            "is_superuser": is_superuser,
            "is_banned": u.get::<bool, _>("is_banned"),
            "is_muted": u.get::<bool, _>("is_muted"),
            "is_verified": is_verified,
            "verified_at": u.get::<Option<chrono::DateTime<chrono::Utc>>, _>("verified_at"),
            "verified_method": u.get::<String, _>("verified_method"),
            "admin_tier": admin_tier,
            "storage_quota_bytes": effective_quota,
            "media_quota_bytes": effective_quota,
            "media_used_bytes": u.get::<i64, _>("media_used_bytes"),
            "last_login": u.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_login"),
            "date_joined": u.get::<chrono::DateTime<chrono::Utc>, _>("date_joined"),
            "password_algorithm": password_algorithm_label(&pw_hash),
            "has_usable_password": !pw_hash.is_empty(),
            "group_ids": group_ids,
            "permission_ids": permission_ids,
            "permissions": permissions,
            "effective_permissions": effective_permissions,
        },
        "profile": {
            "avatar_url": u.get::<String, _>("avatar_url"),
            "display_rank": u.get::<String, _>("display_rank"),
            "display_name_override": u.get::<String, _>("display_name_override"),
            "badges": u.get::<Vec<String>, _>("badges"),
            "display_badge": u.get::<String, _>("display_badge"),
            "about": u.get::<String, _>("about"),
            "organization_ids": organization_ids,
            "points": u.get::<f64, _>("points"),
            "rating": u.get::<i32, _>("rating"),
            "timezone": u.get::<String, _>("timezone"),
            "language": u.get::<String, _>("language"),
            "default_language": u.get::<String, _>("default_language"),
            "ace_theme": u.get::<String, _>("ace_theme"),
            "math_engine": u.get::<String, _>("math_engine"),
            "last_access_time": u.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_access_time"),
            "last_ip": u.get::<String, _>("last_ip"),
            "comment_mute": u.get::<bool, _>("comment_mute"),
            "is_unlisted": u.get::<bool, _>("is_unlisted"),
            "allow_tagging": u.get::<bool, _>("allow_tagging"),
            "internal_notes": u.get::<String, _>("internal_notes"),
            "ban_reason": u.get::<String, _>("ban_reason"),
            "ip_allowlist": u.get::<String, _>("ip_allowlist"),
            "custom_script": u.get::<String, _>("custom_script"),
            "custom_script_enabled": u.get::<bool, _>("custom_script_enabled"),
            "current_contest_id": u.get::<Option<i64>, _>("current_contest_id"),
            "current_organization_id": u.get::<Option<i64>, _>("current_organization_id"),
            "totp_enabled": u.get::<bool, _>("totp_enabled"),
        },
        "webauthn_credentials": webauthn_credentials,
        "pickers": pickers,
    })))
}

/// `GET /api/v2/admin/users`: Paginated, searchable, filterable admin user directory.
pub async fn list_admin_users(
    RequireStaff(actor): RequireStaff,
    State(pool): State<PgPool>,
    Query(query): Query<AdminUsersQuery>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "view_user") {
        return *resp;
    }

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * per_page;

    let search_pattern = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", super::v2_routes::escape_like_pattern(s)));

    let tier_filter = query
        .tier
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");

    let status_filter = query
        .status
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        LEFT JOIN user_2fa u2fa ON u.id = u2fa.user_id
        WHERE ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\' OR u.email ILIKE $1 ESCAPE '\' OR COALESCE(p.display_name_override, '') ILIKE $1 ESCAPE '\' OR COALESCE(u.first_name, '') ILIKE $1 ESCAPE '\' OR COALESCE(u.last_name, '') ILIKE $1 ESCAPE '\')
          AND ($2::text IS NULL OR ($2 = 'owners_admins' AND COALESCE(u.admin_tier, 'none') IN ('owner', 'super_admin', 'content_admin', 'curator')) OR COALESCE(u.admin_tier, 'none') = $2)
          AND (
              $3::text IS NULL
              OR ($3 = 'owners_admins' AND COALESCE(u.admin_tier, 'none') IN ('owner', 'super_admin', 'content_admin', 'curator'))
              OR ($3 = 'active' AND u.is_active = TRUE AND u.is_banned = FALSE)
              OR ($3 = 'banned' AND (u.is_banned = TRUE OR u.is_active = FALSE))
              OR ($3 = 'muted' AND (u.is_muted = TRUE OR COALESCE(p.comment_mute, FALSE) = TRUE))
              OR ($3 = 'unlisted' AND COALESCE(p.is_unlisted, FALSE) = TRUE)
              OR ($3 = '2fa' AND COALESCE(u2fa.enabled, FALSE) = TRUE)
          )
        "#,
    )
    .bind(search_pattern.as_deref())
    .bind(tier_filter.as_deref())
    .bind(status_filter.as_deref())
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    let rows = sqlx::query(
        r#"
        SELECT u.id, COALESCE(u.first_name, '') AS first_name,
               COALESCE(u.last_name, '') AS last_name, u.username, u.email,
               u.is_active, u.is_staff, u.is_superuser, u.is_banned, u.is_muted,
               u.is_verified, u.verified_at, COALESCE(u.verified_method, '') AS verified_method,
               COALESCE(u.admin_tier, 'none') AS admin_tier,
               u.media_quota_bytes, u.storage_quota_bytes, u.last_login, u.date_joined,
               COALESCE(p.avatar_url, '') AS avatar_url,
               COALESCE(p.display_name_override, '') AS display_name_override,
               COALESCE(p.comment_mute, FALSE) AS comment_mute,
               COALESCE(p.is_unlisted, FALSE) AS is_unlisted,
               COALESCE(u2fa.enabled, FALSE) AS totp_enabled,
               COALESCE((SELECT SUM(COALESCE(NULLIF(m.size_bytes, 0), m.file_size))::bigint FROM media_files m WHERE COALESCE(m.owner_user_id, m.uploader_id::int) = u.id), 0)::bigint AS media_used_bytes,
               COALESCE(ARRAY(
                   SELECT pr.codename
                   FROM user_permissions up
                   JOIN permissions pr ON up.permission_id = pr.id
                   WHERE up.user_id = u.id
                   ORDER BY pr.codename ASC
               ), '{}') AS permissions,
               COALESCE(ARRAY(
                   SELECT ag.name
                   FROM user_groups ug
                   JOIN auth_groups ag ON ug.group_id = ag.id
                   WHERE ug.user_id = u.id
                   ORDER BY ag.name ASC
               ), '{}') AS group_names
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        LEFT JOIN user_2fa u2fa ON u.id = u2fa.user_id
        WHERE ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\' OR u.email ILIKE $1 ESCAPE '\' OR COALESCE(p.display_name_override, '') ILIKE $1 ESCAPE '\' OR COALESCE(u.first_name, '') ILIKE $1 ESCAPE '\' OR COALESCE(u.last_name, '') ILIKE $1 ESCAPE '\')
          AND ($2::text IS NULL OR ($2 = 'owners_admins' AND COALESCE(u.admin_tier, 'none') IN ('owner', 'super_admin', 'content_admin', 'curator')) OR COALESCE(u.admin_tier, 'none') = $2)
          AND (
              $3::text IS NULL
              OR ($3 = 'owners_admins' AND COALESCE(u.admin_tier, 'none') IN ('owner', 'super_admin', 'content_admin', 'curator'))
              OR ($3 = 'active' AND u.is_active = TRUE AND u.is_banned = FALSE)
              OR ($3 = 'banned' AND (u.is_banned = TRUE OR u.is_active = FALSE))
              OR ($3 = 'muted' AND (u.is_muted = TRUE OR COALESCE(p.comment_mute, FALSE) = TRUE))
              OR ($3 = 'unlisted' AND COALESCE(p.is_unlisted, FALSE) = TRUE)
              OR ($3 = '2fa' AND COALESCE(u2fa.enabled, FALSE) = TRUE)
          )
        ORDER BY u.id ASC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(search_pattern.as_deref())
    .bind(tier_filter.as_deref())
    .bind(status_filter.as_deref())
    .bind(per_page)
    .bind(offset)
    .fetch_all(&pool)
    .await;

    let configured_verified_quota = super::media::get_verified_storage_quota_bytes(&pool).await;
    match rows {
        Ok(users) => {
            let data: Vec<_> = users
                .into_iter()
                .map(|u| {
                    let admin_tier: String = u.get("admin_tier");
                    let db_quota: Option<i64> = u.get("media_quota_bytes");
                    let storage_ov: Option<i64> = u.get("storage_quota_bytes");
                    let is_staff: bool = u.get("is_staff");
                    let is_superuser: bool = u.get("is_superuser");
                    let is_verified: bool = u.get("is_verified");
                    let effective_quota = super::media::effective_storage_quota_for_user(
                        &admin_tier,
                        storage_ov,
                        db_quota,
                        is_staff,
                        is_superuser,
                        is_verified,
                        configured_verified_quota,
                    );
                    serde_json::json!({
                        "id": u.get::<i32, _>("id"),
                        "username": u.get::<String, _>("username"),
                        "first_name": u.get::<String, _>("first_name"),
                        "last_name": u.get::<String, _>("last_name"),
                        "display_name_override": u.get::<String, _>("display_name_override"),
                        "email": u.get::<String, _>("email"),
                        "avatar_url": u.get::<String, _>("avatar_url"),
                        "is_active": u.get::<bool, _>("is_active"),
                        "is_staff": is_staff,
                        "is_superuser": is_superuser,
                        "is_banned": u.get::<bool, _>("is_banned"),
                        "is_muted": u.get::<bool, _>("is_muted"),
                        "is_verified": is_verified,
                        "verified_at": u.get::<Option<chrono::DateTime<chrono::Utc>>, _>("verified_at"),
                        "verified_method": u.get::<String, _>("verified_method"),
                        "comment_mute": u.get::<bool, _>("comment_mute"),
                        "is_unlisted": u.get::<bool, _>("is_unlisted"),
                        "totp_enabled": u.get::<bool, _>("totp_enabled"),
                        "admin_tier": admin_tier,
                        "storage_quota_bytes": effective_quota,
                        "media_quota_bytes": effective_quota,
                        "media_used_bytes": u.get::<i64, _>("media_used_bytes"),
                        "last_login": u.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_login"),
                        "date_joined": u.get::<chrono::DateTime<chrono::Utc>, _>("date_joined"),
                        "permissions": u.get::<Vec<String>, _>("permissions"),
                        "group_names": u.get::<Vec<String>, _>("group_names"),
                    })
                })
                .collect();
            let total_pages = ((total + per_page - 1) / per_page).max(1);
            Json(serde_json::json!({
                "status": "success",
                "data": data,
                "total": total,
                "page": page,
                "per_page": per_page,
                "total_pages": total_pages,
            }))
            .into_response()
        }
        Err(e) => sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

/// `POST /api/v2/admin/users`: Creates a new account with profile, RBAC groups, permissions, and quota.
pub async fn create_admin_user(
    RequireStaff(actor): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    AppJson(payload): AppJson<AdminCreateUserPayload>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "add_user") {
        return *resp;
    }

    let username = match validate_username(&payload.username) {
        Ok(v) => v,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };
    let email = match validate_email(&payload.email) {
        Ok(v) => v,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };
    if let Err(err_msg) = validate_password(&payload.password, &username, &email).await {
        return json_err(StatusCode::BAD_REQUEST, err_msg);
    }

    let tier_raw = payload.admin_tier.as_deref().unwrap_or("none");
    let (admin_tier, is_staff, is_superuser) = match parse_admin_tier(tier_raw) {
        Ok(v) => v,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };
    if (admin_tier != "none"
        || is_staff
        || is_superuser
        || !payload.group_ids.is_empty()
        || !payload.permission_ids.is_empty())
        && !can_manage_user_privileges(&actor)
    {
        return sanitized_error(
            StatusCode::FORBIDDEN,
            "Insufficient privileges to assign admin tiers, groups, or permissions",
        )
        .into_response();
    }
    if let Err(resp) = enforce_owner_guard(&actor, "none", Some(&admin_tier)) {
        return *resp;
    }

    let quota_bytes = if admin_tier == "owner" {
        None
    } else if payload.use_default_quota || payload.media_quota_bytes.is_none() {
        super::media::default_quota_for_tier(&admin_tier)
    } else {
        match payload.media_quota_bytes {
            Some(q) if q < 0 => {
                return json_err(StatusCode::BAD_REQUEST, "media_quota_bytes must be >= 0.");
            }
            Some(q) => Some(q),
            None => None,
        }
    };

    let about = match payload.about.as_deref() {
        Some(raw) => match reject_and_sanitize_rich(raw) {
            Ok(cleaned) => cleaned,
            Err(err) => return err.into_response(),
        },
        None => String::new(),
    };
    let display_name_override = payload
        .display_name_override
        .unwrap_or_default()
        .trim()
        .to_string();
    let display_badge = payload.display_badge.unwrap_or_default().trim().to_string();
    let internal_notes = payload.internal_notes.unwrap_or_default();
    let ban_reason = payload.ban_reason.unwrap_or_default();
    for check_txt in [
        &payload.first_name,
        &payload.last_name,
        &display_name_override,
        &display_badge,
        &internal_notes,
        &ban_reason,
    ] {
        if let Err(e) = reject_script_injection(check_txt) {
            return e.into_response();
        }
    }
    let ip_allowlist = match payload.ip_allowlist.as_deref() {
        Some(raw) => match validate_ip_allowlist(raw) {
            Ok(v) => v,
            Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
        },
        None => String::new(),
    };

    let password_hash = match hash_password(&payload.password) {
        Ok(h) => h,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let comment_mute = payload.comment_mute.unwrap_or(false);
    let init_verified = payload.is_verified.unwrap_or(false);
    let inserted = sqlx::query(
        r#"
        INSERT INTO users (
            username, first_name, last_name, email, password_hash, is_active, is_staff,
            is_superuser, is_muted, admin_tier, media_quota_bytes,
            is_verified, verified_at, verified_by_user_id, verified_method
        )
        VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11,
            $12, CASE WHEN $12 THEN NOW() ELSE NULL END, CASE WHEN $12 THEN $13 ELSE NULL END, CASE WHEN $12 THEN 'manual_admin' ELSE '' END
        )
        RETURNING id
        "#,
    )
    .bind(&username)
    .bind(payload.first_name.trim())
    .bind(payload.last_name.trim())
    .bind(&email)
    .bind(&password_hash)
    .bind(payload.is_active)
    .bind(is_staff)
    .bind(is_superuser)
    .bind(comment_mute)
    .bind(&admin_tier)
    .bind(quota_bytes)
    .bind(init_verified)
    .bind(actor.id)
    .fetch_one(&mut *tx)
    .await;

    let new_id: i32 = match inserted {
        Ok(r) => r.get("id"),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("duplicate") || msg.contains("unique") {
                return json_err(StatusCode::CONFLICT, "Username already exists.");
            }
            return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
        }
    };

    let badges: Vec<String> = payload
        .badges
        .unwrap_or_default()
        .into_iter()
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty())
        .collect();
    let initial_rating = payload.rating.unwrap_or(0).max(0);
    let create_math_engine = match payload.math_engine.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let Some(norm) = crate::branding::normalize_user_math_engine(raw) else {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Invalid math_engine. Allowed: katex, mathjax, mathoid, svg.",
                );
            };
            norm.to_string()
        }
        _ => crate::branding::default_math_engine(&pool).await,
    };
    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO profiles (
            user_id, display_rank, display_name_override, badges, display_badge,
            about, rating, timezone, language, default_language, ace_theme, math_engine,
            comment_mute, is_unlisted, allow_tagging, internal_notes, ban_reason, ip_allowlist
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
        "#,
    )
    .bind(new_id)
    .bind(payload.display_rank.as_deref().unwrap_or("user").trim())
    .bind(&display_name_override)
    .bind(&badges)
    .bind(&display_badge)
    .bind(&about)
    .bind(initial_rating)
    .bind(
        payload
            .timezone
            .as_deref()
            .unwrap_or("Asia/Ho_Chi_Minh")
            .trim(),
    )
    .bind(payload.language.as_deref().unwrap_or("vi").trim())
    .bind(
        payload
            .default_language
            .as_deref()
            .unwrap_or("CPP14")
            .trim(),
    )
    .bind(
        payload
            .ace_theme
            .as_deref()
            .unwrap_or("github-light")
            .trim(),
    )
    .bind(&create_math_engine)
    .bind(comment_mute)
    .bind(payload.is_unlisted.unwrap_or(false))
    .bind(payload.allow_tagging.unwrap_or(true))
    .bind(&internal_notes)
    .bind(&ban_reason)
    .bind(&ip_allowlist)
    .execute(&mut *tx)
    .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    for gid in payload.group_ids.iter().copied().collect::<HashSet<_>>() {
        let _ = sqlx::query(
            "INSERT INTO user_groups (user_id, group_id) SELECT $1, id FROM auth_groups WHERE id = $2 ON CONFLICT DO NOTHING",
        )
        .bind(new_id)
        .bind(gid)
        .execute(&mut *tx)
        .await;
    }
    for pid in payload
        .permission_ids
        .iter()
        .copied()
        .collect::<HashSet<_>>()
    {
        let _ = sqlx::query(
            "INSERT INTO user_permissions (user_id, permission_id) SELECT $1, id FROM permissions WHERE id = $2 ON CONFLICT DO NOTHING",
        )
        .bind(new_id)
        .bind(pid)
        .execute(&mut *tx)
        .await;
    }
    for oid in payload
        .organization_ids
        .iter()
        .copied()
        .collect::<HashSet<_>>()
    {
        let _ = sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id) SELECT id, $1 FROM organizations WHERE id = $2 ON CONFLICT DO NOTHING",
        )
        .bind(new_id)
        .bind(oid)
        .execute(&mut *tx)
        .await;
    }

    let _ = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'create_admin_user', 'user', $2, $3)",
    )
    .bind(actor.id)
    .bind(new_id)
    .bind(serde_json::json!({ "username": username, "admin_tier": admin_tier }))
    .execute(&mut *tx)
    .await;

    if let Err(e) = tx.commit().await {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    crate::utils::redis_cache::invalidate_rankings_cache().await;

    let after_snap = super::audit_logs::snapshot_user_by_id(&pool, new_id).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &actor,
            Some(&headers),
            "create",
            "user",
            new_id.to_string(),
            username.clone(),
            format!("Created user account '{}' (tier: {})", username, admin_tier),
        )
        .with_snapshots(None, after_snap, false),
    )
    .await;

    match load_user_detail_json(&pool, new_id).await {
        Ok(Some(detail)) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "status": "success", "data": detail })),
        )
            .into_response(),
        _ => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "status": "success", "data": { "user": { "id": new_id, "username": username } } })),
        )
            .into_response(),
    }
}

/// `GET /api/v2/admin/users/{id}`: Full user, profile, permissions, groups, organizations, WebAuthn, and form pickers.
pub async fn get_admin_user(
    RequireStaff(actor): RequireStaff,
    State(pool): State<PgPool>,
    Path(target_id): Path<i32>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "view_user") {
        return *resp;
    }
    match load_user_detail_json(&pool, target_id).await {
        Ok(Some(detail)) => {
            Json(serde_json::json!({ "status": "success", "data": detail })).into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

/// `PUT /api/v2/admin/users/{id}`: Transactional update of account, profile, moderation, security, and groups/perms.
pub async fn update_admin_user(
    RequireStaff(actor): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(target_id): Path<i32>,
    AppJson(payload): AppJson<AdminUpdateUserPayload>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "change_user") {
        return *resp;
    }

    let before_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;

    let existing = sqlx::query(
        r#"
        SELECT u.id, u.username, u.first_name, u.last_name, u.email,
               u.is_active, u.is_staff, u.is_superuser, u.is_banned, u.is_muted,
               u.is_verified,
               COALESCE(u.admin_tier, 'none') AS admin_tier,
               u.media_quota_bytes,
               COALESCE(p.ban_reason, '') AS ban_reason
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        WHERE u.id = $1
        "#,
    )
    .bind(target_id)
    .fetch_optional(&pool)
    .await;

    let row = match existing {
        Ok(Some(r)) => r,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let current_tier: String = row.get("admin_tier");
    let parsed_new_tier = match payload.admin_tier.as_deref() {
        Some(raw) => match parse_admin_tier(raw) {
            Ok(v) => Some(v),
            Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
        },
        None => None,
    };
    let next_tier_str = parsed_new_tier
        .as_ref()
        .map(|(t, _, _)| t.as_str())
        .unwrap_or(current_tier.as_str());

    if let Err(resp) = enforce_owner_guard(
        &actor,
        &current_tier,
        parsed_new_tier.as_ref().map(|(t, _, _)| t.as_str()),
    ) {
        return *resp;
    }
    if (parsed_new_tier.is_some()
        || payload.is_staff.is_some()
        || payload.group_ids.is_some()
        || payload.permission_ids.is_some()
        || current_tier != "none")
        && !can_manage_user_privileges(&actor)
    {
        return sanitized_error(
            StatusCode::FORBIDDEN,
            "Insufficient privileges to modify staff accounts, tiers, groups, or permissions",
        )
        .into_response();
    }

    let next_active = payload.is_active.unwrap_or_else(|| row.get("is_active"));
    let next_banned = payload.is_banned.unwrap_or_else(|| row.get("is_banned"));

    if current_tier == "owner" && (next_tier_str != "owner" || !next_active || next_banned) {
        let owner_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE admin_tier = 'owner'")
                .fetch_one(&pool)
                .await
                .unwrap_or(1);
        if owner_count <= 1 {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Cannot demote, ban, or deactivate the sole remaining owner account.",
            );
        }
    }

    let new_username = match payload.username.as_deref() {
        Some(u) => match validate_username(u) {
            Ok(v) => v,
            Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
        },
        None => row.get("username"),
    };
    let new_email = match payload.email.as_deref() {
        Some(e) => match validate_email(e) {
            Ok(v) => v,
            Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
        },
        None => row.get("email"),
    };
    let new_first_name = payload
        .first_name
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| row.get("first_name"));
    let new_last_name = payload
        .last_name
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| row.get("last_name"));

    let (next_is_staff, next_is_superuser) = match parsed_new_tier {
        Some((_, s, su)) => (payload.is_staff.unwrap_or(s), su),
        None => (
            payload.is_staff.unwrap_or_else(|| row.get("is_staff")),
            row.get("is_superuser"),
        ),
    };

    let next_quota = if next_tier_str == "owner" {
        None
    } else if payload.use_default_quota {
        super::media::default_quota_for_tier(next_tier_str)
    } else if let Some(q) = payload.media_quota_bytes {
        if q < 0 {
            return json_err(
                StatusCode::BAD_REQUEST,
                "media_quota_bytes must be non-negative.",
            );
        }
        Some(q)
    } else {
        row.get("media_quota_bytes")
    };

    let sanitized_about = match payload.about.as_deref() {
        Some(raw) => match reject_and_sanitize_rich(raw) {
            Ok(cleaned) => Some(cleaned),
            Err(err) => return err.into_response(),
        },
        None => None,
    };

    for txt_opt in [
        Some(new_first_name.as_str()),
        Some(new_last_name.as_str()),
        payload.display_name_override.as_deref(),
        payload.display_badge.as_deref(),
        payload.internal_notes.as_deref(),
        payload.ban_reason.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Err(err) = reject_script_injection(txt_opt) {
            return err.into_response();
        }
    }

    let validated_ip_allowlist = match payload.ip_allowlist.as_deref() {
        Some(raw) => match validate_ip_allowlist(raw) {
            Ok(v) => Some(v),
            Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
        },
        None => None,
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let next_muted = payload
        .comment_mute
        .unwrap_or_else(|| row.get::<bool, _>("is_muted"));
    let existing_verified: bool = row.get("is_verified");
    let next_verified = payload.is_verified.unwrap_or(existing_verified);
    let verified_changed = next_verified != existing_verified;

    if let Err(e) = sqlx::query(
        r#"
        UPDATE users
        SET username = $2,
            first_name = $3,
            last_name = $4,
            email = $5,
            is_active = $6,
            is_staff = $7,
            is_superuser = $8,
            is_banned = $9,
            is_muted = $10,
            admin_tier = $11,
            media_quota_bytes = $12,
            is_verified = $13,
            verified_at = CASE WHEN $14 THEN (CASE WHEN $13 THEN NOW() ELSE NULL END) ELSE verified_at END,
            verified_by_user_id = CASE WHEN $14 THEN (CASE WHEN $13 THEN $15 ELSE NULL END) ELSE verified_by_user_id END,
            verified_method = CASE WHEN $14 THEN (CASE WHEN $13 THEN 'manual_admin' ELSE '' END) ELSE verified_method END
        WHERE id = $1
        "#,
    )
    .bind(target_id)
    .bind(&new_username)
    .bind(&new_first_name)
    .bind(&new_last_name)
    .bind(&new_email)
    .bind(next_active)
    .bind(next_is_staff)
    .bind(next_is_superuser)
    .bind(next_banned)
    .bind(next_muted)
    .bind(next_tier_str)
    .bind(next_quota)
    .bind(next_verified)
    .bind(verified_changed)
    .bind(actor.id)
    .execute(&mut *tx)
    .await
    {
        let msg = e.to_string();
        if msg.contains("duplicate") || msg.contains("unique") {
            return json_err(StatusCode::CONFLICT, "Username already exists.");
        }
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let _ =
        sqlx::query("INSERT INTO profiles (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING")
            .bind(target_id)
            .execute(&mut *tx)
            .await;

    let update_math_engine: Option<String> = match payload.math_engine.as_deref() {
        Some(raw) => {
            let Some(norm) = crate::branding::normalize_user_math_engine(raw) else {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Invalid math_engine. Allowed: katex, mathjax, mathoid, svg.",
                );
            };
            Some(norm.to_string())
        }
        None => None,
    };

    let clean_badges: Option<Vec<String>> = payload.badges.map(|list| {
        list.into_iter()
            .map(|b| b.trim().to_string())
            .filter(|b| !b.is_empty())
            .collect()
    });

    if let Err(e) = sqlx::query(
        r#"
        UPDATE profiles
        SET display_rank = COALESCE($2, display_rank),
            display_name_override = COALESCE($3, display_name_override),
            badges = COALESCE($4, badges),
            display_badge = COALESCE($5, display_badge),
            about = COALESCE($6, about),
            points = COALESCE($7, points),
            rating = COALESCE($8, rating),
            timezone = COALESCE($9, timezone),
            language = COALESCE($10, language),
            default_language = COALESCE($11, default_language),
            ace_theme = COALESCE($12, ace_theme),
            math_engine = COALESCE($13, math_engine),
            comment_mute = COALESCE($14, comment_mute),
            is_unlisted = COALESCE($15, is_unlisted),
            allow_tagging = COALESCE($16, allow_tagging),
            internal_notes = COALESCE($17, internal_notes),
            ban_reason = COALESCE($18, ban_reason),
            ip_allowlist = COALESCE($19, ip_allowlist),
            custom_script_enabled = COALESCE($20, custom_script_enabled),
            current_contest_id = CASE
                WHEN $21 THEN NULL
                WHEN $22::bigint IS NOT NULL THEN $22
                ELSE current_contest_id
            END,
            current_organization_id = CASE
                WHEN $23 THEN NULL
                WHEN $24::bigint IS NOT NULL THEN $24
                ELSE current_organization_id
            END
        WHERE user_id = $1
        "#,
    )
    .bind(target_id)
    .bind(payload.display_rank.as_deref().map(str::trim))
    .bind(payload.display_name_override.as_deref().map(str::trim))
    .bind(clean_badges.as_ref())
    .bind(payload.display_badge.as_deref().map(str::trim))
    .bind(sanitized_about.as_deref())
    .bind(payload.points)
    .bind(payload.rating)
    .bind(payload.timezone.as_deref().map(str::trim))
    .bind(payload.language.as_deref().map(str::trim))
    .bind(payload.default_language.as_deref().map(str::trim))
    .bind(payload.ace_theme.as_deref().map(str::trim))
    .bind(update_math_engine.as_deref())
    .bind(payload.comment_mute)
    .bind(payload.is_unlisted)
    .bind(payload.allow_tagging)
    .bind(payload.internal_notes.as_deref())
    .bind(payload.ban_reason.as_deref().map(str::trim))
    .bind(validated_ip_allowlist.as_deref())
    .bind(payload.custom_script_enabled)
    .bind(payload.clear_current_contest)
    .bind(payload.current_contest_id)
    .bind(payload.clear_current_organization)
    .bind(payload.current_organization_id)
    .execute(&mut *tx)
    .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    if let Some(group_ids) = payload.group_ids {
        let _ = sqlx::query("DELETE FROM user_groups WHERE user_id = $1")
            .bind(target_id)
            .execute(&mut *tx)
            .await;
        for gid in group_ids.into_iter().collect::<HashSet<_>>() {
            let _ = sqlx::query(
                "INSERT INTO user_groups (user_id, group_id) SELECT $1, id FROM auth_groups WHERE id = $2 ON CONFLICT DO NOTHING",
            )
            .bind(target_id)
            .bind(gid)
            .execute(&mut *tx)
            .await;
        }
    }

    if let Some(permission_ids) = payload.permission_ids {
        let _ = sqlx::query("DELETE FROM user_permissions WHERE user_id = $1")
            .bind(target_id)
            .execute(&mut *tx)
            .await;
        for pid in permission_ids.into_iter().collect::<HashSet<_>>() {
            let _ = sqlx::query(
                "INSERT INTO user_permissions (user_id, permission_id) SELECT $1, id FROM permissions WHERE id = $2 ON CONFLICT DO NOTHING",
            )
            .bind(target_id)
            .bind(pid)
            .execute(&mut *tx)
            .await;
        }
    }

    if let Some(organization_ids) = payload.organization_ids {
        let _ = sqlx::query("DELETE FROM organization_members WHERE user_id = $1")
            .bind(target_id)
            .execute(&mut *tx)
            .await;
        for oid in organization_ids.into_iter().collect::<HashSet<_>>() {
            let _ = sqlx::query(
                "INSERT INTO organization_members (organization_id, user_id) SELECT id, $1 FROM organizations WHERE id = $2 ON CONFLICT DO NOTHING",
            )
            .bind(target_id)
            .bind(oid)
            .execute(&mut *tx)
            .await;
        }
    }

    let _ = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'update_admin_user', 'user', $2, $3)",
    )
    .bind(actor.id)
    .bind(target_id)
    .bind(serde_json::json!({
        "username": new_username,
        "admin_tier": next_tier_str,
        "is_active": next_active,
        "is_banned": next_banned,
    }))
    .execute(&mut *tx)
    .await;

    if let Err(e) = tx.commit().await {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let after_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &actor,
            Some(&headers),
            "update",
            "user",
            target_id.to_string(),
            new_username.clone(),
            format!(
                "Updated user account '{}' (tier: {})",
                new_username, next_tier_str
            ),
        )
        .with_snapshots(before_snap, after_snap, true),
    )
    .await;

    let effective_ban_reason = payload.ban_reason.as_deref().map(str::trim).unwrap_or("");
    if !next_active || next_banned || !effective_ban_reason.is_empty() {
        revoke_all_user_sessions(&pool, target_id).await;
    }
    crate::utils::redis_cache::invalidate_rankings_cache().await;

    match load_user_detail_json(&pool, target_id).await {
        Ok(Some(detail)) => Json(serde_json::json!({
            "status": "success",
            "message": "User account and profile updated.",
            "data": detail,
        }))
        .into_response(),
        _ => json_err(StatusCode::INTERNAL_SERVER_ERROR, "Failed reloading user"),
    }
}

/// `POST /api/v2/admin/users/{id}/password`: Admin password reset + immediate session revocation.
pub async fn reset_admin_user_password(
    RequireStaff(actor): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(target_id): Path<i32>,
    AppJson(payload): AppJson<AdminResetPasswordPayload>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "change_user") {
        return *resp;
    }

    let target = sqlx::query(
        "SELECT username, email, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE id = $1",
    )
    .bind(target_id)
    .fetch_optional(&pool)
    .await;

    let row = match target {
        Ok(Some(r)) => r,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let target_tier: String = row.get("admin_tier");
    if let Err(resp) = enforce_owner_guard(&actor, &target_tier, None) {
        return *resp;
    }

    let username: String = row.get("username");
    let email: String = row.get("email");
    if let Err(err_msg) = validate_password(&payload.new_password, &username, &email).await {
        return json_err(StatusCode::BAD_REQUEST, err_msg);
    }

    let hashed = match hash_password(&payload.new_password) {
        Ok(h) => h,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    if let Err(e) = sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(target_id)
        .bind(&hashed)
        .execute(&pool)
        .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    revoke_all_user_sessions(&pool, target_id).await;
    let _ = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'reset_admin_user_password', 'user', $2, $3)",
    )
    .bind(actor.id)
    .bind(target_id)
    .bind(serde_json::json!({ "username": username }))
    .execute(&pool)
    .await;

    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &actor,
            Some(&headers),
            "update",
            "user",
            target_id.to_string(),
            username.clone(),
            format!("Reset password and revoked sessions for user {}", username),
        )
        .with_snapshots(None, None, false)
        .with_metadata(serde_json::json!({ "event": "password_reset" })),
    )
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Password reset cleanly and active sessions revoked.",
    }))
    .into_response()
}

/// `POST /api/v2/admin/users/{id}/reset-2fa`: Disables TOTP 2FA and clears secret/backup codes.
pub async fn reset_admin_user_2fa(
    RequireStaff(actor): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(target_id): Path<i32>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "change_user") {
        return *resp;
    }

    let target_tier: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(admin_tier, 'none') FROM users WHERE id = $1")
            .bind(target_id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();
    let Some(tier) = target_tier else {
        return json_err(StatusCode::NOT_FOUND, "User not found");
    };

    if tier == "owner" && (!actor.is_owner() || actor.id != target_id) {
        return sanitized_error(
            StatusCode::FORBIDDEN,
            "Cannot reset 2FA for another owner account",
        )
        .into_response();
    }

    let _ = sqlx::query(
        "UPDATE user_2fa SET enabled = FALSE, totp_secret = NULL, backup_codes = NULL, last_totp_step = NULL WHERE user_id = $1",
    )
    .bind(target_id)
    .execute(&pool)
    .await;

    let _ = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'reset_user_2fa', 'user', $2, '{}'::jsonb)",
    )
    .bind(actor.id)
    .bind(target_id)
    .execute(&pool)
    .await;

    let uname: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(target_id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| target_id.to_string());
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &actor,
            Some(&headers),
            "update",
            "user",
            target_id.to_string(),
            uname.clone(),
            format!("Reset TOTP 2FA for user {}", uname),
        )
        .with_snapshots(None, None, false)
        .with_metadata(serde_json::json!({ "event": "totp_2fa_reset" })),
    )
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": "TOTP 2FA reset and disabled for user.",
    }))
    .into_response()
}

/// `DELETE /api/v2/admin/users/{id}/webauthn/{cred_id}`: Revokes a WebAuthn passkey/security key.
pub async fn revoke_admin_user_webauthn(
    RequireStaff(actor): RequireStaff,
    State(pool): State<PgPool>,
    Path((target_id, cred_id)): Path<(i32, i64)>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "change_user") {
        return *resp;
    }
    let target_tier: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(admin_tier, 'none') FROM users WHERE id = $1")
            .bind(target_id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();
    let Some(tier) = target_tier else {
        return json_err(StatusCode::NOT_FOUND, "User not found");
    };
    if let Err(resp) = enforce_owner_guard(&actor, &tier, None) {
        return *resp;
    }

    let res = sqlx::query("DELETE FROM user_webauthn_credentials WHERE id = $1 AND user_id = $2")
        .bind(cred_id)
        .bind(target_id)
        .execute(&pool)
        .await;
    match res {
        Ok(r) if r.rows_affected() > 0 => Json(serde_json::json!({
            "status": "success",
            "message": "WebAuthn credential removed."
        }))
        .into_response(),
        Ok(_) => json_err(StatusCode::NOT_FOUND, "WebAuthn credential not found"),
        Err(e) => sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

/// `DELETE /api/v2/admin/users/{id}/avatar`: Resets a user's avatar URL/ID back to default.
pub async fn clear_admin_user_avatar(
    RequireStaff(actor): RequireStaff,
    State(pool): State<PgPool>,
    Path(target_id): Path<i32>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "change_profile") {
        return *resp;
    }
    let target_tier: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(admin_tier, 'none') FROM users WHERE id = $1")
            .bind(target_id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();
    let Some(tier) = target_tier else {
        return json_err(StatusCode::NOT_FOUND, "User not found");
    };
    if let Err(resp) = enforce_owner_guard(&actor, &tier, None) {
        return *resp;
    }

    let _ = sqlx::query("UPDATE profiles SET avatar_id = NULL, avatar_url = '' WHERE user_id = $1")
        .bind(target_id)
        .execute(&pool)
        .await;
    crate::utils::redis_cache::invalidate_rankings_cache().await;

    Json(serde_json::json!({
        "status": "success",
        "message": "User avatar reset to default."
    }))
    .into_response()
}

/// `DELETE /api/v2/admin/users/{id}`: Deletes a non-owner, non-self user account cleanly.
pub async fn delete_admin_user(
    RequireStaff(actor): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(target_id): Path<i32>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "delete_user") {
        return *resp;
    }
    if actor.id == target_id {
        return json_err(
            StatusCode::BAD_REQUEST,
            "You cannot delete your own account.",
        );
    }

    let row = sqlx::query(
        "SELECT username, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE id = $1",
    )
    .bind(target_id)
    .fetch_optional(&pool)
    .await;
    let r = match row {
        Ok(Some(r)) => r,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };
    let target_tier: String = r.get("admin_tier");
    let target_username: String = r.get("username");

    if target_tier == "owner" {
        return sanitized_error(
            StatusCode::FORBIDDEN,
            "Owner accounts cannot be deleted via admin deletion endpoint",
        )
        .into_response();
    }

    let before_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;
    revoke_all_user_sessions(&pool, target_id).await;
    if let Err(e) = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(target_id)
        .execute(&pool)
        .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let _ = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'delete_admin_user', 'user', $2, $3)",
    )
    .bind(actor.id)
    .bind(target_id)
    .bind(serde_json::json!({ "username": target_username }))
    .execute(&pool)
    .await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &actor,
            Some(&headers),
            "delete",
            "user",
            target_id.to_string(),
            target_username.clone(),
            format!("Deleted user account '{}'", target_username),
        )
        .with_snapshots(before_snap, None, false),
    )
    .await;
    crate::utils::redis_cache::invalidate_rankings_cache().await;

    Json(serde_json::json!({
        "status": "success",
        "message": format!("User '{}' deleted.", target_username),
    }))
    .into_response()
}

/// `GET /api/v2/admin/groups`: Lists all RBAC groups alongside available permission/organization/contest pickers.
pub async fn list_admin_groups(
    RequireStaff(actor): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "view_group") {
        return *resp;
    }
    match load_pickers(&pool).await {
        Ok(pickers) => Json(serde_json::json!({
            "status": "success",
            "data": pickers["groups"],
            "permissions": pickers["permissions"],
            "organizations": pickers["organizations"],
            "contests": pickers["contests"],
        }))
        .into_response(),
        Err(e) => sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

/// `POST /api/v2/admin/groups`: Creates a new RBAC permission group (`name`, `permission_ids`).
pub async fn create_admin_group(
    RequireStaff(actor): RequireStaff,
    State(pool): State<PgPool>,
    AppJson(payload): AppJson<AdminCreateGroupPayload>,
) -> impl IntoResponse {
    if let Err(resp) = ensure_user_perm(&actor, "add_group") {
        return *resp;
    }
    let clean_name = payload.name.trim();
    if clean_name.is_empty() || clean_name.len() > 150 {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Group name must be 1..=150 characters.",
        );
    }
    if let Err(e) = reject_script_injection(clean_name) {
        return e.into_response();
    }

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let inserted = sqlx::query("INSERT INTO auth_groups (name) VALUES ($1) RETURNING id")
        .bind(clean_name)
        .fetch_one(&mut *tx)
        .await;
    let group_id: i32 = match inserted {
        Ok(r) => r.get("id"),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("duplicate") || msg.contains("unique") {
                return json_err(StatusCode::CONFLICT, "Group name already exists.");
            }
            return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
        }
    };

    let mut attached_perms = Vec::new();
    for pid in payload.permission_ids.into_iter().collect::<HashSet<_>>() {
        if let Ok(r) = sqlx::query(
            "INSERT INTO group_permissions (group_id, permission_id) SELECT $1, id FROM permissions WHERE id = $2 ON CONFLICT DO NOTHING RETURNING permission_id",
        )
        .bind(group_id)
        .bind(pid)
        .fetch_optional(&mut *tx)
        .await
            && r.is_some()
        {
            attached_perms.push(pid);
        }
    }

    if let Err(e) = tx.commit().await {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "success",
            "data": {
                "id": group_id,
                "name": clean_name,
                "permission_ids": attached_perms,
            }
        })),
    )
        .into_response()
}

/// Request payload for `PUT /api/v2/admin/users/{id}/verified`.
#[derive(Debug, Deserialize)]
pub struct AdminSetVerifiedPayload {
    pub is_verified: bool,
    pub reason: Option<String>,
}

/// `PUT /api/v2/admin/users/{id}/verified` — grants or revokes the Verified User role (50 MiB quota)
/// cleanly with mandatory owner protection and `admin_audit_logs` diff snapshot.
pub async fn set_admin_user_verified(
    RequireStaff(actor): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id_or_username): Path<String>,
    AppJson(payload): AppJson<AdminSetVerifiedPayload>,
) -> impl IntoResponse {
    if !actor.is_privileged_admin() && !actor.has_perm("change_user") {
        return sanitized_error(
            StatusCode::FORBIDDEN,
            "Administrator permission 'change_user' required",
        )
        .into_response();
    }

    let trimmed = id_or_username.trim();
    let target_row = if let Ok(uid) = trimmed.parse::<i32>() {
        sqlx::query(
            "SELECT id, username, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE id = $1",
        )
        .bind(uid)
        .fetch_optional(&pool)
        .await
    } else {
        sqlx::query(
            "SELECT id, username, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE username = $1",
        )
        .bind(trimmed)
        .fetch_optional(&pool)
        .await
    };

    let (target_id, target_username, target_tier) = match target_row {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<String, _>("username"),
            r.get::<String, _>("admin_tier"),
        ),
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    if target_tier == "owner" && !actor.is_owner() {
        return sanitized_error(
            StatusCode::FORBIDDEN,
            "Non-owner cannot modify owner verified status",
        )
        .into_response();
    }

    let before_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;
    let updated = sqlx::query(
        r#"
        UPDATE users
        SET is_verified = $2,
            verified_at = CASE WHEN $2 THEN NOW() ELSE NULL END,
            verified_by_user_id = CASE WHEN $2 THEN $3 ELSE NULL END,
            verified_method = CASE WHEN $2 THEN 'manual_admin' ELSE '' END
        WHERE id = $1
        RETURNING is_verified, verified_at, verified_method
        "#,
    )
    .bind(target_id)
    .bind(payload.is_verified)
    .bind(actor.id)
    .fetch_one(&pool)
    .await;

    let (is_verified, verified_at, verified_method) = match updated {
        Ok(r) => (
            r.get::<bool, _>("is_verified"),
            r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("verified_at"),
            r.get::<String, _>("verified_method"),
        ),
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let after_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;
    let clean_reason = payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let summary = if is_verified {
        format!("Verified user {}", target_username)
    } else {
        format!("Revoked verified status for account {}", target_username)
    };
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &actor,
            Some(&headers),
            "update",
            "user",
            target_id.to_string(),
            target_username.clone(),
            summary,
        )
        .with_snapshots(before_snap, after_snap, true)
        .with_metadata(serde_json::json!({
            "action": if is_verified { "grant_verified" } else { "revoke_verified" },
            "reason": clean_reason,
        })),
    )
    .await;
    crate::utils::redis_cache::invalidate_rankings_cache().await;

    match load_user_detail_json(&pool, target_id).await {
        Ok(Some(mut data)) => {
            let eff_quota = data
                .get("user")
                .and_then(|u| u.get("storage_quota_bytes"))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            if let Some(obj) = data.as_object_mut() {
                obj.insert("id".into(), serde_json::json!(target_id));
                obj.insert("username".into(), serde_json::json!(target_username));
                obj.insert("is_verified".into(), serde_json::json!(is_verified));
                obj.insert("verified_at".into(), serde_json::json!(verified_at));
                obj.insert("verified_method".into(), serde_json::json!(verified_method));
                obj.insert("storage_quota_bytes".into(), eff_quota.clone());
                obj.insert("media_quota_bytes".into(), eff_quota.clone());
            }
            Json(serde_json::json!({
                "status": "success",
                "is_verified": is_verified,
                "verified_at": verified_at,
                "verified_method": verified_method,
                "storage_quota_bytes": eff_quota,
                "data": data,
            }))
            .into_response()
        }
        _ => Json(serde_json::json!({
            "status": "success",
            "data": {
                "id": target_id,
                "username": target_username,
                "is_verified": is_verified,
                "verified_at": verified_at,
                "verified_method": verified_method,
            }
        }))
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_usernames_emails_and_ip_allowlists() {
        assert!(validate_username("valid_user.01").is_ok());
        assert!(validate_username("bad user").is_err());
        assert!(validate_email("admin@tyyoj.local").is_ok());
        assert!(validate_email("bad-email").is_err());
        assert_eq!(
            validate_ip_allowlist("10.0.0.0/8\n192.168.1.5").unwrap(),
            "10.0.0.0/8, 192.168.1.5"
        );
        assert!(validate_ip_allowlist("10.0.0.1/33").is_err());
        assert!(validate_ip_allowlist("not_an_ip").is_err());
    }
}
