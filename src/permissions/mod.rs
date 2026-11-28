//! Role-based and object-level authentication/authorization extractors for
//! Axum handlers (`AuthUser`, `OptionalAuthUser`, `RequireStaff`, permissions).

use axum::{
    extract::{FromRef, FromRequestParts},
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::HashSet;

pub const CANONICAL_PERMISSIONS: &[&str] = &[
    "edit_all_post",
    "override_comment_lock",
    "view_all_user_comment",
    "see_private_contest",
    "edit_own_contest",
    "edit_all_contest",
    "clone_contest",
    "moss_contest",
    "contest_rating",
    "contest_balloons",
    "see_private_problem",
    "edit_own_problem",
    "edit_all_problem",
    "clone_problem",
    "moss_problem",
    "change_public_visibility",
    "create_org_problem",
    "view_all_submission",
    "rejudge_submission",
    "abort_submission",
    "ban_user",
    "mute_user",
    "change_user_notes",
    "impersonate_user",
    "view_judge",
    "add_judge",
    "change_judge",
    "delete_judge",
    "can_upload_image",
    "view_signals",
    "test_problem",
    "download_problem",
    "post_ticket",
    "view_ticket",
    "reply_ticket",
    "manage_ticket",
    "manage_api_tokens",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthUser {
    pub id: i32,
    pub username: String,
    pub email: String,
    pub is_staff: bool,
    pub is_superuser: bool,
    pub is_active: bool,
    pub is_banned: bool,
    pub is_muted: bool,
    pub admin_tier: String,
    pub media_quota_bytes: Option<i64>,
    pub permissions: HashSet<String>,
    pub token: String,
}

impl AuthUser {
    pub fn is_owner(&self) -> bool {
        self.admin_tier == "owner"
    }

    pub fn can_access_media(&self) -> bool {
        matches!(
            self.admin_tier.as_str(),
            "owner" | "super_admin" | "content_admin" | "curator"
        ) || self.is_staff
            || self.is_superuser
    }

    pub fn has_perm(&self, perm: &str) -> bool {
        if self.is_superuser {
            return true;
        }

        // Check superseding rules from VNOI Online Judge spec
        if perm == "see_private_contest" && (self.permissions.contains("edit_all_contest") || self.permissions.contains("edit_own_contest")) {
            return true;
        }
        if perm == "see_private_problem" && (self.permissions.contains("edit_all_problem") || self.permissions.contains("edit_own_problem")) {
            return true;
        }
        if perm == "view_judge" && self.permissions.contains("change_judge") {
            return true;
        }

        self.permissions.contains(perm)
    }

    pub fn can_access_problem(&self, problem_is_public: bool, problem_author_id: Option<i32>) -> bool {
        if problem_is_public {
            return true;
        }
        if self.is_superuser || self.has_perm("see_private_problem") || self.has_perm("edit_all_problem") {
            return true;
        }
        if let Some(author_id) = problem_author_id
            && author_id == self.id {
                return true;
            }
        false
    }

    pub fn can_access_contest(&self, contest_is_private: bool) -> bool {
        if !contest_is_private {
            return true;
        }
        self.is_superuser || self.has_perm("see_private_contest") || self.has_perm("edit_all_contest")
    }

    pub fn can_access_submission_source(
        &self,
        submission_user_id: i32,
        problem_is_public: bool,
        has_ac: bool,
        allow_source_access: bool,
    ) -> bool {
        if self.is_superuser || self.has_perm("view_all_submission") {
            return true;
        }
        if self.id == submission_user_id {
            return true;
        }
        if problem_is_public && allow_source_access && has_ac {
            return true;
        }
        false
    }
}

pub struct OptionalAuthUser(pub Option<AuthUser>);

pub struct RequireStaff(pub AuthUser);

pub struct RequireSuperuser(pub AuthUser);

/// Extractor requiring the authenticated user to hold `admin_tier == "owner"`.
pub struct RequireOwner(pub AuthUser);

pub struct RequireActiveUser(pub AuthUser);

// Helper function to extract user from parts and pool
async fn authenticate_parts(parts: &Parts, pool: &PgPool) -> Result<AuthUser, (StatusCode, &'static str)> {
    let token = extract_token_from_parts(parts).ok_or((StatusCode::UNAUTHORIZED, "Missing authorization token"))?;

    let row = sqlx::query(
        r#"
        SELECT u.id, u.username, u.email, u.is_staff, u.is_superuser, u.is_active, u.is_banned, u.is_muted,
               COALESCE(u.admin_tier, 'none') AS admin_tier, u.media_quota_bytes
        FROM user_tokens ut
        JOIN users u ON ut.user_id = u.id
        WHERE ut.token = $1
        "#,
    )
    .bind(&token)
    .fetch_optional(pool)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error during authentication"))?
    .ok_or((StatusCode::UNAUTHORIZED, "Invalid or expired authorization token"))?;

    let is_active: bool = row.get("is_active");
    if !is_active {
        return Err((StatusCode::FORBIDDEN, "Account is inactive"));
    }

    let is_banned: bool = row.get("is_banned");
    if is_banned {
        return Err((StatusCode::FORBIDDEN, "Account is banned"));
    }

    let user_id: i32 = row.get("id");

    // Fetch user permissions
    let perm_rows = sqlx::query(
        r#"
        SELECT p.codename
        FROM user_permissions up
        JOIN permissions p ON up.permission_id = p.id
        WHERE up.user_id = $1
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut permissions = HashSet::new();
    for p in perm_rows {
        let code: String = p.get("codename");
        permissions.insert(code);
    }

    Ok(AuthUser {
        id: user_id,
        username: row.get("username"),
        email: row.get("email"),
        is_staff: row.get("is_staff"),
        is_superuser: row.get("is_superuser"),
        is_active,
        is_banned,
        is_muted: row.get("is_muted"),
        admin_tier: row.get("admin_tier"),
        media_quota_bytes: row.get("media_quota_bytes"),
        permissions,
        token,
    })
}

pub fn extract_token_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    // 1. Check Authorization: Bearer <token> or Token <token>
    if let Some(auth_header) = headers.get("authorization")
        && let Ok(auth_str) = auth_header.to_str() {
            if let Some(rest) = auth_str.strip_prefix("Bearer ") {
                let token = rest.trim();
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            } else if let Some(rest) = auth_str.strip_prefix("Token ") {
                let token = rest.trim();
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }

    // 2. Check Cookie: tyyoj_session=... or tyyoj_token=...
    if let Some(cookie_header) = headers.get("cookie")
        && let Ok(cookie_str) = cookie_header.to_str() {
            for cookie in cookie_str.split(';') {
                let mut parts = cookie.trim().splitn(2, '=');
                if let (Some(k), Some(v)) = (parts.next(), parts.next())
                    && (k == "tyyoj_token" || k == "tyyoj_session") {
                        let clean = v.trim();
                        if !clean.is_empty() {
                            return Some(clean.to_string());
                        }
                    }
            }
        }

    None
}

fn extract_token_from_parts(parts: &Parts) -> Option<String> {
    extract_token_from_headers(&parts.headers)
}

impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
    PgPool: axum::extract::FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let pool = PgPool::from_ref(state);
        match authenticate_parts(parts, &pool).await {
            Ok(user) => Ok(user),
            Err((status, msg)) => Err(crate::error::sanitized_error(status, msg).into_response()),
        }
    }
}

impl<S> FromRequestParts<S> for OptionalAuthUser
where
    S: Send + Sync,
    PgPool: axum::extract::FromRef<S>,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let pool = PgPool::from_ref(state);
        let user = authenticate_parts(parts, &pool).await.ok();
        Ok(OptionalAuthUser(user))
    }
}

impl<S> FromRequestParts<S> for RequireStaff
where
    S: Send + Sync,
    PgPool: axum::extract::FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state).await?;
        if user.can_access_media() {
            Ok(RequireStaff(user))
        } else {
            Err(crate::error::sanitized_error(StatusCode::FORBIDDEN, "Non-staff user denied staff access").into_response())
        }
    }
}

impl<S> FromRequestParts<S> for RequireSuperuser
where
    S: Send + Sync,
    PgPool: axum::extract::FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state).await?;
        if user.is_superuser {
            Ok(RequireSuperuser(user))
        } else {
            Err(crate::error::sanitized_error(StatusCode::FORBIDDEN, "Non-superuser user denied superuser access").into_response())
        }
    }
}

impl<S> FromRequestParts<S> for RequireOwner
where
    S: Send + Sync,
    PgPool: axum::extract::FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state).await?;
        if user.is_owner() {
            Ok(RequireOwner(user))
        } else {
            Err(crate::error::sanitized_error(
                StatusCode::FORBIDDEN,
                "Non-owner user denied owner-only access",
            )
            .into_response())
        }
    }
}

impl<S> FromRequestParts<S> for RequireActiveUser
where
    S: Send + Sync,
    PgPool: axum::extract::FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state).await?;
        if user.is_banned || user.is_muted {
            Err(crate::error::sanitized_error(StatusCode::FORBIDDEN, "Restricted or muted user denied active access").into_response())
        } else {
            Ok(RequireActiveUser(user))
        }
    }
}
