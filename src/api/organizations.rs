//! Organization directory, workspace membership, join request workflows,
//! monthly submission/member quotas, tags, and admin management endpoints.

use super::problem_meta::{UserRef, resolve_user_ids, validate_pdf_url};
use super::v2_routes::{PaginationQuery, escape_like_pattern, resolve_lang};
use crate::error::{bad_req, deserialize_double_option, err_resp};
use crate::permissions::{AuthUser, OptionalAuthUser, RequireStaff};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

/// Validates an ASCII organization slug (`1..=100` alphanumeric, `_`, `-`).
pub fn validate_org_slug(slug: &str) -> Result<String, &'static str> {
    if super::shortnames::reserved(slug.trim()) {
        return Err("Reserved identifier.");
    }
    tyyoj_shared::safety::sanitize_identifier_slug(slug, 100).map_err(|err| {
        if err.contains("characters") {
            "Organization slug may only contain ASCII letters, digits, underscores, and hyphens."
        } else {
            "Organization slug must be between 1 and 100 characters."
        }
    })
}

pub fn validate_logo_url(url: &str) -> Result<String, &'static str> {
    validate_pdf_url(url).map_err(|_| {
        "Invalid logo override image URL: must be empty or start with https://, http://, or /media/."
    })
}

pub fn validate_short_name(short_name: &str) -> Result<String, &'static str> {
    let s = short_name.trim();
    if s.len() > 32 {
        return Err("Organization short name cannot exceed 32 characters.");
    }
    Ok(s.to_string())
}

pub fn validate_max_size(max_size: Option<i32>) -> Result<Option<i32>, &'static str> {
    match max_size {
        Some(v) if v < 1 => Err("Maximum organization size must be at least 1."),
        other => Ok(other),
    }
}

/// Returns `true` when `user` holds site-wide organization administration privileges
/// (explicit `owner`/`super_admin`/`superuser` or `change_organization`/`edit_all_organization`).
pub fn is_org_site_admin(user: &AuthUser) -> bool {
    user.is_superuser
        || user.admin_tier == "owner"
        || user.admin_tier == "super_admin"
        || user.has_perm("change_organization")
        || user.has_perm("edit_all_organization")
}

/// Returns `true` when `user` may inspect the site-wide admin organizations directory.
pub fn can_view_org_admin_list(user: &AuthUser) -> bool {
    is_org_site_admin(user) || user.has_perm("view_organization")
}

/// Returns `true` strictly when `user_id` is assigned as an administrator of `org_id`.
pub async fn is_org_strict_admin(pool: &PgPool, org_id: i32, user_id: i32) -> bool {
    let hit = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT (
            (SELECT COUNT(*) FROM organization_admins WHERE organization_id = $1 AND user_id = $2) +
            (SELECT COUNT(*) FROM organization_members WHERE organization_id = $1 AND user_id = $2 AND is_admin = TRUE)
        )
        "#,
    )
    .bind(org_id as i64)
    .bind(user_id as i64)
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    hit > 0
}

pub async fn is_org_admin_user(pool: &PgPool, org_id: i32, user: &AuthUser) -> bool {
    if is_org_site_admin(user) {
        return true;
    }
    is_org_strict_admin(pool, org_id, user.id).await
}

pub async fn is_org_member_user(pool: &PgPool, org_id: i32, user_id: i32) -> bool {
    let hit = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT (
            (SELECT COUNT(*) FROM organization_members WHERE organization_id = $1 AND user_id = $2) +
            (SELECT COUNT(*) FROM organization_admins WHERE organization_id = $1 AND user_id = $2)
        )
        "#,
    )
    .bind(org_id as i64)
    .bind(user_id as i64)
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    hit > 0
}

async fn resolve_authorized_org_member(
    pool: &PgPool,
    slug: &str,
    user: &AuthUser,
) -> Result<i32, Box<Response>> {
    let org_id: i32 = match sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(slug)
        .fetch_optional(pool)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => {
            return Err(Box::new(err_resp(
                StatusCode::NOT_FOUND,
                "Organization not found",
            )));
        }
        Err(e) => return Err(Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))),
    };

    let authorized = is_org_site_admin(user) || is_org_member_user(pool, org_id, user.id).await;
    if !authorized {
        return Err(Box::new(err_resp(
            StatusCode::FORBIDDEN,
            "Organization membership required",
        )));
    }

    Ok(org_id)
}

#[derive(Debug, Deserialize)]
pub struct JoinOrgRequestPayload {
    pub access_code: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OrgSettingsPayload {
    pub expected_id: Option<i32>,
    pub slug: Option<String>,
    pub name: Option<String>,
    pub short_name: Option<String>,
    pub about: Option<String>,
    pub notice: Option<String>,
    pub logo_override_image: Option<String>,
    pub is_open: Option<bool>,
    pub is_unlisted: Option<bool>,
    pub access_code: Option<String>,
    pub max_size: Option<Option<i32>>,
    pub lang: Option<String>,
    pub translations: Option<serde_json::Value>,
    pub administrators: Option<Vec<UserRef>>,
}

#[derive(Debug, Deserialize)]
pub struct OrgAdminUserPayload {
    #[serde(default, alias = "username")]
    pub user: Option<UserRef>,
}

#[derive(Debug, Deserialize)]
pub struct OrgTagPayload {
    pub name: String,
    pub slug: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QuotaGrantInput {
    #[serde(default)]
    pub id: Option<i64>,
    pub start_date: NaiveDate,
    pub end_date: NaiveDate,
    #[serde(default)]
    pub additional_problems: i32,
    #[serde(default)]
    pub additional_storage_gb: f64,
    #[serde(default, rename = "_delete")]
    pub delete: bool,
}

#[derive(Debug, Deserialize)]
pub struct AdminFullOrgPayload {
    pub expected_id: Option<i32>,

    pub slug: Option<String>,
    pub name: Option<String>,
    pub short_name: Option<String>,
    pub is_open: Option<bool>,
    pub is_unlisted: Option<bool>,
    pub paid_credit: Option<f64>,
    pub current_consumed_credit: Option<f64>,
    pub about: Option<String>,
    pub notice: Option<String>,
    pub logo_override_image: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub max_size: Option<Option<i32>>,
    pub access_code: Option<String>,
    pub max_members: Option<i32>,
    pub max_problems: Option<i32>,
    pub max_monthly_submissions: Option<i32>,
    pub administrators: Option<Vec<UserRef>>,
    pub quota_grants: Option<Vec<QuotaGrantInput>>,
}

async fn sync_org_admins_and_members(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: i32,
    admin_ids: &[i32],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM organization_admins WHERE organization_id = $1")
        .bind(org_id as i64)
        .execute(&mut **tx)
        .await?;

    sqlx::query("UPDATE organization_members SET is_admin = FALSE WHERE organization_id = $1")
        .bind(org_id)
        .execute(&mut **tx)
        .await?;

    for &uid in admin_ids {
        sqlx::query(
            "INSERT INTO organization_admins (organization_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(org_id as i64)
        .bind(uid as i64)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO organization_members (organization_id, user_id, is_admin)
            VALUES ($1, $2, TRUE)
            ON CONFLICT (organization_id, user_id) DO UPDATE SET is_admin = TRUE
            "#,
        )
        .bind(org_id)
        .bind(uid)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn sync_org_quota_grants(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: i32,
    grants: &[QuotaGrantInput],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM organization_quota_grants WHERE organization_id = $1")
        .bind(org_id as i64)
        .execute(&mut **tx)
        .await?;

    for g in grants {
        if g.delete {
            continue;
        }
        sqlx::query(
            r#"
            INSERT INTO organization_quota_grants (organization_id, start_date, end_date, additional_problems, additional_storage_gb)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(org_id as i64)
        .bind(g.start_date)
        .bind(g.end_date)
        .bind(g.additional_problems)
        .bind(g.additional_storage_gb)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn fetch_org_admins(pool: &PgPool, org_id: i32) -> Vec<serde_json::Value> {
    let rows = sqlx::query(
        r#"
        SELECT DISTINCT u.id, u.username, COALESCE(p.display_rank, 'user') AS display_rank,
               COALESCE(p.avatar_url, '') AS avatar_url
        FROM users u
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE EXISTS (
            SELECT 1 FROM organization_admins oa WHERE oa.organization_id = $1 AND oa.user_id = u.id
        ) OR EXISTS (
            SELECT 1 FROM organization_members om WHERE om.organization_id = $2 AND om.user_id = u.id AND om.is_admin = TRUE
        )
        ORDER BY u.username ASC
        "#,
    )
    .bind(org_id as i64)
    .bind(org_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    rows.into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i32, _>("id"),
                "username": r.get::<String, _>("username"),
                "display_rank": r.get::<String, _>("display_rank"),
                "avatar_url": r.get::<String, _>("avatar_url"),
            })
        })
        .collect()
}

async fn fetch_org_quota_grants(pool: &PgPool, org_id: i32) -> Vec<serde_json::Value> {
    let rows = sqlx::query(
        r#"
        SELECT id, start_date, end_date, additional_problems, additional_storage_gb
        FROM organization_quota_grants
        WHERE organization_id = $1
        ORDER BY start_date ASC, id ASC
        "#,
    )
    .bind(org_id as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    rows.into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "start_date": r.get::<NaiveDate, _>("start_date"),
                "end_date": r.get::<NaiveDate, _>("end_date"),
                "additional_problems": r.get::<i32, _>("additional_problems"),
                "additional_storage_gb": r.get::<f64, _>("additional_storage_gb"),
            })
        })
        .collect()
}

async fn fetch_org_tags(pool: &PgPool, org_id: i32) -> Vec<serde_json::Value> {
    let rows = sqlx::query(
        r#"
        SELECT id, name, slug
        FROM organization_problem_tags
        WHERE organization_id = $1
        ORDER BY name ASC, id ASC
        "#,
    )
    .bind(org_id as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    rows.into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "name": r.get::<String, _>("name"),
                "slug": r.get::<String, _>("slug"),
            })
        })
        .collect()
}

// -----------------------------------------------------------------------------
// PUBLIC & MEMBER ORGANIZATION ENDPOINTS (/api/v2/...)
// -----------------------------------------------------------------------------

pub async fn list_organizations(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let viewer = auth.0.as_ref();
    let is_authenticated = viewer.is_some();
    let viewer_id = viewer.map(|u| u.id).unwrap_or(-1);
    let is_site_admin = viewer.map(is_org_site_admin).unwrap_or(false);
    let search_pattern = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", escape_like_pattern(s)));

    let rows = sqlx::query(
        r#"
        SELECT o.id, o.orgid, o.slug,
               COALESCE(NULLIF(ot.name, ''), o.name) AS name,
               o.short_name,
               COALESCE(NULLIF(ot.about, ''), o.about) AS about,
               o.logo_override_image,
               o.is_open,
               o.is_unlisted,
               o.max_size,
               o.max_members,
               o.max_problems,
               o.created_at,
               (SELECT COUNT(*) FROM organization_members om WHERE om.organization_id = o.id) AS member_count,
               (SELECT COUNT(*) FROM problems p WHERE p.organization_id = o.id AND (p.is_public = TRUE OR $2 = TRUE OR EXISTS (SELECT 1 FROM organization_admins oa WHERE oa.organization_id = o.id AND oa.user_id = $4) OR (p.is_organization_private = TRUE AND EXISTS (SELECT 1 FROM organization_members om WHERE om.organization_id = o.id AND om.user_id = $3)))) AS problem_count,
               EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = o.id AND om.user_id = $3) AS is_member,
               (EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = o.id AND oa.user_id = $4) OR EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = o.id AND om.user_id = $3 AND om.is_admin = TRUE)) AS is_org_admin,
               EXISTS(SELECT 1 FROM organization_join_requests ojr WHERE ojr.organization_id = o.id AND ojr.user_id = $4 AND ojr.status = 'pending') AS has_pending_request
        FROM organizations o
        LEFT JOIN judge_organizationtranslation ot ON o.id = ot.organization_id AND ot.lang = $1
        WHERE (
            o.is_unlisted = FALSE
            OR $2 = TRUE
            OR EXISTS (SELECT 1 FROM organization_members om WHERE om.organization_id = o.id AND om.user_id = $3)
            OR EXISTS (SELECT 1 FROM organization_admins oa WHERE oa.organization_id = o.id AND oa.user_id = $4)
        )
        AND (
            $5::text IS NULL
            OR o.slug ILIKE $5 ESCAPE '\'
            OR o.name ILIKE $5 ESCAPE '\'
            OR o.short_name ILIKE $5 ESCAPE '\'
            OR COALESCE(ot.name, '') ILIKE $5 ESCAPE '\'
        )
        ORDER BY o.id ASC
        "#,
    )
    .bind(&resolved_lang)
    .bind(is_site_admin)
    .bind(viewer_id)
    .bind(viewer_id as i64)
    .bind(search_pattern)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(orgs) => {
            let data: Vec<_> = orgs
                .into_iter()
                .map(|o| {
                    let is_org_admin = is_authenticated && o.get::<bool, _>("is_org_admin");
                    let is_member =
                        is_authenticated && (o.get::<bool, _>("is_member") || is_org_admin);
                    let has_pending = is_authenticated && o.get::<bool, _>("has_pending_request");
                    let can_manage = is_authenticated && (is_org_admin || is_site_admin);
                    serde_json::json!({
                        "id": o.get::<i32, _>("id"),
                        "orgid": o.get::<String, _>("orgid"),
                        "slug": o.get::<String, _>("slug"),
                        "name": o.get::<String, _>("name"),
                        "short_name": o.get::<String, _>("short_name"),
                        "about": o.get::<String, _>("about"),
                        "logo_override_image": o.get::<String, _>("logo_override_image"),
                        "is_open": o.get::<bool, _>("is_open"),
                        "is_unlisted": o.get::<bool, _>("is_unlisted"),
                        "max_size": o.get::<Option<i32>, _>("max_size"),
                        "max_members": o.get::<i32, _>("max_members"),
                        "max_problems": o.get::<i32, _>("max_problems"),
                        "member_count": o.get::<i64, _>("member_count"),
                        "problem_count": o.get::<i64, _>("problem_count"),
                        "is_authenticated": is_authenticated,
                        "is_member": is_member,
                        "is_org_admin": is_org_admin,
                        "is_site_admin": is_site_admin,
                        "can_manage": can_manage,
                        "can_manage_translations": can_manage,
                        "has_pending_request": has_pending,
                        "has_pending_join_request": has_pending,
                        "creation_date": o.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn get_organization(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);

    let is_hex_oid = super::entity_lookup::is_hex64_ident(&slug);
    let org_row = sqlx::query(
        r#"
        SELECT id, orgid, slug, name, short_name, about, notice, logo_override_image,
               is_open, is_unlisted, paid_credit, current_consumed_credit,
               max_size, max_members, max_problems, max_monthly_submissions, created_at
        FROM organizations
        WHERE slug = $1 OR ($2 AND orgid = $1)
        "#,
    )
    .bind(&slug)
    .bind(is_hex_oid)
    .fetch_optional(&pool)
    .await;

    let o = match org_row {
        Ok(Some(row)) => row,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let org_id: i32 = o.get("id");
    let viewer = auth.0.as_ref();
    let is_authenticated = viewer.is_some();
    let is_site_admin = viewer.map(is_org_site_admin).unwrap_or(false);
    let is_org_admin = if let Some(u) = viewer {
        is_org_strict_admin(&pool, org_id, u.id).await
    } else {
        false
    };
    let is_member = if let Some(u) = viewer {
        is_org_admin || is_org_member_user(&pool, org_id, u.id).await
    } else {
        false
    };
    let has_pending_join_request = if let Some(u) = viewer {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM organization_join_requests WHERE organization_id = $1 AND user_id = $2 AND status = 'pending'",
        )
        .bind(org_id as i64)
        .bind(u.id as i64)
        .fetch_one(&pool)
        .await
        .unwrap_or(0)
            > 0
    } else {
        false
    };

    let can_manage = is_authenticated && (is_org_admin || is_site_admin);
    let can_create_problem = can_manage
        && viewer.is_some_and(|u| {
            is_site_admin
                || is_org_admin
                || u.has_perm("edit_own_problem")
                || u.has_perm("edit_all_problem")
                || u.has_perm("create_org_problem")
        });
    let can_create_contest = can_manage
        && viewer.is_some_and(|u| {
            is_site_admin
                || is_org_admin
                || u.has_perm("edit_own_contest")
                || u.has_perm("edit_all_contest")
        });
    let can_post_blog = can_manage;
    let can_manage_tags = can_manage;
    let can_manage_translations = can_manage;
    let can_see_private = is_authenticated && (is_member || can_manage);

    // Translations
    let trans_rows = sqlx::query(
        "SELECT lang, name, about, notice FROM judge_organizationtranslation WHERE organization_id = $1",
    )
    .bind(org_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let mut available_languages = Vec::new();
    let mut translations_map = serde_json::Map::new();
    let mut cur_trans: Option<serde_json::Value> = None;
    let mut fallback_trans: Option<serde_json::Value> = None;

    for tr in trans_rows {
        let l: String = tr.get("lang");
        available_languages.push(l.clone());
        let raw_t_notice: String = tr.get("notice");
        let t_val = serde_json::json!({
            "name": tr.get::<String, _>("name"),
            "about": tr.get::<String, _>("about"),
            "notice": if can_see_private { raw_t_notice } else { String::new() },
        });
        if l == resolved_lang {
            cur_trans = Some(t_val.clone());
        } else if fallback_trans.is_none() {
            fallback_trans = Some(t_val.clone());
        }
        translations_map.insert(l, t_val);
    }
    if available_languages.is_empty() {
        available_languages = vec!["vi".into(), "en".into()];
    }

    let active = cur_trans.or(fallback_trans);
    let name = active
        .as_ref()
        .and_then(|t| t.get("name"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| o.get::<String, _>("name"));
    let about = active
        .as_ref()
        .and_then(|t| t.get("about"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| o.get::<String, _>("about"));
    let raw_notice = active
        .as_ref()
        .and_then(|t| t.get("notice"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| o.get::<String, _>("notice"));

    let notice = if can_see_private {
        raw_notice
    } else {
        String::new()
    };

    let member_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM organization_members WHERE organization_id = $1")
            .bind(org_id)
            .fetch_one(&pool)
            .await
            .unwrap_or(0);

    let members: Vec<serde_json::Value> = if can_see_private {
        let member_rows = sqlx::query(
            r#"
            SELECT u.username,
                   (om.is_admin OR EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = $1 AND oa.user_id = u.id)) AS is_admin,
                   om.joined_at, COALESCE(p.avatar_url, '') AS avatar_url
            FROM organization_members om
            JOIN users u ON om.user_id = u.id
            LEFT JOIN profiles p ON p.user_id = u.id
            WHERE om.organization_id = $1
            ORDER BY is_admin DESC, om.joined_at ASC
            LIMIT 200
            "#,
        )
        .bind(org_id)
        .fetch_all(&pool)
        .await
        .unwrap_or_default();

        member_rows
            .into_iter()
            .map(|m| {
                serde_json::json!({
                    "username": m.get::<String, _>("username"),
                    "is_admin": m.get::<bool, _>("is_admin"),
                    "avatar_url": m.get::<String, _>("avatar_url"),
                    "joined_at": m.get::<chrono::DateTime<chrono::Utc>, _>("joined_at"),
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let administrators = fetch_org_admins(&pool, org_id).await;

    let recent_problems: Vec<serde_json::Value> = if can_see_private {
        let recent_prob_rows = sqlx::query(
            r#"
            SELECT p.code, COALESCE(NULLIF(pt.name, ''), p.name) AS name, p.points, p.difficulty_rating,
                   p.is_public, p.is_organization_private, p.created_at
            FROM problems p
            LEFT JOIN judge_problemtranslation pt ON p.id = pt.problem_id AND pt.lang = $2
            WHERE p.organization_id = $1
              AND ($3 = TRUE OR p.is_public = TRUE OR p.is_organization_private = TRUE)
            ORDER BY p.created_at DESC
            LIMIT 8
            "#,
        )
        .bind(org_id)
        .bind(&resolved_lang)
        .bind(can_manage)
        .fetch_all(&pool)
        .await
        .unwrap_or_default();

        recent_prob_rows
            .into_iter()
            .map(|p| {
                let difficulty_rating =
                    super::problem_meta::normalize_db_difficulty_rating(p.get("difficulty_rating"));
                serde_json::json!({
                    "code": p.get::<String, _>("code"),
                    "name": p.get::<String, _>("name"),
                    "points": p.get::<i32, _>("points"),
                    "difficulty_rating": difficulty_rating,
                    "difficulty_tier": tyyoj_shared::difficulty::difficulty_tier_opt(difficulty_rating),
                    "is_public": p.get::<bool, _>("is_public"),
                    "is_organization_private": p.get::<bool, _>("is_organization_private"),
                    "created_at": p.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let tags: Vec<serde_json::Value> = if can_see_private {
        fetch_org_tags(&pool, org_id).await
    } else {
        Vec::new()
    };

    let (paid_credit, current_consumed_credit, quota_grants, pending_request_count) = if can_manage
    {
        let pending: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM organization_join_requests WHERE organization_id = $1 AND status = 'pending'",
            )
            .bind(org_id as i64)
            .fetch_one(&pool)
            .await
            .unwrap_or(0);
        let grants = fetch_org_quota_grants(&pool, org_id).await;
        (
            serde_json::json!(o.get::<f64, _>("paid_credit")),
            serde_json::json!(o.get::<f64, _>("current_consumed_credit")),
            serde_json::json!(grants),
            serde_json::json!(pending),
        )
    } else {
        (
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::json!([]),
            serde_json::json!(0),
        )
    };

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "id": org_id,
            "orgid": o.get::<String, _>("orgid"),
            "slug": o.get::<String, _>("slug"),
            "name": name,
            "short_name": o.get::<String, _>("short_name"),
            "about": about,
            "notice": notice,
            "logo_override_image": o.get::<String, _>("logo_override_image"),
            "is_open": o.get::<bool, _>("is_open"),
            "is_unlisted": o.get::<bool, _>("is_unlisted"),
            "max_size": o.get::<Option<i32>, _>("max_size"),
            "max_members": o.get::<i32, _>("max_members"),
            "max_problems": o.get::<i32, _>("max_problems"),
            "member_count": member_count,
            "creation_date": o.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            "administrators": administrators,
            "recent_problems": recent_problems,
            "tags": tags,
            "members": members,
            "paid_credit": paid_credit,
            "current_consumed_credit": current_consumed_credit,
            "quota_grants": quota_grants,
            "pending_request_count": pending_request_count,
            "is_authenticated": is_authenticated,
            "is_member": is_member,
            "is_org_admin": is_org_admin,
            "is_site_admin": is_site_admin,
            "can_manage": can_manage,
            "can_create_problem": can_create_problem,
            "can_create_contest": can_create_contest,
            "can_post_blog": can_post_blog,
            "can_manage_tags": can_manage_tags,
            "can_manage_translations": can_manage_translations,
            "has_pending_request": has_pending_join_request,
            "has_pending_join_request": has_pending_join_request,
            "lang": resolved_lang,
            "available_languages": available_languages,
            "translations": translations_map,
        }
    }))
    .into_response()
}

pub async fn join_organization(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    if user.is_banned {
        return err_resp(
            StatusCode::FORBIDDEN,
            "Banned user cannot join organization",
        );
    }

    let payload: JoinOrgRequestPayload = if body.is_empty() {
        JoinOrgRequestPayload {
            access_code: None,
            message: None,
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(_) => {
                return bad_req("Invalid request body for joining organization.");
            }
        }
    };

    let org = sqlx::query(
        "SELECT id, access_code, is_open, max_size, max_members FROM organizations WHERE slug = $1",
    )
    .bind(&slug)
    .fetch_optional(&pool)
    .await;

    let o = match org {
        Ok(Some(row)) => row,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let org_id: i32 = o.get("id");
    let expected_code: String = o.get("access_code");
    let is_open: bool = o.get("is_open");
    let max_size: Option<i32> = o.get("max_size");
    let max_members: i32 = o.get("max_members");

    if is_org_member_user(&pool, org_id, user.id).await {
        return Json(serde_json::json!({
            "status": "success",
            "joined": true,
            "pending": false,
            "message": "Already a member of this organization."
        }))
        .into_response();
    }

    let effective_cap: Option<i64> = match (max_size, max_members > 0) {
        (Some(ms), true) => Some((ms as i64).min(max_members as i64)),
        (Some(ms), false) => Some(ms as i64),
        (None, true) => Some(max_members as i64),
        (None, false) => None,
    };
    if let Some(cap) = effective_cap {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM organization_members WHERE organization_id = $1",
        )
        .bind(org_id)
        .fetch_one(&pool)
        .await
        .unwrap_or(0);
        if count >= cap {
            return bad_req("Organization has reached its maximum member capacity.");
        }
    }

    let provided_code = payload
        .access_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let code_matches = !expected_code.is_empty() && provided_code == Some(expected_code.as_str());

    if let Some(code) = provided_code
        && !expected_code.is_empty()
        && code != expected_code
        && !is_org_site_admin(&user)
    {
        return err_resp(StatusCode::FORBIDDEN, "Invalid organization access code");
    }

    let open_without_code = is_open && expected_code.is_empty();
    if open_without_code || code_matches || is_org_site_admin(&user) {
        if let Err(e) = sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(user.id)
        .execute(&pool)
        .await
        {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }

        let _ = sqlx::query(
            "UPDATE organization_join_requests SET status = 'approved', reviewed_at = NOW() WHERE organization_id = $1 AND user_id = $2 AND status = 'pending'",
        )
        .bind(org_id as i64)
        .bind(user.id as i64)
        .execute(&pool)
        .await;

        return Json(serde_json::json!({
            "status": "success",
            "joined": true,
            "pending": false,
            "message": format!("Joined organization {}", slug)
        }))
        .into_response();
    }

    if is_open && !expected_code.is_empty() {
        return err_resp(
            StatusCode::FORBIDDEN,
            "Access code is required to join this organization",
        );
    }

    // Closed organization without access code match -> create/update pending join request
    let raw_msg = payload.message.unwrap_or_default();
    let msg = match crate::utils::sanitize::reject_and_sanitize_rich(raw_msg.trim()) {
        Ok(clean) => clean,
        Err(err) => return axum::response::IntoResponse::into_response(err),
    };
    let existing_req: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM organization_join_requests WHERE organization_id = $1 AND user_id = $2 AND status = 'pending' LIMIT 1",
    )
    .bind(org_id as i64)
    .bind(user.id as i64)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    if let Some(rid) = existing_req {
        let _ = sqlx::query("UPDATE organization_join_requests SET message = $1 WHERE id = $2")
            .bind(&msg)
            .bind(rid)
            .execute(&pool)
            .await;
    } else if let Err(e) = sqlx::query(
        "INSERT INTO organization_join_requests (organization_id, user_id, message, status) VALUES ($1, $2, $3, 'pending')",
    )
    .bind(org_id as i64)
    .bind(user.id as i64)
    .bind(&msg)
    .execute(&pool)
    .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "status": "success",
        "joined": false,
        "pending": true,
        "message": "Join request submitted for administrator approval."
    }))
    .into_response()
}

pub async fn leave_organization(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let org_id: i32 =
        match sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1 FOR UPDATE")
            .bind(&slug)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(Some(id)) => id,
            Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        };

    // Transactional lock prevents concurrent sole-admin departures leaving zero admins
    let admin_ids: Vec<i64> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT uid FROM (
            SELECT user_id AS uid FROM organization_admins WHERE organization_id = $1
            UNION
            SELECT user_id::bigint AS uid FROM organization_members WHERE organization_id = $2 AND is_admin = TRUE
        ) admins
        "#,
    )
    .bind(org_id as i64)
    .bind(org_id)
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default();

    let is_listed_admin = admin_ids.contains(&(user.id as i64));
    if is_listed_admin && admin_ids.len() <= 1 {
        return bad_req("Cannot leave as the sole organization administrator.");
    }

    let _ =
        sqlx::query("DELETE FROM organization_admins WHERE organization_id = $1 AND user_id = $2")
            .bind(org_id as i64)
            .bind(user.id as i64)
            .execute(&mut *tx)
            .await;

    let res =
        sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(user.id)
            .execute(&mut *tx)
            .await;

    let _ = sqlx::query(
        "UPDATE profiles SET current_organization_id = NULL WHERE user_id = $1 AND current_organization_id = $2",
    )
    .bind(user.id)
    .bind(org_id as i64)
    .execute(&mut *tx)
    .await;

    match res {
        Ok(r) if r.rows_affected() > 0 || is_listed_admin => {
            if let Err(e) = tx.commit().await {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            crate::realtime::spawn_emit(
                "problem_access_changed",
                vec![format!("user:{}", user.id)],
                serde_json::json!({"organization_id":org_id}),
            );
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Left organization {}", slug)
            }))
            .into_response()
        }
        Ok(_) => bad_req("You are not a member of this organization."),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn list_org_members(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let org_id = match resolve_authorized_org_member(&pool, &slug, &user).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let rows = sqlx::query(
        r#"
        SELECT u.id, u.username,
               COALESCE(p.rating, 0) AS rating,
               COALESCE(p.points, 0.0) AS points,
               COALESCE(p.display_rank, 'user') AS display_rank,
               COALESCE(p.avatar_url, '') AS avatar_url,
               (om.is_admin OR EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = $2 AND oa.user_id = u.id)) AS is_admin,
               om.joined_at
        FROM organization_members om
        JOIN users u ON om.user_id = u.id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE om.organization_id = $1
        ORDER BY is_admin DESC, points DESC, rating DESC, u.username ASC
        "#,
    )
    .bind(org_id)
    .bind(org_id as i64)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(list) => {
            let data: Vec<_> = list
                .into_iter()
                .enumerate()
                .map(|(idx, r)| {
                    serde_json::json!({
                        "rank": idx + 1,
                        "id": r.get::<i32, _>("id"),
                        "username": r.get::<String, _>("username"),
                        "rating": r.get::<i32, _>("rating"),
                        "points": r.get::<f64, _>("points"),
                        "display_rank": r.get::<String, _>("display_rank"),
                        "avatar_url": r.get::<String, _>("avatar_url"),
                        "is_admin": r.get::<bool, _>("is_admin"),
                        "joined_at": r.get::<chrono::DateTime<chrono::Utc>, _>("joined_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn remove_org_member(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, username)): Path<(String, String)>,
) -> impl IntoResponse {
    let org_id: i32 = match super::entity_lookup::resolve_org_id(&pool, &slug).await {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }

    let target_id: i32 = match sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(&username)
        .fetch_optional(&pool)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let _ = sqlx::query("SELECT id FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(org_id)
        .execute(&mut *tx)
        .await;

    let admin_ids: Vec<i64> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT uid FROM (
            SELECT user_id AS uid FROM organization_admins WHERE organization_id = $1
            UNION
            SELECT user_id::bigint AS uid FROM organization_members WHERE organization_id = $2 AND is_admin = TRUE
        ) admins
        "#,
    )
    .bind(org_id as i64)
    .bind(org_id)
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default();

    let is_target_admin = admin_ids.contains(&(target_id as i64));
    if is_target_admin && admin_ids.len() <= 1 {
        return bad_req("Cannot remove the sole organization administrator.");
    }

    let _ =
        sqlx::query("DELETE FROM organization_admins WHERE organization_id = $1 AND user_id = $2")
            .bind(org_id as i64)
            .bind(target_id as i64)
            .execute(&mut *tx)
            .await;

    let res =
        sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(target_id)
            .execute(&mut *tx)
            .await;

    let _ = sqlx::query(
        "UPDATE profiles SET current_organization_id = NULL WHERE user_id = $1 AND current_organization_id = $2",
    )
    .bind(target_id)
    .bind(org_id as i64)
    .execute(&mut *tx)
    .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => {
            if let Err(e) = tx.commit().await {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            crate::realtime::spawn_emit(
                "problem_access_changed",
                vec![format!("user:{}", target_id)],
                serde_json::json!({"organization_id":org_id}),
            );
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Member {} removed ({})", username, slug)
            }))
            .into_response()
        }
        Ok(_) => err_resp(StatusCode::NOT_FOUND, "Member not found in organization"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn list_org_problems(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let org_id = match resolve_authorized_org_member(&pool, &slug, &user).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    let can_manage = is_org_admin_user(&pool, org_id, &user).await;
    let opt_auth = OptionalAuthUser(Some(user));
    let resolved_lang = resolve_lang(params.lang.as_deref(), &opt_auth, &headers);

    let rows = sqlx::query(
        r#"
        SELECT p.id, p.code, COALESCE(NULLIF(pt.name, ''), p.name) AS name, p.points,
               p.difficulty_rating, p.time_limit, p.memory_limit, p.is_public,
               p.is_organization_private, p.problem_group, p.problem_types, p.problem_tags,
               p.created_at
        FROM problems p
        LEFT JOIN judge_problemtranslation pt ON p.id = pt.problem_id AND pt.lang = $2
        WHERE p.organization_id = $1
          AND ($3 = TRUE OR p.is_public = TRUE OR p.is_organization_private = TRUE)
        ORDER BY p.created_at DESC
        LIMIT 100
        "#,
    )
    .bind(org_id)
    .bind(&resolved_lang)
    .bind(can_manage)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(probs) => {
            let data: Vec<_> = probs
                .into_iter()
                .map(|p| {
                    let difficulty_rating =
                        super::problem_meta::normalize_db_difficulty_rating(p.get("difficulty_rating"));
                    serde_json::json!({
                        "id": p.get::<i32, _>("id"),
                        "code": p.get::<String, _>("code"),
                        "name": p.get::<String, _>("name"),
                        "points": p.get::<i32, _>("points"),
                        "difficulty_rating": difficulty_rating,
                        "difficulty_tier": tyyoj_shared::difficulty::difficulty_tier_opt(difficulty_rating),
                        "time_limit": p.get::<f64, _>("time_limit"),
                        "memory_limit": p.get::<i32, _>("memory_limit"),
                        "is_public": p.get::<bool, _>("is_public"),
                        "is_organization_private": p.get::<bool, _>("is_organization_private"),
                        "problem_group": p.get::<String, _>("problem_group"),
                        "problem_types": p.get::<Vec<String>, _>("problem_types"),
                        "problem_tags": p.get::<Vec<String>, _>("problem_tags"),
                        "created_at": p.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn list_org_contests(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let org_id = match resolve_authorized_org_member(&pool, &slug, &user).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    let can_manage = is_org_admin_user(&pool, org_id, &user).await;
    let uid = user.id;
    let opt_auth = OptionalAuthUser(Some(user));
    let resolved_lang = resolve_lang(params.lang.as_deref(), &opt_auth, &headers);

    let rows = sqlx::query(
        r#"
        SELECT c.id, c.key, COALESCE(NULLIF(ct.name, ''), c.name) AS name,
               COALESCE(NULLIF(ct.description, ''), c.description) AS description,
               c.start_time, c.end_time, c.format, c.is_frozen, c.is_rated, c.is_private
        FROM contests c
        LEFT JOIN judge_contesttranslation ct ON c.id = ct.contest_id AND ct.lang = $2
        WHERE c.organization_id = $1::bigint
          AND c.deleted_at IS NULL
          AND (
              $3 = TRUE
              OR active_participant(c.id,$4::int)
              OR ((c.is_organization_private OR (c.is_public AND NOT c.is_private)) AND NOT c.is_private_users AND c.access_code='')
              OR EXISTS (SELECT 1 FROM contest_private_users cpu WHERE cpu.contest_id = c.id AND cpu.user_id = $4)
          )
        ORDER BY c.start_time DESC
        LIMIT 100
        "#,
    )
    .bind(org_id as i64)
    .bind(&resolved_lang)
    .bind(can_manage)
    .bind(uid)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(list) => {
            let data: Vec<_> = list
                .into_iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.get::<i32, _>("id"),
                        "key": c.get::<String, _>("key"),
                        "name": c.get::<String, _>("name"),
                        "description": c.get::<String, _>("description"),
                        "start_time": c.get::<chrono::DateTime<chrono::Utc>, _>("start_time"),
                        "end_time": c.get::<chrono::DateTime<chrono::Utc>, _>("end_time"),
                        "format": c.get::<String, _>("format"),
                        "is_frozen": c.get::<bool, _>("is_frozen"),
                        "is_rated": c.get::<bool, _>("is_rated"),
                        "is_private": c.get::<bool, _>("is_private"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn list_org_submissions(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let org_id = match resolve_authorized_org_member(&pool, &slug, &user).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    let can_manage = is_org_admin_user(&pool, org_id, &user).await;

    let rows = sqlx::query(
        r#"
        SELECT s.id, s.public_id, s.user_id, u.username, p.code AS problem_code, p.name AS problem_name,
               s.language, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at,
               s.grading_phase, s.pretest_passed, s.include_pretest_points, s.is_virtual,
               (c.id IS NOT NULL AND (
                   c.is_frozen = TRUE
                   OR (COALESCE(c.frozen_last_minutes, 0) > 0 AND c.end_time IS NOT NULL AND NOW() >= c.end_time - (c.frozen_last_minutes * INTERVAL '1 minute') AND NOW() <= c.end_time)
               )) AS contest_currently_frozen
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        JOIN problems p ON s.problem_id = p.id
        LEFT JOIN contests c ON s.contest_id = c.id
        WHERE (p.organization_id = $1 OR c.organization_id = $1::bigint) AND ($2 OR submission_scope(p.id,s.contest_id,$3::int))
          AND ($2 = TRUE OR p.is_public = TRUE OR p.is_organization_private = TRUE OR s.user_id = $3)
        ORDER BY s.submitted_at DESC
        LIMIT 100
        "#,
    )
    .bind(org_id)
    .bind(can_manage)
    .bind(user.id)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(subs) => {
            let data: Vec<_> = subs
                .into_iter()
                .map(|s| {
                    let is_frozen: bool = s.get("contest_currently_frozen");
                    let row_uid: i32 = s.get("user_id");
                    let mask = is_frozen && !can_manage && row_uid != user.id;
                    let public_id: String = s.get("public_id");
                    let short_id = public_id.get(..7).unwrap_or(public_id.as_str()).to_string();
                    serde_json::json!({
                        "id": s.get::<i32, _>("id"),
                        "public_id": public_id,
                        "short_id": short_id,
                        "user": s.get::<String, _>("username"),
                        "problem": s.get::<String, _>("problem_code"),
                        "problem_code": s.get::<String, _>("problem_code"),
                        "problem_name": s.get::<String, _>("problem_name"),
                        "language": s.get::<String, _>("language"),
                        "verdict": if mask { "?".to_string() } else { s.get::<String, _>("verdict") },
                        "grading_phase": s.get::<String, _>("grading_phase"),
                        "pretest_passed": if mask { None } else { s.get::<Option<bool>, _>("pretest_passed") },
                        "include_pretest_points": s.get::<bool, _>("include_pretest_points"),
                        "is_virtual": s.get::<bool, _>("is_virtual"),
                        "points": if mask { 0.0 } else { s.get::<f64, _>("points") },
                        "time_taken": if mask { 0.0 } else { s.get::<f64, _>("time_taken") },
                        "memory_taken": if mask { 0 } else { s.get::<i32, _>("memory_taken") },
                        "submitted_at": s.get::<chrono::DateTime<chrono::Utc>, _>("submitted_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn list_org_blogs(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let org_id: i32 = match super::entity_lookup::resolve_org_id(&pool, &slug).await {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let can_view_private = match auth.0 {
        Some(ref user) => {
            super::blog::is_blog_global_editor(user) || is_org_admin_user(&pool, org_id, user).await
        }
        None => false,
    };

    let rows = sqlx::query(
        r#"
        SELECT b.id, b.slug,
               COALESCE(NULLIF(bt.title, ''), b.title) AS title,
               COALESCE(NULLIF(bt.summary, ''), b.summary) AS summary,
               COALESCE(NULLIF(bt.content, ''), b.content) AS content,
               b.is_pinned, b.is_sticky, b.is_public, b.is_global, b.publish_after,
               b.created_at, u.username AS author,
               COALESCE(p.avatar_url, '') AS avatar_url
        FROM blogs b
        JOIN users u ON b.user_id = u.id
        LEFT JOIN profiles p ON b.user_id = p.user_id
        LEFT JOIN judge_blogposttranslation bt ON b.id = bt.blogpost_id AND bt.lang = $2
        WHERE b.organization_id = $1::bigint
          AND b.deleted_at IS NULL
          AND ((b.is_public = TRUE AND b.publish_after <= NOW()) OR $3)
        ORDER BY b.is_sticky DESC, b.is_pinned DESC, b.publish_after DESC, b.id DESC
        LIMIT 50
        "#,
    )
    .bind(org_id as i64)
    .bind(&resolved_lang)
    .bind(can_view_private)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(blogs) => {
            let data: Vec<_> = blogs
                .into_iter()
                .map(|b| {
                    let is_sticky: bool = b.get("is_sticky");
                    let is_pinned: bool = b.get("is_pinned");
                    serde_json::json!({
                        "id": b.get::<i32, _>("id"),
                        "slug": b.get::<String, _>("slug"),
                        "title": b.get::<String, _>("title"),
                        "summary": b.get::<String, _>("summary"),
                        "content": b.get::<String, _>("content"),
                        "is_pinned": is_sticky || is_pinned,
                        "is_sticky": is_sticky || is_pinned,
                        "is_public": b.get::<bool, _>("is_public"),
                        "is_global": b.get::<bool, _>("is_global"),
                        "publish_after": b.get::<chrono::DateTime<chrono::Utc>, _>("publish_after"),
                        "created_at": b.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                        "author": b.get::<String, _>("author"),
                        "author_avatar_url": b.get::<String, _>("avatar_url"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// -----------------------------------------------------------------------------
// ORG-ADMIN MANAGEMENT ENDPOINTS (guarded by is_org_admin || is_staff)
// -----------------------------------------------------------------------------

pub async fn list_org_requests(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let org_id: i32 = match super::entity_lookup::resolve_org_id(&pool, &slug).await {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }

    let rows = sqlx::query(
        r#"
        SELECT r.id, r.user_id, u.username, COALESCE(p.rating, 0) AS rating,
               COALESCE(p.points, 0.0) AS points, r.message, r.status, r.created_at, r.reviewed_at
        FROM organization_join_requests r
        JOIN users u ON r.user_id = u.id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE r.organization_id = $1
        ORDER BY (r.status = 'pending') DESC, r.created_at DESC
        LIMIT 200
        "#,
    )
    .bind(org_id as i64)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(reqs) => {
            let data: Vec<_> = reqs
                .into_iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.get::<i64, _>("id"),
                        "user_id": r.get::<i64, _>("user_id"),
                        "username": r.get::<String, _>("username"),
                        "rating": r.get::<i32, _>("rating"),
                        "points": r.get::<f64, _>("points"),
                        "message": r.get::<String, _>("message"),
                        "status": r.get::<String, _>("status"),
                        "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                        "reviewed_at": r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("reviewed_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn approve_org_request(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, req_id)): Path<(String, i64)>,
) -> impl IntoResponse {
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let org_row = match sqlx::query(
        "SELECT id, max_size, max_members FROM organizations WHERE slug = $1 FOR UPDATE",
    )
    .bind(&slug)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let org_id: i32 = org_row.get("id");
    let max_size: Option<i32> = org_row.get("max_size");
    let max_members: i32 = org_row.get("max_members");

    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }

    let req_row = match sqlx::query(
        "SELECT user_id, status FROM organization_join_requests WHERE id = $1 AND organization_id = $2 FOR UPDATE",
    )
    .bind(req_id)
    .bind(org_id as i64)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Join request not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let status: String = req_row.get("status");
    if status != "pending" {
        return bad_req("Join request has already been processed.");
    }

    let target_user_id: i64 = req_row.get("user_id");
    let effective_cap: Option<i64> = match (max_size, max_members > 0) {
        (Some(ms), true) => Some((ms as i64).min(max_members as i64)),
        (Some(ms), false) => Some(ms as i64),
        (None, true) => Some(max_members as i64),
        (None, false) => None,
    };
    if let Some(cap) = effective_cap {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM organization_members WHERE organization_id = $1 AND user_id <> $2",
        )
        .bind(org_id)
        .bind(target_user_id as i32)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(0);
        if count >= cap {
            return bad_req("Organization has reached maximum capacity; cannot approve request.");
        }
    }

    if let Err(e) = sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(target_user_id as i32)
    .execute(&mut *tx)
    .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = sqlx::query(
        "UPDATE organization_join_requests SET status = 'approved', reviewed_by = $1, reviewed_at = NOW() WHERE id = $2",
    )
    .bind(user.id as i64)
    .bind(req_id)
    .execute(&mut *tx)
    .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "status": "success",
        "message": "Join request approved."
    }))
    .into_response()
}

pub async fn reject_org_request(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, req_id)): Path<(String, i64)>,
) -> impl IntoResponse {
    let org_id: i32 = match super::entity_lookup::resolve_org_id(&pool, &slug).await {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }

    let res = sqlx::query(
        "UPDATE organization_join_requests SET status = 'rejected', reviewed_by = $1, reviewed_at = NOW() WHERE id = $2 AND organization_id = $3",
    )
    .bind(user.id as i64)
    .bind(req_id)
    .bind(org_id as i64)
    .execute(&pool)
    .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => Json(serde_json::json!({
            "status": "success",
            "message": "Join request rejected."
        }))
        .into_response(),
        Ok(_) => err_resp(StatusCode::NOT_FOUND, "Join request not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn validate_and_sanitize_org_inputs(
    name: Option<&str>,
    about: Option<&str>,
    notice: Option<&str>,
    translations: Option<&serde_json::Value>,
) -> Result<(Option<String>, Option<String>), crate::utils::sanitize::ApiError> {
    if let Some(nm) = name {
        crate::utils::sanitize::reject_script_injection(nm)?;
    }
    if let Some(ab) = about {
        crate::utils::sanitize::reject_script_injection(ab)?;
    }
    if let Some(nt) = notice {
        crate::utils::sanitize::reject_script_injection(nt)?;
    }
    if let Some(serde_json::Value::Object(map)) = translations {
        for v in map.values() {
            for field_key in ["name", "about", "notice"] {
                if let Some(val) = v.get(field_key).and_then(|x| x.as_str()) {
                    crate::utils::sanitize::reject_script_injection(val)?;
                }
            }
        }
    }
    Ok((
        about.map(crate::utils::sanitize::sanitize_rich_text),
        notice.map(crate::utils::sanitize::sanitize_rich_text),
    ))
}

pub async fn update_org_settings(
    headers: HeaderMap,
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<OrgSettingsPayload>,
) -> impl IntoResponse {
    let org_row = match sqlx::query("SELECT id FROM organizations WHERE slug = $1")
        .bind(&slug)
        .fetch_optional(&pool)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let org_id: i32 = org_row.get("id");

    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }

    if let Some(ref url) = payload.logo_override_image {
        if let Err(msg) = validate_logo_url(url) {
            return bad_req(msg);
        }
        if let Err(msg) = crate::security::validate_safe_http_url(url, Some("/media/")).await {
            return bad_req(msg);
        }
    }
    let clean_short = match payload.short_name.as_deref() {
        Some(sn) => match validate_short_name(sn) {
            Ok(v) => Some(v),
            Err(msg) => return bad_req(msg),
        },
        None => None,
    };
    if let Some(ms) = payload.max_size
        && let Err(msg) = validate_max_size(ms)
    {
        return bad_req(msg);
    }

    let (clean_about, clean_notice) = match validate_and_sanitize_org_inputs(
        payload.name.as_deref(),
        payload.about.as_deref(),
        payload.notice.as_deref(),
        payload.translations.as_ref(),
    )
    .await
    {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let admin_ids_opt = if let Some(ref refs) = payload.administrators {
        let resolved = resolve_user_ids(&pool, refs).await;
        if resolved.is_empty() {
            return bad_req("Organization must retain at least one administrator.");
        }
        Some(resolved)
    } else {
        None
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let new_slug = match validate_org_slug(payload.slug.as_deref().unwrap_or(&slug)) {
        Ok(v) => v,
        Err(e) => return bad_req(e),
    };
    let locked: i32 =
        match sqlx::query_scalar("SELECT id FROM organizations WHERE slug=$1 FOR UPDATE")
            .bind(&slug)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(Some(v)) => v,
            Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
    if super::shortnames::stale(
        &pool,
        "organizations",
        &slug,
        &new_slug,
        locked,
        payload.expected_id,
    )
    .await
    {
        return StatusCode::CONFLICT.into_response();
    }
    if locked != org_id {
        return StatusCode::CONFLICT.into_response();
    }
    let before_snap = super::audit_logs::snapshot_organization(&pool, &slug).await;
    if new_slug != slug
        && let Err(e) = sqlx::query("UPDATE organizations SET slug=$1 WHERE id=$2")
            .bind(&new_slug)
            .bind(locked)
            .execute(&mut *tx)
            .await
    {
        return err_resp(
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation())
            {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            },
            e,
        );
    }

    if let Err(e) = sqlx::query(
        r#"
        UPDATE organizations
        SET name = COALESCE(NULLIF($2, ''), name),
            short_name = COALESCE($3, short_name),
            about = COALESCE($4, about),
            notice = COALESCE($5, notice),
            logo_override_image = COALESCE($6, logo_override_image),
            is_open = COALESCE($7, is_open),
            is_unlisted = COALESCE($8, is_unlisted),
            access_code = COALESCE($9, access_code),
            max_size = CASE WHEN $10 THEN $11 ELSE max_size END
        WHERE id = $1
        "#,
    )
    .bind(org_id)
    .bind(payload.name.as_deref().map(str::trim))
    .bind(clean_short)
    .bind(&clean_about)
    .bind(&clean_notice)
    .bind(payload.logo_override_image.as_deref().map(str::trim))
    .bind(payload.is_open)
    .bind(payload.is_unlisted)
    .bind(payload.access_code.as_deref().map(str::trim))
    .bind(payload.max_size.is_some())
    .bind(payload.max_size.flatten())
    .execute(&mut *tx)
    .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Some(ref admin_ids) = admin_ids_opt
        && let Err(e) = sync_org_admins_and_members(&mut tx, org_id, admin_ids).await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    // Optional single-lang translation update
    if let Some(ref lang_code) = payload.lang {
        let l = lang_code.trim().to_lowercase();
        if l == "vi" || l == "en" {
            let _ = sqlx::query(
                r#"
                INSERT INTO judge_organizationtranslation (organization_id, lang, name, about, notice, updated_at)
                VALUES ($1, $2, COALESCE($3, ''), COALESCE($4, ''), COALESCE($5, ''), NOW())
                ON CONFLICT (organization_id, lang) DO UPDATE SET
                    name = COALESCE(NULLIF(EXCLUDED.name, ''), judge_organizationtranslation.name),
                    about = EXCLUDED.about,
                    notice = EXCLUDED.notice,
                    updated_at = NOW()
                "#,
            )
            .bind(org_id)
            .bind(&l)
            .bind(&payload.name)
            .bind(&clean_about)
            .bind(&clean_notice)
            .execute(&mut *tx)
            .await;
        }
    }

    // Optional batch translations map { "vi": { name, about, notice }, "en": ... }
    if let Some(serde_json::Value::Object(map)) = payload.translations {
        for (k, v) in map {
            let l = k.trim().to_lowercase();
            if l != "vi" && l != "en" {
                continue;
            }
            let t_name = v.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let t_about = crate::utils::sanitize::sanitize_rich_text(
                v.get("about").and_then(|x| x.as_str()).unwrap_or(""),
            );
            let t_notice = crate::utils::sanitize::sanitize_rich_text(
                v.get("notice").and_then(|x| x.as_str()).unwrap_or(""),
            );
            let _ = sqlx::query(
                r#"
                INSERT INTO judge_organizationtranslation (organization_id, lang, name, about, notice, updated_at)
                VALUES ($1, $2, $3, $4, $5, NOW())
                ON CONFLICT (organization_id, lang) DO UPDATE SET
                    name = COALESCE(NULLIF(EXCLUDED.name, ''), judge_organizationtranslation.name),
                    about = EXCLUDED.about,
                    notice = EXCLUDED.notice,
                    updated_at = NOW()
                "#,
            )
            .bind(org_id)
            .bind(&l)
            .bind(t_name)
            .bind(&t_about)
            .bind(&t_notice)
            .execute(&mut *tx)
            .await;
        }
    }

    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    super::shortnames::changed("organization", org_id, &slug, &new_slug).await;
    let slug = new_slug;
    let after = super::audit_logs::snapshot_organization(&pool, &slug).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "update",
            "organization",
            slug.clone(),
            slug.clone(),
            format!("Updated organization {slug}"),
        )
        .with_snapshots(before_snap, after, true),
    )
    .await;
    let administrators = fetch_org_admins(&pool, org_id).await;
    Json(serde_json::json!({
        "status": "success",
        "message": format!("Organization {} settings saved", slug),
        "slug":slug,"administrators": administrators
    }))
    .into_response()
}

pub async fn get_org_billing(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let org_row = match sqlx::query(
        r#"
        SELECT id, paid_credit, current_consumed_credit, max_size, max_members, max_problems, max_monthly_submissions
        FROM organizations
        WHERE slug = $1
        "#,
    )
    .bind(&slug)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let org_id: i32 = org_row.get("id");
    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }
    let paid: f64 = org_row.get("paid_credit");
    let consumed: f64 = org_row.get("current_consumed_credit");
    let grants = fetch_org_quota_grants(&pool, org_id).await;
    Json(serde_json::json!({
        "status": "success",
        "data": {
            "paid_credit": paid,
            "current_consumed_credit": consumed,
            "remaining_credit": paid - consumed,
            "max_size": org_row.get::<Option<i32>, _>("max_size"),
            "max_members": org_row.get::<i32, _>("max_members"),
            "max_problems": org_row.get::<i32, _>("max_problems"),
            "max_monthly_submissions": org_row.get::<i32, _>("max_monthly_submissions"),
            "quota_grants": grants,
        }
    }))
    .into_response()
}

pub async fn list_org_admins(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let org_id = match resolve_authorized_org_member(&pool, &slug, &user).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    Json(serde_json::json!({
        "status": "success",
        "data": fetch_org_admins(&pool, org_id).await
    }))
    .into_response()
}

pub async fn add_org_admin(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<OrgAdminUserPayload>,
) -> impl IntoResponse {
    let org_id: i32 = match sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(&slug)
        .fetch_optional(&pool)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }

    let Some(target_ref) = payload.user else {
        return bad_req("Target username or user id is required.");
    };
    let resolved = resolve_user_ids(&pool, &[target_ref]).await;
    let Some(&target_uid) = resolved.first() else {
        return err_resp(StatusCode::NOT_FOUND, "User not found");
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let _ = sqlx::query(
        "INSERT INTO organization_admins (organization_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(org_id as i64)
    .bind(target_uid as i64)
    .execute(&mut *tx)
    .await;
    let _ = sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, is_admin) VALUES ($1, $2, TRUE) ON CONFLICT (organization_id, user_id) DO UPDATE SET is_admin = TRUE",
    )
    .bind(org_id)
    .bind(target_uid)
    .execute(&mut *tx)
    .await;
    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "status": "success",
        "message": "Organization administrator added.",
        "administrators": fetch_org_admins(&pool, org_id).await
    }))
    .into_response()
}

pub async fn remove_org_admin(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, username)): Path<(String, String)>,
) -> impl IntoResponse {
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let org_id: i32 =
        match sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1 FOR UPDATE")
            .bind(&slug)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(Some(id)) => id,
            Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }
    let target_id: i32 = match sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(&username)
        .fetch_optional(&mut *tx)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let admin_ids: Vec<i64> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT uid FROM (
            SELECT user_id AS uid FROM organization_admins WHERE organization_id = $1
            UNION
            SELECT user_id::bigint AS uid FROM organization_members WHERE organization_id = $2 AND is_admin = TRUE
        ) admins
        "#,
    )
    .bind(org_id as i64)
    .bind(org_id)
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default();

    if admin_ids.contains(&(target_id as i64)) && admin_ids.len() <= 1 {
        return bad_req("Cannot demote the sole organization administrator.");
    }

    let _ =
        sqlx::query("DELETE FROM organization_admins WHERE organization_id = $1 AND user_id = $2")
            .bind(org_id as i64)
            .bind(target_id as i64)
            .execute(&mut *tx)
            .await;
    let _ = sqlx::query(
        "UPDATE organization_members SET is_admin = FALSE WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(org_id)
    .bind(target_id)
    .execute(&mut *tx)
    .await;
    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "status": "success",
        "message": format!("Revoked admin rights for {}", username),
        "administrators": fetch_org_admins(&pool, org_id).await
    }))
    .into_response()
}

pub async fn update_org_tag_by_id(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, tag_id)): Path<(String, i64)>,
    crate::error::AppJson(payload): crate::error::AppJson<OrgTagPayload>,
) -> impl IntoResponse {
    let org_id: i32 = match sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(&slug)
        .fetch_optional(&pool)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }
    let clean_name = payload.name.trim();
    if clean_name.is_empty() || clean_name.len() > 64 {
        return bad_req("Tag name must be between 1 and 64 characters.");
    }
    let clean_slug: String = payload
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(clean_name)
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(64)
        .collect();

    match sqlx::query(
        r#"
        UPDATE organization_problem_tags
        SET name = $3,
            slug = COALESCE(NULLIF($4, ''), slug)
        WHERE id = $1 AND organization_id = $2
        RETURNING id, name, slug
        "#,
    )
    .bind(tag_id)
    .bind(org_id as i64)
    .bind(clean_name)
    .bind(&clean_slug)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(r)) => Json(serde_json::json!({
            "status": "success",
            "data": {
                "id": r.get::<i64, _>("id"),
                "name": r.get::<String, _>("name"),
                "slug": r.get::<String, _>("slug"),
            }
        }))
        .into_response(),
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "Tag not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn list_org_tags(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let org_id = match resolve_authorized_org_member(&pool, &slug, &user).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let tags = fetch_org_tags(&pool, org_id).await;
    Json(serde_json::json!({ "status": "success", "data": tags })).into_response()
}

pub async fn create_org_tag(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<OrgTagPayload>,
) -> impl IntoResponse {
    let org_id: i32 = match super::entity_lookup::resolve_org_id(&pool, &slug).await {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !is_org_admin_user(&pool, org_id, &user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }

    let clean_name = payload.name.trim();
    if clean_name.is_empty() || clean_name.len() > 64 {
        return bad_req("Tag name must be between 1 and 64 characters.");
    }

    let raw_slug = payload
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(clean_name);
    let clean_slug: String = raw_slug
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    let tag_slug = if clean_slug.is_empty() {
        format!("tag-{}", chrono::Utc::now().timestamp())
    } else {
        clean_slug.chars().take(64).collect()
    };

    match sqlx::query(
        r#"
        INSERT INTO organization_problem_tags (organization_id, name, slug)
        VALUES ($1, $2, $3)
        ON CONFLICT (organization_id, slug) DO UPDATE SET name = EXCLUDED.name
        RETURNING id, name, slug
        "#,
    )
    .bind(org_id as i64)
    .bind(clean_name)
    .bind(&tag_slug)
    .fetch_one(&pool)
    .await
    {
        Ok(r) => Json(serde_json::json!({
            "status": "success",
            "data": {
                "id": r.get::<i64, _>("id"),
                "name": r.get::<String, _>("name"),
                "slug": r.get::<String, _>("slug"),
            }
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn delete_org_tag_by_id(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, tag_id)): Path<(String, i64)>,
) -> impl IntoResponse {
    delete_org_tag_inner(&pool, &user, &slug, tag_id).await
}

pub async fn delete_org_tag_by_query(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let tid = q
        .get("id")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(-1);
    if tid <= 0 {
        return bad_req("Tag id is required.");
    }
    delete_org_tag_inner(&pool, &user, &slug, tid).await
}

async fn delete_org_tag_inner(pool: &PgPool, user: &AuthUser, slug: &str, tag_id: i64) -> Response {
    let org_id: i32 = match sqlx::query_scalar("SELECT id FROM organizations WHERE slug = $1")
        .bind(slug)
        .fetch_optional(pool)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !is_org_admin_user(pool, org_id, user).await {
        return err_resp(StatusCode::FORBIDDEN, "Organization admin required");
    }

    match sqlx::query(
        "DELETE FROM organization_problem_tags WHERE id = $1 AND organization_id = $2",
    )
    .bind(tag_id)
    .bind(org_id as i64)
    .execute(pool)
    .await
    {
        Ok(r) if r.rows_affected() > 0 => Json(serde_json::json!({
            "status": "success",
            "message": "Tag deleted"
        }))
        .into_response(),
        Ok(_) => err_resp(StatusCode::NOT_FOUND, "Tag not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// -----------------------------------------------------------------------------
// SITE ADMIN ORGANIZATION ENDPOINTS (/api/v2/admin/organizations...)
// -----------------------------------------------------------------------------

pub async fn list_admin_organizations(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    if !can_view_org_admin_list(&staff) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "Organization administration permission required",
        );
    }
    let rows = sqlx::query(
        r#"
        SELECT o.id, o.orgid, o.slug, o.name, o.short_name, o.about, o.notice,
               o.logo_override_image, o.is_open, o.is_unlisted, o.paid_credit,
               o.current_consumed_credit, o.max_size, o.access_code, o.max_members,
               o.max_problems, o.max_monthly_submissions, o.created_at,
               (SELECT COUNT(*) FROM organization_members om WHERE om.organization_id = o.id) AS member_count,
               (SELECT COUNT(*) FROM organization_join_requests ojr WHERE ojr.organization_id = o.id AND ojr.status = 'pending') AS pending_request_count
        FROM organizations o
        ORDER BY o.id DESC
        LIMIT 200
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(orgs) => {
            let mut data = Vec::with_capacity(orgs.len());
            for o in orgs {
                let id: i32 = o.get("id");
                let admins = fetch_org_admins(&pool, id).await;
                let grants = fetch_org_quota_grants(&pool, id).await;
                data.push(serde_json::json!({
                    "id": id,
                    "slug": o.get::<String, _>("slug"),
                    "name": o.get::<String, _>("name"),
                    "short_name": o.get::<String, _>("short_name"),
                    "about": o.get::<String, _>("about"),
                    "notice": o.get::<String, _>("notice"),
                    "logo_override_image": o.get::<String, _>("logo_override_image"),
                    "is_open": o.get::<bool, _>("is_open"),
                    "is_unlisted": o.get::<bool, _>("is_unlisted"),
                    "paid_credit": o.get::<f64, _>("paid_credit"),
                    "current_consumed_credit": o.get::<f64, _>("current_consumed_credit"),
                    "max_size": o.get::<Option<i32>, _>("max_size"),
                    "access_code": o.get::<String, _>("access_code"),
                    "max_members": o.get::<i32, _>("max_members"),
                    "max_problems": o.get::<i32, _>("max_problems"),
                    "max_monthly_submissions": o.get::<i32, _>("max_monthly_submissions"),
                    "member_count": o.get::<i64, _>("member_count"),
                    "pending_request_count": o.get::<i64, _>("pending_request_count"),
                    "creation_date": o.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    "created_at": o.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    "administrators": admins,
                    "quota_grants": grants,
                }));
            }
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn get_admin_organization(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    if !can_view_org_admin_list(&staff) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "Organization administration permission required",
        );
    }
    let row = sqlx::query(
        r#"
        SELECT o.id, o.orgid, o.slug, o.name, o.short_name, o.about, o.notice,
               o.logo_override_image, o.is_open, o.is_unlisted, o.paid_credit,
               o.current_consumed_credit, o.max_size, o.access_code, o.max_members,
               o.max_problems, o.max_monthly_submissions, o.created_at,
               (SELECT COUNT(*) FROM organization_members om WHERE om.organization_id = o.id) AS member_count,
               (SELECT COUNT(*) FROM organization_join_requests ojr WHERE ojr.organization_id = o.id AND ojr.status = 'pending') AS pending_request_count
        FROM organizations o
        WHERE o.slug = $1
        "#,
    )
    .bind(&slug)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(o)) => {
            let id: i32 = o.get("id");
            let admins = fetch_org_admins(&pool, id).await;
            let grants = fetch_org_quota_grants(&pool, id).await;
            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "id": id,
                    "slug": o.get::<String, _>("slug"),
                    "name": o.get::<String, _>("name"),
                    "short_name": o.get::<String, _>("short_name"),
                    "about": o.get::<String, _>("about"),
                    "notice": o.get::<String, _>("notice"),
                    "logo_override_image": o.get::<String, _>("logo_override_image"),
                    "is_open": o.get::<bool, _>("is_open"),
                    "is_unlisted": o.get::<bool, _>("is_unlisted"),
                    "paid_credit": o.get::<f64, _>("paid_credit"),
                    "current_consumed_credit": o.get::<f64, _>("current_consumed_credit"),
                    "max_size": o.get::<Option<i32>, _>("max_size"),
                    "access_code": o.get::<String, _>("access_code"),
                    "max_members": o.get::<i32, _>("max_members"),
                    "max_problems": o.get::<i32, _>("max_problems"),
                    "max_monthly_submissions": o.get::<i32, _>("max_monthly_submissions"),
                    "member_count": o.get::<i64, _>("member_count"),
                    "pending_request_count": o.get::<i64, _>("pending_request_count"),
                    "creation_date": o.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    "created_at": o.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    "administrators": admins,
                    "quota_grants": grants,
                }
            }))
            .into_response()
        }
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn create_admin_organization(
    RequireStaff(staff): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminFullOrgPayload>,
) -> impl IntoResponse {
    if !is_org_site_admin(&staff) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "Site organization management permission required",
        );
    }
    let raw_slug = payload.slug.as_deref().unwrap_or("");
    let slug = match validate_org_slug(raw_slug) {
        Ok(s) => s,
        Err(msg) => return bad_req(msg),
    };
    let name = payload.name.unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return bad_req("Organization name is required.");
    }
    let raw_about = payload.about.unwrap_or_default();
    let raw_notice = payload.notice.unwrap_or_default();
    if let Err(err) = crate::utils::sanitize::reject_script_injection(&name)
        .and_then(|_| crate::utils::sanitize::reject_script_injection(&raw_about))
        .and_then(|_| crate::utils::sanitize::reject_script_injection(&raw_notice))
    {
        return err.into_response();
    }
    let clean_about = crate::utils::sanitize::sanitize_rich_text(&raw_about);
    let clean_notice = crate::utils::sanitize::sanitize_rich_text(&raw_notice);
    let short_name = match validate_short_name(payload.short_name.as_deref().unwrap_or("")) {
        Ok(s) => s,
        Err(msg) => return bad_req(msg),
    };
    let logo_override_image =
        match validate_logo_url(payload.logo_override_image.as_deref().unwrap_or("")) {
            Ok(u) => {
                if let Err(msg) = crate::security::validate_safe_http_url(&u, Some("/media/")).await
                {
                    return bad_req(msg);
                }
                u
            }
            Err(msg) => return bad_req(msg),
        };
    let max_size = match validate_max_size(payload.max_size.flatten()) {
        Ok(m) => m,
        Err(msg) => return bad_req(msg),
    };

    if let Some(ref grants) = payload.quota_grants {
        for g in grants {
            if !g.delete && g.start_date > g.end_date {
                return bad_req("Quota grant start_date must be on or before end_date.");
            }
        }
    }

    let mut admin_ids = if let Some(ref refs) = payload.administrators {
        resolve_user_ids(&pool, refs).await
    } else {
        Vec::new()
    };
    if admin_ids.is_empty() {
        admin_ids.push(staff.id);
    }

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let row = match sqlx::query(
        r#"
        INSERT INTO organizations (
            slug, name, short_name, is_open, is_unlisted, paid_credit,
            current_consumed_credit, about, notice, logo_override_image, max_size,
            access_code, max_members, max_problems, max_monthly_submissions
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
        RETURNING id
        "#,
    )
    .bind(&slug)
    .bind(&name)
    .bind(&short_name)
    .bind(payload.is_open.unwrap_or(false))
    .bind(payload.is_unlisted.unwrap_or(false))
    .bind(payload.paid_credit.unwrap_or(0.0))
    .bind(payload.current_consumed_credit.unwrap_or(0.0))
    .bind(&clean_about)
    .bind(&clean_notice)
    .bind(&logo_override_image)
    .bind(max_size)
    .bind(payload.access_code.unwrap_or_default().trim())
    .bind(payload.max_members.unwrap_or(100))
    .bind(payload.max_problems.unwrap_or(50))
    .bind(payload.max_monthly_submissions.unwrap_or(1000))
    .fetch_one(&mut *tx)
    .await
    {
        Ok(r) => r,
        Err(_) => return bad_req("Failed to create organization (slug may already exist)."),
    };

    let org_id: i32 = row.get("id");

    if let Err(e) = sync_org_admins_and_members(&mut tx, org_id, &admin_ids).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Some(ref grants) = payload.quota_grants
        && let Err(e) = sync_org_quota_grants(&mut tx, org_id, grants).await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let after_snap = super::audit_logs::snapshot_organization(&pool, &slug).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &staff,
            Some(&headers),
            "create",
            "organization",
            slug.clone(),
            format!("{} ({})", name, slug),
            format!("Created organization '{}'", slug),
        )
        .with_snapshots(None, after_snap, true),
    )
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": format!("Organization {} created successfully", slug),
        "id": org_id,
        "slug": slug
    }))
    .into_response()
}

pub async fn update_admin_organization(
    RequireStaff(staff): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminFullOrgPayload>,
) -> impl IntoResponse {
    if !is_org_site_admin(&staff) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "Site organization management permission required",
        );
    }
    let before_snap = super::audit_logs::snapshot_organization(&pool, &slug).await;
    if let Some(ref logo) = payload.logo_override_image {
        if let Err(msg) = validate_logo_url(logo) {
            return bad_req(msg);
        }
        if let Err(msg) = crate::security::validate_safe_http_url(logo, Some("/media/")).await {
            return bad_req(msg);
        }
    }
    let clean_short = match payload.short_name.as_deref() {
        Some(sn) => match validate_short_name(sn) {
            Ok(v) => Some(v),
            Err(msg) => return bad_req(msg),
        },
        None => None,
    };
    if let Some(ms) = payload.max_size
        && let Err(msg) = validate_max_size(ms)
    {
        return bad_req(msg);
    }
    if let Some(ref grants) = payload.quota_grants {
        for g in grants {
            if !g.delete && g.start_date > g.end_date {
                return bad_req("Quota grant start_date must be on or before end_date.");
            }
        }
    }

    let admin_ids_opt = if let Some(ref refs) = payload.administrators {
        Some(resolve_user_ids(&pool, refs).await)
    } else {
        None
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let new_slug = match validate_org_slug(payload.slug.as_deref().unwrap_or(&slug)) {
        Ok(v) => v,
        Err(e) => return bad_req(e),
    };
    let locked: i32 =
        match sqlx::query_scalar("SELECT id FROM organizations WHERE slug=$1 FOR UPDATE")
            .bind(&slug)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(Some(v)) => v,
            Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
    if super::shortnames::stale(
        &pool,
        "organizations",
        &slug,
        &new_slug,
        locked,
        payload.expected_id,
    )
    .await
    {
        return StatusCode::CONFLICT.into_response();
    }
    if new_slug != slug
        && let Err(e) = sqlx::query("UPDATE organizations SET slug=$1 WHERE id=$2")
            .bind(&new_slug)
            .bind(locked)
            .execute(&mut *tx)
            .await
    {
        return err_resp(
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation())
            {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            },
            e,
        );
    }

    let (clean_about, clean_notice) = match validate_and_sanitize_org_inputs(
        payload.name.as_deref(),
        payload.about.as_deref(),
        payload.notice.as_deref(),
        None,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let row = match sqlx::query(
        r#"
        UPDATE organizations
        SET name = COALESCE(NULLIF($2, ''), name),
            short_name = COALESCE($3, short_name),
            is_open = COALESCE($4, is_open),
            is_unlisted = COALESCE($5, is_unlisted),
            paid_credit = COALESCE($6, paid_credit),
            current_consumed_credit = COALESCE($7, current_consumed_credit),
            about = COALESCE($8, about),
            notice = COALESCE($9, notice),
            logo_override_image = COALESCE($10, logo_override_image),
            max_size = CASE WHEN $11 THEN $12 ELSE max_size END,
            access_code = COALESCE($13, access_code),
            max_members = COALESCE($14, max_members),
            max_problems = COALESCE($15, max_problems),
            max_monthly_submissions = COALESCE($16, max_monthly_submissions)
        WHERE slug = $1
        RETURNING id
        "#,
    )
    .bind(&new_slug)
    .bind(payload.name.as_deref().map(str::trim))
    .bind(clean_short)
    .bind(payload.is_open)
    .bind(payload.is_unlisted)
    .bind(payload.paid_credit)
    .bind(payload.current_consumed_credit)
    .bind(&clean_about)
    .bind(&clean_notice)
    .bind(payload.logo_override_image.as_deref().map(str::trim))
    .bind(payload.max_size.is_some())
    .bind(payload.max_size.flatten())
    .bind(payload.access_code.as_deref().map(str::trim))
    .bind(payload.max_members)
    .bind(payload.max_problems)
    .bind(payload.max_monthly_submissions)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let org_id: i32 = row.get("id");

    if let Some(ref admin_ids) = admin_ids_opt
        && let Err(e) = sync_org_admins_and_members(&mut tx, org_id, admin_ids).await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Some(ref grants) = payload.quota_grants
        && let Err(e) = sync_org_quota_grants(&mut tx, org_id, grants).await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    super::shortnames::changed("organization", org_id, &slug, &new_slug).await;
    let slug = new_slug;
    let after_snap = super::audit_logs::snapshot_organization(&pool, &slug).await;
    let label = after_snap
        .as_ref()
        .and_then(|v| v.get("name").and_then(|n| n.as_str()))
        .map(|n| format!("{} ({})", n, slug))
        .unwrap_or_else(|| slug.clone());
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &staff,
            Some(&headers),
            "update",
            "organization",
            slug.clone(),
            label,
            format!("Updated organization '{}'", slug),
        )
        .with_snapshots(before_snap, after_snap, true),
    )
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": format!("Organization {} updated successfully", slug),
        "id": org_id,
        "slug": slug
    }))
    .into_response()
}

pub async fn delete_admin_organization(
    RequireStaff(staff): RequireStaff,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    if !is_org_site_admin(&staff) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "Site organization management permission required",
        );
    }
    let before_snap = super::audit_logs::snapshot_organization(&pool, &slug).await;
    match sqlx::query("DELETE FROM organizations WHERE slug = $1")
        .bind(&slug)
        .execute(&pool)
        .await
    {
        Ok(r) if r.rows_affected() > 0 => {
            let label = before_snap
                .as_ref()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .map(|n| format!("{} ({})", n, slug))
                .unwrap_or_else(|| slug.clone());
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &staff,
                    Some(&headers),
                    "delete",
                    "organization",
                    slug.clone(),
                    label,
                    format!("Deleted organization '{}'", slug),
                )
                .with_snapshots(before_snap, None, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Organization {} deleted successfully", slug)
            }))
            .into_response()
        }
        Ok(_) => err_resp(StatusCode::NOT_FOUND, "Organization not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}
