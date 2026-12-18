//! Complete Blog & Editorial subsystem for Toi Yêu Yuri Online Judge (`TYYOJ`).
//!
//! Covers public and scheduled post feeds, slug/ID detail views, threaded comments
//! with rate limiting and XSS rejection, multi-author editorial attribution, bilingual
//! `vi`/`en` translations, blog tag curation, SSRF-safe OpenGraph image validation,
//! and Redis single-flight caching with write invalidation.

use super::organizations::is_org_admin_user;
use super::problem_meta::{UserRef, parse_publish_date, resolve_user_ids};
use super::v2_routes::{escape_like_pattern, resolve_lang};
use crate::error::{
    bad_req, deserialize_double_option, err_resp, forbidden, not_found, pagination_bounds,
};
use crate::middleware::rate_limit::check_rate_limit_window;
use crate::permissions::{AuthUser, OptionalAuthUser};
use crate::utils::redis_cache::{cache_del_prefix, coalesce_cached};
use crate::utils::sanitize::{
    reject_and_sanitize_rich, reject_and_sanitize_title, reject_script_injection,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use std::collections::{HashMap, HashSet};

const BLOG_CACHE_PREFIX: &str = "tyyoj:cache:blog:v1:";

/// Query parameters accepted by public and admin blog listing endpoints.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct BlogListQuery {
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub limit: Option<i64>,
    pub tag: Option<String>,
    pub org: Option<String>,
    pub q: Option<String>,
    pub search: Option<String>,
    pub global_only: Option<bool>,
    pub visibility: Option<String>,
    pub lang: Option<String>,
}

/// Language query parameter accepted by blog detail routes.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct BlogLangQuery {
    pub lang: Option<String>,
}

/// Optional query parameters for looking up co-author candidates.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AuthorLookupQuery {
    pub q: Option<String>,
    pub limit: Option<i64>,
}

/// Localized title, summary, and content overrides for a single blog post language.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BlogPostTranslationPayload {
    pub title: Option<String>,
    pub content: Option<String>,
    pub summary: Option<String>,
}

/// Payload shared across user-facing blog creation/editing and Admin Blog Studio forms.
#[derive(Debug, Clone, Deserialize)]
pub struct BlogUpsertPayload {
    pub expected_id: Option<i32>,

    pub title: Option<String>,
    pub slug: Option<String>,
    pub summary: Option<String>,
    pub content: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub organization_id: Option<Option<i64>>,
    pub is_public: Option<bool>,
    pub is_global: Option<bool>,
    pub is_sticky: Option<bool>,
    pub is_pinned: Option<bool>,
    pub publish_after: Option<String>,
    pub og_image: Option<String>,
    pub authors: Option<Vec<UserRef>>,
    pub tags: Option<Vec<String>>,
    pub translations: Option<HashMap<String, BlogPostTranslationPayload>>,
}

/// Request payload for posting a comment on a blog article.
#[derive(Debug, Clone, Deserialize)]
pub struct BlogCommentPayload {
    pub body: Option<String>,
    pub content: Option<String>,
    pub parent_id: Option<i32>,
}

/// Request payload for creating or registering a blog taxonomy tag.
#[derive(Debug, Clone, Deserialize)]
pub struct BlogTagPayload {
    pub name: String,
    pub name_vi: Option<String>,
    pub slug: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorChip {
    id: i32,
    username: String,
    avatar_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TagChip {
    id: i32,
    slug: String,
    name: String,
    name_vi: String,
    description: String,
}

#[derive(Debug, Clone)]
struct BlogFilterState {
    tag: Option<String>,
    org: Option<String>,
    search: Option<String>,
    global_only: bool,
    visibility: Option<String>,
    admin_mode: bool,
}

/// Returns `true` when `user` holds site-wide global blog curation privileges.
pub fn is_blog_global_editor(user: &AuthUser) -> bool {
    user.is_superuser
        || matches!(
            user.admin_tier.as_str(),
            "owner" | "super_admin" | "content_admin"
        )
        || user.has_perm("edit_all_post")
        || user.has_perm("edit_all_blog_post")
        || user.has_perm("change_blogpost")
}

async fn can_user_create_blog(pool: &PgPool, user: &AuthUser, org_id: Option<i64>) -> bool {
    if !user.is_active || user.is_banned || user.is_muted {
        return false;
    }
    if is_blog_global_editor(user) {
        return true;
    }
    if let Some(oid) = org_id {
        if let Ok(org_i32) = i32::try_from(oid) {
            return is_org_admin_user(pool, org_i32, user).await;
        }
        return false;
    }
    user.has_perm("create_blog_post")
        || user.has_perm("add_blogpost")
        || user.has_perm("edit_own_blog_post")
}

async fn can_user_edit_blog(
    pool: &PgPool,
    user: &AuthUser,
    blog_id: i32,
    primary_user_id: i32,
    org_id: Option<i64>,
) -> bool {
    if !user.is_active || user.is_banned {
        return false;
    }
    if is_blog_global_editor(user) {
        return true;
    }
    if primary_user_id == user.id {
        return true;
    }
    let co_author = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM blog_post_authors WHERE blog_id = $1 AND user_id = $2)",
    )
    .bind(blog_id)
    .bind(user.id)
    .fetch_one(pool)
    .await
    .unwrap_or(false);
    if co_author {
        return true;
    }
    if let Some(oid) = org_id
        && let Ok(org_i32) = i32::try_from(oid)
        && is_org_admin_user(pool, org_i32, user).await
    {
        return true;
    }
    false
}

/// Invalidates all cached public blog list, detail, SSR, and tag entries in Redis.
pub async fn invalidate_blog_cache() {
    cache_del_prefix(BLOG_CACHE_PREFIX).await;
    crate::utils::redis_cache::invalidate_ssr_cache().await;
    crate::seo::invalidate_sitemap_cache();
}

fn fold_vietnamese_ascii(ch: char) -> Option<char> {
    match ch {
        'à' | 'á' | 'ạ' | 'ả' | 'ã' | 'â' | 'ầ' | 'ấ' | 'ậ' | 'ẩ' | 'ẫ' | 'ă' | 'ằ' | 'ắ' | 'ặ'
        | 'ẳ' | 'ẵ' | 'À' | 'Á' | 'Ạ' | 'Ả' | 'Ã' | 'Â' | 'Ầ' | 'Ấ' | 'Ậ' | 'Ẩ' | 'Ẫ' | 'Ă'
        | 'Ằ' | 'Ắ' | 'Ặ' | 'Ẳ' | 'Ẵ' => Some('a'),
        'è' | 'é' | 'ẹ' | 'ẻ' | 'ẽ' | 'ê' | 'ề' | 'ế' | 'ệ' | 'ể' | 'ễ' | 'È' | 'É' | 'Ẹ' | 'Ẻ'
        | 'Ẽ' | 'Ê' | 'Ề' | 'Ế' | 'Ệ' | 'Ể' | 'Ễ' => Some('e'),
        'ì' | 'í' | 'ị' | 'ỉ' | 'ĩ' | 'Ì' | 'Í' | 'Ị' | 'Ỉ' | 'Ĩ' => Some('i'),
        'ò' | 'ó' | 'ọ' | 'ỏ' | 'õ' | 'ô' | 'ồ' | 'ố' | 'ộ' | 'ổ' | 'ỗ' | 'ơ' | 'ờ' | 'ớ' | 'ợ'
        | 'ở' | 'ỡ' | 'Ò' | 'Ó' | 'Ọ' | 'Ỏ' | 'Õ' | 'Ô' | 'Ồ' | 'Ố' | 'Ộ' | 'Ổ' | 'Ỗ' | 'Ơ'
        | 'Ờ' | 'Ớ' | 'Ợ' | 'Ở' | 'Ỡ' => Some('o'),
        'ù' | 'ú' | 'ụ' | 'ủ' | 'ũ' | 'ư' | 'ừ' | 'ứ' | 'ự' | 'ử' | 'ữ' | 'Ù' | 'Ú' | 'Ụ' | 'Ủ'
        | 'Ũ' | 'Ư' | 'Ừ' | 'Ứ' | 'Ự' | 'Ử' | 'Ữ' => Some('u'),
        'ỳ' | 'ý' | 'ỵ' | 'ỷ' | 'ỹ' | 'Ỳ' | 'Ý' | 'Ỵ' | 'Ỷ' | 'Ỹ' => Some('y'),
        'đ' | 'Đ' => Some('d'),
        c if c.is_ascii_alphanumeric() => Some(c.to_ascii_lowercase()),
        _ => None,
    }
}

/// Converts arbitrary UTF-8 titles/names into URL-safe lowercase hyphenated slugs.
pub fn slugify_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(140));
    let mut prev_hyphen = true;
    for ch in input.chars() {
        if out.len() >= 130 {
            break;
        }
        if let Some(mapped) = fold_vietnamese_ascii(ch) {
            out.push(mapped);
            prev_hyphen = false;
        } else if !prev_hyphen {
            out.push('-');
            prev_hyphen = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    while out.starts_with('-') {
        out.remove(0);
    }
    out
}

fn validate_explicit_slug(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if super::shortnames::reserved(&trimmed) {
        return Err("Reserved identifier.");
    }
    if trimmed.is_empty() || trimmed.len() > 140 {
        return Err("Slug must be between 1 and 140 characters.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err("Slug may only contain lowercase letters, numbers, hyphens, and underscores.");
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Err("Slug must include at least one non-numeric character.");
    }
    Ok(trimmed)
}

async fn ensure_unique_blog_slug(
    pool: &PgPool,
    base_slug: &str,
    exclude_blog_id: Option<i32>,
) -> String {
    let clean_base = if base_slug.trim().is_empty() {
        "post".to_string()
    } else {
        base_slug.chars().take(130).collect()
    };

    let mut candidate = clean_base.clone();
    for attempt in 1..=200 {
        let taken = match exclude_blog_id {
            Some(bid) => sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM blogs WHERE LOWER(slug) = LOWER($1) AND id <> $2)",
            )
            .bind(&candidate)
            .bind(bid)
            .fetch_one(pool)
            .await
            .unwrap_or(false),
            None => sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM blogs WHERE LOWER(slug) = LOWER($1))",
            )
            .bind(&candidate)
            .fetch_one(pool)
            .await
            .unwrap_or(false),
        };
        if !taken {
            return candidate;
        }
        candidate = format!("{}-{}", clean_base, attempt + 1);
    }
    format!(
        "{}-{}",
        clean_base,
        Utc::now().timestamp_millis() % 1_000_000
    )
}

async fn validate_og_image_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if reject_script_injection(trimmed).is_err() {
        return Err("Invalid OpenGraph image URL: unsafe markup rejected.");
    }
    if trimmed.starts_with("/avatars/") {
        if trimmed.contains("..") || trimmed.contains('\\') || trimmed.len() > 255 {
            return Err("Invalid OpenGraph avatar path.");
        }
        return Ok(trimmed.to_string());
    }
    crate::security::validate_safe_http_url(trimmed, Some("/media/")).await
}

fn push_blog_filters(
    qb: &mut QueryBuilder<'_, Postgres>,
    filters: &BlogFilterState,
    viewer_id: Option<i32>,
    is_priv: bool,
) {
    qb.push(" WHERE b.deleted_at IS NULL");

    if !filters.admin_mode {
        qb.push(" AND ((b.is_public = TRUE AND b.publish_after <= NOW())");
        if let Some(uid) = viewer_id {
            if is_priv {
                qb.push(" OR TRUE");
            } else {
                qb.push(" OR b.user_id = ");
                qb.push_bind(uid);
                qb.push(
                    " OR EXISTS (SELECT 1 FROM blog_post_authors bpa WHERE bpa.blog_id = b.id AND bpa.user_id = ",
                );
                qb.push_bind(uid);
                qb.push(")");
                qb.push(
                    " OR (b.organization_id IS NOT NULL AND (EXISTS (SELECT 1 FROM organization_admins oa WHERE oa.organization_id = b.organization_id AND oa.user_id = ",
                );
                qb.push_bind(uid);
                qb.push(") OR EXISTS (SELECT 1 FROM organization_members om WHERE om.organization_id = b.organization_id AND om.user_id = ");
                qb.push_bind(uid);
                qb.push(" AND om.is_admin = TRUE)))");
            }
        }
        qb.push(")");
    } else if !is_priv {
        if let Some(uid) = viewer_id {
            qb.push(" AND (b.user_id = ");
            qb.push_bind(uid);
            qb.push(" OR EXISTS (SELECT 1 FROM blog_post_authors bpa WHERE bpa.blog_id = b.id AND bpa.user_id = ");
            qb.push_bind(uid);
            qb.push(") OR (b.organization_id IS NOT NULL AND (EXISTS (SELECT 1 FROM organization_admins oa WHERE oa.organization_id = b.organization_id AND oa.user_id = ");
            qb.push_bind(uid);
            qb.push(") OR EXISTS (SELECT 1 FROM organization_members om WHERE om.organization_id = b.organization_id AND om.user_id = ");
            qb.push_bind(uid);
            qb.push(" AND om.is_admin = TRUE))))");
        } else {
            qb.push(" AND FALSE");
        }
    }

    if filters.global_only {
        qb.push(" AND b.is_global = TRUE");
    }

    if let Some(ref vis) = filters.visibility {
        match vis.trim().to_ascii_lowercase().as_str() {
            "public" => {
                qb.push(" AND b.is_public = TRUE");
            }
            "hidden" | "private" => {
                qb.push(" AND b.is_public = FALSE");
            }
            "global" => {
                qb.push(" AND b.is_global = TRUE");
            }
            "sticky" | "pinned" => {
                qb.push(" AND (b.is_sticky = TRUE OR b.is_pinned = TRUE)");
            }
            "scheduled" => {
                qb.push(" AND b.publish_after > NOW()");
            }
            _ => {}
        }
    }

    if let Some(ref tag_slug) = filters.tag {
        qb.push(
            " AND EXISTS (SELECT 1 FROM blog_post_tags bpt JOIN blog_tags t ON t.id = bpt.tag_id WHERE bpt.blog_id = b.id AND LOWER(t.slug) = LOWER(",
        );
        qb.push_bind(tag_slug.clone());
        qb.push("))");
    }

    if let Some(ref org_filter) = filters.org {
        qb.push(" AND o.id IS NOT NULL AND (LOWER(o.slug) = LOWER(");
        qb.push_bind(org_filter.clone());
        qb.push(") OR o.id::text = ");
        qb.push_bind(org_filter.clone());
        qb.push(")");
    }

    if let Some(ref q_term) = filters.search {
        let pat = format!("%{}%", escape_like_pattern(q_term));
        qb.push(" AND (b.title ILIKE ");
        qb.push_bind(pat.clone());
        qb.push(" ESCAPE '\\' OR b.summary ILIKE ");
        qb.push_bind(pat.clone());
        qb.push(" ESCAPE '\\' OR b.content ILIKE ");
        qb.push_bind(pat.clone());
        qb.push(" ESCAPE '\\' OR b.slug ILIKE ");
        qb.push_bind(pat.clone());
        qb.push(" ESCAPE '\\' OR COALESCE(bt.title, '') ILIKE ");
        qb.push_bind(pat.clone());
        qb.push(" ESCAPE '\\' OR COALESCE(bt.summary, '') ILIKE ");
        qb.push_bind(pat);
        qb.push(" ESCAPE '\\')");
    }
}

async fn hydrate_blog_rows(
    pool: &PgPool,
    rows: &[sqlx::postgres::PgRow],
    viewer: Option<&AuthUser>,
) -> Vec<Value> {
    if rows.is_empty() {
        return Vec::new();
    }

    let blog_ids: Vec<i32> = rows.iter().map(|r| r.get::<i32, _>("id")).collect();

    // 1. Batch load authors
    let author_rows = sqlx::query(
        r#"
        SELECT bpa.blog_id, u.id AS user_id, u.username, COALESCE(p.avatar_url, '') AS avatar_url
        FROM blog_post_authors bpa
        JOIN users u ON u.id = bpa.user_id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE bpa.blog_id = ANY($1::int[])
        ORDER BY bpa.blog_id ASC, bpa.author_order ASC, u.id ASC
        "#,
    )
    .bind(&blog_ids)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut authors_map: HashMap<i32, Vec<AuthorChip>> = HashMap::new();
    for ar in author_rows {
        let bid: i32 = ar.get("blog_id");
        authors_map.entry(bid).or_default().push(AuthorChip {
            id: ar.get("user_id"),
            username: ar.get("username"),
            avatar_url: ar.get("avatar_url"),
        });
    }

    // 2. Batch load tags
    let tag_rows = sqlx::query(
        r#"
        SELECT bpt.blog_id, t.id, t.slug, t.name, COALESCE(t.name_vi, '') AS name_vi, COALESCE(t.description, '') AS description
        FROM blog_post_tags bpt
        JOIN blog_tags t ON t.id = bpt.tag_id
        WHERE bpt.blog_id = ANY($1::int[])
        ORDER BY bpt.blog_id ASC, t.slug ASC
        "#,
    )
    .bind(&blog_ids)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut tags_map: HashMap<i32, Vec<TagChip>> = HashMap::new();
    for tr in tag_rows {
        let bid: i32 = tr.get("blog_id");
        tags_map.entry(bid).or_default().push(TagChip {
            id: tr.get("id"),
            slug: tr.get("slug"),
            name: tr.get("name"),
            name_vi: tr.get("name_vi"),
            description: tr.get("description"),
        });
    }

    // 3. Batch load comment counts
    let comment_rows = sqlx::query(
        r#"
        SELECT COALESCE(blog_id, target_id) AS bid, COUNT(*) AS cnt
        FROM comments
        WHERE deleted_at IS NULL
          AND (blog_id = ANY($1::int[]) OR (target_type = 'blog' AND target_id = ANY($1::int[])))
        GROUP BY COALESCE(blog_id, target_id)
        "#,
    )
    .bind(&blog_ids)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut comment_counts: HashMap<i32, i64> = HashMap::new();
    for cr in comment_rows {
        if let Ok(bid) = cr.try_get::<i32, _>("bid") {
            let cnt: i64 = cr.get("cnt");
            comment_counts.insert(bid, cnt);
        }
    }

    // 4. Batch load VI/EN translations
    let tr_rows = sqlx::query(
        r#"
        SELECT blogpost_id, lang, title, COALESCE(content, '') AS content, COALESCE(summary, '') AS summary
        FROM judge_blogposttranslation
        WHERE blogpost_id = ANY($1::int[])
        "#,
    )
    .bind(&blog_ids)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut tr_map: HashMap<i32, serde_json::Map<String, Value>> = HashMap::new();
    for tr in tr_rows {
        let bid: i32 = tr.get("blogpost_id");
        let lang_code: String = tr.get("lang");
        tr_map.entry(bid).or_default().insert(
            lang_code,
            json!({
                "title": tr.get::<String, _>("title"),
                "content": tr.get::<String, _>("content"),
                "summary": tr.get::<String, _>("summary"),
            }),
        );
    }

    // 5. Caller's administered org IDs for cheap per-row permission flags
    let mut admin_org_ids: HashSet<i64> = HashSet::new();
    let caller_is_global = viewer.map(is_blog_global_editor).unwrap_or(false);
    if let Some(u) = viewer
        && !caller_is_global
        && u.is_active
        && !u.is_banned
    {
        let org_rows = sqlx::query(
            r#"
            SELECT organization_id::bigint AS oid FROM organization_admins WHERE user_id = $1::bigint
            UNION
            SELECT organization_id::bigint AS oid FROM organization_members WHERE user_id = $1 AND is_admin = TRUE
            "#,
        )
        .bind(u.id)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        for or in org_rows {
            if let Ok(oid) = or.try_get::<i64, _>("oid") {
                admin_org_ids.insert(oid);
            }
        }
    }

    rows.iter()
        .map(|row| {
            let id: i32 = row.get("id");
            let primary_uid: i32 = row.get("user_id");
            let primary_username: String = row.get("primary_username");
            let primary_avatar: String = row.get("primary_avatar");
            let org_id: Option<i64> = row.try_get("organization_id").ok().flatten();
            let org_slug: Option<String> = row.try_get("org_slug").ok().flatten();
            let org_name: Option<String> = row.try_get("org_name").ok().flatten();

            let base_title: String = row.get("base_title");
            let base_summary: String = row.get("base_summary");
            let base_content: String = row.get("base_content");
            let tr_title: Option<String> = row.try_get("tr_title").ok().flatten();
            let tr_summary: Option<String> = row.try_get("tr_summary").ok().flatten();
            let tr_content: Option<String> = row.try_get("tr_content").ok().flatten();

            let effective_title = tr_title
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| base_title.clone());
            let effective_summary = tr_summary
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| base_summary.clone());
            let effective_content = tr_content
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| base_content.clone());

            let mut authors = authors_map.remove(&id).unwrap_or_default();
            if authors.is_empty() {
                authors.push(AuthorChip {
                    id: primary_uid,
                    username: primary_username.clone(),
                    avatar_url: primary_avatar.clone(),
                });
            }

            let tags = tags_map.remove(&id).unwrap_or_default();
            let comment_count = *comment_counts.get(&id).unwrap_or(&0);
            let translations = tr_map.remove(&id).unwrap_or_default();

            let can_edit = match viewer {
                Some(u) if u.is_active && !u.is_banned => {
                    caller_is_global
                        || authors.iter().any(|a| a.id == u.id)
                        || org_id.map(|oid| admin_org_ids.contains(&oid)).unwrap_or(false)
                }
                _ => false,
            };

            let organization_json = match (org_id, org_slug, org_name) {
                (Some(oid), Some(oslug), Some(oname)) => json!({
                    "id": oid,
                    "slug": oslug,
                    "name": oname,
                }),
                _ => Value::Null,
            };

            let is_sticky: bool = row.get("is_sticky");
            let is_pinned: bool = row.get("is_pinned");
            let created_at: DateTime<Utc> = row.get("created_at");
            let updated_at: DateTime<Utc> = row.get("updated_at");
            let publish_after: DateTime<Utc> = row.get("publish_after");

            json!({
                "id": id,
                "slug": row.get::<String, _>("slug"),
                "title": effective_title,
                "summary": effective_summary,
                "content": effective_content,
                "base_title": base_title,
                "base_summary": base_summary,
                "base_content": base_content,
                "author": authors.first().map(|a| a.username.as_str()).unwrap_or(&primary_username),
                "author_avatar": authors.first().map(|a| a.avatar_url.as_str()).unwrap_or(&primary_avatar),
                "authors": authors,
                "organization_id": org_id,
                "organization": organization_json,
                "is_public": row.get::<bool, _>("is_public"),
                "is_global": row.get::<bool, _>("is_global"),
                "is_sticky": is_sticky || is_pinned,
                "is_pinned": is_sticky || is_pinned,
                "publish_after": publish_after.to_rfc3339(),
                "og_image": row.get::<String, _>("og_image"),
                "created_at": created_at.to_rfc3339(),
                "updated_at": updated_at.to_rfc3339(),
                "tags": tags,
                "comment_count": comment_count,
                "can_edit": can_edit,
                "can_delete": can_edit,
                "translations": translations,
            })
        })
        .collect()
}

async fn execute_blog_list_query(
    pool: &PgPool,
    filters: &BlogFilterState,
    lang: &str,
    viewer: Option<&AuthUser>,
    page: i64,
    per_page: i64,
    offset: i64,
) -> Result<Value, StatusCode> {
    let viewer_id = viewer.map(|u| u.id);
    let is_priv = viewer.map(is_blog_global_editor).unwrap_or(false);

    let mut count_qb = QueryBuilder::<Postgres>::new(
        "SELECT COUNT(*) FROM blogs b \
         LEFT JOIN organizations o ON o.id = b.organization_id \
         LEFT JOIN judge_blogposttranslation bt ON bt.blogpost_id = b.id AND bt.lang = ",
    );
    count_qb.push_bind(lang.to_string());
    push_blog_filters(&mut count_qb, filters, viewer_id, is_priv);

    let total: i64 = count_qb
        .build_query_scalar()
        .fetch_one(pool)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "Failed to count blogs");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let select_cols = if !filters.admin_mode && viewer.is_none() {
        "SELECT b.id, b.user_id, b.slug, b.title AS base_title, b.summary AS base_summary, \
         LEFT(b.content, 800) AS base_content, bt.title AS tr_title, bt.summary AS tr_summary, \
         LEFT(bt.content, 800) AS tr_content, u.username AS primary_username, \
         COALESCE(p.avatar_url, '') AS primary_avatar, b.organization_id::bigint AS organization_id, \
         o.slug AS org_slug, o.name AS org_name, b.is_public, b.is_global, b.is_sticky, \
         b.is_pinned, b.publish_after, b.og_image, b.created_at, b.updated_at \
         FROM blogs b \
         JOIN users u ON b.user_id = u.id \
         LEFT JOIN profiles p ON p.user_id = u.id \
         LEFT JOIN organizations o ON o.id = b.organization_id \
         LEFT JOIN judge_blogposttranslation bt ON bt.blogpost_id = b.id AND bt.lang = "
    } else {
        "SELECT b.id, b.user_id, b.slug, b.title AS base_title, b.summary AS base_summary, \
         b.content AS base_content, bt.title AS tr_title, bt.summary AS tr_summary, \
         bt.content AS tr_content, u.username AS primary_username, \
         COALESCE(p.avatar_url, '') AS primary_avatar, b.organization_id::bigint AS organization_id, \
         o.slug AS org_slug, o.name AS org_name, b.is_public, b.is_global, b.is_sticky, \
         b.is_pinned, b.publish_after, b.og_image, b.created_at, b.updated_at \
         FROM blogs b \
         JOIN users u ON b.user_id = u.id \
         LEFT JOIN profiles p ON p.user_id = u.id \
         LEFT JOIN organizations o ON o.id = b.organization_id \
         LEFT JOIN judge_blogposttranslation bt ON bt.blogpost_id = b.id AND bt.lang = "
    };
    let mut data_qb = QueryBuilder::<Postgres>::new(select_cols);
    data_qb.push_bind(lang.to_string());
    push_blog_filters(&mut data_qb, filters, viewer_id, is_priv);
    data_qb.push(
        " ORDER BY b.is_sticky DESC, b.is_pinned DESC, b.publish_after DESC, b.id DESC LIMIT ",
    );
    data_qb.push_bind(per_page);
    data_qb.push(" OFFSET ");
    data_qb.push_bind(offset);

    let rows = data_qb.build().fetch_all(pool).await.map_err(|err| {
        tracing::error!(error = %err, "Failed to query blogs");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let mut items = hydrate_blog_rows(pool, &rows, viewer).await;
    if !filters.admin_mode {
        for item in &mut items {
            if let Some(obj) = item.as_object_mut() {
                if let Some(content) = obj.get("content").and_then(|v| v.as_str()) {
                    let truncated: String = content.chars().take(360).collect();
                    obj.insert("content".into(), Value::String(truncated));
                }
                obj.remove("base_content");
                obj.remove("translations");
            }
        }
    }
    let total_pages = ((total + per_page - 1) / per_page).max(1);
    let has_next = (offset + rows.len() as i64) < total;

    Ok(json!({
        "status": "success",
        "data": items,
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "total_pages": total_pages,
            "has_next": has_next,
        }
    }))
}

/// Cached public blog feed loader shared between `/api/v2/blog` and SSR hydration.
pub async fn fetch_public_blog_list_cached(
    pool: &PgPool,
    lang: &str,
    global_only: bool,
    per_page: i64,
) -> Option<Value> {
    let filters = BlogFilterState {
        tag: None,
        org: None,
        search: None,
        global_only,
        visibility: None,
        admin_mode: false,
    };
    let sig = format!("l={}|p=1|pp={}|g={}|t=|o=|q=", lang, per_page, global_only);
    let cache_key = format!(
        "{}list:pub:{}:{}",
        BLOG_CACHE_PREFIX,
        super::shortnames::revision(pool).await,
        crate::utils::redis_cache::sha256_hex(&sig)
    );
    coalesce_cached(&cache_key, || async {
        match execute_blog_list_query(pool, &filters, lang, None, 1, per_page, 0).await {
            Ok(val) => Some((val, 45, 15)),
            Err(_) => None,
        }
    })
    .await
}

/// Cached anonymous blog metadata (tags + capability defaults) shared with SSR hydration.
pub async fn fetch_public_blog_meta_cached(pool: &PgPool) -> Value {
    let cache_key = format!("{}meta:pub", BLOG_CACHE_PREFIX);
    if let Some(cached) = coalesce_cached(&cache_key, || async {
        let tags = fetch_all_blog_tags(pool).await;
        Some((
            json!({
                "status": "success",
                "data": {
                    "can_create": false,
                    "can_set_global": false,
                    "can_set_sticky": false,
                    "admin_organizations": [],
                    "tags": tags,
                }
            }),
            45,
            15,
        ))
    })
    .await
    {
        return cached;
    }
    let tags = fetch_all_blog_tags(pool).await;
    json!({
        "status": "success",
        "data": {
            "can_create": false,
            "can_set_global": false,
            "can_set_sticky": false,
            "admin_organizations": [],
            "tags": tags,
        }
    })
}

/// Lists visible public and scheduled blog posts with filtering and pagination.
pub async fn list_blogs(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(params): Query<BlogListQuery>,
) -> impl IntoResponse {
    let lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let (page, per_page, offset) =
        pagination_bounds(params.page, params.per_page.or(params.limit), 10, 50);

    let search = params
        .q
        .as_deref()
        .or(params.search.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let filters = BlogFilterState {
        tag: params
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        org: params
            .org
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        search,
        global_only: params.global_only.unwrap_or(false),
        visibility: None,
        admin_mode: false,
    };

    if auth.0.is_none() {
        let sig = format!(
            "l={}|p={}|pp={}|g={}|t={}|o={}|q={}",
            lang,
            page,
            per_page,
            filters.global_only,
            filters.tag.as_deref().unwrap_or(""),
            filters.org.as_deref().unwrap_or(""),
            filters.search.as_deref().unwrap_or("")
        );
        let cache_key = format!(
            "{}list:pub:{}:{}",
            BLOG_CACHE_PREFIX,
            super::shortnames::revision(&pool).await,
            crate::utils::redis_cache::sha256_hex(&sig)
        );
        if let Some(cached) = coalesce_cached(&cache_key, || async {
            match execute_blog_list_query(&pool, &filters, &lang, None, page, per_page, offset)
                .await
            {
                Ok(val) => Some((val, 45, 15)),
                Err(_) => None,
            }
        })
        .await
        {
            return crate::utils::http_cache::json_with_etag(
                &headers,
                "public, max-age=15, stale-while-revalidate=30",
                &cached,
            );
        }
    }

    match execute_blog_list_query(
        &pool,
        &filters,
        &lang,
        auth.0.as_ref(),
        page,
        per_page,
        offset,
    )
    .await
    {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(status) => err_resp(status, "Failed to list blog posts"),
    }
}

/// Admin Studio endpoint listing blog posts manageable by the caller (all posts for global blog editors).
pub async fn list_admin_blogs(
    admin: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(params): Query<BlogListQuery>,
) -> impl IntoResponse {
    if !can_user_create_blog(&pool, &admin, None).await {
        let can_org_blog = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM organization_admins WHERE user_id = $1::bigint) \
             OR EXISTS (SELECT 1 FROM organization_members WHERE user_id = $1 AND is_admin = TRUE)",
        )
        .bind(admin.id)
        .fetch_one(&pool)
        .await
        .unwrap_or(false);
        if !can_org_blog {
            return forbidden("Insufficient permissions to list admin blog posts");
        }
    }
    let auth = OptionalAuthUser(Some(admin.clone()));
    let lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let (page, per_page, offset) =
        pagination_bounds(params.page, params.per_page.or(params.limit), 20, 100);

    let search = params
        .q
        .as_deref()
        .or(params.search.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let filters = BlogFilterState {
        tag: params
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        org: params
            .org
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        search,
        global_only: params.global_only.unwrap_or(false),
        visibility: params
            .visibility
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        admin_mode: true,
    };

    match execute_blog_list_query(&pool, &filters, &lang, Some(&admin), page, per_page, offset)
        .await
    {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(status) => err_resp(status, "Failed to list admin blog posts"),
    }
}

async fn load_blog_comments(
    pool: &PgPool,
    blog_id: i32,
    blog_author_ids: &HashSet<i32>,
    viewer: Option<&AuthUser>,
) -> Vec<Value> {
    let rows = sqlx::query(
        r#"
        SELECT c.id, c.user_id, c.parent_id, c.body, c.score, c.is_locked, c.created_at, c.updated_at,
               u.username, COALESCE(p.avatar_url, '') AS avatar_url
        FROM comments c
        JOIN users u ON c.user_id = u.id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE c.deleted_at IS NULL
          AND (c.blog_id = $1 OR (c.target_type = 'blog' AND c.target_id = $1))
        ORDER BY c.created_at ASC, c.id ASC
        "#,
    )
    .bind(blog_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let viewer_is_global = viewer.map(is_blog_global_editor).unwrap_or(false);
    let viewer_override = viewer
        .map(|u| u.has_perm("override_comment_lock"))
        .unwrap_or(false);
    let viewer_is_blog_author = viewer
        .map(|u| blog_author_ids.contains(&u.id))
        .unwrap_or(false);

    rows.into_iter()
        .map(|r| {
            let cid: i32 = r.get("id");
            let uid: i32 = r.get("user_id");
            let can_delete = viewer
                .map(|u| {
                    u.is_active
                        && !u.is_banned
                        && (uid == u.id
                            || viewer_is_blog_author
                            || viewer_is_global
                            || viewer_override)
                })
                .unwrap_or(false);
            let created_at: DateTime<Utc> = r.get("created_at");
            let updated_at: DateTime<Utc> = r.get("updated_at");
            json!({
                "id": cid,
                "user_id": uid,
                "parent_id": r.try_get::<Option<i32>, _>("parent_id").ok().flatten(),
                "author": r.get::<String, _>("username"),
                "author_avatar": r.get::<String, _>("avatar_url"),
                "body": r.get::<String, _>("body"),
                "score": r.get::<i32, _>("score"),
                "is_locked": r.get::<bool, _>("is_locked"),
                "created_at": created_at.to_rfc3339(),
                "updated_at": updated_at.to_rfc3339(),
                "can_delete": can_delete,
            })
        })
        .collect()
}

async fn fetch_blog_detail_value(
    pool: &PgPool,
    identifier: &str,
    lang: &str,
    viewer: Option<&AuthUser>,
    admin_bypass: bool,
) -> Result<Value, Box<Response>> {
    let row = sqlx::query(
        r#"
        SELECT b.id, b.user_id, b.slug, b.title AS base_title, b.summary AS base_summary,
               b.content AS base_content, bt.title AS tr_title, bt.summary AS tr_summary,
               bt.content AS tr_content, u.username AS primary_username,
               COALESCE(p.avatar_url, '') AS primary_avatar,
               b.organization_id::bigint AS organization_id, o.slug AS org_slug, o.name AS org_name,
               b.is_public, b.is_global, b.is_sticky, b.is_pinned, b.publish_after,
               b.og_image, b.created_at, b.updated_at
        FROM blogs b
        JOIN users u ON b.user_id = u.id
        LEFT JOIN profiles p ON p.user_id = u.id
        LEFT JOIN organizations o ON o.id = b.organization_id
        LEFT JOIN judge_blogposttranslation bt ON bt.blogpost_id = b.id AND bt.lang = $2
        WHERE b.deleted_at IS NULL
          AND (b.slug = $1 OR b.id::text = $1)
        ORDER BY (b.slug = $1) DESC
        LIMIT 1
        "#,
    )
    .bind(identifier)
    .bind(lang)
    .fetch_optional(pool)
    .await
    .map_err(|err| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, err)))?
    .ok_or_else(|| Box::new(not_found("Blog post not found")))?;

    let blog_id: i32 = row.get("id");
    let primary_uid: i32 = row.get("user_id");
    let org_id: Option<i64> = row.try_get("organization_id").ok().flatten();
    let is_public: bool = row.get("is_public");
    let publish_after: DateTime<Utc> = row.get("publish_after");

    if !admin_bypass && (!is_public || publish_after > Utc::now()) {
        let allowed = match viewer {
            Some(u) => can_user_edit_blog(pool, u, blog_id, primary_uid, org_id).await,
            None => false,
        };
        if !allowed {
            return Err(Box::new(not_found("Blog post not found")));
        }
    }

    let mut hydrated = hydrate_blog_rows(pool, &[row], viewer).await;
    let mut item = hydrated.pop().ok_or_else(|| {
        Box::new(err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Hydration failed",
        ))
    })?;

    let mut author_ids = HashSet::new();
    author_ids.insert(primary_uid);
    if let Some(arr) = item.get("authors").and_then(|v| v.as_array()) {
        for a in arr {
            if let Some(uid) = a.get("id").and_then(|v| v.as_i64()) {
                author_ids.insert(uid as i32);
            }
        }
    }

    let comments = load_blog_comments(pool, blog_id, &author_ids, viewer).await;
    if let Some(obj) = item.as_object_mut() {
        obj.insert("comments".to_string(), json!(comments));
    }

    Ok(json!({ "status": "success", "data": item }))
}

/// Fetches a single blog post by `slug` or numeric `id`, enforcing visibility and publish schedules.
pub async fn get_blog_by_slug(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id_or_slug): Path<String>,
    Query(params): Query<BlogLangQuery>,
) -> impl IntoResponse {
    let lang = resolve_lang(params.lang.as_deref(), &auth, &headers);

    if auth.0.is_none() {
        let cache_key = format!(
            "{}detail:pub:{}:{}",
            BLOG_CACHE_PREFIX,
            super::shortnames::revision(&pool).await,
            crate::utils::redis_cache::sha256_hex(&format!("{}|{}", id_or_slug, lang))
        );
        if let Some(cached) = coalesce_cached(&cache_key, || async {
            match fetch_blog_detail_value(&pool, &id_or_slug, &lang, None, false).await {
                Ok(val) => Some((val, 45, 15)),
                Err(_) => None,
            }
        })
        .await
        {
            return (StatusCode::OK, Json(cached)).into_response();
        }
    }

    match fetch_blog_detail_value(&pool, &id_or_slug, &lang, auth.0.as_ref(), false).await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(resp) => *resp,
    }
}

/// Staff/editor endpoint fetching full blog metadata and translations (scoped for non-global editors).
pub async fn get_admin_blog(
    admin: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id_or_slug): Path<String>,
    Query(params): Query<BlogLangQuery>,
) -> impl IntoResponse {
    let auth = OptionalAuthUser(Some(admin.clone()));
    let lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let bypass = is_blog_global_editor(&admin);
    match fetch_blog_detail_value(&pool, &id_or_slug, &lang, Some(&admin), bypass).await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(resp) => *resp,
    }
}

/// Returns capability flags (`can_create`, `can_set_global`, `can_set_sticky`),
/// organizations administered by the caller, and all available blog tags.
pub async fn get_blog_meta(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    if auth.0.is_none() {
        let cached = fetch_public_blog_meta_cached(&pool).await;
        return (
            StatusCode::OK,
            [(
                axum::http::header::CACHE_CONTROL,
                "public, max-age=15, stale-while-revalidate=30",
            )],
            Json(cached),
        )
            .into_response();
    }
    let tags = fetch_all_blog_tags(&pool).await;
    let Some(ref user) = auth.0 else {
        unreachable!();
    };

    let is_global = is_blog_global_editor(user);
    let org_rows = if is_global {
        sqlx::query("SELECT id::bigint AS id, slug, name FROM organizations ORDER BY name ASC")
            .fetch_all(&pool)
            .await
            .unwrap_or_default()
    } else {
        sqlx::query(
            r#"
            SELECT DISTINCT o.id::bigint AS id, o.slug, o.name
            FROM organizations o
            WHERE EXISTS (SELECT 1 FROM organization_admins oa WHERE oa.organization_id = o.id AND oa.user_id = $1::bigint)
               OR EXISTS (SELECT 1 FROM organization_members om WHERE om.organization_id = o.id AND om.user_id = $1 AND om.is_admin = TRUE)
            ORDER BY o.name ASC
            "#,
        )
        .bind(user.id)
        .fetch_all(&pool)
        .await
        .unwrap_or_default()
    };

    let admin_orgs: Vec<Value> = org_rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "slug": r.get::<String, _>("slug"),
                "name": r.get::<String, _>("name"),
            })
        })
        .collect();

    let can_create = user.is_active
        && !user.is_banned
        && !user.is_muted
        && (is_global
            || user.has_perm("create_blog_post")
            || user.has_perm("add_blogpost")
            || user.has_perm("edit_own_blog_post")
            || !admin_orgs.is_empty());

    (
        StatusCode::OK,
        Json(json!({
            "status": "success",
            "data": {
                "can_create": can_create,
                "can_set_global": is_global,
                "can_set_sticky": is_global,
                "admin_organizations": admin_orgs,
                "tags": tags,
            }
        })),
    )
        .into_response()
}

/// Authenticated user lookup for the blog co-author multi-select picker.
pub async fn lookup_blog_authors(
    user: AuthUser,
    State(pool): State<PgPool>,
    Query(params): Query<AuthorLookupQuery>,
) -> impl IntoResponse {
    if !user.is_active || user.is_banned {
        return forbidden("Restricted accounts cannot look up authors");
    }
    let limit = params.limit.unwrap_or(25).clamp(1, 50);
    let q = params.q.as_deref().unwrap_or("").trim();

    let rows = if q.is_empty() {
        sqlx::query(
            r#"
            SELECT u.id, u.username, COALESCE(p.avatar_url, '') AS avatar_url
            FROM users u
            LEFT JOIN profiles p ON p.user_id = u.id
            WHERE u.is_active = TRUE AND u.is_banned = FALSE
            ORDER BY u.is_staff DESC, u.username ASC
            LIMIT $1
            "#,
        )
        .bind(limit)
        .fetch_all(&pool)
        .await
    } else {
        let pat = format!("%{}%", escape_like_pattern(q));
        let prefix = format!("{}%", escape_like_pattern(q));
        sqlx::query(
            r#"
            SELECT u.id, u.username, COALESCE(p.avatar_url, '') AS avatar_url
            FROM users u
            LEFT JOIN profiles p ON p.user_id = u.id
            WHERE u.is_active = TRUE AND u.is_banned = FALSE
              AND u.username ILIKE $1 ESCAPE '\'
            ORDER BY (u.username ILIKE $2 ESCAPE '\') DESC, u.username ASC
            LIMIT $3
            "#,
        )
        .bind(pat)
        .bind(prefix)
        .bind(limit)
        .fetch_all(&pool)
        .await
    };

    match rows {
        Ok(list) => {
            let users: Vec<Value> = list
                .into_iter()
                .map(|r| {
                    json!({
                        "id": r.get::<i32, _>("id"),
                        "username": r.get::<String, _>("username"),
                        "avatar_url": r.get::<String, _>("avatar_url"),
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({ "status": "success", "data": users })),
            )
                .into_response()
        }
        Err(err) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

async fn fetch_all_blog_tags(pool: &PgPool) -> Vec<Value> {
    let rows = sqlx::query(
        r#"
        SELECT t.id, t.slug, t.name, COALESCE(t.name_vi, '') AS name_vi,
               COALESCE(t.description, '') AS description,
               COUNT(b.id) FILTER (WHERE b.id IS NOT NULL AND b.deleted_at IS NULL) AS post_count
        FROM blog_tags t
        LEFT JOIN blog_post_tags bpt ON bpt.tag_id = t.id
        LEFT JOIN blogs b ON b.id = bpt.blog_id
        GROUP BY t.id
        ORDER BY t.slug ASC
        "#,
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    rows.into_iter()
        .map(|r| {
            json!({
                "id": r.get::<i32, _>("id"),
                "slug": r.get::<String, _>("slug"),
                "name": r.get::<String, _>("name"),
                "name_vi": r.get::<String, _>("name_vi"),
                "description": r.get::<String, _>("description"),
                "post_count": r.get::<i64, _>("post_count"),
            })
        })
        .collect()
}

/// Lists all registered blog taxonomy tags along with active post counts.
pub async fn list_blog_tags(State(pool): State<PgPool>) -> impl IntoResponse {
    let cache_key = format!("{}tags:all", BLOG_CACHE_PREFIX);
    if let Some(cached) = coalesce_cached(&cache_key, || async {
        let tags = fetch_all_blog_tags(&pool).await;
        Some((json!({ "status": "success", "data": tags }), 60, 15))
    })
    .await
    {
        return (StatusCode::OK, Json(cached)).into_response();
    }

    let tags = fetch_all_blog_tags(&pool).await;
    (
        StatusCode::OK,
        Json(json!({ "status": "success", "data": tags })),
    )
        .into_response()
}

async fn upsert_blog_tag_record(
    pool: &PgPool,
    payload: BlogTagPayload,
) -> Result<Value, Box<Response>> {
    let name =
        reject_and_sanitize_title(payload.name.trim()).map_err(|e| Box::new(e.into_response()))?;
    if name.is_empty() || name.len() > 100 {
        return Err(Box::new(bad_req(
            "Tag name must be between 1 and 100 characters.",
        )));
    }
    let name_vi = match payload.name_vi {
        Some(ref v) if !v.trim().is_empty() => {
            reject_and_sanitize_title(v.trim()).map_err(|e| Box::new(e.into_response()))?
        }
        _ => name.clone(),
    };
    let description = match payload.description {
        Some(ref d) if !d.trim().is_empty() => {
            reject_and_sanitize_rich(d.trim()).map_err(|e| Box::new(e.into_response()))?
        }
        _ => String::new(),
    };
    let slug = match payload.slug {
        Some(ref s) if !s.trim().is_empty() => {
            reject_script_injection(s).map_err(|e| Box::new(e.into_response()))?;
            validate_explicit_slug(s).map_err(|m| Box::new(bad_req(m)))?
        }
        _ => {
            let derived = slugify_text(&name);
            if derived.is_empty() {
                return Err(Box::new(bad_req(
                    "Could not derive a valid slug from tag name.",
                )));
            }
            derived
        }
    };

    let row = sqlx::query(
        r#"
        INSERT INTO blog_tags (slug, name, name_vi, description)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (slug) DO UPDATE SET
            name = EXCLUDED.name,
            name_vi = CASE WHEN EXCLUDED.name_vi <> '' THEN EXCLUDED.name_vi ELSE blog_tags.name_vi END,
            description = CASE WHEN EXCLUDED.description <> '' THEN EXCLUDED.description ELSE blog_tags.description END
        RETURNING id, slug, name, name_vi, description
        "#,
    )
    .bind(&slug)
    .bind(&name)
    .bind(&name_vi)
    .bind(&description)
    .fetch_one(pool)
    .await
    .map_err(|err| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, err)))?;

    invalidate_blog_cache().await;

    Ok(json!({
        "id": row.get::<i32, _>("id"),
        "slug": row.get::<String, _>("slug"),
        "name": row.get::<String, _>("name"),
        "name_vi": row.get::<String, _>("name_vi"),
        "description": row.get::<String, _>("description"),
    }))
}

/// Allows blog creators or staff to register/resolve a blog tag inline.
pub async fn create_blog_tag(
    user: AuthUser,
    State(pool): State<PgPool>,
    Json(payload): Json<BlogTagPayload>,
) -> impl IntoResponse {
    if !can_user_create_blog(&pool, &user, None).await {
        // Also permit organization admins to create tags while authoring org blogs
        let owns_org = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM organization_admins WHERE user_id = $1::bigint) \
             OR EXISTS (SELECT 1 FROM organization_members WHERE user_id = $1 AND is_admin = TRUE)",
        )
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .unwrap_or(false);
        if !owns_org {
            return forbidden("Permission denied to create blog tags");
        }
    }
    match upsert_blog_tag_record(&pool, payload).await {
        Ok(tag) => (
            StatusCode::CREATED,
            Json(json!({ "status": "success", "data": tag })),
        )
            .into_response(),
        Err(resp) => *resp,
    }
}

/// Global blog editor endpoint creating or updating a blog tag inside the Admin Studio.
pub async fn create_admin_blog_tag(
    admin: AuthUser,
    State(pool): State<PgPool>,
    Json(payload): Json<BlogTagPayload>,
) -> impl IntoResponse {
    if !is_blog_global_editor(&admin) && !admin.has_perm("manage_blog_tags") {
        return forbidden("Global blog editorial permission required to manage blog tags");
    }
    match upsert_blog_tag_record(&pool, payload).await {
        Ok(tag) => (
            StatusCode::CREATED,
            Json(json!({ "status": "success", "data": tag })),
        )
            .into_response(),
        Err(resp) => *resp,
    }
}

/// Global blog editor endpoint removing a blog taxonomy tag by numeric ID.
pub async fn delete_admin_blog_tag(
    admin: AuthUser,
    State(pool): State<PgPool>,
    Path(tag_id): Path<i32>,
) -> impl IntoResponse {
    if !is_blog_global_editor(&admin) && !admin.has_perm("manage_blog_tags") {
        return forbidden("Global blog editorial permission required to delete blog tags");
    }
    let res = sqlx::query("DELETE FROM blog_tags WHERE id = $1")
        .bind(tag_id)
        .execute(&pool)
        .await;
    match res {
        Ok(r) if r.rows_affected() > 0 => {
            invalidate_blog_cache().await;
            (
                StatusCode::OK,
                Json(json!({ "status": "success", "message": "Blog tag deleted" })),
            )
                .into_response()
        }
        Ok(_) => not_found("Blog tag not found"),
        Err(err) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

async fn sync_blog_authors(
    pool: &PgPool,
    blog_id: i32,
    author_ids: &[i32],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM blog_post_authors WHERE blog_id = $1")
        .bind(blog_id)
        .execute(pool)
        .await?;

    for (idx, uid) in author_ids.iter().enumerate() {
        sqlx::query(
            "INSERT INTO blog_post_authors (blog_id, user_id, author_order) VALUES ($1, $2, $3) ON CONFLICT (blog_id, user_id) DO NOTHING",
        )
        .bind(blog_id)
        .bind(uid)
        .bind(idx as i32)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn sync_blog_tags(
    pool: &PgPool,
    blog_id: i32,
    raw_tags: &[String],
) -> Result<(), Box<Response>> {
    let mut cleaned: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for t in raw_tags {
        let trimmed = t.trim();
        if trimmed.is_empty() {
            continue;
        }
        let sanitized =
            reject_and_sanitize_title(trimmed).map_err(|e| Box::new(e.into_response()))?;
        if sanitized.is_empty() || sanitized.len() > 100 {
            continue;
        }
        let slug = slugify_text(&sanitized);
        if slug.is_empty() {
            continue;
        }
        if seen.insert(slug.clone()) {
            // Resolve existing tag by slug or name; create if missing
            let existing_id = sqlx::query_scalar::<_, Option<i32>>(
                "SELECT id FROM blog_tags WHERE LOWER(slug) = LOWER($1) OR LOWER(name) = LOWER($2) LIMIT 1",
            )
            .bind(&slug)
            .bind(&sanitized)
            .fetch_optional(pool)
            .await
            .map_err(|err| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, err)))?
            .flatten();

            let tag_id = if let Some(tid) = existing_id {
                tid
            } else {
                sqlx::query_scalar::<_, i32>(
                    r#"
                    INSERT INTO blog_tags (slug, name, name_vi)
                    VALUES ($1, $2, $2)
                    ON CONFLICT (slug) DO UPDATE SET name = blog_tags.name
                    RETURNING id
                    "#,
                )
                .bind(&slug)
                .bind(&sanitized)
                .fetch_one(pool)
                .await
                .map_err(|err| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, err)))?
            };
            cleaned.push(tag_id.to_string());
        }
    }

    sqlx::query("DELETE FROM blog_post_tags WHERE blog_id = $1")
        .bind(blog_id)
        .execute(pool)
        .await
        .map_err(|err| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, err)))?;

    for tid_str in cleaned {
        if let Ok(tid) = tid_str.parse::<i32>() {
            sqlx::query(
                "INSERT INTO blog_post_tags (blog_id, tag_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(blog_id)
            .bind(tid)
            .execute(pool)
            .await
            .map_err(|err| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, err)))?;
        }
    }

    Ok(())
}

async fn sync_blog_translations(
    pool: &PgPool,
    blog_id: i32,
    translations: &HashMap<String, BlogPostTranslationPayload>,
) -> Result<(), Box<Response>> {
    for (raw_lang, tr) in translations {
        let lang = raw_lang.trim().to_ascii_lowercase();
        if lang != "vi" && lang != "en" {
            return Err(Box::new(bad_req(
                "Translation language must be 'vi' or 'en'.",
            )));
        }
        let title = match tr.title {
            Some(ref t) => reject_and_sanitize_title(t).map_err(|e| Box::new(e.into_response()))?,
            None => String::new(),
        };
        let summary = match tr.summary {
            Some(ref s) => reject_and_sanitize_rich(s).map_err(|e| Box::new(e.into_response()))?,
            None => String::new(),
        };
        let content = match tr.content {
            Some(ref c) => reject_and_sanitize_rich(c).map_err(|e| Box::new(e.into_response()))?,
            None => String::new(),
        };
        if title.trim().is_empty() && content.trim().is_empty() && summary.trim().is_empty() {
            continue;
        }
        let final_title = if title.trim().is_empty() {
            sqlx::query_scalar::<_, String>("SELECT title FROM blogs WHERE id = $1")
                .bind(blog_id)
                .fetch_one(pool)
                .await
                .unwrap_or_default()
        } else {
            title
        };

        sqlx::query(
            r#"
            INSERT INTO judge_blogposttranslation (blogpost_id, lang, title, content, summary, updated_at)
            VALUES ($1, $2, $3, $4, $5, NOW())
            ON CONFLICT (blogpost_id, lang) DO UPDATE SET
                title = EXCLUDED.title,
                content = EXCLUDED.content,
                summary = EXCLUDED.summary,
                updated_at = NOW()
            "#,
        )
        .bind(blog_id)
        .bind(&lang)
        .bind(&final_title)
        .bind(&content)
        .bind(&summary)
        .execute(pool)
        .await
        .map_err(|err| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, err)))?;
    }
    Ok(())
}

async fn perform_create_blog(
    pool: &PgPool,
    user: &AuthUser,
    headers: Option<&HeaderMap>,
    payload: BlogUpsertPayload,
    force_admin_privileges: bool,
) -> Response {
    let org_id = payload.organization_id.flatten();
    if let Some(oid) = org_id {
        let org_exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1::int)",
        )
        .bind(oid as i32)
        .fetch_one(pool)
        .await
        .unwrap_or(false);
        if !org_exists {
            return bad_req("Specified organization does not exist.");
        }
    }

    if !force_admin_privileges && !can_user_create_blog(pool, user, org_id).await {
        return forbidden("Permission denied to create blog post");
    }

    let is_global_editor = force_admin_privileges || is_blog_global_editor(user);
    let requested_global = payload.is_global.unwrap_or(false);
    let requested_sticky = payload.is_sticky.or(payload.is_pinned).unwrap_or(false);
    if !is_global_editor && (requested_global || requested_sticky) {
        return forbidden(
            "Staff or global blog editorial permission is required to mark a post global or sticky.",
        );
    }

    let raw_title = payload.title.as_deref().unwrap_or("").trim();
    if raw_title.is_empty() {
        return bad_req("Post title is required.");
    }
    let clean_title = match reject_and_sanitize_title(raw_title) {
        Ok(t) if !t.trim().is_empty() => t,
        Ok(_) => return bad_req("Post title cannot be empty after sanitization."),
        Err(e) => return e.into_response(),
    };

    let clean_summary = match payload.summary {
        Some(ref s) => match reject_and_sanitize_rich(s) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        },
        None => String::new(),
    };
    let clean_content = match payload.content {
        Some(ref c) => match reject_and_sanitize_rich(c) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        },
        None => String::new(),
    };

    let clean_og_image = match payload.og_image {
        Some(ref raw) => match validate_og_image_url(raw).await {
            Ok(url) => url,
            Err(msg) => return bad_req(msg),
        },
        None => String::new(),
    };

    let publish_after = match payload.publish_after {
        Some(ref s) if !s.trim().is_empty() => match parse_publish_date(s) {
            Ok(dt) => dt,
            Err(msg) => return bad_req(msg),
        },
        _ => Utc::now(),
    };

    let final_slug = match payload.slug {
        Some(ref s) if !s.trim().is_empty() => {
            if let Err(e) = reject_script_injection(s) {
                return e.into_response();
            }
            let valid = match validate_explicit_slug(s) {
                Ok(v) => v,
                Err(msg) => return bad_req(msg),
            };
            let conflict = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM blogs WHERE LOWER(slug) = LOWER($1))",
            )
            .bind(&valid)
            .fetch_one(pool)
            .await
            .unwrap_or(false);
            if conflict {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "A blog post with that slug already exists." })),
                )
                    .into_response();
            }
            valid
        }
        _ => ensure_unique_blog_slug(pool, &slugify_text(&clean_title), None).await,
    };

    let mut author_ids = match payload.authors {
        Some(ref refs) => resolve_user_ids(pool, refs).await,
        None => Vec::new(),
    };
    if author_ids.is_empty() {
        author_ids.push(user.id);
    }
    let primary_uid = author_ids[0];

    let is_public = payload.is_public.unwrap_or(true);
    let is_global = is_global_editor && requested_global;
    let is_sticky = is_global_editor && requested_sticky;

    let inserted = sqlx::query(
        r#"
        INSERT INTO blogs (
            user_id, slug, title, summary, content, organization_id,
            is_public, is_global, is_sticky, is_pinned, publish_after, og_image, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10, $11, NOW())
        RETURNING id, slug
        "#,
    )
    .bind(primary_uid)
    .bind(&final_slug)
    .bind(&clean_title)
    .bind(&clean_summary)
    .bind(&clean_content)
    .bind(org_id)
    .bind(is_public)
    .bind(is_global)
    .bind(is_sticky)
    .bind(publish_after)
    .bind(&clean_og_image)
    .fetch_one(pool)
    .await;

    let row = match inserted {
        Ok(r) => r,
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let blog_id: i32 = row.get("id");
    let slug: String = row.get("slug");

    if let Err(err) = sync_blog_authors(pool, blog_id, &author_ids).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err);
    }

    if let Some(ref tags) = payload.tags
        && let Err(resp) = sync_blog_tags(pool, blog_id, tags).await
    {
        return *resp;
    }

    if let Some(ref trs) = payload.translations
        && let Err(resp) = sync_blog_translations(pool, blog_id, trs).await
    {
        return *resp;
    }

    invalidate_blog_cache().await;

    let after_snap = super::audit_logs::snapshot_blog(pool, &slug).await;
    crate::audit::record_admin_audit_best_effort(
        pool,
        crate::audit::AuditLogInput::for_actor(
            user,
            headers,
            "create",
            "blog",
            blog_id.to_string(),
            format!("{} ({})", clean_title, slug),
            format!("Created blog post '{}'", slug),
        )
        .with_snapshots(None, after_snap, true),
    )
    .await;

    match fetch_blog_detail_value(pool, &slug, "vi", Some(user), true).await {
        Ok(mut detail) => {
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("message".to_string(), json!("Blog post created"));
            }
            (StatusCode::CREATED, Json(detail)).into_response()
        }
        Err(_) => (
            StatusCode::CREATED,
            Json(json!({
                "status": "success",
                "data": { "id": blog_id, "slug": slug, "title": clean_title }
            })),
        )
            .into_response(),
    }
}

async fn perform_update_blog(
    pool: &PgPool,
    user: &AuthUser,
    headers: Option<&HeaderMap>,
    id_or_slug: &str,
    payload: BlogUpsertPayload,
    force_admin_privileges: bool,
) -> Response {
    let before_snap = super::audit_logs::snapshot_blog(pool, id_or_slug).await;
    let existing = sqlx::query(
        r#"
        SELECT id, user_id, slug, title, summary, content, organization_id::bigint AS organization_id,
               is_public, is_global, is_sticky, is_pinned, publish_after, og_image
        FROM blogs
        WHERE deleted_at IS NULL AND (slug = $1 OR id::text = $1)
        ORDER BY (slug = $1) DESC
        LIMIT 1
        "#,
    )
    .bind(id_or_slug)
    .fetch_optional(pool)
    .await;

    let row = match existing {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Blog post not found"),
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };

    let blog_id: i32 = row.get("id");
    let existing_uid: i32 = row.get("user_id");
    let existing_slug: String = row.get("slug");
    let existing_org_id: Option<i64> = row.try_get("organization_id").ok().flatten();

    if !force_admin_privileges
        && !can_user_edit_blog(pool, user, blog_id, existing_uid, existing_org_id).await
    {
        return forbidden("Permission denied to edit this blog post");
    }

    let next_org_id = match payload.organization_id {
        Some(opt) => {
            if let Some(oid) = opt {
                let exists = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1::int)",
                )
                .bind(oid as i32)
                .fetch_one(pool)
                .await
                .unwrap_or(false);
                if !exists {
                    return bad_req("Specified organization does not exist.");
                }
                if !force_admin_privileges
                    && !is_blog_global_editor(user)
                    && !is_org_admin_user(pool, oid as i32, user).await
                {
                    return forbidden("Permission denied for the target organization.");
                }
            }
            opt
        }
        None => existing_org_id,
    };

    let is_global_editor = force_admin_privileges || is_blog_global_editor(user);
    if !is_global_editor
        && (payload.is_global == Some(true)
            || payload.is_sticky == Some(true)
            || payload.is_pinned == Some(true))
    {
        return forbidden(
            "Staff or global blog editorial permission is required to mark a post global or sticky.",
        );
    }

    let next_title = match payload.title {
        Some(ref t) => {
            if t.trim().is_empty() {
                return bad_req("Post title cannot be empty.");
            }
            match reject_and_sanitize_title(t) {
                Ok(v) if !v.trim().is_empty() => v,
                Ok(_) => return bad_req("Post title cannot be empty after sanitization."),
                Err(e) => return e.into_response(),
            }
        }
        None => row.get("title"),
    };

    let next_summary = match payload.summary {
        Some(ref s) => match reject_and_sanitize_rich(s) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        },
        None => row.get("summary"),
    };

    let next_content = match payload.content {
        Some(ref c) => match reject_and_sanitize_rich(c) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        },
        None => row.get("content"),
    };

    let next_og_image = match payload.og_image {
        Some(ref raw) => match validate_og_image_url(raw).await {
            Ok(url) => url,
            Err(msg) => return bad_req(msg),
        },
        None => row.get("og_image"),
    };

    let next_publish_after = match payload.publish_after {
        Some(ref s) if !s.trim().is_empty() => match parse_publish_date(s) {
            Ok(dt) => dt,
            Err(msg) => return bad_req(msg),
        },
        _ => row.get("publish_after"),
    };

    if payload.slug.as_ref().is_some_and(|s| s.trim().is_empty()) {
        return bad_req("Missing slug");
    }
    let next_slug = match payload.slug {
        Some(ref s) if !s.trim().is_empty() => {
            if let Err(e) = reject_script_injection(s) {
                return e.into_response();
            }
            let valid = match validate_explicit_slug(s) {
                Ok(v) => v,
                Err(msg) => return bad_req(msg),
            };
            let conflict = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM blogs WHERE LOWER(slug) = LOWER($1) AND id <> $2)",
            )
            .bind(&valid)
            .bind(blog_id)
            .fetch_one(pool)
            .await
            .unwrap_or(false);
            if conflict {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "Another blog post already uses that slug." })),
                )
                    .into_response();
            }
            valid
        }
        _ => existing_slug.clone(),
    };

    let next_is_public = payload.is_public.unwrap_or_else(|| row.get("is_public"));
    let next_is_global = if is_global_editor {
        payload.is_global.unwrap_or_else(|| row.get("is_global"))
    } else {
        row.get("is_global")
    };
    let next_is_sticky = if is_global_editor {
        payload
            .is_sticky
            .or(payload.is_pinned)
            .unwrap_or_else(|| row.get::<bool, _>("is_sticky") || row.get::<bool, _>("is_pinned"))
    } else {
        row.get::<bool, _>("is_sticky") || row.get::<bool, _>("is_pinned")
    };

    let next_primary_uid = if let Some(ref refs) = payload.authors {
        let resolved = resolve_user_ids(pool, refs).await;
        if resolved.is_empty() {
            existing_uid
        } else {
            if let Err(err) = sync_blog_authors(pool, blog_id, &resolved).await {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err);
            }
            resolved[0]
        }
    } else {
        existing_uid
    };

    if super::shortnames::stale(
        pool,
        "blogs",
        &existing_slug,
        &next_slug,
        blog_id,
        payload.expected_id.or_else(|| id_or_slug.parse().ok()),
    )
    .await
    {
        return StatusCode::CONFLICT.into_response();
    }
    let upd = sqlx::query(
        r#"
        UPDATE blogs
        SET user_id = $2,
            slug = $3,
            title = $4,
            summary = $5,
            content = $6,
            organization_id = $7,
            is_public = $8,
            is_global = $9,
            is_sticky = $10,
            is_pinned = $10,
            publish_after = $11,
            og_image = $12,
            updated_at = NOW()
        WHERE id = $1 AND slug=$13 AND deleted_at IS NULL
        "#,
    )
    .bind(blog_id)
    .bind(next_primary_uid)
    .bind(&next_slug)
    .bind(&next_title)
    .bind(&next_summary)
    .bind(&next_content)
    .bind(next_org_id)
    .bind(next_is_public)
    .bind(next_is_global)
    .bind(next_is_sticky)
    .bind(next_publish_after)
    .bind(&next_og_image)
    .bind(&existing_slug)
    .execute(pool)
    .await;

    if matches!(&upd,Ok(r) if r.rows_affected()==0) {
        return StatusCode::CONFLICT.into_response();
    }
    if let Err(err) = upd {
        if err
            .as_database_error()
            .is_some_and(|d| d.is_unique_violation())
        {
            return StatusCode::CONFLICT.into_response();
        }
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err);
    }

    if let Some(ref tags) = payload.tags
        && let Err(resp) = sync_blog_tags(pool, blog_id, tags).await
    {
        return *resp;
    }

    if let Some(ref trs) = payload.translations
        && let Err(resp) = sync_blog_translations(pool, blog_id, trs).await
    {
        return *resp;
    }

    invalidate_blog_cache().await;
    super::shortnames::changed("blog", blog_id, &existing_slug, &next_slug).await;

    let after_snap = super::audit_logs::snapshot_blog(pool, &next_slug).await;
    let label = after_snap
        .as_ref()
        .and_then(|v| v.get("title").and_then(|t| t.as_str()))
        .map(|t| format!("{} ({})", t, next_slug))
        .unwrap_or_else(|| next_slug.clone());
    crate::audit::record_admin_audit_best_effort(
        pool,
        crate::audit::AuditLogInput::for_actor(
            user,
            headers,
            "update",
            "blog",
            blog_id.to_string(),
            label,
            format!("Updated blog post '{}'", next_slug),
        )
        .with_snapshots(before_snap, after_snap, true),
    )
    .await;

    match fetch_blog_detail_value(pool, &next_slug, "vi", Some(user), true).await {
        Ok(mut detail) => {
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("message".to_string(), json!("Blog post updated"));
            }
            (StatusCode::OK, Json(detail)).into_response()
        }
        Err(_) => (
            StatusCode::OK,
            Json(json!({ "status": "success", "data": { "id": blog_id, "slug": next_slug } })),
        )
            .into_response(),
    }
}

async fn perform_delete_blog(
    pool: &PgPool,
    user: &AuthUser,
    headers: Option<&HeaderMap>,
    id_or_slug: &str,
    force_admin_privileges: bool,
) -> Response {
    let before_snap = super::audit_logs::snapshot_blog(pool, id_or_slug).await;
    let existing = sqlx::query(
        r#"
        SELECT id, user_id, organization_id::bigint AS organization_id
        FROM blogs
        WHERE deleted_at IS NULL AND (slug = $1 OR id::text = $1)
        ORDER BY (slug = $1) DESC
        LIMIT 1
        "#,
    )
    .bind(id_or_slug)
    .fetch_optional(pool)
    .await;

    let row = match existing {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Blog post not found"),
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };

    let blog_id: i32 = row.get("id");
    let primary_uid: i32 = row.get("user_id");
    let org_id: Option<i64> = row.try_get("organization_id").ok().flatten();

    if !force_admin_privileges
        && !can_user_edit_blog(pool, user, blog_id, primary_uid, org_id).await
    {
        return forbidden("Permission denied to delete this blog post");
    }

    // Soft-delete while releasing the original slug for future reuse
    let res = sqlx::query(
        r#"
        UPDATE blogs
        SET deleted_at = NOW(),
            updated_at = NOW(),
            slug = LEFT(slug, 120) || '--deleted-' || id::text
        WHERE id = $1
        "#,
    )
    .bind(blog_id)
    .execute(pool)
    .await;

    match res {
        Ok(_) => {
            invalidate_blog_cache().await;
            let after_snap = super::audit_logs::snapshot_blog(pool, &blog_id.to_string()).await;
            let slug = before_snap
                .as_ref()
                .and_then(|v| v.get("slug").and_then(|s| s.as_str()))
                .unwrap_or(id_or_slug)
                .to_string();
            let title = before_snap
                .as_ref()
                .and_then(|v| v.get("title").and_then(|t| t.as_str()))
                .unwrap_or(&slug)
                .to_string();
            crate::audit::record_admin_audit_best_effort(
                pool,
                crate::audit::AuditLogInput::for_actor(
                    user,
                    headers,
                    "delete",
                    "blog",
                    blog_id.to_string(),
                    format!("{} ({})", title, slug),
                    format!("Deleted blog post '{}'", slug),
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            (
                StatusCode::OK,
                Json(json!({ "status": "success", "message": "Blog post deleted" })),
            )
                .into_response()
        }
        Err(err) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

/// Creates a new blog post via public/author studio endpoints (`POST /api/v2/blog`).
pub async fn create_blog(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Json(payload): Json<BlogUpsertPayload>,
) -> impl IntoResponse {
    perform_create_blog(&pool, &user, Some(&headers), payload, false).await
}

/// Updates an existing blog post via public/author studio endpoints (`PUT /api/v2/blog/{id}`).
pub async fn update_blog(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id_or_slug): Path<String>,
    Json(payload): Json<BlogUpsertPayload>,
) -> impl IntoResponse {
    perform_update_blog(&pool, &user, Some(&headers), &id_or_slug, payload, false).await
}

/// Soft-deletes a blog post (`DELETE /api/v2/blog/{id}`).
pub async fn delete_blog(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id_or_slug): Path<String>,
) -> impl IntoResponse {
    perform_delete_blog(&pool, &user, Some(&headers), &id_or_slug, false).await
}

/// Admin Blog Studio endpoint creating a blog post (global bypass restricted to global editors).
pub async fn create_admin_blog(
    admin: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Json(payload): Json<BlogUpsertPayload>,
) -> impl IntoResponse {
    let bypass = is_blog_global_editor(&admin);
    perform_create_blog(&pool, &admin, Some(&headers), payload, bypass).await
}

/// Admin Blog Studio endpoint updating a blog post (global bypass restricted to global editors).
pub async fn update_admin_blog(
    admin: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id_or_slug): Path<String>,
    Json(payload): Json<BlogUpsertPayload>,
) -> impl IntoResponse {
    let bypass = is_blog_global_editor(&admin);
    perform_update_blog(&pool, &admin, Some(&headers), &id_or_slug, payload, bypass).await
}

/// Admin Blog Studio endpoint deleting a blog post (global bypass restricted to global editors).
pub async fn delete_admin_blog(
    admin: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id_or_slug): Path<String>,
) -> impl IntoResponse {
    let bypass = is_blog_global_editor(&admin);
    perform_delete_blog(&pool, &admin, Some(&headers), &id_or_slug, bypass).await
}

/// Lists comments for a visible blog article ordered oldest-first.
pub async fn list_blog_comments(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(id_or_slug): Path<String>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT id, user_id, organization_id::bigint AS organization_id, is_public, publish_after
        FROM blogs
        WHERE deleted_at IS NULL AND (slug = $1 OR id::text = $1)
        ORDER BY (slug = $1) DESC
        LIMIT 1
        "#,
    )
    .bind(&id_or_slug)
    .fetch_optional(&pool)
    .await;

    let row = match row {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Blog post not found"),
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };

    let blog_id: i32 = row.get("id");
    let primary_uid: i32 = row.get("user_id");
    let org_id: Option<i64> = row.try_get("organization_id").ok().flatten();
    let is_public: bool = row.get("is_public");
    let publish_after: DateTime<Utc> = row.get("publish_after");

    if !is_public || publish_after > Utc::now() {
        let allowed = match auth.0 {
            Some(ref u) => can_user_edit_blog(&pool, u, blog_id, primary_uid, org_id).await,
            None => false,
        };
        if !allowed {
            return not_found("Blog post not found");
        }
    }

    let mut author_ids = HashSet::new();
    author_ids.insert(primary_uid);
    let co_rows =
        sqlx::query_scalar::<_, i32>("SELECT user_id FROM blog_post_authors WHERE blog_id = $1")
            .bind(blog_id)
            .fetch_all(&pool)
            .await
            .unwrap_or_default();
    author_ids.extend(co_rows);

    let comments = load_blog_comments(&pool, blog_id, &author_ids, auth.0.as_ref()).await;
    (
        StatusCode::OK,
        Json(json!({ "status": "success", "data": comments })),
    )
        .into_response()
}

/// Posts a new sanitized comment on a blog article with Redis sliding-window rate limiting.
pub async fn create_blog_comment(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id_or_slug): Path<String>,
    Json(payload): Json<BlogCommentPayload>,
) -> impl IntoResponse {
    if !user.is_active || user.is_banned || user.is_muted {
        return forbidden("Muted or banned accounts cannot post comments");
    }

    let rl = check_rate_limit_window(&format!("tyyoj:rl:blog_comment:u:{}", user.id), 15, 60).await;
    if !rl.allowed {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "Comment rate limit exceeded. Please wait before posting again.",
                "retry_after_seconds": rl.reset_secs,
            })),
        )
            .into_response();
    }

    let row = sqlx::query(
        r#"
        SELECT id, user_id, organization_id::bigint AS organization_id, is_public, publish_after
        FROM blogs
        WHERE deleted_at IS NULL AND (slug = $1 OR id::text = $1)
        ORDER BY (slug = $1) DESC
        LIMIT 1
        "#,
    )
    .bind(&id_or_slug)
    .fetch_optional(&pool)
    .await;

    let row = match row {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Blog post not found"),
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };

    let blog_id: i32 = row.get("id");
    let primary_uid: i32 = row.get("user_id");
    let org_id: Option<i64> = row.try_get("organization_id").ok().flatten();
    let is_public: bool = row.get("is_public");
    let publish_after: DateTime<Utc> = row.get("publish_after");

    if (!is_public || publish_after > Utc::now())
        && !can_user_edit_blog(&pool, &user, blog_id, primary_uid, org_id).await
    {
        return not_found("Blog post not found");
    }

    let raw_body = payload
        .body
        .as_deref()
        .or(payload.content.as_deref())
        .unwrap_or("")
        .trim();
    if raw_body.is_empty() {
        return bad_req("Comment body cannot be empty.");
    }
    let clean_body = match reject_and_sanitize_rich(raw_body) {
        Ok(v) if !v.trim().is_empty() => v,
        Ok(_) => return bad_req("Comment body cannot be empty after sanitization."),
        Err(e) => return e.into_response(),
    };

    if let Some(pid) = payload.parent_id {
        let parent_locked = sqlx::query_scalar::<_, Option<bool>>(
            "SELECT is_locked FROM comments WHERE id = $1 AND (blog_id = $2 OR (target_type = 'blog' AND target_id = $2)) AND deleted_at IS NULL",
        )
        .bind(pid)
        .bind(blog_id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten()
        .flatten();
        match parent_locked {
            None => return bad_req("Invalid parent comment reference."),
            Some(true)
                if !is_blog_global_editor(&user) && !user.has_perm("override_comment_lock") =>
            {
                return forbidden("Cannot reply to a locked comment thread.");
            }
            _ => {}
        }
    }

    let inserted = sqlx::query(
        r#"
        INSERT INTO comments (user_id, blog_id, target_type, target_id, parent_id, body, updated_at)
        VALUES ($1, $2, 'blog', $2, $3, $4, NOW())
        RETURNING id, created_at, updated_at
        "#,
    )
    .bind(user.id)
    .bind(blog_id)
    .bind(payload.parent_id)
    .bind(&clean_body)
    .fetch_one(&pool)
    .await;

    let crow = match inserted {
        Ok(r) => r,
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };

    let avatar_url = sqlx::query_scalar::<_, String>(
        "SELECT COALESCE(avatar_url, '') FROM profiles WHERE user_id = $1",
    )
    .bind(user.id)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();

    invalidate_blog_cache().await;

    let created_at: DateTime<Utc> = crow.get("created_at");
    let updated_at: DateTime<Utc> = crow.get("updated_at");

    (
        StatusCode::CREATED,
        Json(json!({
            "status": "success",
            "data": {
                "id": crow.get::<i32, _>("id"),
                "user_id": user.id,
                "parent_id": payload.parent_id,
                "author": user.username,
                "author_avatar": avatar_url,
                "body": clean_body,
                "score": 0,
                "is_locked": false,
                "created_at": created_at.to_rfc3339(),
                "updated_at": updated_at.to_rfc3339(),
                "can_delete": true,
            }
        })),
    )
        .into_response()
}

/// Soft-deletes a comment on a blog article if requested by the comment author, a post author, or staff.
pub async fn delete_blog_comment(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((id_or_slug, comment_id)): Path<(String, i32)>,
) -> impl IntoResponse {
    let blog_row = sqlx::query(
        r#"
        SELECT id, user_id
        FROM blogs
        WHERE deleted_at IS NULL AND (slug = $1 OR id::text = $1)
        ORDER BY (slug = $1) DESC
        LIMIT 1
        "#,
    )
    .bind(&id_or_slug)
    .fetch_optional(&pool)
    .await;

    let blog_row = match blog_row {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Blog post not found"),
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let blog_id: i32 = blog_row.get("id");
    let blog_primary_uid: i32 = blog_row.get("user_id");

    let comment_row = sqlx::query(
        r#"
        SELECT id, user_id
        FROM comments
        WHERE id = $1
          AND deleted_at IS NULL
          AND (blog_id = $2 OR (target_type = 'blog' AND target_id = $2))
        "#,
    )
    .bind(comment_id)
    .bind(blog_id)
    .fetch_optional(&pool)
    .await;

    let crow = match comment_row {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Comment not found"),
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };

    let comment_uid: i32 = crow.get("user_id");
    let is_post_author = if blog_primary_uid == user.id {
        true
    } else {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM blog_post_authors WHERE blog_id = $1 AND user_id = $2)",
        )
        .bind(blog_id)
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .unwrap_or(false)
    };

    let allowed = user.is_active
        && !user.is_banned
        && (comment_uid == user.id
            || is_post_author
            || is_blog_global_editor(&user)
            || user.has_perm("override_comment_lock"));
    if !allowed {
        return forbidden("Permission denied to delete this comment");
    }

    let res =
        sqlx::query("UPDATE comments SET deleted_at = NOW(), updated_at = NOW() WHERE id = $1")
            .bind(comment_id)
            .execute(&pool)
            .await;

    match res {
        Ok(_) => {
            invalidate_blog_cache().await;
            (
                StatusCode::OK,
                Json(json!({ "status": "success", "message": "Comment deleted" })),
            )
                .into_response()
        }
        Err(err) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

/// Upserts a bilingual (`vi`/`en`) translation row for an existing blog post.
pub async fn save_blog_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((id_or_slug, lang)): Path<(String, String)>,
    Json(payload): Json<BlogPostTranslationPayload>,
) -> impl IntoResponse {
    let lang = lang.trim().to_ascii_lowercase();
    if lang != "vi" && lang != "en" {
        return bad_req("Translation language must be 'vi' or 'en'");
    }

    let row = sqlx::query(
        r#"
        SELECT id, user_id, organization_id::bigint AS organization_id
        FROM blogs
        WHERE deleted_at IS NULL AND (slug = $1 OR id::text = $1)
        ORDER BY (slug = $1) DESC
        LIMIT 1
        "#,
    )
    .bind(&id_or_slug)
    .fetch_optional(&pool)
    .await;

    let row = match row {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Blog post not found"),
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };

    let blog_id: i32 = row.get("id");
    let primary_uid: i32 = row.get("user_id");
    let org_id: Option<i64> = row.try_get("organization_id").ok().flatten();

    if !can_user_edit_blog(&pool, &user, blog_id, primary_uid, org_id).await {
        return forbidden("Permission denied to edit this blog translation");
    }

    let title = match payload.title {
        Some(ref t) if !t.trim().is_empty() => match reject_and_sanitize_title(t) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        },
        _ => return bad_req("Translated title is required"),
    };
    let content = match payload.content {
        Some(ref c) => match reject_and_sanitize_rich(c) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        },
        None => String::new(),
    };
    let summary = match payload.summary {
        Some(ref s) => match reject_and_sanitize_rich(s) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        },
        None => String::new(),
    };

    let res = sqlx::query(
        r#"
        INSERT INTO judge_blogposttranslation (blogpost_id, lang, title, content, summary, updated_at)
        VALUES ($1, $2, $3, $4, $5, NOW())
        ON CONFLICT (blogpost_id, lang) DO UPDATE SET
            title = EXCLUDED.title,
            content = EXCLUDED.content,
            summary = EXCLUDED.summary,
            updated_at = NOW()
        "#,
    )
    .bind(blog_id)
    .bind(&lang)
    .bind(&title)
    .bind(&content)
    .bind(&summary)
    .execute(&pool)
    .await;

    match res {
        Ok(_) => {
            invalidate_blog_cache().await;
            (
                StatusCode::OK,
                Json(json!({ "status": "success", "message": "Blog translation saved successfully" })),
            )
                .into_response()
        }
        Err(err) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

/// Deletes a localized `vi`/`en` translation row for an existing blog post.
pub async fn delete_blog_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((id_or_slug, lang)): Path<(String, String)>,
) -> impl IntoResponse {
    let lang = lang.trim().to_ascii_lowercase();
    if lang != "vi" && lang != "en" {
        return bad_req("Translation language must be 'vi' or 'en'");
    }

    let row = sqlx::query(
        r#"
        SELECT id, user_id, organization_id::bigint AS organization_id
        FROM blogs
        WHERE deleted_at IS NULL AND (slug = $1 OR id::text = $1)
        ORDER BY (slug = $1) DESC
        LIMIT 1
        "#,
    )
    .bind(&id_or_slug)
    .fetch_optional(&pool)
    .await;

    let row = match row {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Blog post not found"),
        Err(err) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    };

    let blog_id: i32 = row.get("id");
    let primary_uid: i32 = row.get("user_id");
    let org_id: Option<i64> = row.try_get("organization_id").ok().flatten();

    if !can_user_edit_blog(&pool, &user, blog_id, primary_uid, org_id).await {
        return forbidden("Permission denied to delete this blog translation");
    }

    let res =
        sqlx::query("DELETE FROM judge_blogposttranslation WHERE blogpost_id = $1 AND lang = $2")
            .bind(blog_id)
            .bind(&lang)
            .execute(&pool)
            .await;

    match res {
        Ok(_) => {
            invalidate_blog_cache().await;
            (
                StatusCode::OK,
                Json(json!({ "status": "success", "message": "Blog translation deleted successfully" })),
            )
                .into_response()
        }
        Err(err) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}
