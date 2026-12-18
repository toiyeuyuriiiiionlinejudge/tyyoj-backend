//! Live official contest lock guard, single priority contest pinning, and active contest tracker API.

use crate::api::contests::{
    can_user_view_contest, is_contest_role_member, is_contest_staff_or_curator,
};
use crate::api::user_settings::ensure_profile_row;
use crate::api::v2_routes::resolve_lang;
use crate::error::{bad_req, err_resp, forbidden, not_found};
use crate::permissions::{AuthUser, OptionalAuthUser};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ActiveOfficialContest {
    pub id: i32,
    pub key: String,
    pub name: String,
    pub ends_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TrackedContestItem {
    pub id: i32,
    pub key: String,
    pub name: String,
    pub is_official: bool,
    pub is_priority: bool,
    pub is_registered: bool,
    pub is_virtual: bool,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub status: String,
    pub solved_count: i64,
    pub total_problems: i64,
}

#[derive(Debug, Default, Deserialize)]
pub struct PriorityContestPayload {
    #[serde(default)]
    pub contest_id: Option<i32>,
    #[serde(default)]
    pub contest_key: Option<String>,
}

/// Computes effective personal end timestamp respecting per-user contest time limits.
pub fn compute_effective_end(
    end_time: DateTime<Utc>,
    time_limit_seconds: Option<f64>,
    participation_start_time: Option<DateTime<Utc>>,
    registered_at: DateTime<Utc>,
    start_time: DateTime<Utc>,
) -> DateTime<Utc> {
    if let Some(secs) = time_limit_seconds
        && secs > 0.0
    {
        let p_start = participation_start_time.unwrap_or_else(|| registered_at.max(start_time));
        let window_end = p_start + Duration::milliseconds((secs * 1000.0).round() as i64);
        return end_time.min(window_end);
    }
    end_time
}

/// Staff/admins/moderators/owners never get locked out of other contests.
pub fn is_user_exempt_from_official_lock(user: &AuthUser) -> bool {
    user.is_privileged_admin()
        || user.is_staff
        || matches!(
            user.admin_tier.as_str(),
            "owner" | "super_admin" | "content_admin" | "curator" | "moderator"
        )
}

/// Resolves the user's active live official contest participation, if any.
pub async fn get_active_live_official_contest_for_user(
    pool: &PgPool,
    user: &AuthUser,
) -> Option<ActiveOfficialContest> {
    if is_user_exempt_from_official_lock(user) {
        return None;
    }

    let rows = sqlx::query(
        r#"
        SELECT c.id, c.key, c.name, c.start_time, c.end_time, c.time_limit_seconds,
               cr.participation_start_time, cr.registered_at
        FROM contests c
        JOIN contest_registrations cr ON cr.contest_id = c.id AND cr.user_id = $1
        WHERE c.deleted_at IS NULL
          AND c.is_official = TRUE
          AND cr.is_virtual = FALSE
          AND cr.spectate = FALSE
          AND cr.is_disqualified = FALSE
          AND cr.left_at IS NULL
          AND c.start_time <= NOW()
          AND c.end_time > NOW()
          AND NOT EXISTS (SELECT 1 FROM contest_authors ca WHERE ca.contest_id = c.id AND ca.user_id = $1)
          AND NOT EXISTS (SELECT 1 FROM contest_curators cc WHERE cc.contest_id = c.id AND cc.user_id = $1)
          AND NOT EXISTS (SELECT 1 FROM contest_testers ct WHERE ct.contest_id = c.id AND ct.user_id = $1)
        ORDER BY c.end_time ASC, c.id ASC
        "#,
    )
    .bind(user.id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let now = Utc::now();
    for r in rows {
        let start_time: DateTime<Utc> = r.get("start_time");
        let end_time: DateTime<Utc> = r.get("end_time");
        let time_limit_seconds: Option<f64> = r.get("time_limit_seconds");
        let participation_start_time: Option<DateTime<Utc>> = r.get("participation_start_time");
        let registered_at: DateTime<Utc> = r.get("registered_at");
        let ends_at = compute_effective_end(
            end_time,
            time_limit_seconds,
            participation_start_time,
            registered_at,
            start_time,
        );
        if now < ends_at {
            return Some(ActiveOfficialContest {
                id: r.get("id"),
                key: r.get("key"),
                name: r.get("name"),
                ends_at,
            });
        }
    }
    None
}

pub fn official_lock_forbidden_response(official: &ActiveOfficialContest) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "OFFICIAL_CONTEST_LOCK_ACTIVE",
            "message": "You are currently participating in a live official contest. Other contests are locked until your official contest session ends.",
            "official_contest": official,
        })),
    )
        .into_response()
}

/// Checks if `viewer` is restricted by an active live official contest when accessing `target_contest_id`.
pub async fn enforce_for_contest_id(
    pool: &PgPool,
    viewer: Option<&AuthUser>,
    target_contest_id: i32,
) -> Option<Response> {
    let user = viewer?;
    let official = get_active_live_official_contest_for_user(pool, user).await?;
    if official.id == target_contest_id {
        return None;
    }
    if is_contest_staff_or_curator(pool, target_contest_id, user).await
        || is_contest_role_member(pool, target_contest_id, user.id).await
    {
        return None;
    }
    Some(official_lock_forbidden_response(&official))
}

/// Deterministic sort order: Official live > Priority > Soonest ending > id.
pub fn sort_tracked_contests(items: &mut [TrackedContestItem]) {
    items.sort_by(|a, b| {
        let a_official_live =
            a.is_official && a.is_registered && !a.is_virtual && a.status == "active";
        let b_official_live =
            b.is_official && b.is_registered && !b.is_virtual && b.status == "active";
        b_official_live
            .cmp(&a_official_live)
            .then_with(|| b.is_priority.cmp(&a.is_priority))
            .then_with(|| a.ends_at.cmp(&b.ends_at))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Validates and updates `profiles.priority_contest_id` (max 1 per user).
pub async fn set_user_priority_contest(
    pool: &PgPool,
    user: &AuthUser,
    contest_id: Option<i32>,
    contest_key: Option<&str>,
) -> Result<Option<i32>, Box<Response>> {
    ensure_profile_row(pool, user.id).await;

    let clean_key = contest_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if contest_id.is_none() && clean_key.is_none() {
        sqlx::query("UPDATE profiles SET priority_contest_id = NULL WHERE user_id = $1")
            .bind(user.id)
            .execute(pool)
            .await
            .map_err(|e| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, e)))?;
        return Ok(None);
    }

    let crow = if let Some(cid) = contest_id {
        sqlx::query(
            r#"
            SELECT id, is_public, is_private, is_private_users, is_organization_private,
                   organization_id::bigint AS organization_id, access_code, end_time
            FROM contests
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(cid)
        .fetch_optional(pool)
        .await
    } else {
        sqlx::query(
            r#"
            SELECT id, is_public, is_private, is_private_users, is_organization_private,
                   organization_id::bigint AS organization_id, access_code, end_time
            FROM contests
            WHERE key = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(clean_key.as_deref().unwrap_or(""))
        .fetch_optional(pool)
        .await
    };

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return Err(Box::new(not_found("Contest not found."))),
        Err(e) => return Err(Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))),
    };

    let cid: i32 = c.get("id");
    let end_time: DateTime<Utc> = c.get("end_time");
    if end_time <= Utc::now() {
        return Err(Box::new(bad_req("Cannot pin a contest that has already ended.")));
    }

    let can_view = can_user_view_contest(
        pool,
        cid,
        c.get("is_public"),
        c.get("is_private"),
        c.get("is_private_users"),
        c.get("is_organization_private"),
        c.get("organization_id"),
        &c.get::<String, _>("access_code"),
        Some(user),
        true,
    )
    .await;
    if !can_view {
        return Err(Box::new(forbidden("You do not have access to pin this contest.")));
    }

    sqlx::query("UPDATE profiles SET priority_contest_id = $2 WHERE user_id = $1")
        .bind(user.id)
        .bind(cid)
        .execute(pool)
        .await
        .map_err(|e| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, e)))?;

    Ok(Some(cid))
}

pub async fn update_priority_contest(
    user: AuthUser,
    State(pool): State<PgPool>,
    Json(payload): Json<PriorityContestPayload>,
) -> impl IntoResponse {
    match set_user_priority_contest(
        &pool,
        &user,
        payload.contest_id,
        payload.contest_key.as_deref(),
    )
    .await
    {
        Ok(pid) => Json(serde_json::json!({
            "status": "success",
            "data": { "priority_contest_id": pid }
        }))
        .into_response(),
        Err(resp) => *resp,
    }
}

pub async fn get_active_contests_tracker(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    ensure_profile_row(&pool, user.id).await;
    let lang = resolve_lang(None, &OptionalAuthUser(Some(user.clone())), &headers);

    let priority_contest_id: Option<i32> = sqlx::query_scalar(
        "SELECT priority_contest_id FROM profiles WHERE user_id = $1",
    )
    .bind(user.id)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten()
    .flatten();

    let rows = match sqlx::query(
        r#"
        SELECT c.id, c.key,
               COALESCE(ct.name, c.name) AS name,
               c.is_official,
               c.start_time,
               c.end_time,
               c.time_limit_seconds,
               cr.is_virtual AS reg_is_virtual,
               cr.spectate AS reg_spectate,
               cr.participation_start_time,
               cr.registered_at,
               (cr.contest_id IS NOT NULL) AS is_registered,
               (SELECT COUNT(*) FROM contest_problems cp WHERE cp.contest_id = c.id) AS total_problems,
               (
                   SELECT COUNT(DISTINCT cp.problem_id)
                   FROM contest_problems cp
                   JOIN submissions s ON s.problem_id = cp.problem_id
                   WHERE cp.contest_id = c.id
                     AND s.user_id = $1
                     AND s.contest_id = c.id
                     AND s.status = 'completed'
                     AND s.verdict = 'AC'
               ) AS solved_count
        FROM contests c
        LEFT JOIN judge_contesttranslation ct ON ct.contest_id = c.id AND ct.lang = $2
        LEFT JOIN contest_registrations cr
               ON cr.contest_id = c.id
              AND cr.user_id = $1
              AND active_participant(c.id, $1)
              AND COALESCE(cr.spectate, FALSE) = FALSE
              AND cr.is_disqualified = FALSE
        WHERE c.deleted_at IS NULL
          AND c.end_time > NOW()
          AND (
              (cr.contest_id IS NOT NULL AND (c.start_time <= NOW() OR c.id = $3))
              OR c.id = $3
          )
        "#,
    )
    .bind(user.id)
    .bind(&lang)
    .bind(priority_contest_id)
    .fetch_all(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let now = Utc::now();
    let mut items = Vec::with_capacity(rows.len());
    for r in rows {
        let cid: i32 = r.get("id");
        let start_time: DateTime<Utc> = r.get("start_time");
        let end_time: DateTime<Utc> = r.get("end_time");
        let time_limit_seconds: Option<f64> = r.get("time_limit_seconds");
        let is_registered: bool = r.get("is_registered");
        let is_virtual: bool = r.try_get::<Option<bool>, _>("reg_is_virtual").ok().flatten().unwrap_or(false);
        let participation_start_time: Option<DateTime<Utc>> = r.get("participation_start_time");
        let registered_at: Option<DateTime<Utc>> = r.get("registered_at");

        let ends_at = if is_registered {
            compute_effective_end(
                end_time,
                time_limit_seconds,
                participation_start_time,
                registered_at.unwrap_or(start_time),
                start_time,
            )
        } else {
            end_time
        };

        if now >= ends_at {
            continue;
        }

        let is_priority = priority_contest_id == Some(cid);
        if start_time > now && !is_priority {
            continue;
        }

        let status = if now < start_time {
            "upcoming"
        } else {
            "active"
        };

        items.push(TrackedContestItem {
            id: cid,
            key: r.get("key"),
            name: r.get("name"),
            is_official: r.get("is_official"),
            is_priority,
            is_registered,
            is_virtual,
            start_time,
            end_time,
            ends_at,
            status: status.to_string(),
            solved_count: r.get("solved_count"),
            total_problems: r.get("total_problems"),
        });
    }

    sort_tracked_contests(&mut items);
    let official_lock = get_active_live_official_contest_for_user(&pool, &user).await;

    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({
            "status": "success",
            "data": {
                "priority_contest_id": priority_contest_id,
                "official_lock_contest": official_lock,
                "contests": items,
            }
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn make_user(is_staff: bool, is_superuser: bool, admin_tier: &str) -> AuthUser {
        AuthUser {
            id: 42,
            username: "tester".to_string(),
            email: "tester@example.com".to_string(),
            is_staff,
            is_superuser,
            is_active: true,
            is_banned: false,
            is_muted: false,
            is_verified: true,
            admin_tier: admin_tier.to_string(),
            media_quota_bytes: None,
            storage_quota_bytes: None,
            chat_allow_dm: "everyone".to_string(),
            chat_muted_until: None,
            chat_mute_reason: String::new(),
            permissions: HashSet::new(),
            token: "tok".to_string(),
        }
    }

    #[test]
    fn exempt_roles_bypass_official_lock() {
        assert!(!is_user_exempt_from_official_lock(&make_user(false, false, "none")));
        assert!(is_user_exempt_from_official_lock(&make_user(true, false, "none")));
        assert!(is_user_exempt_from_official_lock(&make_user(false, true, "none")));
        assert!(is_user_exempt_from_official_lock(&make_user(false, false, "owner")));
        assert!(is_user_exempt_from_official_lock(&make_user(false, false, "moderator")));
        assert!(!is_user_exempt_from_official_lock(&make_user(false, false, "admin"))); // note: real admins carry super_admin/is_staff
    }

    #[test]
    fn effective_end_respects_per_user_window() {
        let now = Utc::now();
        let c_start = now - Duration::minutes(30);
        let c_end = now + Duration::hours(3);
        let p_start = now - Duration::minutes(20);
        // 60-minute window ends at now + 40m (< c_end)
        let eff = compute_effective_end(c_end, Some(3600.0), Some(p_start), c_start, c_start);
        assert_eq!(eff, p_start + Duration::minutes(60));
        // Without time limit, uses contest end_time
        let eff2 = compute_effective_end(c_end, None, Some(p_start), c_start, c_start);
        assert_eq!(eff2, c_end);
    }

    #[test]
    fn tracker_sorts_official_then_priority_then_soonest() {
        let now = Utc::now();
        let item = |id: i32, is_official: bool, is_priority: bool, is_reg: bool, is_virt: bool, mins: i64| TrackedContestItem {
            id,
            key: format!("c{id}"),
            name: format!("Contest {id}"),
            is_official,
            is_priority,
            is_registered: is_reg,
            is_virtual: is_virt,
            start_time: now - Duration::minutes(10),
            end_time: now + Duration::minutes(mins),
            ends_at: now + Duration::minutes(mins),
            status: "active".to_string(),
            solved_count: 0,
            total_problems: 3,
        };

        let mut list = vec![
            item(1, false, false, true, false, 15),   // regular sooner
            item(2, false, true, true, false, 90),    // priority
            item(3, true, false, true, true, 5),      // virtual official -> NOT official live lock priority
            item(4, true, false, true, false, 120),   // live official -> MUST BE FIRST
            item(5, false, false, true, false, 10),   // regular even sooner than #1
        ];
        sort_tracked_contests(&mut list);
        let ordered_ids: Vec<i32> = list.iter().map(|x| x.id).collect();
        assert_eq!(ordered_ids, vec![4, 2, 3, 5, 1]);
    }
}
