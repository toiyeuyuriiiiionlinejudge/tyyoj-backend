//! 5-channel realtime chat APIs (`/api/v2/chat/*`, `/api/v2/admin/chat/*`) with
//! authoritative PvP & Contest anti-cheat channel locks, contest clarification isolation,
//! lossless WebP attachments, DM privacy/blocks, anti-spam rate limiting, and audit logs.

use crate::permissions::AuthUser;
use axum::{
    Json,
    extract::{FromRequest, Multipart, Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;
use tyyoj_shared::{
    CHAT_CHANNEL_GLOBAL_KEY, ChatAllowDm, DEFAULT_CHAT_MAX_MESSAGE_LEN,
    DEFAULT_CHAT_RATE_LIMIT_COUNT, DEFAULT_CHAT_RATE_LIMIT_WINDOW_SECS, contest_channel_key,
    dm_channel_key, org_channel_key, pvp_channel_key, validate_chat_message_content,
    validate_chat_reaction_emoji,
};
use uuid::Uuid;

static INMEM_CHAT_RATE: LazyLock<Mutex<HashMap<i32, VecDeque<Instant>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static INMEM_TYPING_THROTTLE: LazyLock<Mutex<HashMap<(i32, Uuid), Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Platform chat configuration stored in `misc_config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatSettings {
    pub chat_enabled: bool,
    pub chat_global_enabled: bool,
    pub chat_dm_enabled: bool,
    pub chat_org_enabled: bool,
    pub chat_pvp_enabled: bool,
    pub chat_contest_enabled: bool,
    pub chat_max_message_len: usize,
    pub chat_rate_limit_count: u32,
    pub chat_rate_limit_window_secs: u64,
}

impl Default for ChatSettings {
    fn default() -> Self {
        Self {
            chat_enabled: true,
            chat_global_enabled: true,
            chat_dm_enabled: true,
            chat_org_enabled: true,
            chat_pvp_enabled: true,
            chat_contest_enabled: true,
            chat_max_message_len: DEFAULT_CHAT_MAX_MESSAGE_LEN,
            chat_rate_limit_count: DEFAULT_CHAT_RATE_LIMIT_COUNT,
            chat_rate_limit_window_secs: DEFAULT_CHAT_RATE_LIMIT_WINDOW_SECS,
        }
    }
}

fn parse_bool_str(raw: &str, default_val: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => true,
        "false" | "0" | "no" | "off" => false,
        _ => default_val,
    }
}

/// Loads live chat toggles and anti-spam limits from `misc_config`.
pub async fn load_chat_settings<'e, E: sqlx::PgExecutor<'e>>(executor: E) -> ChatSettings {
    let rows = sqlx::query(
        r#"
        SELECT key, value
        FROM misc_config
        WHERE key IN (
            'chat_enabled',
            'chat_global_enabled',
            'chat_dm_enabled',
            'chat_org_enabled',
            'chat_pvp_enabled',
            'chat_contest_enabled',
            'chat_max_message_len',
            'chat_rate_limit_count',
            'chat_rate_limit_window_secs'
        )
        "#,
    )
    .fetch_all(executor)
    .await
    .unwrap_or_default();

    let mut cfg = ChatSettings::default();
    for r in rows {
        let key: String = r.get("key");
        let val: String = r.get("value");
        match key.as_str() {
            "chat_enabled" => cfg.chat_enabled = parse_bool_str(&val, true),
            "chat_global_enabled" => cfg.chat_global_enabled = parse_bool_str(&val, true),
            "chat_dm_enabled" => cfg.chat_dm_enabled = parse_bool_str(&val, true),
            "chat_org_enabled" => cfg.chat_org_enabled = parse_bool_str(&val, true),
            "chat_pvp_enabled" => cfg.chat_pvp_enabled = parse_bool_str(&val, true),
            "chat_contest_enabled" => cfg.chat_contest_enabled = parse_bool_str(&val, true),
            "chat_max_message_len" => {
                if let Ok(n) = val.trim().parse::<usize>() {
                    cfg.chat_max_message_len = n.clamp(100, 16000);
                }
            }
            "chat_rate_limit_count" => {
                if let Ok(n) = val.trim().parse::<u32>() {
                    cfg.chat_rate_limit_count = n.clamp(1, 60);
                }
            }
            "chat_rate_limit_window_secs" => {
                if let Ok(n) = val.trim().parse::<u64>() {
                    cfg.chat_rate_limit_window_secs = n.clamp(1, 120);
                }
            }
            _ => {}
        }
    }
    cfg
}

/// Persists chat configuration keys atomically inside an open transaction.
pub async fn persist_chat_settings_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    cfg: &ChatSettings,
) -> Result<(), String> {
    let pairs = [
        (
            "chat_enabled",
            if cfg.chat_enabled { "true" } else { "false" }.to_string(),
        ),
        (
            "chat_global_enabled",
            if cfg.chat_global_enabled {
                "true"
            } else {
                "false"
            }
            .to_string(),
        ),
        (
            "chat_dm_enabled",
            if cfg.chat_dm_enabled { "true" } else { "false" }.to_string(),
        ),
        (
            "chat_org_enabled",
            if cfg.chat_org_enabled {
                "true"
            } else {
                "false"
            }
            .to_string(),
        ),
        (
            "chat_pvp_enabled",
            if cfg.chat_pvp_enabled {
                "true"
            } else {
                "false"
            }
            .to_string(),
        ),
        (
            "chat_contest_enabled",
            if cfg.chat_contest_enabled {
                "true"
            } else {
                "false"
            }
            .to_string(),
        ),
        (
            "chat_max_message_len",
            cfg.chat_max_message_len.clamp(100, 16000).to_string(),
        ),
        (
            "chat_rate_limit_count",
            cfg.chat_rate_limit_count.clamp(1, 60).to_string(),
        ),
        (
            "chat_rate_limit_window_secs",
            cfg.chat_rate_limit_window_secs.clamp(1, 120).to_string(),
        ),
    ];
    for (k, v) in pairs {
        sqlx::query(
            r#"
            INSERT INTO misc_config (key, value, updated_at)
            VALUES ($1, $2, NOW())
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
            "#,
        )
        .bind(k)
        .bind(v)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("Failed saving '{}': {}", k, e))?;
    }
    Ok(())
}

/// Active anti-cheat chat lock state computed authoritatively server-side.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ChatLockStatus {
    pub locked: bool,
    pub code: Option<String>,
    pub lock_reason: Option<String>,
    pub match_id: Option<Uuid>,
    pub contest_id: Option<i32>,
    pub contest_key: Option<String>,
    pub contest_name: Option<String>,
}

/// Evaluates whether `user` is currently locked out of external chat channels
/// (`global`, `dm`, `org`) due to an active PvP 1v1 match or official running contest.
pub async fn check_user_chat_lock(pool: &PgPool, user: &AuthUser) -> ChatLockStatus {
    // 1. Active PvP 1v1 match lock
    let active_match: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT pm.id
        FROM pvp_match_participants pmp
        JOIN pvp_matches pm ON pm.id = pmp.match_id
        WHERE pmp.user_id = $1
          AND pm.status = 'active'
          AND pm.expires_at > NOW()
        ORDER BY pm.started_at DESC
        LIMIT 1
        "#,
    )
    .bind(i64::from(user.id))
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    if let Some(match_id) = active_match {
        return ChatLockStatus {
            locked: true,
            code: Some("CHAT_LOCKED_IN_PVP".to_string()),
            lock_reason: Some("pvp".to_string()),
            match_id: Some(match_id),
            contest_id: None,
            contest_key: None,
            contest_name: None,
        };
    }

    // 2. Active running official/windowed contest lock
    let running_contests = sqlx::query(
        r#"
        SELECT c.id, c.key, c.name, c.organization_id::bigint AS organization_id
        FROM contest_registrations cr
        JOIN contests c ON c.id = cr.contest_id
        WHERE cr.user_id = $1
          AND c.deleted_at IS NULL
          AND COALESCE(c.lock_external_chat, TRUE) = TRUE
          AND COALESCE(cr.spectate, FALSE) = FALSE
          AND COALESCE(cr.is_disqualified, FALSE) = FALSE
          AND (
              (
                  COALESCE(cr.is_virtual, FALSE) = FALSE
                  AND NOW() >= c.start_time
                  AND NOW() < c.end_time
                  AND (
                      cr.participation_start_time IS NULL
                      OR c.time_limit_seconds IS NULL
                      OR NOW() < LEAST(c.end_time, cr.participation_start_time + make_interval(secs => c.time_limit_seconds))
                  )
              )
              OR (
                  cr.is_virtual = TRUE
                  AND cr.virtual_start_time IS NOT NULL
                  AND c.time_limit_seconds IS NOT NULL
                  AND NOW() >= cr.virtual_start_time
                  AND NOW() < (cr.virtual_start_time + make_interval(secs => c.time_limit_seconds))
              )
          )
        ORDER BY c.start_time DESC
        LIMIT 5
        "#,
    )
    .bind(user.id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for c in running_contests {
        let cid: i32 = c.get("id");
        let org_id: Option<i64> = c.get("organization_id");
        if super::contests::can_user_edit_contest(pool, cid, org_id, user).await
            || super::contests::is_contest_role_member(pool, cid, user.id).await
        {
            continue;
        }
        return ChatLockStatus {
            locked: true,
            code: Some("CHAT_LOCKED_IN_CONTEST".to_string()),
            lock_reason: Some("contest".to_string()),
            match_id: None,
            contest_id: Some(cid),
            contest_key: Some(c.get("key")),
            contest_name: Some(c.get("name")),
        };
    }

    ChatLockStatus::default()
}

fn lock_error_response(lock: &ChatLockStatus) -> axum::response::Response {
    if lock.lock_reason.as_deref() == Some("pvp") {
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": "CHAT_LOCKED_IN_PVP",
                "lock_reason": "pvp",
                "match_id": lock.match_id,
                "error": "External chat is locked while your 1v1 PvP match is in progress."
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": "CHAT_LOCKED_IN_CONTEST",
                "lock_reason": "contest",
                "contest_key": lock.contest_key,
                "contest_name": lock.contest_name,
                "error": "External chat is locked while an official contest is running."
            })),
        )
            .into_response()
    }
}

#[derive(Debug, Clone)]
struct ChannelRow {
    id: Uuid,
    channel_type: String,
    channel_key: String,
    title: String,
    organization_id: Option<i32>,
    contest_id: Option<i32>,
    pvp_match_id: Option<Uuid>,
    is_locked: bool,
}

async fn fetch_channel_by_id(
    pool: &PgPool,
    channel_id: Uuid,
) -> Result<Option<ChannelRow>, sqlx::Error> {
    let row = sqlx::query(
        r#"
        SELECT id, channel_type, channel_key, title, organization_id, contest_id,
               pvp_match_id, is_locked
        FROM chat_channels
        WHERE id = $1
        "#,
    )
    .bind(channel_id)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| ChannelRow {
        id: r.get("id"),
        channel_type: r.get("channel_type"),
        channel_key: r.get("channel_key"),
        title: r.get("title"),
        organization_id: r.get("organization_id"),
        contest_id: r.get("contest_id"),
        pvp_match_id: r.get("pvp_match_id"),
        is_locked: r.get("is_locked"),
    }))
}

async fn ensure_global_channel(pool: &PgPool) -> Result<ChannelRow, sqlx::Error> {
    let row = sqlx::query(
        r#"
        INSERT INTO chat_channels (channel_type, channel_key, title)
        VALUES ('global', $1, 'Global Lobby')
        ON CONFLICT (channel_key) DO UPDATE SET title = EXCLUDED.title
        RETURNING id, channel_type, channel_key, title, organization_id, contest_id, pvp_match_id, is_locked
        "#,
    )
    .bind(CHAT_CHANNEL_GLOBAL_KEY)
    .fetch_one(pool)
    .await?;

    Ok(ChannelRow {
        id: row.get("id"),
        channel_type: row.get("channel_type"),
        channel_key: row.get("channel_key"),
        title: row.get("title"),
        organization_id: row.get("organization_id"),
        contest_id: row.get("contest_id"),
        pvp_match_id: row.get("pvp_match_id"),
        is_locked: row.get("is_locked"),
    })
}

async fn ensure_org_channel(
    pool: &PgPool,
    org_id: i32,
    org_name: &str,
) -> Result<ChannelRow, sqlx::Error> {
    let key = org_channel_key(org_id);
    let row = sqlx::query(
        r#"
        INSERT INTO chat_channels (channel_type, channel_key, title, organization_id)
        VALUES ('org', $1, $2, $3)
        ON CONFLICT (channel_key) DO UPDATE SET title = EXCLUDED.title
        RETURNING id, channel_type, channel_key, title, organization_id, contest_id, pvp_match_id, is_locked
        "#,
    )
    .bind(&key)
    .bind(org_name)
    .bind(org_id)
    .fetch_one(pool)
    .await?;

    Ok(ChannelRow {
        id: row.get("id"),
        channel_type: row.get("channel_type"),
        channel_key: row.get("channel_key"),
        title: row.get("title"),
        organization_id: row.get("organization_id"),
        contest_id: row.get("contest_id"),
        pvp_match_id: row.get("pvp_match_id"),
        is_locked: row.get("is_locked"),
    })
}

async fn ensure_pvp_channel(
    pool: &PgPool,
    match_id: Uuid,
    title: &str,
) -> Result<ChannelRow, sqlx::Error> {
    let key = pvp_channel_key(&match_id.to_string());
    let row = sqlx::query(
        r#"
        INSERT INTO chat_channels (channel_type, channel_key, title, pvp_match_id)
        VALUES ('pvp', $1, $2, $3)
        ON CONFLICT (channel_key) DO UPDATE SET title = EXCLUDED.title
        RETURNING id, channel_type, channel_key, title, organization_id, contest_id, pvp_match_id, is_locked
        "#,
    )
    .bind(&key)
    .bind(title)
    .bind(match_id)
    .fetch_one(pool)
    .await?;

    Ok(ChannelRow {
        id: row.get("id"),
        channel_type: row.get("channel_type"),
        channel_key: row.get("channel_key"),
        title: row.get("title"),
        organization_id: row.get("organization_id"),
        contest_id: row.get("contest_id"),
        pvp_match_id: row.get("pvp_match_id"),
        is_locked: row.get("is_locked"),
    })
}

async fn ensure_contest_channel(
    pool: &PgPool,
    contest_id: i32,
    contest_name: &str,
) -> Result<ChannelRow, sqlx::Error> {
    let key = contest_channel_key(contest_id);
    let row = sqlx::query(
        r#"
        INSERT INTO chat_channels (channel_type, channel_key, title, contest_id)
        VALUES ('contest', $1, $2, $3)
        ON CONFLICT (channel_key) DO UPDATE SET title = EXCLUDED.title
        RETURNING id, channel_type, channel_key, title, organization_id, contest_id, pvp_match_id, is_locked
        "#,
    )
    .bind(&key)
    .bind(contest_name)
    .bind(contest_id)
    .fetch_one(pool)
    .await?;

    Ok(ChannelRow {
        id: row.get("id"),
        channel_type: row.get("channel_type"),
        channel_key: row.get("channel_key"),
        title: row.get("title"),
        organization_id: row.get("organization_id"),
        contest_id: row.get("contest_id"),
        pvp_match_id: row.get("pvp_match_id"),
        is_locked: row.get("is_locked"),
    })
}

#[derive(Debug, Clone)]
struct ChannelAccessContext {
    channel: ChannelRow,
    is_moderator: bool,
    is_contest_organizer: bool,
    effective_contest_mode: String,
    contest_key: Option<String>,
    contest_end_time: Option<DateTime<Utc>>,
    lock_external_chat: bool,
    dm_peer_id: Option<i32>,
}

async fn has_shared_org(pool: &PgPool, user_a: i32, user_b: i32) -> bool {
    sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM organization_members om1
            JOIN organization_members om2 ON om1.organization_id = om2.organization_id
            WHERE om1.user_id = $1 AND om2.user_id = $2
        )
        "#,
    )
    .bind(user_a)
    .bind(user_b)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

async fn users_blocked_either_way(pool: &PgPool, user_a: i32, user_b: i32) -> bool {
    sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM chat_user_blocks
            WHERE (blocker_user_id = $1 AND blocked_user_id = $2)
               OR (blocker_user_id = $2 AND blocked_user_id = $1)
        )
        "#,
    )
    .bind(user_a)
    .bind(user_b)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

fn parse_dm_peer_id(channel_key: &str, my_id: i32) -> Option<i32> {
    let rest = channel_key.strip_prefix("dm:")?;
    let mut parts = rest.split(':');
    let a = parts.next()?.parse::<i32>().ok()?;
    let b = parts.next()?.parse::<i32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    if a == my_id {
        Some(b)
    } else if b == my_id {
        Some(a)
    } else {
        None
    }
}

async fn authorize_channel(
    pool: &PgPool,
    user: &AuthUser,
    channel_id: Uuid,
    settings: &ChatSettings,
    lock: &ChatLockStatus,
    for_send: bool,
) -> Result<ChannelAccessContext, Box<axum::response::Response>> {
    if !settings.chat_enabled && !user.is_privileged_admin() {
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                Json(json!({ "code": "CHAT_DISABLED", "error": "Chat is currently disabled by administrators." })),
            )
                .into_response(),
        ));
    }

    let channel = match fetch_channel_by_id(pool, channel_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Err(Box::new(
                crate::error::sanitized_error(StatusCode::NOT_FOUND, "Chat channel not found")
                    .into_response(),
            ));
        }
        Err(e) => {
            return Err(Box::new(
                crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            ));
        }
    };

    let type_enabled = match channel.channel_type.as_str() {
        "global" => settings.chat_global_enabled,
        "dm" => settings.chat_dm_enabled,
        "org" => settings.chat_org_enabled,
        "pvp" => settings.chat_pvp_enabled,
        "contest" => settings.chat_contest_enabled,
        _ => false,
    };
    if !type_enabled && !user.is_privileged_admin() {
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                Json(json!({ "code": "CHAT_CHANNEL_DISABLED", "error": "This chat channel type is disabled." })),
            )
                .into_response(),
        ));
    }

    // Authoritative PvP & Contest anti-cheat lock enforcement
    if lock.locked {
        let allowed = match lock.lock_reason.as_deref() {
            Some("pvp") => channel.channel_type == "pvp" && channel.pvp_match_id == lock.match_id,
            Some("contest") => {
                channel.channel_type == "contest" && channel.contest_id == lock.contest_id
            }
            _ => false,
        };
        if !allowed {
            return Err(Box::new(lock_error_response(lock)));
        }
    }

    if for_send && channel.is_locked && !user.is_privileged_admin() {
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                Json(json!({ "code": "CHAT_CHANNEL_LOCKED", "error": "This chat channel is locked." })),
            )
                .into_response(),
        ));
    }

    let mut is_moderator = user.is_privileged_admin();
    let mut is_contest_organizer = user.is_privileged_admin();
    let mut effective_contest_mode = "open".to_string();
    let mut contest_key = None;
    let mut contest_end_time = None;
    let mut lock_external_chat = false;
    let mut dm_peer_id = None;

    match channel.channel_type.as_str() {
        "global" => {}
        "dm" => {
            let peer_id = parse_dm_peer_id(&channel.channel_key, user.id).ok_or_else(|| {
                Box::new(
                    crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "Not a participant in this DM channel",
                    )
                    .into_response(),
                )
            })?;
            let is_member: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM chat_channel_members WHERE channel_id = $1 AND user_id = $2)",
            )
            .bind(channel.id)
            .bind(user.id)
            .fetch_one(pool)
            .await
            .unwrap_or(false);
            if !is_member {
                return Err(Box::new(
                    crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "Not a participant in this DM channel",
                    )
                    .into_response(),
                ));
            }
            if for_send && users_blocked_either_way(pool, user.id, peer_id).await {
                return Err(Box::new(
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "code": "CHAT_USER_BLOCKED",
                            "error": "Direct messaging is blocked between these accounts."
                        })),
                    )
                        .into_response(),
                ));
            }
            dm_peer_id = Some(peer_id);
        }
        "org" => {
            let org_id = channel.organization_id.ok_or_else(|| {
                Box::new(
                    crate::error::sanitized_error(StatusCode::NOT_FOUND, "Organization missing")
                        .into_response(),
                )
            })?;
            let is_member = super::organizations::is_org_member_user(pool, org_id, user.id).await;
            let is_org_admin = super::organizations::is_org_admin_user(pool, org_id, user).await;
            if !is_member && !is_org_admin && !user.is_privileged_admin() {
                return Err(Box::new(
                    crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "Organization membership required for organization chat",
                    )
                    .into_response(),
                ));
            }
            is_moderator = is_moderator || is_org_admin;
        }
        "pvp" => {
            let match_id = channel.pvp_match_id.ok_or_else(|| {
                Box::new(
                    crate::error::sanitized_error(StatusCode::NOT_FOUND, "PvP match missing")
                        .into_response(),
                )
            })?;
            let is_participant: bool = match sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pvp_match_participants WHERE match_id = $1 AND user_id = $2)",
            )
            .bind(match_id)
            .bind(i64::from(user.id))
            .fetch_one(pool)
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    tracing::error!(error = %e, match_id = %match_id, user_id = user.id, "Failed checking PvP chat participation");
                    false
                }
            };
            if !is_participant && !user.is_privileged_admin() {
                return Err(Box::new(
                    crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "Only match participants may access this PvP chat channel",
                    )
                    .into_response(),
                ));
            }
        }
        "contest" => {
            let cid = channel.contest_id.ok_or_else(|| {
                Box::new(
                    crate::error::sanitized_error(StatusCode::NOT_FOUND, "Contest missing")
                        .into_response(),
                )
            })?;
            let crow = sqlx::query(
                r#"
                SELECT id, key, start_time, end_time, is_public, is_private, is_private_users,
                       is_organization_private, organization_id::bigint AS organization_id,
                       access_code, COALESCE(lock_external_chat, TRUE) AS lock_external_chat,
                       COALESCE(contest_chat_mode, 'clarification_only') AS contest_chat_mode
                FROM contests
                WHERE id = $1 AND deleted_at IS NULL
                "#,
            )
            .bind(cid)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .ok_or_else(|| {
                Box::new(
                    crate::error::sanitized_error(StatusCode::NOT_FOUND, "Contest not found")
                        .into_response(),
                )
            })?;

            let org_id: Option<i64> = crow.get("organization_id");
            let ckey: String = crow.get("key");
            let end_time: DateTime<Utc> = crow.get("end_time");
            let raw_mode: String = crow.get("contest_chat_mode");
            let lock_ext: bool = crow.get("lock_external_chat");
            let access_code: String = crow.get("access_code");

            let can_view = (super::contests::active(pool, cid, user.id).await
                || super::contests::can_user_edit_contest(pool, cid, org_id, user).await
                || super::contests::is_contest_role_member(pool, cid, user.id).await)
                && super::contests::can_user_view_contest(
                    pool,
                    cid,
                    crow.get("is_public"),
                    crow.get("is_private"),
                    crow.get("is_private_users"),
                    crow.get("is_organization_private"),
                    org_id,
                    &access_code,
                    Some(user),
                    true,
                )
                .await;

            if !can_view {
                return Err(Box::new(
                    crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "You do not have access to this contest chat",
                    )
                    .into_response(),
                ));
            }

            let organizer = super::contests::can_user_edit_contest(pool, cid, org_id, user).await
                || super::contests::is_contest_role_member(pool, cid, user.id).await
                || user.is_privileged_admin()
                || user.is_staff;
            is_contest_organizer = organizer;
            is_moderator = is_moderator || organizer;
            contest_key = Some(ckey);
            contest_end_time = Some(end_time);
            lock_external_chat = lock_ext;
            effective_contest_mode = if Utc::now() < end_time && raw_mode == "clarification_only" {
                "clarification_only".to_string()
            } else {
                "open".to_string()
            };
        }
        _ => {
            return Err(Box::new(
                crate::error::sanitized_error(StatusCode::NOT_FOUND, "Unknown channel type")
                    .into_response(),
            ));
        }
    }

    Ok(ChannelAccessContext {
        channel,
        is_moderator,
        is_contest_organizer,
        effective_contest_mode,
        contest_key,
        contest_end_time,
        lock_external_chat,
        dm_peer_id,
    })
}

async fn check_active_mute(
    pool: &PgPool,
    user_id: i32,
    channel_id: Option<Uuid>,
) -> Option<(Option<DateTime<Utc>>, String)> {
    if let Ok(Some(row)) = sqlx::query(
        r#"
        SELECT expires_at, reason
        FROM chat_mutes
        WHERE user_id = $1
          AND lifted_at IS NULL
          AND (expires_at IS NULL OR expires_at > NOW())
          AND (channel_id IS NULL OR ($2::uuid IS NOT NULL AND channel_id = $2))
        ORDER BY expires_at IS NULL DESC, expires_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(channel_id)
    .fetch_optional(pool)
    .await
    {
        return Some((
            row.get::<Option<DateTime<Utc>>, _>("expires_at"),
            row.get::<String, _>("reason"),
        ));
    }

    if let Ok(Some(row)) = sqlx::query(
        r#"
        SELECT chat_muted_until, COALESCE(chat_mute_reason, '') AS chat_mute_reason
        FROM users
        WHERE id = $1 AND chat_muted_until IS NOT NULL AND chat_muted_until > NOW()
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    {
        return Some((
            row.get::<Option<DateTime<Utc>>, _>("chat_muted_until"),
            row.get::<String, _>("chat_mute_reason"),
        ));
    }

    None
}

async fn check_chat_rate_limit(user_id: i32, max_count: u32, window_secs: u64) -> Result<(), u64> {
    if let Some(mut conn) = crate::utils::redis_cache::get_redis_conn().await {
        let key = format!("tyyoj:rl:chat:u:{}", user_id);
        let count_res: redis::RedisResult<i64> =
            redis::cmd("INCR").arg(&key).query_async(&mut conn).await;
        if let Ok(count) = count_res {
            if count == 1 {
                let _: redis::RedisResult<()> = redis::cmd("EXPIRE")
                    .arg(&key)
                    .arg(window_secs as i64)
                    .query_async(&mut conn)
                    .await;
            }
            if count > max_count as i64 {
                let ttl: i64 = redis::cmd("TTL")
                    .arg(&key)
                    .query_async(&mut conn)
                    .await
                    .unwrap_or(window_secs as i64);
                return Err(ttl.max(1) as u64);
            }
            return Ok(());
        }
    }

    let mut guard = match INMEM_CHAT_RATE.lock() {
        Ok(g) => g,
        Err(_) => return Ok(()),
    };
    let now = Instant::now();
    let window = std::time::Duration::from_secs(window_secs.max(1));
    let queue = guard.entry(user_id).or_default();
    while let Some(&front) = queue.front() {
        if now.duration_since(front) >= window {
            queue.pop_front();
        } else {
            break;
        }
    }
    if queue.len() >= max_count as usize {
        let wait = queue
            .front()
            .map(|front| {
                window
                    .saturating_sub(now.duration_since(*front))
                    .as_secs()
                    .max(1)
            })
            .unwrap_or(window_secs);
        return Err(wait);
    }
    queue.push_back(now);
    Ok(())
}

/// Fetches currently online user IDs from Redis ZSET `tyyoj:online_users` (`score > now_ms`).
pub async fn fetch_online_user_ids_set() -> HashSet<i32> {
    let mut out = HashSet::new();
    let Some(mut conn) = crate::utils::redis_cache::get_redis_conn().await else {
        return out;
    };
    let now_ms = Utc::now().timestamp_millis();
    let _: redis::RedisResult<()> = redis::cmd("ZREMRANGEBYSCORE")
        .arg("tyyoj:online_users")
        .arg("-inf")
        .arg(now_ms)
        .query_async(&mut conn)
        .await;
    let members: Vec<String> = redis::cmd("ZRANGEBYSCORE")
        .arg("tyyoj:online_users")
        .arg(now_ms)
        .arg("+inf")
        .query_async(&mut conn)
        .await
        .unwrap_or_default();
    for m in members {
        if let Ok(uid) = m.trim().parse::<i32>() {
            out.insert(uid);
        }
    }
    out
}

async fn hydrate_chat_messages(
    pool: &PgPool,
    rows: Vec<sqlx::postgres::PgRow>,
    viewer_id: i32,
) -> Vec<Value> {
    if rows.is_empty() {
        return Vec::new();
    }

    let msg_ids: Vec<i64> = rows.iter().map(|r| r.get("id")).collect();
    let reaction_rows = sqlx::query(
        r#"
        SELECT message_id, emoji, COUNT(*)::bigint AS cnt,
               BOOL_OR(user_id = $2) AS my_reacted
        FROM chat_message_reactions
        WHERE message_id = ANY($1)
        GROUP BY message_id, emoji
        ORDER BY MIN(created_at) ASC
        "#,
    )
    .bind(&msg_ids)
    .bind(viewer_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut reaction_map: HashMap<i64, Vec<Value>> = HashMap::new();
    for rr in reaction_rows {
        let mid: i64 = rr.get("message_id");
        reaction_map.entry(mid).or_default().push(json!({
            "emoji": rr.get::<String, _>("emoji"),
            "count": rr.get::<i64, _>("cnt"),
            "me": rr.get::<bool, _>("my_reacted"),
        }));
    }

    let reply_ids: Vec<i64> = rows
        .iter()
        .filter_map(|r| r.get::<Option<i64>, _>("reply_to_message_id"))
        .collect();
    let mut reply_map: HashMap<i64, Value> = HashMap::new();
    if !reply_ids.is_empty() {
        let rep_rows = sqlx::query(
            r#"
            SELECT cm.id, cm.sender_user_id, cm.content, cm.attachment_media_id, cm.deleted_at,
                   COALESCE(u.username, 'system') AS sender_username,
                   COALESCE(NULLIF(p.display_name_override, ''), u.username, 'system') AS sender_display_name
            FROM chat_messages cm
            LEFT JOIN users u ON u.id = cm.sender_user_id
            LEFT JOIN profiles p ON p.user_id = u.id
            WHERE cm.id = ANY($1)
            "#,
        )
        .bind(&reply_ids)
        .fetch_all(pool)
        .await
        .unwrap_or_default();

        for rr in rep_rows {
            let rid: i64 = rr.get("id");
            let deleted: Option<DateTime<Utc>> = rr.get("deleted_at");
            let raw_content: String = rr.get("content");
            let snippet: String = if deleted.is_some() {
                String::new()
            } else {
                raw_content.chars().take(120).collect()
            };
            reply_map.insert(
                rid,
                json!({
                    "id": rid,
                    "sender_user_id": rr.get::<Option<i32>, _>("sender_user_id"),
                    "sender_username": rr.get::<String, _>("sender_username"),
                    "sender_display_name": rr.get::<String, _>("sender_display_name"),
                    "content": snippet,
                    "has_attachment": rr.get::<Option<String>, _>("attachment_media_id").is_some(),
                    "is_deleted": deleted.is_some(),
                }),
            );
        }
    }

    rows.into_iter()
        .map(|r| {
            let id: i64 = r.get("id");
            let deleted_at: Option<DateTime<Utc>> = r.get("deleted_at");
            let is_deleted = deleted_at.is_some();
            let reply_id: Option<i64> = r.get("reply_to_message_id");
            let sender_uid: Option<i32> = r.get("sender_user_id");
            let sender_tier: String = r.get("sender_admin_tier");
            let att_id: Option<String> = r.get("attachment_media_id");
            let att_url: Option<String> = r.get("attachment_url");
            let attachment = if !is_deleted && (att_id.is_some() || att_url.is_some()) {
                Some(json!({
                    "media_id": att_id,
                    "url": att_url,
                    "width": r.get::<i32, _>("attachment_width"),
                    "height": r.get::<i32, _>("attachment_height"),
                    "is_animated": r.get::<bool, _>("attachment_is_animated"),
                    "mime_type": "image/webp",
                }))
            } else {
                None
            };

            json!({
                "id": id,
                "channel_id": r.get::<Uuid, _>("channel_id"),
                "sender_user_id": sender_uid,
                "sender": sender_uid.map(|uid| json!({
                    "id": uid,
                    "username": r.get::<String, _>("sender_username"),
                    "display_name": r.get::<String, _>("sender_display_name"),
                    "avatar_url": r.get::<String, _>("sender_avatar_url"),
                    "is_verified": r.get::<bool, _>("sender_is_verified"),
                    "is_staff": r.get::<bool, _>("sender_is_staff"),
                    "admin_tier": sender_tier,
                })),
                "visibility": r.get::<String, _>("visibility"),
                "clarification_owner_id": r.get::<Option<i32>, _>("clarification_owner_id"),
                "reply_to_message_id": reply_id,
                "reply_to": reply_id.and_then(|rid| reply_map.get(&rid).cloned()),
                "content": if is_deleted { String::new() } else { r.get::<String, _>("content") },
                "attachment": attachment,
                "reactions": reaction_map.remove(&id).unwrap_or_default(),
                "is_pinned": r.get::<bool, _>("is_pinned"),
                "edited_at": r.get::<Option<DateTime<Utc>>, _>("edited_at"),
                "deleted_at": deleted_at,
                "is_deleted": is_deleted,
                "created_at": r.get::<DateTime<Utc>, _>("created_at"),
            })
        })
        .collect()
}

async fn fetch_single_hydrated_message(
    pool: &PgPool,
    message_id: i64,
    viewer_id: i32,
) -> Option<Value> {
    let rows = sqlx::query(
        r#"
        SELECT cm.id, cm.channel_id, cm.sender_user_id, cm.visibility, cm.clarification_owner_id,
               cm.reply_to_message_id, cm.content, cm.attachment_media_id, cm.attachment_url,
               cm.attachment_width, cm.attachment_height, cm.attachment_is_animated,
               cm.is_pinned, cm.edited_at, cm.deleted_at, cm.created_at,
               COALESCE(u.username, '') AS sender_username,
               COALESCE(NULLIF(p.display_name_override, ''), u.username, '') AS sender_display_name,
               COALESCE(p.avatar_url, '') AS sender_avatar_url,
               COALESCE(u.is_verified, FALSE) AS sender_is_verified,
               COALESCE(u.is_staff, FALSE) AS sender_is_staff,
               COALESCE(u.admin_tier, 'none') AS sender_admin_tier
        FROM chat_messages cm
        LEFT JOIN users u ON u.id = cm.sender_user_id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE cm.id = $1
        "#,
    )
    .bind(message_id)
    .fetch_all(pool)
    .await
    .ok()?;
    hydrate_chat_messages(pool, rows, viewer_id)
        .await
        .into_iter()
        .next()
}

/// `GET /api/v2/chat/bootstrap` — returns lock status, settings, quota, online users,
/// and all accessible channels across all 5 scopes with unread counts and peer metadata.
pub async fn get_chat_bootstrap(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;
    let media_quota = super::media::fetch_user_media_quota_summary(&pool, &user).await;
    let online_ids = fetch_online_user_ids_set().await;
    let active_mute = check_active_mute(&pool, user.id, None).await;

    let mut channels_json: Vec<Value> = Vec::new();
    let mut seen_ids: HashSet<Uuid> = HashSet::new();

    // 1. Global Lobby
    if let Ok(global_ch) = ensure_global_channel(&pool).await {
        seen_ids.insert(global_ch.id);
        let _ = sqlx::query(
            "INSERT INTO chat_channel_members (channel_id, user_id) VALUES ($1, $2) ON CONFLICT (channel_id, user_id) DO NOTHING",
        )
        .bind(global_ch.id)
        .bind(user.id)
        .execute(&pool)
        .await;
    }

    // 2. Ensure User Organization Channels
    let org_rows = sqlx::query(
        r#"
        SELECT DISTINCT o.id, o.name
        FROM organizations o
        LEFT JOIN organization_members om ON om.organization_id = o.id AND om.user_id = $1
        LEFT JOIN organization_admins oa ON oa.organization_id = o.id AND oa.user_id = $1
        WHERE om.user_id IS NOT NULL OR oa.user_id IS NOT NULL
        ORDER BY o.name ASC
        LIMIT 50
        "#,
    )
    .bind(user.id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();
    for orow in org_rows {
        let oid: i32 = orow.get("id");
        let oname: String = orow.get("name");
        if let Ok(ch) = ensure_org_channel(&pool, oid, &oname).await {
            seen_ids.insert(ch.id);
            let _ = sqlx::query(
                "INSERT INTO chat_channel_members (channel_id, user_id) VALUES ($1, $2) ON CONFLICT (channel_id, user_id) DO NOTHING",
            )
            .bind(ch.id)
            .bind(user.id)
            .execute(&pool)
            .await;
        }
    }

    // 3. Ensure Active PvP Match Channels for caller
    let pvp_rows = sqlx::query(
        r#"
        SELECT pm.id, COALESCE(pr.code, 'Arena') AS problem_code
        FROM pvp_match_participants pmp
        JOIN pvp_matches pm ON pm.id = pmp.match_id
        JOIN problems pr ON pr.id = pm.problem_id
        WHERE pmp.user_id = $1 AND (pm.status = 'active' OR pm.started_at > NOW() - INTERVAL '1 day')
        ORDER BY pm.started_at DESC
        LIMIT 10
        "#,
    )
    .bind(i64::from(user.id))
    .fetch_all(&pool)
    .await
    .unwrap_or_default();
    for prow in pvp_rows {
        let mid: Uuid = prow.get("id");
        let pcode: String = prow.get("problem_code");
        if let Ok(ch) = ensure_pvp_channel(&pool, mid, &format!("PvP 1v1 • {}", pcode)).await {
            seen_ids.insert(ch.id);
            let _ = sqlx::query(
                "INSERT INTO chat_channel_members (channel_id, user_id) VALUES ($1, $2) ON CONFLICT (channel_id, user_id) DO NOTHING",
            )
            .bind(ch.id)
            .bind(user.id)
            .execute(&pool)
            .await;
        }
    }

    // 4. Ensure Registered/Managed Contest Channels
    let contest_rows = sqlx::query(
        r#"
        SELECT DISTINCT c.id, c.name, c.start_time
        FROM contests c
        LEFT JOIN contest_registrations cr ON cr.contest_id = c.id AND cr.user_id = $1 AND active_participant(c.id,$1)
        LEFT JOIN contest_authors ca ON ca.contest_id = c.id AND ca.user_id = $1
        LEFT JOIN contest_curators cc ON cc.contest_id = c.id AND cc.user_id = $1
        LEFT JOIN contest_testers ct ON ct.contest_id = c.id AND ct.user_id = $1
        WHERE c.deleted_at IS NULL
          AND (cr.user_id IS NOT NULL OR ca.user_id IS NOT NULL OR cc.user_id IS NOT NULL OR ct.user_id IS NOT NULL)
        ORDER BY c.start_time DESC
        LIMIT 25
        "#,
    )
    .bind(user.id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();
    for crow in contest_rows {
        let cid: i32 = crow.get("id");
        let cname: String = crow.get("name");
        if let Ok(ch) = ensure_contest_channel(&pool, cid, &cname).await {
            seen_ids.insert(ch.id);
            let _ = sqlx::query(
                "INSERT INTO chat_channel_members (channel_id, user_id) VALUES ($1, $2) ON CONFLICT (channel_id, user_id) DO NOTHING",
            )
            .bind(ch.id)
            .bind(user.id)
            .execute(&pool)
            .await;
        }
    }

    // Load all caller channels + peer metadata & unread counts cleanly
    let ch_rows = sqlx::query(
        r#"
        SELECT ch.id, ch.channel_type, ch.channel_key, ch.title,
               ch.organization_id, ch.contest_id, ch.pvp_match_id, ch.is_locked,
               ch.created_at, ch.last_message_at,
               COALESCE(cm.last_read_message_id, 0) AS last_read_message_id,
               o.slug AS org_slug,
               c.key AS contest_key,
               c.end_time AS contest_end_time,
               COALESCE(c.lock_external_chat, TRUE) AS contest_lock_external,
               COALESCE(c.contest_chat_mode, 'clarification_only') AS contest_chat_mode,
               COALESCE((
                   SELECT COUNT(*)::bigint
                   FROM chat_messages msg
                   WHERE msg.channel_id = ch.id
                     AND msg.id > COALESCE(cm.last_read_message_id, 0)
                     AND msg.deleted_at IS NULL
                     AND COALESCE(msg.sender_user_id, -1) <> $1
                     AND (
                         ch.channel_type <> 'contest'
                         OR COALESCE(c.contest_chat_mode, 'clarification_only') = 'open'
                         OR NOW() >= COALESCE(c.end_time, NOW())
                         OR msg.visibility = 'announcement'
                         OR msg.clarification_owner_id = $1
                         OR $2 = TRUE
                     )
               ), 0)::bigint AS unread_count,
               (
                   SELECT msg2.content
                   FROM chat_messages msg2
                   WHERE msg2.channel_id = ch.id
                     AND msg2.deleted_at IS NULL
                     AND (
                         ch.channel_type <> 'contest'
                         OR msg2.visibility IN ('public', 'announcement')
                         OR msg2.clarification_owner_id = $1
                         OR $2 = TRUE
                     )
                   ORDER BY msg2.id DESC
                   LIMIT 1
               ) AS last_preview
        FROM chat_channels ch
        JOIN chat_channel_members cm ON cm.channel_id = ch.id AND cm.user_id = $1
        LEFT JOIN organizations o ON o.id = ch.organization_id
        LEFT JOIN contests c ON c.id = ch.contest_id
        WHERE (ch.contest_id IS NULL OR c.deleted_at IS NULL)
        ORDER BY
            CASE ch.channel_type
                WHEN 'pvp' THEN 1
                WHEN 'contest' THEN 2
                WHEN 'global' THEN 3
                WHEN 'dm' THEN 4
                ELSE 5
            END,
            COALESCE(ch.last_message_at, ch.created_at) DESC
        LIMIT 120
        "#,
    )
    .bind(user.id)
    .bind(user.is_privileged_admin())
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let mut dm_peer_ids: Vec<i32> = Vec::new();
    for r in &ch_rows {
        let ctype: String = r.get("channel_type");
        let ckey: String = r.get("channel_key");
        if ctype == "dm"
            && let Some(pid) = parse_dm_peer_id(&ckey, user.id)
        {
            dm_peer_ids.push(pid);
        }
    }

    let mut peer_map: HashMap<i32, Value> = HashMap::new();
    if !dm_peer_ids.is_empty() {
        let peers = sqlx::query(
            r#"
            SELECT u.id, u.username, u.is_verified, u.is_staff, COALESCE(u.admin_tier, 'none') AS admin_tier,
                   COALESCE(NULLIF(p.display_name_override, ''), u.username) AS display_name,
                   COALESCE(p.avatar_url, '') AS avatar_url
            FROM users u
            LEFT JOIN profiles p ON p.user_id = u.id
            WHERE u.id = ANY($1)
            "#,
        )
        .bind(&dm_peer_ids)
        .fetch_all(&pool)
        .await
        .unwrap_or_default();

        for pr in peers {
            let pid: i32 = pr.get("id");
            peer_map.insert(
                pid,
                json!({
                    "id": pid,
                    "username": pr.get::<String, _>("username"),
                    "display_name": pr.get::<String, _>("display_name"),
                    "avatar_url": pr.get::<String, _>("avatar_url"),
                    "is_verified": pr.get::<bool, _>("is_verified"),
                    "is_staff": pr.get::<bool, _>("is_staff"),
                    "admin_tier": pr.get::<String, _>("admin_tier"),
                    "is_online": online_ids.contains(&pid),
                }),
            );
        }
    }

    let mut unread_total: i64 = 0;
    for r in ch_rows {
        let cid: Uuid = r.get("id");
        let ctype: String = r.get("channel_type");
        let ckey: String = r.get("channel_key");
        let unread: i64 = r.get("unread_count");

        let blocked_by_lock = lock.locked
            && match lock.lock_reason.as_deref() {
                Some("pvp") => {
                    !(ctype == "pvp" && r.get::<Option<Uuid>, _>("pvp_match_id") == lock.match_id)
                }
                Some("contest") => {
                    !(ctype == "contest"
                        && r.get::<Option<i32>, _>("contest_id") == lock.contest_id)
                }
                _ => false,
            };
        if !blocked_by_lock {
            unread_total += unread;
        }

        let peer = if ctype == "dm" {
            parse_dm_peer_id(&ckey, user.id).and_then(|pid| peer_map.get(&pid).cloned())
        } else {
            None
        };
        let contest_end: Option<DateTime<Utc>> = r.get("contest_end_time");
        let raw_cmode: String = r.get("contest_chat_mode");
        let eff_cmode =
            if contest_end.is_some_and(|e| Utc::now() < e) && raw_cmode == "clarification_only" {
                "clarification_only"
            } else {
                "open"
            };

        channels_json.push(json!({
            "id": cid,
            "channel_type": ctype,
            "channel_key": ckey,
            "title": r.get::<String, _>("title"),
            "organization_id": r.get::<Option<i32>, _>("organization_id"),
            "org_slug": r.get::<Option<String>, _>("org_slug"),
            "contest_id": r.get::<Option<i32>, _>("contest_id"),
            "contest_key": r.get::<Option<String>, _>("contest_key"),
            "contest_end_time": contest_end,
            "lock_external_chat": r.get::<bool, _>("contest_lock_external"),
            "contest_chat_mode": eff_cmode,
            "pvp_match_id": r.get::<Option<Uuid>, _>("pvp_match_id"),
            "is_locked": r.get::<bool, _>("is_locked"),
            "blocked_by_lock": blocked_by_lock,
            "last_message_at": r.get::<Option<DateTime<Utc>>, _>("last_message_at"),
            "last_read_message_id": r.get::<i64, _>("last_read_message_id"),
            "unread_count": unread,
            "last_preview": r.get::<Option<String>, _>("last_preview").unwrap_or_default(),
            "peer": peer,
        }));
    }

    let (muted_until, mute_reason) = active_mute.unwrap_or((None, String::new()));
    let online_vec: Vec<i32> = online_ids.into_iter().collect();

    let payload = json!({
        "lock_status": lock,
        "unread_total": unread_total,
        "muted_until": muted_until,
        "mute_reason": mute_reason,
        "allow_dm": user.chat_allow_dm,
        "is_verified": user.is_verified,
        "can_upload_images": user.is_verified || user.is_staff || user.is_superuser || user.admin_tier != "none",
        "media_quota": media_quota,
        "settings": settings,
        "online_user_ids": online_vec,
        "channels": channels_json,
    });

    Json(json!({
        "status": "success",
        "lock_status": payload["lock_status"],
        "unread_total": payload["unread_total"],
        "muted_until": payload["muted_until"],
        "mute_reason": payload["mute_reason"],
        "allow_dm": payload["allow_dm"],
        "is_verified": payload["is_verified"],
        "media_quota": payload["media_quota"],
        "settings": payload["settings"],
        "online_user_ids": payload["online_user_ids"],
        "channels": payload["channels"],
        "data": payload,
    }))
    .into_response()
}

/// `GET /api/v2/chat/contest/{key}/channel` — resolves or initializes a contest's chat channel.
pub async fn get_contest_chat_channel(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let crow = sqlx::query(
        r#"
        SELECT id, key, name, start_time, end_time, is_public, is_private, is_private_users,
               is_organization_private, organization_id::bigint AS organization_id, access_code,
               COALESCE(lock_external_chat, TRUE) AS lock_external_chat,
               COALESCE(contest_chat_mode, 'clarification_only') AS contest_chat_mode
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let r = match crow {
        Ok(Some(row)) => row,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Contest not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let cid: i32 = r.get("id");
    let cname: String = r.get("name");
    let org_id: Option<i64> = r.get("organization_id");
    let access_code: String = r.get("access_code");
    let can_view = (super::contests::active(&pool, cid, user.id).await
        || super::contests::can_user_edit_contest(&pool, cid, org_id, &user).await
        || super::contests::is_contest_role_member(&pool, cid, user.id).await)
        && super::contests::can_user_view_contest(
            &pool,
            cid,
            r.get("is_public"),
            r.get("is_private"),
            r.get("is_private_users"),
            r.get("is_organization_private"),
            org_id,
            &access_code,
            Some(&user),
            true,
        )
        .await;
    if !can_view {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Access denied to contest chat channel",
        )
        .into_response();
    }

    let channel = match ensure_contest_channel(&pool, cid, &cname).await {
        Ok(ch) => ch,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let _ = sqlx::query(
        "INSERT INTO chat_channel_members (channel_id, user_id) VALUES ($1, $2) ON CONFLICT (channel_id, user_id) DO NOTHING",
    )
    .bind(channel.id)
    .bind(user.id)
    .execute(&pool)
    .await;

    let end_time: DateTime<Utc> = r.get("end_time");
    let raw_mode: String = r.get("contest_chat_mode");
    let effective_mode = if Utc::now() < end_time && raw_mode == "clarification_only" {
        "clarification_only"
    } else {
        "open"
    };
    let is_organizer = super::contests::can_user_edit_contest(&pool, cid, org_id, &user).await
        || super::contests::is_contest_role_member(&pool, cid, user.id).await
        || user.is_privileged_admin()
        || user.is_staff;

    Json(json!({
        "status": "success",
        "data": {
            "id": channel.id,
            "channel_type": channel.channel_type,
            "channel_key": channel.channel_key,
            "title": channel.title,
            "contest_id": cid,
            "contest_key": key,
            "end_time": end_time,
            "lock_external_chat": r.get::<bool, _>("lock_external_chat"),
            "contest_chat_mode": raw_mode,
            "effective_mode": effective_mode,
            "is_organizer": is_organizer,
        }
    }))
    .into_response()
}

/// `GET /api/v2/chat/pvp/{match_id}/channel` — resolves or initializes a PvP 1v1 match chat channel.
pub async fn get_pvp_chat_channel(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(match_id): Path<Uuid>,
) -> impl IntoResponse {
    let mrow = sqlx::query(
        r#"
        SELECT pm.id, COALESCE(pr.code, 'Arena') AS problem_code,
               EXISTS(
                   SELECT 1 FROM pvp_match_participants pmp
                   WHERE pmp.match_id = pm.id AND pmp.user_id = $2
               ) AS is_participant
        FROM pvp_matches pm
        JOIN problems pr ON pr.id = pm.problem_id
        WHERE pm.id = $1
        "#,
    )
    .bind(match_id)
    .bind(i64::from(user.id))
    .fetch_optional(&pool)
    .await;

    let (pcode, is_participant) = match mrow {
        Ok(Some(r)) => (
            r.get::<String, _>("problem_code"),
            r.get::<bool, _>("is_participant"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "PvP match not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if !is_participant && !user.is_privileged_admin() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Only match participants may access this PvP channel",
        )
        .into_response();
    }

    let channel = match ensure_pvp_channel(&pool, match_id, &format!("PvP 1v1 • {}", pcode)).await
    {
        Ok(ch) => ch,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let _ = sqlx::query(
        "INSERT INTO chat_channel_members (channel_id, user_id) VALUES ($1, $2) ON CONFLICT (channel_id, user_id) DO NOTHING",
    )
    .bind(channel.id)
    .bind(user.id)
    .execute(&pool)
    .await;

    Json(json!({
        "status": "success",
        "data": {
            "id": channel.id,
            "channel_type": channel.channel_type,
            "channel_key": channel.channel_key,
            "title": channel.title,
            "pvp_match_id": match_id,
        }
    }))
    .into_response()
}

/// Request body for `POST /api/v2/chat/dm`.
#[derive(Debug, Deserialize)]
pub struct CreateDmPayload {
    pub target_username: Option<String>,
    pub username: Option<String>,
}

/// `POST /api/v2/chat/dm` — opens or retrieves a canonical 1-to-1 DM channel while enforcing
/// anti-cheat locks, user blocks, and recipient `chat_allow_dm` policy (`everyone | org_only | none`).
pub async fn create_or_open_dm(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<CreateDmPayload>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    if !settings.chat_enabled || !settings.chat_dm_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "code": "CHAT_DM_DISABLED_GLOBAL", "error": "Direct messaging is currently disabled." })),
        )
            .into_response();
    }

    let lock = check_user_chat_lock(&pool, &user).await;
    if lock.locked {
        return lock_error_response(&lock);
    }

    let raw_target = payload
        .target_username
        .as_deref()
        .or(payload.username.as_deref())
        .unwrap_or("")
        .trim();
    if raw_target.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Target username is required." })),
        )
            .into_response();
    }

    let target_row = sqlx::query(
        r#"
        SELECT u.id, u.username, u.is_active, u.is_banned, u.is_verified,
               COALESCE(u.chat_allow_dm, 'everyone') AS chat_allow_dm,
               COALESCE(NULLIF(p.display_name_override, ''), u.username) AS display_name,
               COALESCE(p.avatar_url, '') AS avatar_url
        FROM users u
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE LOWER(u.username) = LOWER($1)
        LIMIT 1
        "#,
    )
    .bind(raw_target)
    .fetch_optional(&pool)
    .await;

    let target = match target_row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let target_id: i32 = target.get("id");
    let target_username: String = target.get("username");
    if target_id == user.id {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Cannot start a direct message conversation with yourself." })),
        )
            .into_response();
    }
    if !target.get::<bool, _>("is_active") || target.get::<bool, _>("is_banned") {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User is unavailable")
            .into_response();
    }

    if users_blocked_either_way(&pool, user.id, target_id).await {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": "CHAT_USER_BLOCKED",
                "error": "Direct messaging is blocked between these accounts."
            })),
        )
            .into_response();
    }

    let allow_dm: String = target.get("chat_allow_dm");
    match allow_dm.as_str() {
        "none" => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "CHAT_DM_DISABLED",
                    "error": "This user has disabled direct messages."
                })),
            )
                .into_response();
        }
        "org_only" if !has_shared_org(&pool, user.id, target_id).await => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "CHAT_DM_ORG_ONLY",
                    "error": "This user only accepts direct messages from organization members."
                })),
            )
                .into_response();
        }
        _ => {}
    }

    let key = dm_channel_key(user.id, target_id);
    let title = format!("DM: {} ↔ {}", user.username, target_username);
    let ch = match sqlx::query(
        r#"
        INSERT INTO chat_channels (channel_type, channel_key, title)
        VALUES ('dm', $1, $2)
        ON CONFLICT (channel_key) DO UPDATE SET title = EXCLUDED.title
        RETURNING id, channel_type, channel_key, title, last_message_at
        "#,
    )
    .bind(&key)
    .bind(&title)
    .fetch_one(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let ch_id: Uuid = ch.get("id");
    for uid in [user.id, target_id] {
        let _ = sqlx::query(
            "INSERT INTO chat_channel_members (channel_id, user_id) VALUES ($1, $2) ON CONFLICT (channel_id, user_id) DO NOTHING",
        )
        .bind(ch_id)
        .bind(uid)
        .execute(&pool)
        .await;
    }

    let online_ids = fetch_online_user_ids_set().await;
    let channel_json = json!({
        "id": ch_id,
        "channel_type": "dm",
        "channel_key": key,
        "title": target_username,
        "last_message_at": ch.get::<Option<DateTime<Utc>>, _>("last_message_at"),
        "peer": {
            "id": target_id,
            "username": target_username,
            "display_name": target.get::<String, _>("display_name"),
            "avatar_url": target.get::<String, _>("avatar_url"),
            "is_verified": target.get::<bool, _>("is_verified"),
            "is_online": online_ids.contains(&target_id),
        }
    });

    Json(json!({
        "status": "success",
        "channel": channel_json,
        "data": channel_json,
    }))
    .into_response()
}

/// Query params for cursor-paginated `GET /api/v2/chat/channels/{channel_id}/messages`.
#[derive(Debug, Default, Deserialize)]
pub struct ListMessagesQuery {
    pub before_id: Option<i64>,
    pub limit: Option<i64>,
}

/// `GET /api/v2/chat/channels/{channel_id}/messages` — paginated history with RBAC,
/// anti-cheat locks, block filtering, and strict contest clarification isolation.
pub async fn list_channel_messages(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(channel_id): Path<Uuid>,
    Query(query): Query<ListMessagesQuery>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;
    let ctx = match authorize_channel(&pool, &user, channel_id, &settings, &lock, false).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let fetch_limit = limit + 1;
    let is_contest_open =
        ctx.channel.channel_type != "contest" || ctx.effective_contest_mode == "open";

    let mut rows = sqlx::query(
        r#"
        SELECT cm.id, cm.channel_id, cm.sender_user_id, cm.visibility, cm.clarification_owner_id,
               cm.reply_to_message_id, cm.content, cm.attachment_media_id, cm.attachment_url,
               cm.attachment_width, cm.attachment_height, cm.attachment_is_animated,
               cm.is_pinned, cm.edited_at, cm.deleted_at, cm.created_at,
               COALESCE(u.username, '') AS sender_username,
               COALESCE(NULLIF(p.display_name_override, ''), u.username, '') AS sender_display_name,
               COALESCE(p.avatar_url, '') AS sender_avatar_url,
               COALESCE(u.is_verified, FALSE) AS sender_is_verified,
               COALESCE(u.is_staff, FALSE) AS sender_is_staff,
               COALESCE(u.admin_tier, 'none') AS sender_admin_tier
        FROM chat_messages cm
        LEFT JOIN users u ON u.id = cm.sender_user_id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE cm.channel_id = $1
          AND ($2::bigint IS NULL OR cm.id < $2)
          AND (
              cm.sender_user_id IS NULL
              OR cm.visibility = 'announcement'
              OR NOT EXISTS (
                  SELECT 1 FROM chat_user_blocks b
                  WHERE b.blocker_user_id = $3 AND b.blocked_user_id = cm.sender_user_id
              )
          )
          AND (
              $4 = TRUE
              OR cm.visibility = 'announcement'
              OR ($5 = TRUE AND cm.visibility = 'public')
              OR (cm.visibility = 'clarification' AND cm.clarification_owner_id = $3)
          )
        ORDER BY cm.id DESC
        LIMIT $6
        "#,
    )
    .bind(channel_id)
    .bind(query.before_id)
    .bind(user.id)
    .bind(ctx.is_contest_organizer)
    .bind(is_contest_open)
    .bind(fetch_limit)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let has_more = (rows.len() as i64) > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    rows.reverse();

    let next_before_id = rows.first().map(|r| r.get::<i64, _>("id"));
    let messages = hydrate_chat_messages(&pool, rows, user.id).await;

    let pinned_rows = sqlx::query(
        r#"
        SELECT cm.id, cm.channel_id, cm.sender_user_id, cm.visibility, cm.clarification_owner_id,
               cm.reply_to_message_id, cm.content, cm.attachment_media_id, cm.attachment_url,
               cm.attachment_width, cm.attachment_height, cm.attachment_is_animated,
               cm.is_pinned, cm.edited_at, cm.deleted_at, cm.created_at,
               COALESCE(u.username, '') AS sender_username,
               COALESCE(NULLIF(p.display_name_override, ''), u.username, '') AS sender_display_name,
               COALESCE(p.avatar_url, '') AS sender_avatar_url,
               COALESCE(u.is_verified, FALSE) AS sender_is_verified,
               COALESCE(u.is_staff, FALSE) AS sender_is_staff,
               COALESCE(u.admin_tier, 'none') AS sender_admin_tier
        FROM chat_messages cm
        LEFT JOIN users u ON u.id = cm.sender_user_id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE cm.channel_id = $1
          AND cm.is_pinned = TRUE
          AND cm.deleted_at IS NULL
          AND (
              $2 = TRUE
              OR cm.visibility = 'announcement'
              OR ($3 = TRUE AND cm.visibility = 'public')
              OR (cm.visibility = 'clarification' AND cm.clarification_owner_id = $4)
          )
        ORDER BY cm.id DESC
        LIMIT 20
        "#,
    )
    .bind(channel_id)
    .bind(ctx.is_contest_organizer)
    .bind(is_contest_open)
    .bind(user.id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();
    let pinned_messages = hydrate_chat_messages(&pool, pinned_rows, user.id).await;

    let peer_last_read: i64 = if let Some(peer_id) = ctx.dm_peer_id {
        sqlx::query_scalar::<_, i64>(
            "SELECT COALESCE(last_read_message_id, 0) FROM chat_channel_members WHERE channel_id = $1 AND user_id = $2",
        )
        .bind(channel_id)
        .bind(peer_id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(0)
    } else {
        0
    };

    let channel_info = json!({
        "id": ctx.channel.id,
        "channel_type": ctx.channel.channel_type,
        "channel_key": ctx.channel.channel_key,
        "title": ctx.channel.title,
        "is_locked": ctx.channel.is_locked,
        "is_moderator": ctx.is_moderator,
        "is_contest_organizer": ctx.is_contest_organizer,
        "effective_contest_mode": ctx.effective_contest_mode,
        "contest_key": ctx.contest_key,
        "contest_end_time": ctx.contest_end_time,
        "lock_external_chat": ctx.lock_external_chat,
        "peer_last_read_message_id": peer_last_read,
    });

    Json(json!({
        "status": "success",
        "channel": channel_info,
        "messages": messages,
        "pinned_messages": pinned_messages,
        "has_more": has_more,
        "next_before_id": next_before_id,
        "data": {
            "channel": channel_info,
            "messages": messages,
            "pinned_messages": pinned_messages,
            "has_more": has_more,
            "next_before_id": next_before_id,
        }
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct SendMessageJson {
    pub content: Option<String>,
    pub reply_to_message_id: Option<i64>,
    pub visibility: Option<String>,
    pub clarification_owner_id: Option<i32>,
    pub attachment_media_id: Option<String>,
}

/// `POST /api/v2/chat/channels/{channel_id}/messages` — sends text and/or lossless WebP
/// image messages with mute/rate-limit/anti-cheat checks and live Redis broadcast.
pub async fn send_channel_message(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(channel_id): Path<Uuid>,
    req: Request,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;
    let ctx = match authorize_channel(&pool, &user, channel_id, &settings, &lock, true).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    if let Some((expires_at, reason)) = check_active_mute(&pool, user.id, Some(channel_id)).await {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": "CHAT_MUTED",
                "expires_at": expires_at,
                "reason": reason,
                "error": "You are currently muted from sending chat messages."
            })),
        )
            .into_response();
    }

    if let Err(retry_after) = check_chat_rate_limit(
        user.id,
        settings.chat_rate_limit_count,
        settings.chat_rate_limit_window_secs,
    )
    .await
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "code": "CHAT_RATE_LIMITED",
                "retry_after_secs": retry_after,
                "error": "You are sending messages too quickly. Please wait a few seconds."
            })),
        )
            .into_response();
    }

    let req_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut raw_content = String::new();
    let mut reply_to_message_id: Option<i64> = None;
    let mut requested_visibility: Option<String> = None;
    let mut clarification_owner_id: Option<i32> = None;
    let mut attachment_media_id: Option<String> = None;
    let mut uploaded_image: Option<(Vec<u8>, String)> = None;

    if req_ct.starts_with("multipart/form-data") {
        let mut multipart = match Multipart::from_request(req, &pool).await {
            Ok(m) => m,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Invalid multipart chat message payload." })),
                )
                    .into_response();
            }
        };
        while let Ok(Some(field)) = multipart.next_field().await {
            let name = field.name().unwrap_or_default().to_string();
            let fname = field.file_name().map(|s| s.to_string());
            if name == "file" || name == "image" || fname.is_some() {
                match field.bytes().await {
                    Ok(b) => {
                        if b.len() > tyyoj_shared::MAX_RAW_MEDIA_UPLOAD_BYTES {
                            return (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                Json(json!({
                                    "code": "RAW_FILE_TOO_LARGE",
                                    "error": "Uploaded image exceeds the 20 MiB raw limit."
                                })),
                            )
                                .into_response();
                        }
                        if !b.is_empty() {
                            uploaded_image =
                                Some((b.to_vec(), fname.unwrap_or_else(|| "chat.png".to_string())));
                        }
                    }
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "Failed reading attached chat image." })),
                        )
                            .into_response();
                    }
                }
            } else if let Ok(text_val) = field.text().await {
                match name.as_str() {
                    "content" => raw_content = text_val,
                    "reply_to_message_id" => {
                        reply_to_message_id = text_val.trim().parse::<i64>().ok();
                    }
                    "visibility" => {
                        let clean = text_val.trim().to_string();
                        if !clean.is_empty() {
                            requested_visibility = Some(clean);
                        }
                    }
                    "clarification_owner_id" => {
                        clarification_owner_id = text_val.trim().parse::<i32>().ok();
                    }
                    "attachment_media_id" => {
                        let clean = text_val.trim().to_string();
                        if !clean.is_empty() {
                            attachment_media_id = Some(clean);
                        }
                    }
                    _ => {}
                }
            }
        }
    } else {
        let bytes = match axum::body::to_bytes(req.into_body(), 128 * 1024).await {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(json!({ "error": "Chat message payload too large." })),
                )
                    .into_response();
            }
        };
        let parsed: SendMessageJson = match serde_json::from_slice(&bytes) {
            Ok(p) => p,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Invalid JSON message payload." })),
                )
                    .into_response();
            }
        };
        raw_content = parsed.content.unwrap_or_default();
        reply_to_message_id = parsed.reply_to_message_id;
        requested_visibility = parsed.visibility;
        clarification_owner_id = parsed.clarification_owner_id;
        attachment_media_id = parsed.attachment_media_id;
    }

    let has_attachment = uploaded_image.is_some()
        || attachment_media_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let clean_content = match validate_chat_message_content(
        &raw_content,
        settings.chat_max_message_len,
        has_attachment,
    ) {
        Ok(c) => c,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };

    // Resolve contest visibility & clarification isolation strictly on server
    let mut visibility = "public".to_string();
    let mut final_clar_owner: Option<i32> = None;

    let mut reply_row_info: Option<(String, Option<i32>, Option<i32>)> = None;
    if let Some(rid) = reply_to_message_id {
        let r_row = sqlx::query(
            "SELECT visibility, clarification_owner_id, sender_user_id FROM chat_messages WHERE id = $1 AND channel_id = $2",
        )
        .bind(rid)
        .bind(channel_id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();
        let Some(rr) = r_row else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Referenced reply message not found in this channel." })),
            )
                .into_response();
        };
        let rvis: String = rr.get("visibility");
        let rcowner: Option<i32> = rr.get("clarification_owner_id");
        let rsender: Option<i32> = rr.get("sender_user_id");
        if ctx.channel.channel_type == "contest"
            && !ctx.is_contest_organizer
            && rvis == "clarification"
            && rcowner != Some(user.id)
        {
            return crate::error::sanitized_error(
                StatusCode::FORBIDDEN,
                "Cannot reply to another contestant's private clarification",
            )
            .into_response();
        }
        reply_row_info = Some((rvis, rcowner, rsender));
    }

    if ctx.channel.channel_type == "contest" {
        let req_vis = requested_visibility
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        if ctx.effective_contest_mode == "clarification_only" {
            if !ctx.is_contest_organizer {
                if req_vis.as_deref() == Some("announcement")
                    || req_vis.as_deref() == Some("public")
                {
                    return crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "Contestants may only send private clarifications to organizers while contest is running.",
                    )
                    .into_response();
                }
                visibility = "clarification".to_string();
                final_clar_owner = Some(user.id);
            } else {
                match req_vis.as_deref() {
                    Some("announcement") => {
                        visibility = "announcement".to_string();
                        final_clar_owner = None;
                    }
                    Some("public") => {
                        visibility = "public".to_string();
                        final_clar_owner = None;
                    }
                    Some("clarification") | None => {
                        let inferred_owner = clarification_owner_id.or_else(|| {
                            reply_row_info
                                .as_ref()
                                .and_then(|(_, owner, sender)| (*owner).or(*sender))
                        });
                        if let Some(target_uid) = inferred_owner {
                            visibility = "clarification".to_string();
                            final_clar_owner = Some(target_uid);
                        } else if req_vis.as_deref() == Some("clarification") {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({ "error": "clarification_owner_id or reply target required to reply privately to a contestant." })),
                            )
                                .into_response();
                        } else {
                            visibility = "announcement".to_string();
                            final_clar_owner = None;
                        }
                    }
                    Some(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "Invalid message visibility." })),
                        )
                            .into_response();
                    }
                }
            }
        } else if req_vis.as_deref() == Some("announcement") {
            if !ctx.is_contest_organizer {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Only organizers may broadcast announcements.",
                )
                .into_response();
            }
            visibility = "announcement".to_string();
        }
    } else if requested_visibility.as_deref() == Some("announcement") && !ctx.is_moderator {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Only moderators may post announcements.",
        )
        .into_response();
    } else if requested_visibility.as_deref() == Some("announcement") && ctx.is_moderator {
        visibility = "announcement".to_string();
    }

    // Handle optional image attachment upload or existing /media reference
    let mut final_att_id: Option<String> = None;
    let mut final_att_url: Option<String> = None;
    let mut final_att_w: i32 = 0;
    let mut final_att_h: i32 = 0;
    let mut final_att_anim: bool = false;

    if let Some((img_bytes, img_name)) = uploaded_image {
        let stored = match super::media::store_compressed_webp_for_user(
            &pool,
            &user,
            &headers,
            &img_name,
            tyyoj_shared::MediaSourceContext::Chat,
            &img_bytes,
        )
        .await
        {
            Ok(asset) => asset,
            Err((status, body)) => return (status, Json(body)).into_response(),
        };
        final_att_id = Some(stored.id);
        final_att_url = Some(stored.relative_url);
        final_att_w = stored.width;
        final_att_h = stored.height;
        final_att_anim = stored.is_animated;
    } else if let Some(ref mid_raw) = attachment_media_id {
        let mid = mid_raw.trim();
        if !super::media::is_valid_hex64(mid) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid attachment_media_id format." })),
            )
                .into_response();
        }
        let mrow = sqlx::query(
            r#"
            SELECT id, owner_user_id, uploader_id, width, height, is_animated,
                   COALESCE(NULLIF(mime_type, ''), content_type) AS mime_type
            FROM media_files
            WHERE id = $1
            "#,
        )
        .bind(mid)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();
        let Some(mr) = mrow else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Attached media file not found." })),
            )
                .into_response();
        };
        let owner_uid: Option<i32> = mr.get("owner_user_id");
        let uploader_id: i64 = mr.get("uploader_id");
        let owns =
            owner_uid == Some(user.id) || (owner_uid.is_none() && uploader_id == user.id as i64);
        if !owns && !user.is_privileged_admin() {
            return crate::error::sanitized_error(
                StatusCode::FORBIDDEN,
                "You can only attach media files you own.",
            )
            .into_response();
        }
        let mime: String = mr.get("mime_type");
        if !mime.starts_with("image/") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Only image attachments can be embedded in chat." })),
            )
                .into_response();
        }
        final_att_id = Some(mid.to_string());
        final_att_url = Some(format!("/media/{}", mid));
        final_att_w = mr.get("width");
        final_att_h = mr.get("height");
        final_att_anim = mr.get("is_animated");
    }

    let inserted_id: i64 = match sqlx::query_scalar(
        r#"
        INSERT INTO chat_messages (
            channel_id, sender_user_id, visibility, clarification_owner_id,
            reply_to_message_id, content, attachment_media_id, attachment_url,
            attachment_width, attachment_height, attachment_is_animated
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        RETURNING id
        "#,
    )
    .bind(channel_id)
    .bind(user.id)
    .bind(&visibility)
    .bind(final_clar_owner)
    .bind(reply_to_message_id)
    .bind(&clean_content)
    .bind(final_att_id.as_deref())
    .bind(final_att_url.as_deref())
    .bind(final_att_w)
    .bind(final_att_h)
    .bind(final_att_anim)
    .fetch_one(&pool)
    .await
    {
        Ok(id) => id,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let _ = sqlx::query("UPDATE chat_channels SET last_message_at = NOW() WHERE id = $1")
        .bind(channel_id)
        .execute(&pool)
        .await;
    let _ = sqlx::query(
        r#"
        INSERT INTO chat_channel_members (channel_id, user_id, last_read_message_id)
        VALUES ($1, $2, $3)
        ON CONFLICT (channel_id, user_id)
        DO UPDATE SET last_read_message_id = GREATEST(chat_channel_members.last_read_message_id, EXCLUDED.last_read_message_id)
        "#,
    )
    .bind(channel_id)
    .bind(user.id)
    .bind(inserted_id)
    .execute(&pool)
    .await;

    let msg_json = fetch_single_hydrated_message(&pool, inserted_id, user.id)
        .await
        .unwrap_or_else(|| json!({ "id": inserted_id, "channel_id": channel_id }));

    let mut target_rooms = vec![format!("chat:channel:{}", channel_id)];
    if ctx.channel.channel_type == "dm"
        && let Some(peer_id) = ctx.dm_peer_id
    {
        target_rooms.push(format!("chat:user:{}", peer_id));
        target_rooms.push(format!("chat:user:{}", user.id));
    } else if visibility == "clarification"
        && let Some(c_owner_id) = final_clar_owner
    {
        target_rooms.push(format!("chat:user:{}", c_owner_id));
    }

    crate::realtime::spawn_emit(
        "chat_message_created",
        target_rooms,
        json!({
            "channel_id": channel_id,
            "channel_type": ctx.channel.channel_type,
            "message": msg_json,
        }),
    );

    (
        StatusCode::CREATED,
        Json(json!({
            "status": "success",
            "message": msg_json,
            "data": msg_json,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct EditMessagePayload {
    pub content: String,
}

/// `PUT /api/v2/chat/messages/{id}` — edits caller's own message while preserving attachments.
pub async fn edit_chat_message(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(message_id): Path<i64>,
    crate::error::AppJson(payload): crate::error::AppJson<EditMessagePayload>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;

    let row = sqlx::query(
        "SELECT channel_id, sender_user_id, deleted_at, attachment_media_id FROM chat_messages WHERE id = $1",
    )
    .bind(message_id)
    .fetch_optional(&pool)
    .await;

    let (channel_id, sender_uid, deleted_at, has_att) = match row {
        Ok(Some(r)) => (
            r.get::<Uuid, _>("channel_id"),
            r.get::<Option<i32>, _>("sender_user_id"),
            r.get::<Option<DateTime<Utc>>, _>("deleted_at"),
            r.get::<Option<String>, _>("attachment_media_id").is_some(),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Message not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if deleted_at.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Cannot edit a recalled/deleted message." })),
        )
            .into_response();
    }
    if sender_uid != Some(user.id) {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Only the sender can edit this message",
        )
        .into_response();
    }
    if let Err(resp) = authorize_channel(&pool, &user, channel_id, &settings, &lock, true).await {
        return *resp;
    }
    if let Some((expires_at, reason)) = check_active_mute(&pool, user.id, Some(channel_id)).await {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "code": "CHAT_MUTED", "expires_at": expires_at, "reason": reason, "error": "You are muted from chat." })),
        )
            .into_response();
    }

    let clean = match validate_chat_message_content(
        &payload.content,
        settings.chat_max_message_len,
        has_att,
    ) {
        Ok(c) => c,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };

    if let Err(e) =
        sqlx::query("UPDATE chat_messages SET content = $2, edited_at = NOW() WHERE id = $1")
            .bind(message_id)
            .bind(&clean)
            .execute(&pool)
            .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let updated = fetch_single_hydrated_message(&pool, message_id, user.id).await;
    crate::realtime::spawn_emit(
        "chat_message_updated",
        vec![format!("chat:channel:{}", channel_id)],
        json!({ "channel_id": channel_id, "message": updated }),
    );

    Json(json!({ "status": "success", "data": updated })).into_response()
}

/// `DELETE /api/v2/chat/messages/{id}` — recalls own message or performs audited moderation delete.
pub async fn delete_chat_message(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(message_id): Path<i64>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;

    let row = sqlx::query(
        r#"
        SELECT cm.channel_id, cm.sender_user_id, cm.content, cm.deleted_at,
               ch.channel_type, ch.channel_key
        FROM chat_messages cm
        JOIN chat_channels ch ON ch.id = cm.channel_id
        WHERE cm.id = $1
        "#,
    )
    .bind(message_id)
    .fetch_optional(&pool)
    .await;

    let (channel_id, sender_uid, old_content, deleted_at, ch_type, ch_key) = match row {
        Ok(Some(r)) => (
            r.get::<Uuid, _>("channel_id"),
            r.get::<Option<i32>, _>("sender_user_id"),
            r.get::<String, _>("content"),
            r.get::<Option<DateTime<Utc>>, _>("deleted_at"),
            r.get::<String, _>("channel_type"),
            r.get::<String, _>("channel_key"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Message not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if deleted_at.is_some() {
        return Json(json!({ "status": "success", "message": "Message already deleted" }))
            .into_response();
    }

    let is_sender = sender_uid == Some(user.id);
    let ctx = match authorize_channel(&pool, &user, channel_id, &settings, &lock, false).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    if !is_sender && !ctx.is_moderator {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Only the sender or moderators can delete this message",
        )
        .into_response();
    }

    if let Err(e) = sqlx::query(
        "UPDATE chat_messages SET deleted_at = NOW(), deleted_by_user_id = $2, is_pinned = FALSE WHERE id = $1",
    )
    .bind(message_id)
    .bind(user.id)
    .execute(&pool)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    if !is_sender {
        let preview: String = old_content.chars().take(120).collect();
        crate::audit::record_admin_audit_best_effort(
            &pool,
            crate::audit::AuditLogInput::for_actor(
                &user,
                Some(&headers),
                "delete",
                "chat_message",
                message_id.to_string(),
                format!("Message #{} ({})", message_id, ch_key),
                format!("Deleted chat message #{} in {}", message_id, ch_key),
            )
            .with_snapshots(
                Some(json!({ "id": message_id, "channel_type": ch_type, "channel_key": ch_key, "content": preview })),
                None,
                false,
            ),
        )
        .await;
    }

    crate::realtime::spawn_emit(
        "chat_message_deleted",
        vec![format!("chat:channel:{}", channel_id)],
        json!({ "channel_id": channel_id, "message_id": message_id }),
    );

    Json(json!({ "status": "success", "message_id": message_id })).into_response()
}

#[derive(Debug, Deserialize)]
pub struct ToggleReactionPayload {
    pub emoji: String,
}

/// `POST /api/v2/chat/messages/{id}/reactions` — toggles a validated Unicode emoji reaction.
pub async fn toggle_chat_reaction(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(message_id): Path<i64>,
    crate::error::AppJson(payload): crate::error::AppJson<ToggleReactionPayload>,
) -> impl IntoResponse {
    let emoji = match validate_chat_reaction_emoji(&payload.emoji) {
        Ok(e) => e,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;

    let row = sqlx::query("SELECT channel_id, deleted_at, visibility, clarification_owner_id FROM chat_messages WHERE id = $1")
        .bind(message_id)
        .fetch_optional(&pool)
        .await;

    let (channel_id, deleted_at, vis, clar_owner) = match row {
        Ok(Some(r)) => (
            r.get::<Uuid, _>("channel_id"),
            r.get::<Option<DateTime<Utc>>, _>("deleted_at"),
            r.get::<String, _>("visibility"),
            r.get::<Option<i32>, _>("clarification_owner_id"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Message not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    if deleted_at.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Cannot react to a deleted message." })),
        )
            .into_response();
    }

    let ctx = match authorize_channel(&pool, &user, channel_id, &settings, &lock, false).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    if ctx.channel.channel_type == "contest"
        && !ctx.is_contest_organizer
        && vis == "clarification"
        && clar_owner != Some(user.id)
    {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Cannot access this clarification",
        )
        .into_response();
    }
    if let Some((expires_at, reason)) = check_active_mute(&pool, user.id, Some(channel_id)).await {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "code": "CHAT_MUTED", "expires_at": expires_at, "reason": reason, "error": "You are muted from chat." })),
        )
            .into_response();
    }

    let existed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat_message_reactions WHERE message_id = $1 AND user_id = $2 AND emoji = $3)",
    )
    .bind(message_id)
    .bind(user.id)
    .bind(&emoji)
    .fetch_one(&pool)
    .await
    .unwrap_or(false);

    if existed {
        let _ = sqlx::query(
            "DELETE FROM chat_message_reactions WHERE message_id = $1 AND user_id = $2 AND emoji = $3",
        )
        .bind(message_id)
        .bind(user.id)
        .bind(&emoji)
        .execute(&pool)
        .await;
    } else {
        let _ = sqlx::query(
            "INSERT INTO chat_message_reactions (message_id, user_id, emoji) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(message_id)
        .bind(user.id)
        .bind(&emoji)
        .execute(&pool)
        .await;
    }

    let r_rows = sqlx::query(
        r#"
        SELECT emoji, COUNT(*)::bigint AS cnt
        FROM chat_message_reactions
        WHERE message_id = $1
        GROUP BY emoji
        ORDER BY MIN(created_at) ASC
        "#,
    )
    .bind(message_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let summary: Vec<Value> = r_rows
        .into_iter()
        .map(|r| {
            let em: String = r.get("emoji");
            json!({
                "emoji": em,
                "count": r.get::<i64, _>("cnt"),
            })
        })
        .collect();

    crate::realtime::spawn_emit(
        "chat_reaction_updated",
        vec![format!("chat:channel:{}", channel_id)],
        json!({
            "channel_id": channel_id,
            "message_id": message_id,
            "actor_user_id": user.id,
            "reactions": summary,
        }),
    );

    Json(json!({
        "status": "success",
        "message_id": message_id,
        "reactions": summary,
    }))
    .into_response()
}

/// `POST /api/v2/chat/messages/{id}/pin` — toggles pinned state (moderators/organizers/admins).
pub async fn toggle_pin_chat_message(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(message_id): Path<i64>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;

    let row = sqlx::query(
        r#"
        SELECT cm.channel_id, cm.is_pinned, cm.deleted_at, ch.channel_key
        FROM chat_messages cm
        JOIN chat_channels ch ON ch.id = cm.channel_id
        WHERE cm.id = $1
        "#,
    )
    .bind(message_id)
    .fetch_optional(&pool)
    .await;

    let (channel_id, was_pinned, deleted_at, ch_key) = match row {
        Ok(Some(r)) => (
            r.get::<Uuid, _>("channel_id"),
            r.get::<bool, _>("is_pinned"),
            r.get::<Option<DateTime<Utc>>, _>("deleted_at"),
            r.get::<String, _>("channel_key"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Message not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    if deleted_at.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Cannot pin a deleted message." })),
        )
            .into_response();
    }

    let ctx = match authorize_channel(&pool, &user, channel_id, &settings, &lock, false).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    if !ctx.is_moderator {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Moderator or organizer permission required to pin messages",
        )
        .into_response();
    }

    let next_pinned = !was_pinned;
    let _ = sqlx::query(
        "UPDATE chat_messages SET is_pinned = $2, pinned_by_user_id = CASE WHEN $2 THEN $3 ELSE NULL END WHERE id = $1",
    )
    .bind(message_id)
    .bind(next_pinned)
    .bind(user.id)
    .execute(&pool)
    .await;

    let updated = fetch_single_hydrated_message(&pool, message_id, user.id).await;

    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "update",
            "chat_message",
            message_id.to_string(),
            format!("Message #{} ({})", message_id, ch_key),
            format!(
                "{} chat message #{} in {}",
                if next_pinned { "Pinned" } else { "Unpinned" },
                message_id,
                ch_key
            ),
        )
        .with_snapshots(
            Some(json!({ "is_pinned": was_pinned })),
            Some(json!({ "is_pinned": next_pinned })),
            false,
        ),
    )
    .await;

    crate::realtime::spawn_emit(
        "chat_message_updated",
        vec![format!("chat:channel:{}", channel_id)],
        json!({ "channel_id": channel_id, "message": updated }),
    );

    Json(json!({ "status": "success", "is_pinned": next_pinned, "data": updated })).into_response()
}

#[derive(Debug, Deserialize)]
pub struct MarkReadPayload {
    pub last_read_message_id: i64,
}

/// `POST /api/v2/chat/channels/{channel_id}/read` — persists caller's read cursor & emits DM read receipt.
pub async fn mark_channel_read(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(channel_id): Path<Uuid>,
    crate::error::AppJson(payload): crate::error::AppJson<MarkReadPayload>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;
    let ctx = match authorize_channel(&pool, &user, channel_id, &settings, &lock, false).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    let cursor_id = payload.last_read_message_id.max(0);
    let _ = sqlx::query(
        r#"
        INSERT INTO chat_channel_members (channel_id, user_id, last_read_message_id)
        VALUES ($1, $2, $3)
        ON CONFLICT (channel_id, user_id)
        DO UPDATE SET last_read_message_id = GREATEST(chat_channel_members.last_read_message_id, EXCLUDED.last_read_message_id)
        "#,
    )
    .bind(channel_id)
    .bind(user.id)
    .bind(cursor_id)
    .execute(&pool)
    .await;

    if ctx.channel.channel_type == "dm" {
        crate::realtime::spawn_emit(
            "chat_read_receipt",
            vec![format!("chat:channel:{}", channel_id)],
            json!({
                "channel_id": channel_id,
                "user_id": user.id,
                "last_read_message_id": cursor_id,
            }),
        );
    }

    Json(json!({ "status": "success", "last_read_message_id": cursor_id })).into_response()
}

/// `POST /api/v2/chat/channels/{channel_id}/typing` — ephemeral Redis typing broadcast (no DB writes).
pub async fn send_channel_typing(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(channel_id): Path<Uuid>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;
    if let Err(resp) = authorize_channel(&pool, &user, channel_id, &settings, &lock, true).await {
        return *resp;
    }
    if check_active_mute(&pool, user.id, Some(channel_id))
        .await
        .is_some()
    {
        return StatusCode::NO_CONTENT.into_response();
    }

    let should_emit = match INMEM_TYPING_THROTTLE.lock() {
        Ok(mut map) => {
            let now = Instant::now();
            let key = (user.id, channel_id);
            if map
                .get(&key)
                .is_some_and(|prev| now.duration_since(*prev).as_millis() < 900)
            {
                false
            } else {
                map.insert(key, now);
                true
            }
        }
        Err(_) => true,
    };

    if should_emit {
        crate::realtime::spawn_emit(
            "chat_typing",
            vec![format!("chat:channel:{}", channel_id)],
            json!({
                "channel_id": channel_id,
                "user_id": user.id,
                "username": user.username,
            }),
        );
    }

    Json(json!({ "status": "success" })).into_response()
}

/// `GET /api/v2/chat/privacy` — returns caller DM privacy setting.
pub async fn get_chat_privacy(user: AuthUser) -> impl IntoResponse {
    Json(json!({
        "status": "success",
        "allow_dm": user.chat_allow_dm,
        "data": { "allow_dm": user.chat_allow_dm },
    }))
}

#[derive(Debug, Deserialize)]
pub struct UpdateChatPrivacyPayload {
    pub allow_dm: String,
}

/// `PUT /api/v2/chat/privacy` — updates caller's DM privacy preference (`everyone | org_only | none`).
pub async fn update_chat_privacy(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateChatPrivacyPayload>,
) -> impl IntoResponse {
    let Some(parsed) = ChatAllowDm::from_str_opt(&payload.allow_dm) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid allow_dm value. Allowed: everyone, org_only, none." })),
        )
            .into_response();
    };
    let val = parsed.as_str();
    if let Err(e) = sqlx::query("UPDATE users SET chat_allow_dm = $2 WHERE id = $1")
        .bind(user.id)
        .bind(val)
        .execute(&pool)
        .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    Json(json!({
        "status": "success",
        "allow_dm": val,
        "data": { "allow_dm": val },
    }))
    .into_response()
}

/// `GET /api/v2/chat/blocks` — lists users currently blocked by caller.
pub async fn list_chat_blocks(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT b.blocked_user_id, b.created_at,
               u.username, u.is_verified,
               COALESCE(NULLIF(p.display_name_override, ''), u.username) AS display_name,
               COALESCE(p.avatar_url, '') AS avatar_url
        FROM chat_user_blocks b
        JOIN users u ON u.id = b.blocked_user_id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE b.blocker_user_id = $1
        ORDER BY b.created_at DESC
        "#,
    )
    .bind(user.id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "user_id": r.get::<i32, _>("blocked_user_id"),
                "username": r.get::<String, _>("username"),
                "display_name": r.get::<String, _>("display_name"),
                "avatar_url": r.get::<String, _>("avatar_url"),
                "is_verified": r.get::<bool, _>("is_verified"),
                "created_at": r.get::<DateTime<Utc>, _>("created_at"),
            })
        })
        .collect();

    Json(json!({ "status": "success", "blocks": items.clone(), "data": items })).into_response()
}

#[derive(Debug, Deserialize)]
pub struct BlockUserPayload {
    pub username: String,
}

/// `POST /api/v2/chat/blocks` — blocks a user by username.
pub async fn create_chat_block(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<BlockUserPayload>,
) -> impl IntoResponse {
    let clean_name = payload.username.trim();
    let target =
        sqlx::query("SELECT id, username FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1")
            .bind(clean_name)
            .fetch_optional(&pool)
            .await;
    let (target_id, target_username) = match target {
        Ok(Some(r)) => (r.get::<i32, _>("id"), r.get::<String, _>("username")),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    if target_id == user.id {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Cannot block yourself." })),
        )
            .into_response();
    }

    let _ = sqlx::query(
        "INSERT INTO chat_user_blocks (blocker_user_id, blocked_user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(user.id)
    .bind(target_id)
    .execute(&pool)
    .await;

    Json(json!({
        "status": "success",
        "blocked_user_id": target_id,
        "username": target_username,
    }))
    .into_response()
}

/// `DELETE /api/v2/chat/blocks/{user_id}` — removes a user block.
pub async fn delete_chat_block(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(target_id): Path<i32>,
) -> impl IntoResponse {
    let _ = sqlx::query(
        "DELETE FROM chat_user_blocks WHERE blocker_user_id = $1 AND blocked_user_id = $2",
    )
    .bind(user.id)
    .bind(target_id)
    .execute(&pool)
    .await;

    Json(json!({ "status": "success", "unblocked_user_id": target_id })).into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct PresenceQuery {
    pub user_ids: Option<String>,
}

/// `GET /api/v2/chat/presence` — checks live Redis presence status for requested user IDs.
pub async fn get_chat_presence(
    _user: AuthUser,
    Query(query): Query<PresenceQuery>,
) -> impl IntoResponse {
    let online_set = fetch_online_user_ids_set().await;
    let online_user_ids: Vec<i32> = online_set.iter().copied().collect();
    let mut map = serde_json::Map::new();
    if let Some(raw_ids) = query.user_ids.as_deref() {
        for part in raw_ids.split(',') {
            if let Ok(uid) = part.trim().parse::<i32>() {
                map.insert(uid.to_string(), json!(online_set.contains(&uid)));
            }
        }
    }
    Json(json!({
        "status": "success",
        "online_user_ids": online_user_ids,
        "presence": Value::Object(map),
        "data": {
            "online_user_ids": online_user_ids,
        }
    }))
}

#[derive(Debug, Deserialize)]
pub struct ChannelAccessQuery {
    pub channel_id: Uuid,
}

/// `GET /api/v2/chat/channels/access?channel_id=<uuid>` — verifies whether the caller's token
/// may join Socket.IO room `chat:channel:<uuid>` (enforces RBAC AND anti-cheat locks).
pub async fn check_realtime_channel_access(
    user: AuthUser,
    State(pool): State<PgPool>,
    Query(query): Query<ChannelAccessQuery>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let lock = check_user_chat_lock(&pool, &user).await;
    match authorize_channel(&pool, &user, query.channel_id, &settings, &lock, false).await {
        Ok(ctx) => Json(json!({
            "status": "success",
            "allowed": true,
            "channel_type": ctx.channel.channel_type,
            "is_contest_organizer": ctx.is_contest_organizer,
            "effective_contest_mode": ctx.effective_contest_mode,
        }))
        .into_response(),
        Err(resp) => *resp,
    }
}

/// `GET /api/v2/chat/users/search?q=` — lightweight user picker for DM creation & moderation.
pub async fn search_chat_users(
    user: AuthUser,
    State(pool): State<PgPool>,
    Query(query): Query<super::v2_routes::PaginationQuery>,
) -> impl IntoResponse {
    let term = query.search.as_deref().unwrap_or("").trim();
    let pattern = format!("%{}%", super::v2_routes::escape_like_pattern(term));
    let rows = sqlx::query(
        r#"
        SELECT u.id, u.username, u.is_verified, COALESCE(u.chat_allow_dm, 'everyone') AS chat_allow_dm,
               COALESCE(NULLIF(p.display_name_override, ''), u.username) AS display_name,
               COALESCE(p.avatar_url, '') AS avatar_url
        FROM users u
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE u.is_active = TRUE
          AND u.is_banned = FALSE
          AND u.id <> $1
          AND ($2 = '' OR u.username ILIKE $3 ESCAPE '\' OR COALESCE(p.display_name_override, '') ILIKE $3 ESCAPE '\')
        ORDER BY u.is_verified DESC, u.username ASC
        LIMIT 20
        "#,
    )
    .bind(user.id)
    .bind(term)
    .bind(&pattern)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let online_set = fetch_online_user_ids_set().await;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let uid: i32 = r.get("id");
            json!({
                "id": uid,
                "username": r.get::<String, _>("username"),
                "display_name": r.get::<String, _>("display_name"),
                "avatar_url": r.get::<String, _>("avatar_url"),
                "is_verified": r.get::<bool, _>("is_verified"),
                "chat_allow_dm": r.get::<String, _>("chat_allow_dm"),
                "is_online": online_set.contains(&uid),
            })
        })
        .collect();

    Json(json!({ "status": "success", "users": items.clone(), "data": items }))
}

// Global Admin Chat Moderation Plane (`/api/v2/admin/chat/*`)

/// `GET /api/v2/admin/chat/overview` — chat settings + KPI counters (global admin only).
pub async fn admin_chat_overview(
    crate::permissions::RequireGlobalAdmin(_admin): crate::permissions::RequireGlobalAdmin,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let settings = load_chat_settings(&pool).await;
    let messages_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat_messages WHERE created_at >= NOW() - INTERVAL '24 hours' AND deleted_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or(0);
    let total_messages: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM chat_messages WHERE deleted_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap_or(0);
    let active_mutes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat_mutes WHERE lifted_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or(0);
    let active_channels: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM chat_channels")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);
    let online_users_count = fetch_online_user_ids_set().await.len();

    Json(json!({
        "status": "success",
        "data": {
            "settings": settings,
            "kpis": {
                "messages_24h": messages_24h,
                "total_messages": total_messages,
                "active_mutes": active_mutes,
                "active_channels": active_channels,
                "online_users": online_users_count,
            }
        }
    }))
}

#[derive(Debug, Deserialize)]
pub struct UpdateAdminChatSettingsPayload {
    pub chat_enabled: Option<bool>,
    pub chat_global_enabled: Option<bool>,
    pub chat_dm_enabled: Option<bool>,
    pub chat_org_enabled: Option<bool>,
    pub chat_pvp_enabled: Option<bool>,
    pub chat_contest_enabled: Option<bool>,
    pub chat_max_message_len: Option<usize>,
    pub chat_rate_limit_count: Option<u32>,
    pub chat_rate_limit_window_secs: Option<u64>,
}

/// `PUT /api/v2/admin/chat/settings` — updates platform chat controls & logs audit trail.
pub async fn admin_update_chat_settings(
    crate::permissions::RequireGlobalAdmin(admin): crate::permissions::RequireGlobalAdmin,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateAdminChatSettingsPayload>,
) -> impl IntoResponse {
    let before_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    let current = load_chat_settings(&pool).await;
    let next = ChatSettings {
        chat_enabled: payload.chat_enabled.unwrap_or(current.chat_enabled),
        chat_global_enabled: payload
            .chat_global_enabled
            .unwrap_or(current.chat_global_enabled),
        chat_dm_enabled: payload.chat_dm_enabled.unwrap_or(current.chat_dm_enabled),
        chat_org_enabled: payload.chat_org_enabled.unwrap_or(current.chat_org_enabled),
        chat_pvp_enabled: payload.chat_pvp_enabled.unwrap_or(current.chat_pvp_enabled),
        chat_contest_enabled: payload
            .chat_contest_enabled
            .unwrap_or(current.chat_contest_enabled),
        chat_max_message_len: payload
            .chat_max_message_len
            .unwrap_or(current.chat_max_message_len)
            .clamp(100, 16000),
        chat_rate_limit_count: payload
            .chat_rate_limit_count
            .unwrap_or(current.chat_rate_limit_count)
            .clamp(1, 60),
        chat_rate_limit_window_secs: payload
            .chat_rate_limit_window_secs
            .unwrap_or(current.chat_rate_limit_window_secs)
            .clamp(1, 120),
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    if let Err(msg) = persist_chat_settings_tx(&mut tx, &next).await {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
    }
    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let after_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &admin,
            Some(&headers),
            "update",
            "site_settings",
            "global",
            "Platform Chat Settings",
            "Updated platform chat & anti-spam configuration",
        )
        .with_snapshots(Some(before_snap), Some(after_snap), true),
    )
    .await;

    Json(json!({
        "status": "success",
        "data": { "settings": next }
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminChatMessagesQuery {
    pub q: Option<String>,
    pub channel_type: Option<String>,
    pub username: Option<String>,
    pub page: Option<i64>,
    pub limit: Option<i64>,
}

/// `GET /api/v2/admin/chat/messages` — paginated searchable cross-channel moderation view.
pub async fn admin_list_chat_messages(
    crate::permissions::RequireGlobalAdmin(_admin): crate::permissions::RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Query(query): Query<AdminChatMessagesQuery>,
) -> impl IntoResponse {
    let (page, limit, offset) = crate::error::pagination_bounds(query.page, query.limit, 30, 100);
    let q_pat = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", super::v2_routes::escape_like_pattern(s)));
    let ch_type = query
        .channel_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str::to_string);
    let uname = query
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", super::v2_routes::escape_like_pattern(s)));

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM chat_messages cm
        JOIN chat_channels ch ON ch.id = cm.channel_id
        LEFT JOIN users u ON u.id = cm.sender_user_id
        WHERE ($1::text IS NULL OR cm.content ILIKE $1 ESCAPE '\')
          AND ($2::text IS NULL OR ch.channel_type = $2)
          AND ($3::text IS NULL OR u.username ILIKE $3 ESCAPE '\')
        "#,
    )
    .bind(q_pat.as_deref())
    .bind(ch_type.as_deref())
    .bind(uname.as_deref())
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    let rows = sqlx::query(
        r#"
        SELECT cm.id, cm.channel_id, ch.channel_type, ch.channel_key, ch.title AS channel_title,
               cm.sender_user_id, COALESCE(u.username, '') AS sender_username,
               COALESCE(u.is_verified, FALSE) AS sender_is_verified,
               cm.visibility, cm.content, cm.attachment_url, cm.is_pinned,
               cm.deleted_at, cm.created_at
        FROM chat_messages cm
        JOIN chat_channels ch ON ch.id = cm.channel_id
        LEFT JOIN users u ON u.id = cm.sender_user_id
        WHERE ($1::text IS NULL OR cm.content ILIKE $1 ESCAPE '\')
          AND ($2::text IS NULL OR ch.channel_type = $2)
          AND ($3::text IS NULL OR u.username ILIKE $3 ESCAPE '\')
        ORDER BY cm.id DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(q_pat.as_deref())
    .bind(ch_type.as_deref())
    .bind(uname.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "channel_id": r.get::<Uuid, _>("channel_id"),
                "channel_type": r.get::<String, _>("channel_type"),
                "channel_key": r.get::<String, _>("channel_key"),
                "channel_title": r.get::<String, _>("channel_title"),
                "sender_user_id": r.get::<Option<i32>, _>("sender_user_id"),
                "sender_username": r.get::<String, _>("sender_username"),
                "sender_is_verified": r.get::<bool, _>("sender_is_verified"),
                "visibility": r.get::<String, _>("visibility"),
                "content": r.get::<String, _>("content"),
                "attachment_url": r.get::<Option<String>, _>("attachment_url"),
                "is_pinned": r.get::<bool, _>("is_pinned"),
                "is_deleted": r.get::<Option<DateTime<Utc>>, _>("deleted_at").is_some(),
                "deleted_at": r.get::<Option<DateTime<Utc>>, _>("deleted_at"),
                "created_at": r.get::<DateTime<Utc>, _>("created_at"),
            })
        })
        .collect();

    Json(json!({
        "status": "success",
        "data": items,
        "total": total,
        "page": page,
        "limit": limit,
    }))
}

/// `GET /api/v2/admin/chat/mutes` — lists active and recent chat mutes.
pub async fn admin_list_chat_mutes(
    crate::permissions::RequireGlobalAdmin(_admin): crate::permissions::RequireGlobalAdmin,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT m.id, m.user_id, tu.username AS username, COALESCE(tu.is_verified, FALSE) AS is_verified,
               m.channel_id, ch.channel_key, COALESCE(mu.username, '') AS muted_by_username,
               m.reason, m.expires_at, m.lifted_at, COALESCE(lu.username, '') AS lifted_by_username,
               m.created_at
        FROM chat_mutes m
        JOIN users tu ON tu.id = m.user_id
        LEFT JOIN chat_channels ch ON ch.id = m.channel_id
        LEFT JOIN users mu ON mu.id = m.muted_by_user_id
        LEFT JOIN users lu ON lu.id = m.lifted_by_user_id
        ORDER BY (m.lifted_at IS NULL AND (m.expires_at IS NULL OR m.expires_at > NOW())) DESC, m.id DESC
        LIMIT 100
        "#,
    )
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let expires_at: Option<DateTime<Utc>> = r.get("expires_at");
            let lifted_at: Option<DateTime<Utc>> = r.get("lifted_at");
            let is_active = lifted_at.is_none() && expires_at.is_none_or(|e| e > Utc::now());
            json!({
                "id": r.get::<i64, _>("id"),
                "user_id": r.get::<i32, _>("user_id"),
                "username": r.get::<String, _>("username"),
                "is_verified": r.get::<bool, _>("is_verified"),
                "channel_id": r.get::<Option<Uuid>, _>("channel_id"),
                "channel_key": r.get::<Option<String>, _>("channel_key"),
                "muted_by_username": r.get::<String, _>("muted_by_username"),
                "reason": r.get::<String, _>("reason"),
                "expires_at": expires_at,
                "lifted_at": lifted_at,
                "lifted_by_username": r.get::<String, _>("lifted_by_username"),
                "is_active": is_active,
                "created_at": r.get::<DateTime<Utc>, _>("created_at"),
            })
        })
        .collect();

    Json(json!({ "status": "success", "data": items }))
}

#[derive(Debug, Deserialize)]
pub struct AdminCreateMutePayload {
    pub user_id: Option<i32>,
    pub username: Option<String>,
    pub channel_id: Option<Uuid>,
    pub duration_secs: Option<i64>,
    pub reason: Option<String>,
}

/// `POST /api/v2/admin/chat/mutes` — applies a timed/permanent chat mute with owner guard & audit log.
pub async fn admin_create_chat_mute(
    crate::permissions::RequireGlobalAdmin(admin): crate::permissions::RequireGlobalAdmin,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminCreateMutePayload>,
) -> impl IntoResponse {
    let target_row = if let Some(uid) = payload.user_id {
        sqlx::query("SELECT id, username, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE id = $1")
            .bind(uid)
            .fetch_optional(&pool)
            .await
    } else if let Some(ref uname) = payload.username {
        sqlx::query("SELECT id, username, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1")
            .bind(uname.trim())
            .fetch_optional(&pool)
            .await
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "user_id or username is required." })),
        )
            .into_response();
    };

    let (target_id, target_username, target_tier) = match target_row {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<String, _>("username"),
            r.get::<String, _>("admin_tier"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if target_id == admin.id {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Cannot mute yourself." })),
        )
            .into_response();
    }
    if target_tier == "owner" && !admin.is_owner() {
        return crate::error::sanitized_error(StatusCode::FORBIDDEN, "Cannot mute owner account")
            .into_response();
    }

    let clean_reason = payload.reason.unwrap_or_default().trim().to_string();
    let expires_at: Option<DateTime<Utc>> = payload
        .duration_secs
        .filter(|&d| d > 0)
        .map(|d| Utc::now() + Duration::seconds(d.min(315_360_000)));

    let before_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;
    let mute_id: i64 = match sqlx::query_scalar(
        r#"
        INSERT INTO chat_mutes (user_id, channel_id, muted_by_user_id, reason, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id
        "#,
    )
    .bind(target_id)
    .bind(payload.channel_id)
    .bind(admin.id)
    .bind(&clean_reason)
    .bind(expires_at)
    .fetch_one(&pool)
    .await
    {
        Ok(id) => id,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if payload.channel_id.is_none() {
        let effective_until = expires_at.unwrap_or_else(|| Utc::now() + Duration::days(36500));
        let _ = sqlx::query(
            "UPDATE users SET chat_muted_until = $2, chat_mute_reason = $3 WHERE id = $1",
        )
        .bind(target_id)
        .bind(effective_until)
        .bind(&clean_reason)
        .execute(&pool)
        .await;
    }

    let after_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &admin,
            Some(&headers),
            "update",
            "chat_mute",
            mute_id.to_string(),
            target_username.clone(),
            format!(
                "Muted {} in chat ({})",
                target_username,
                if clean_reason.is_empty() {
                    "No reason"
                } else {
                    &clean_reason
                }
            ),
        )
        .with_snapshots(before_snap, after_snap, false)
        .with_metadata(json!({
            "mute_id": mute_id,
            "target_user_id": target_id,
            "channel_id": payload.channel_id,
            "expires_at": expires_at,
        })),
    )
    .await;

    crate::realtime::spawn_emit(
        "chat_mute_updated",
        vec![format!("chat:user:{}", target_id)],
        json!({
            "muted": true,
            "channel_id": payload.channel_id,
            "expires_at": expires_at,
            "reason": clean_reason,
        }),
    );

    (
        StatusCode::CREATED,
        Json(json!({
            "status": "success",
            "data": {
                "id": mute_id,
                "user_id": target_id,
                "username": target_username,
                "channel_id": payload.channel_id,
                "reason": clean_reason,
                "expires_at": expires_at,
            }
        })),
    )
        .into_response()
}

/// `POST /api/v2/admin/chat/mutes/{mute_id}/lift` — lifts an active mute & logs audit entry.
pub async fn admin_lift_chat_mute(
    crate::permissions::RequireGlobalAdmin(admin): crate::permissions::RequireGlobalAdmin,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(mute_id): Path<i64>,
) -> impl IntoResponse {
    let row = sqlx::query(
        "SELECT m.user_id, m.channel_id, u.username FROM chat_mutes m JOIN users u ON u.id = m.user_id WHERE m.id = $1",
    )
    .bind(mute_id)
    .fetch_optional(&pool)
    .await;

    let (target_id, channel_id, target_username) = match row {
        Ok(Some(r)) => (
            r.get::<i32, _>("user_id"),
            r.get::<Option<Uuid>, _>("channel_id"),
            r.get::<String, _>("username"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Mute record not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let _ = sqlx::query(
        "UPDATE chat_mutes SET lifted_at = COALESCE(lifted_at, NOW()), lifted_by_user_id = COALESCE(lifted_by_user_id, $2) WHERE id = $1",
    )
    .bind(mute_id)
    .bind(admin.id)
    .execute(&pool)
    .await;

    if channel_id.is_none() {
        let remaining_global: Option<(Option<DateTime<Utc>>, String)> = sqlx::query_as(
            r#"
            SELECT expires_at, reason
            FROM chat_mutes
            WHERE user_id = $1 AND channel_id IS NULL AND lifted_at IS NULL
              AND (expires_at IS NULL OR expires_at > NOW())
            ORDER BY expires_at IS NULL DESC, expires_at DESC
            LIMIT 1
            "#,
        )
        .bind(target_id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();

        match remaining_global {
            Some((exp, reason)) => {
                let effective_until = exp.unwrap_or_else(|| Utc::now() + Duration::days(36500));
                let _ = sqlx::query(
                    "UPDATE users SET chat_muted_until = $2, chat_mute_reason = $3 WHERE id = $1",
                )
                .bind(target_id)
                .bind(effective_until)
                .bind(reason)
                .execute(&pool)
                .await;
            }
            None => {
                let _ = sqlx::query(
                    "UPDATE users SET chat_muted_until = NULL, chat_mute_reason = '' WHERE id = $1",
                )
                .bind(target_id)
                .execute(&pool)
                .await;
            }
        }
    }

    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &admin,
            Some(&headers),
            "update",
            "chat_mute",
            mute_id.to_string(),
            target_username.clone(),
            format!("Lifted chat mute #{} for {}", mute_id, target_username),
        )
        .with_metadata(json!({ "mute_id": mute_id, "lifted_for": target_username })),
    )
    .await;

    crate::realtime::spawn_emit(
        "chat_mute_updated",
        vec![format!("chat:user:{}", target_id)],
        json!({ "muted": false, "mute_id": mute_id }),
    );

    Json(json!({ "status": "success", "lifted_mute_id": mute_id })).into_response()
}
