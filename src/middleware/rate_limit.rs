//! Redis-backed sliding-window rate limiting middleware and account login
//! lockout tracker with automatic in-memory fallback when Redis is unavailable.

use crate::utils::redis_cache::{get_redis_conn, invalidate_redis_conn};
use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const RATE_LIMIT_LUA: &str = r#"
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local reset_ms = window
  if #oldest >= 2 then
    reset_ms = math.max(1000, window - (now - tonumber(oldest[2])))
  end
  return {0, 0, reset_ms}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
return {1, limit - count - 1, window}
"#;

static MEMORY_WINDOWS: LazyLock<Mutex<HashMap<String, Vec<u128>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static MEMORY_LOCKOUTS: LazyLock<Mutex<HashMap<String, (u32, u64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub limit: u64,
    pub remaining: u64,
    pub reset_secs: u64,
    pub reset_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyKind {
    Auth,
    Register,
    AuthSettings,
    AvatarUpload,
    Submit,
    Ide,
    Upload,
    ClientError,
    ApiGeneral,
    None,
}

pub async fn check_rate_limit_window(key: &str, limit: u64, window_secs: u64) -> RateLimitDecision {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let now_ms = now.as_millis();
    let now_secs = now.as_secs();
    let window_ms = (window_secs as u128) * 1000;

    if let Some(mut conn) = get_redis_conn().await {
        let member = format!("{}:{}", now_ms, rand::random::<u64>());
        let script = redis::Script::new(RATE_LIMIT_LUA);
        let res: Result<Vec<i64>, _> = script
            .key(key)
            .arg(now_ms as i64)
            .arg(window_ms as i64)
            .arg(limit as i64)
            .arg(&member)
            .invoke_async(&mut conn)
            .await;

        match res {
            Ok(vals) if vals.len() >= 3 => {
                let allowed = vals[0] == 1;
                let remaining = vals[1].max(0) as u64;
                let reset_ms = vals[2].max(1000) as u64;
                let reset_secs = reset_ms.div_ceil(1000).max(1);
                return RateLimitDecision {
                    allowed,
                    limit,
                    remaining,
                    reset_secs,
                    reset_epoch: now_secs + reset_secs,
                };
            }
            _ => {
                invalidate_redis_conn().await;
            }
        }
    }

    // Fallback sliding-window limiter if Redis is unavailable
    let mut map = MEMORY_WINDOWS.lock().unwrap();
    let entries = map.entry(key.to_string()).or_default();
    entries.retain(|&ts| now_ms.saturating_sub(ts) < window_ms);
    if entries.len() as u64 >= limit {
        let oldest = entries.first().copied().unwrap_or(now_ms);
        let elapsed = now_ms.saturating_sub(oldest);
        let rem_ms = window_ms.saturating_sub(elapsed).max(1000);
        let reset_secs = (rem_ms as u64).div_ceil(1000).max(1);
        return RateLimitDecision {
            allowed: false,
            limit,
            remaining: 0,
            reset_secs,
            reset_epoch: now_secs + reset_secs,
        };
    }
    entries.push(now_ms);
    let remaining = limit.saturating_sub(entries.len() as u64);
    RateLimitDecision {
        allowed: true,
        limit,
        remaining,
        reset_secs: window_secs,
        reset_epoch: now_secs + window_secs,
    }
}

pub async fn check_account_lockout(username: &str) -> Option<u64> {
    let uname = username.trim().to_ascii_lowercase();
    if uname.is_empty() {
        return None;
    }
    let key = format!("tyyoj:lock:blocked:{}", uname);
    if let Some(mut conn) = get_redis_conn().await
        && let Ok(ttl) = redis::cmd("TTL")
            .arg(&key)
            .query_async::<i64>(&mut conn)
            .await
    {
        if ttl > 0 {
            return Some(ttl as u64);
        }
        if ttl == -2 {
            return None;
        }
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let map = MEMORY_LOCKOUTS.lock().unwrap();
    if let Some((fails, blocked_until)) = map.get(&uname)
        && *fails >= 8
        && *blocked_until > now_secs
    {
        return Some(blocked_until - now_secs);
    }
    None
}

pub async fn record_failed_login(username: &str) {
    let uname = username.trim().to_ascii_lowercase();
    if uname.is_empty() {
        return;
    }
    let fail_key = format!("tyyoj:lock:fail:{}", uname);
    let block_key = format!("tyyoj:lock:blocked:{}", uname);

    if let Some(mut conn) = get_redis_conn().await {
        let count: i64 = redis::cmd("INCR")
            .arg(&fail_key)
            .query_async(&mut conn)
            .await
            .unwrap_or(0);
        let _: Result<(), _> = redis::cmd("EXPIRE")
            .arg(&fail_key)
            .arg(300)
            .query_async(&mut conn)
            .await;
        if count >= 5 {
            let backoff_secs = 300i64 * (1i64 << ((count - 5).min(2) as u32));
            let _: Result<(), _> = redis::cmd("SET")
                .arg(&block_key)
                .arg("1")
                .arg("EX")
                .arg(backoff_secs)
                .query_async(&mut conn)
                .await;
        }
        return;
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut map = MEMORY_LOCKOUTS.lock().unwrap();
    let entry = map.entry(uname).or_insert((0, 0));
    entry.0 = entry.0.saturating_add(1);
    if entry.0 >= 5 {
        entry.1 = now_secs + 300;
    }
}

pub async fn clear_failed_login(username: &str) {
    let uname = username.trim().to_ascii_lowercase();
    if uname.is_empty() {
        return;
    }
    if let Some(mut conn) = get_redis_conn().await {
        let _: Result<(), _> = redis::cmd("DEL")
            .arg(format!("tyyoj:lock:fail:{}", uname))
            .arg(format!("tyyoj:lock:blocked:{}", uname))
            .query_async(&mut conn)
            .await;
    }
    let mut map = MEMORY_LOCKOUTS.lock().unwrap();
    map.remove(&uname);
}

fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let clean = real_ip.trim();
        if !clean.is_empty() && clean.len() <= 64 {
            return clean.to_string();
        }
    }
    if let Some(fwd) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = fwd.split(',').next().map(str::trim)
        && !first.is_empty()
        && first.len() <= 64
    {
        return first.to_string();
    }
    "127.0.0.1".to_string()
}

fn extract_raw_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth_str) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(tok) = auth_str
            .strip_prefix("Bearer ")
            .or_else(|| auth_str.strip_prefix("Token "))
    {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(cookie_str) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        for cookie in cookie_str.split(';') {
            let mut kv = cookie.trim().splitn(2, '=');
            if let (Some(k), Some(v)) = (kv.next(), kv.next())
                && (k == "tyyoj_token" || k == "tyyoj_session")
                && !v.is_empty()
            {
                return Some(v.to_string());
            }
        }
    }
    None
}

async fn resolve_user_id(pool: &PgPool, headers: &HeaderMap) -> Option<i32> {
    let token = extract_raw_token(headers)?;
    sqlx::query_scalar::<_, i32>(
        "SELECT u.id FROM user_tokens ut JOIN users u ON ut.user_id = u.id WHERE ut.token = $1 AND u.is_active = TRUE",
    )
    .bind(&token)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

fn is_contest_subpath(path: &str, suffix: &str) -> bool {
    let rest = path
        .strip_prefix("/api/v2/contest/")
        .or_else(|| path.strip_prefix("/api/contest/"))
        .or_else(|| path.strip_prefix("/api/v2/contests/"))
        .or_else(|| path.strip_prefix("/api/contests/"));
    if let Some(rest) = rest
        && let Some(key) = rest.strip_suffix(suffix)
    {
        return !key.is_empty() && !key.contains('/');
    }
    false
}

fn classify_policy(method: &Method, path: &str) -> PolicyKind {
    if !path.starts_with("/api/") {
        return PolicyKind::None;
    }

    if *method == Method::POST {
        if path == "/api/v2/register"
            || path == "/api/register"
            || path.starts_with("/api/v2/auth/register")
            || path.starts_with("/api/auth/register")
        {
            return PolicyKind::Register;
        }
        if path == "/api/v2/login"
            || path == "/api/login"
            || path.starts_with("/api/v2/auth/login")
            || path.starts_with("/api/auth/login")
            || path.starts_with("/api/v2/auth/2fa")
            || path.starts_with("/api/v2/auth/password")
        {
            return PolicyKind::Auth;
        }
        if path == "/api/v2/user/settings/avatar"
            || path == "/api/user/settings/avatar"
            || path == "/api/v2/me/background"
            || path == "/api/me/background"
        {
            return PolicyKind::AvatarUpload;
        }
        if path.starts_with("/api/v2/user/settings/password")
            || path.starts_with("/api/v2/user/settings/2fa")
        {
            return PolicyKind::AuthSettings;
        }
        if path == "/api/v2/submission/submit"
            || path == "/api/v2/submissions"
            || path == "/api/submission/submit"
            || path == "/api/submissions"
            || is_contest_subpath(path, "/submit")
        {
            return PolicyKind::Submit;
        }
        if path == "/api/v2/ide/run" || path == "/api/ide/run" {
            return PolicyKind::Ide;
        }
        if path == "/api/v2/uploads/init" || path == "/api/uploads/init" {
            return PolicyKind::Upload;
        }
        if path == "/api/v2/client-errors" || path == "/api/client-errors" {
            return PolicyKind::ClientError;
        }
    }

    if *method == Method::PUT
        && ((path.starts_with("/api/v2/uploads/") || path.starts_with("/api/uploads/"))
            && path.contains("/chunk/"))
    {
        return PolicyKind::Upload;
    }

    PolicyKind::ApiGeneral
}

fn apply_rate_headers(headers: &mut HeaderMap, decision: &RateLimitDecision, include_retry: bool) {
    if let Ok(v) = HeaderValue::from_str(&decision.limit.to_string()) {
        headers.insert("X-RateLimit-Limit", v);
    }
    if let Ok(v) = HeaderValue::from_str(&decision.remaining.to_string()) {
        headers.insert("X-RateLimit-Remaining", v);
    }
    if let Ok(v) = HeaderValue::from_str(&decision.reset_epoch.to_string()) {
        headers.insert("X-RateLimit-Reset", v);
    }
    if include_retry && let Ok(v) = HeaderValue::from_str(&decision.reset_secs.max(1).to_string()) {
        headers.insert("Retry-After", v);
    }
}

pub async fn rate_limit_middleware(
    State(pool): State<PgPool>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let policy = classify_policy(&method, &path);

    if matches!(policy, PolicyKind::None) {
        return next.run(req).await;
    }

    let ip = extract_client_ip(req.headers());
    let (redis_key, limit, window_secs) = match policy {
        PolicyKind::Auth => (format!("tyyoj:rl:auth:{}", ip), 10u64, 60u64),
        PolicyKind::Register => (format!("tyyoj:rl:reg:{}", ip), 10u64, 60u64),
        PolicyKind::AuthSettings => {
            if let Some(uid) = resolve_user_id(&pool, req.headers()).await {
                (format!("tyyoj:rl:authset:u:{}", uid), 15u64, 60u64)
            } else {
                (format!("tyyoj:rl:authset:ip:{}", ip), 15u64, 60u64)
            }
        }
        PolicyKind::AvatarUpload => {
            if let Some(uid) = resolve_user_id(&pool, req.headers()).await {
                (format!("tyyoj:rl:avatar:u:{}", uid), 10u64, 60u64)
            } else {
                (format!("tyyoj:rl:avatar:ip:{}", ip), 10u64, 60u64)
            }
        }
        PolicyKind::Submit => {
            if let Some(uid) = resolve_user_id(&pool, req.headers()).await {
                (format!("tyyoj:rl:submit:u:{}", uid), 12u64, 60u64)
            } else {
                (format!("tyyoj:rl:submit:ip:{}", ip), 12u64, 60u64)
            }
        }
        PolicyKind::Ide => {
            if let Some(uid) = resolve_user_id(&pool, req.headers()).await {
                (format!("tyyoj:rl:ide:u:{}", uid), 10u64, 60u64)
            } else {
                (format!("tyyoj:rl:ide:ip:{}", ip), 10u64, 60u64)
            }
        }
        PolicyKind::Upload => {
            if let Some(uid) = resolve_user_id(&pool, req.headers()).await {
                (format!("tyyoj:rl:upload:u:{}", uid), 120u64, 60u64)
            } else {
                (format!("tyyoj:rl:upload:ip:{}", ip), 30u64, 60u64)
            }
        }
        PolicyKind::ClientError => {
            if let Some(uid) = resolve_user_id(&pool, req.headers()).await {
                (format!("tyyoj:rl:cerr:u:{}", uid), 20u64, 60u64)
            } else {
                (format!("tyyoj:rl:cerr:ip:{}", ip), 20u64, 60u64)
            }
        }
        PolicyKind::ApiGeneral => {
            if let Some(uid) = resolve_user_id(&pool, req.headers()).await {
                (format!("tyyoj:rl:api:u:{}", uid), 720u64, 60u64)
            } else {
                (format!("tyyoj:rl:api:ip:{}", ip), 240u64, 60u64)
            }
        }
        PolicyKind::None => return next.run(req).await,
    };

    let decision = check_rate_limit_window(&redis_key, limit, window_secs).await;
    if !decision.allowed {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "Too many requests. Please wait a moment before trying again."
            })),
        )
            .into_response();
        apply_rate_headers(resp.headers_mut(), &decision, true);
        resp.headers_mut().insert(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_rate_headers(resp.headers_mut(), &decision, false);
    resp.headers_mut()
        .entry(axum::http::header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_auth_register_submit_and_contest_security_routes() {
        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/register"),
            PolicyKind::Register
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/register"),
            PolicyKind::Register
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/auth/register"),
            PolicyKind::Register
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/auth/register"),
            PolicyKind::Register
        );

        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/login"),
            PolicyKind::Auth
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/login"),
            PolicyKind::Auth
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/auth/login"),
            PolicyKind::Auth
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/auth/login"),
            PolicyKind::Auth
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/auth/2fa"),
            PolicyKind::Auth
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/auth/password"),
            PolicyKind::Auth
        );

        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/submissions"),
            PolicyKind::Submit
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/submission/submit"),
            PolicyKind::Submit
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/submissions"),
            PolicyKind::Submit
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/submission/submit"),
            PolicyKind::Submit
        );
        assert_eq!(
            classify_policy(&Method::POST, "/api/v2/contest/round-1/submit"),
            PolicyKind::Submit
        );
    }
}
