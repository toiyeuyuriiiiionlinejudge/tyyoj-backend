//! Shared Redis connection manager, jittered JSON cache helpers, single-flight
//! coalescing, distributed locks (`SET NX PX`), and token revocation blacklist.

use rand::Rng;
use redis::aio::MultiplexedConnection;
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use tokio::sync::{Mutex, Notify};

static REDIS_CONN: LazyLock<Mutex<Option<MultiplexedConnection>>> =
    LazyLock::new(|| Mutex::new(None));

static FLIGHT_MAP: LazyLock<Mutex<HashMap<String, Arc<Notify>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Resolves the Redis connection URL from `TYYOJ_REDIS_URL` or defaults to loopback.
pub fn redis_url() -> String {
    std::env::var("TYYOJ_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string())
}

/// Computes a lowercase hexadecimal SHA-256 digest of a cache key segment or token.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Returns a cloned multiplexed Redis connection, lazily connecting when unset.
pub async fn get_redis_conn() -> Option<MultiplexedConnection> {
    let mut guard = REDIS_CONN.lock().await;
    if let Some(conn) = guard.as_ref() {
        return Some(conn.clone());
    }
    let url = redis_url();
    let client = redis::Client::open(url).ok()?;
    match client.get_multiplexed_async_connection().await {
        Ok(conn) => {
            *guard = Some(conn.clone());
            Some(conn)
        }
        Err(err) => {
            tracing::warn!(error = %err, "Failed to establish shared Redis connection");
            None
        }
    }
}

/// Clears the cached multiplexed Redis connection after a transport error so the
/// next operation opens a fresh socket.
pub async fn invalidate_redis_conn() {
    let mut guard = REDIS_CONN.lock().await;
    *guard = None;
}

/// Pings Redis to report live health (`true` when `PONG` succeeds).
pub async fn ping_redis() -> bool {
    let Some(mut conn) = get_redis_conn().await else {
        return false;
    };
    let res: redis::RedisResult<String> = redis::cmd("PING").query_async(&mut conn).await;
    match res {
        Ok(pong) if pong.eq_ignore_ascii_case("PONG") => true,
        _ => {
            invalidate_redis_conn().await;
            false
        }
    }
}

/// Reads and deserializes a JSON payload stored at `key`, failing open (`None`) if
/// Redis is unavailable or the entry has expired.
pub async fn cache_get_json<T: DeserializeOwned>(key: &str) -> Option<T> {
    let mut conn = get_redis_conn().await?;
    let res: redis::RedisResult<Option<String>> =
        redis::cmd("GET").arg(key).query_async(&mut conn).await;
    match res {
        Ok(Some(raw)) => serde_json::from_str::<T>(&raw).ok(),
        Ok(None) => None,
        Err(_) => {
            invalidate_redis_conn().await;
            None
        }
    }
}

/// Computes `base_ttl_secs + rand(0..=jitter_max_secs)` (minimum `1` second)
/// to avoid synchronized cache expiration stampedes.
pub fn jittered_ttl_secs(base_ttl_secs: u64, jitter_max_secs: u64) -> u64 {
    let base = base_ttl_secs.max(1);
    if jitter_max_secs == 0 {
        return base;
    }
    let offset = rand::thread_rng().gen_range(0..=jitter_max_secs);
    base.saturating_add(offset)
}

/// Serializes `value` as JSON and writes it to `key` with a jittered `SETEX` TTL.
pub async fn cache_set_json_jittered<T: Serialize>(
    key: &str,
    value: &T,
    base_ttl_secs: u64,
    jitter_max_secs: u64,
) {
    let Ok(serialized) = serde_json::to_string(value) else {
        return;
    };
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    let ttl = jittered_ttl_secs(base_ttl_secs, jitter_max_secs);
    let res: redis::RedisResult<()> = redis::cmd("SETEX")
        .arg(key)
        .arg(ttl)
        .arg(serialized)
        .query_async(&mut conn)
        .await;
    if res.is_err() {
        invalidate_redis_conn().await;
    }
}

/// Deletes an exact cache key from Redis (no-op if Redis is offline).
pub async fn cache_del(key: &str) {
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    let res: redis::RedisResult<()> = redis::cmd("DEL").arg(key).query_async(&mut conn).await;
    if res.is_err() {
        invalidate_redis_conn().await;
    }
}

/// Incrementally scans (`SCAN cursor MATCH <prefix>* COUNT 100`) and deletes matching
/// keys without blocking Redis via `KEYS`.
pub async fn cache_del_prefix(prefix: &str) {
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    let pattern = format!("{}*", prefix);
    let mut cursor: u64 = 0;
    loop {
        let step: redis::RedisResult<(u64, Vec<String>)> = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(&pattern)
            .arg("COUNT")
            .arg(100)
            .query_async(&mut conn)
            .await;
        match step {
            Ok((next_cursor, keys)) => {
                if !keys.is_empty() {
                    let _: redis::RedisResult<()> =
                        redis::cmd("DEL").arg(&keys).query_async(&mut conn).await;
                }
                cursor = next_cursor;
                if cursor == 0 {
                    break;
                }
            }
            Err(_) => {
                invalidate_redis_conn().await;
                break;
            }
        }
    }
}

/// RAII cleanup guard ensuring an in-flight single-flight notification always
/// wakes waiting tasks even on cancellation or early return.
struct InFlightGuard {
    key: String,
    notify: Arc<Notify>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let key = self.key.clone();
        let notify = Arc::clone(&self.notify);
        tokio::spawn(async move {
            let mut map = FLIGHT_MAP.lock().await;
            map.remove(&key);
            notify.notify_waiters();
        });
    }
}

/// Outcome of acquiring a per-key single-flight slot inside this process.
pub enum FlightRole {
    /// Caller owns recomputing and populating the cache for `key`.
    Leader,
    /// Another task was already recomputing `key`; caller waited until completion.
    Waited,
}

/// Coordinates concurrent cache misses for the same `key` inside this process,
/// collapsing bursts onto a single database recomputation via `leader_fn`.
///
/// # Arguments
/// * `key` - Canonical cache key protecting the resource.
/// * `parse_cached` - Fast reader checked before and after single-flight waits.
/// * `leader_fn` - Asynchronous builder invoked only by the elected leader.
pub async fn coalesce_cached<T, F, Fut>(
    key: &str,
    leader_fn: F,
) -> Option<T>
where
    T: Serialize + DeserializeOwned,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<(T, u64, u64)>>,
{
    if let Some(hit) = cache_get_json::<T>(key).await {
        return Some(hit);
    }

    loop {
        let existing_notify = {
            let mut map = FLIGHT_MAP.lock().await;
            if let Some(n) = map.get(key) {
                Some(Arc::clone(n))
            } else {
                let n = Arc::new(Notify::new());
                map.insert(key.to_string(), Arc::clone(&n));
                drop(map);
                let _guard = InFlightGuard {
                    key: key.to_string(),
                    notify: n,
                };
                if let Some((val, ttl_base, ttl_jitter)) = leader_fn().await {
                    cache_set_json_jittered(key, &val, ttl_base, ttl_jitter).await;
                    return Some(val);
                }
                return None;
            }
        };

        if let Some(notify) = existing_notify {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                notify.notified(),
            )
            .await;
            if let Some(hit) = cache_get_json::<T>(key).await {
                return Some(hit);
            }
            // If leader exited without writing cache (error or uncacheable), fall back once
            if let Some((val, _, _)) = leader_fn().await {
                return Some(val);
            }
            return None;
        }
    }
}

/// Attempts to acquire a short-lived distributed lock (`SET key owner NX PX ttl_ms`).
/// Returns `true` when acquired (or when Redis is unavailable so single-node fallback continues).
pub async fn try_acquire_lock(lock_key: &str, owner_token: &str, ttl_ms: u64) -> bool {
    let Some(mut conn) = get_redis_conn().await else {
        return true;
    };
    let res: redis::RedisResult<Option<String>> = redis::cmd("SET")
        .arg(lock_key)
        .arg(owner_token)
        .arg("NX")
        .arg("PX")
        .arg(ttl_ms.max(100))
        .query_async(&mut conn)
        .await;
    match res {
        Ok(Some(ok)) => ok == "OK",
        Ok(None) => false,
        Err(_) => {
            invalidate_redis_conn().await;
            true
        }
    }
}

/// Releases a distributed lock atomically only if `owner_token` matches.
pub async fn release_lock(lock_key: &str, owner_token: &str) {
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    const LUA_RELEASE: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
else
    return 0
end
"#;
    let res: redis::RedisResult<i64> = redis::Script::new(LUA_RELEASE)
        .key(lock_key)
        .arg(owner_token)
        .invoke_async(&mut conn)
        .await;
    if res.is_err() {
        invalidate_redis_conn().await;
    }
}

/// Blacklists a revoked session token (by SHA-256 digest) in Redis for immediate invalidation.
pub async fn revoke_token(token: &str, ttl_secs: u64) {
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    let key = format!("tyyoj:revoked:{}", sha256_hex(token));
    let res: redis::RedisResult<()> = redis::cmd("SETEX")
        .arg(key)
        .arg(ttl_secs.max(60))
        .arg("1")
        .query_async(&mut conn)
        .await;
    if res.is_err() {
        invalidate_redis_conn().await;
    }
}

/// Prefix for cached public problem detail documents (`tyyoj:cache:prob:v1:{code}:{lang}`).
pub const PROB_CACHE_PREFIX: &str = "tyyoj:cache:prob:v1:";
/// Prefix for cached public problem directory pages (`tyyoj:cache:probs:v1:...`).
pub const PROBS_LIST_CACHE_PREFIX: &str = "tyyoj:cache:probs:v1:";
/// Prefix for cached leaderboard/rankings pages (`tyyoj:cache:ranks:v1:...`).
pub const RANKS_CACHE_PREFIX: &str = "tyyoj:cache:ranks:v1:";
/// Prefix for cached contest scoreboards (`tyyoj:cache:sb:v1:{key}:...`).
pub const SCOREBOARD_CACHE_PREFIX: &str = "tyyoj:cache:sb:v1:";

/// Invalidates all cached translations of a single problem and all public problem directory pages.
pub async fn invalidate_problem_cache(problem_code: &str) {
    cache_del_prefix(&format!("{}{}:", PROB_CACHE_PREFIX, problem_code)).await;
    cache_del_prefix(PROBS_LIST_CACHE_PREFIX).await;
}

/// Invalidates all cached contest scoreboard views for `contest_key`.
pub async fn invalidate_scoreboard_cache(contest_key: &str) {
    cache_del_prefix(&format!("{}{}:", SCOREBOARD_CACHE_PREFIX, contest_key)).await;
}

/// Invalidates all cached global user leaderboard/rankings pages.
pub async fn invalidate_rankings_cache() {
    cache_del_prefix(RANKS_CACHE_PREFIX).await;
}

/// Checks whether a session token digest is present on the Redis revocation blacklist.
pub async fn is_token_revoked(token: &str) -> bool {
    let Some(mut conn) = get_redis_conn().await else {
        return false;
    };
    let key = format!("tyyoj:revoked:{}", sha256_hex(token));
    let res: redis::RedisResult<i64> = redis::cmd("EXISTS").arg(key).query_async(&mut conn).await;
    match res {
        Ok(v) => v > 0,
        Err(_) => {
            invalidate_redis_conn().await;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jittered_ttl_stays_within_expected_bounds() {
        for _ in 0..32 {
            let ttl = jittered_ttl_secs(60, 15);
            assert!((60..=75).contains(&ttl));
        }
        assert_eq!(jittered_ttl_secs(0, 0), 1);
    }

    #[test]
    fn sha256_hex_is_deterministic_64_chars() {
        let digest = sha256_hex("aplusb:vi");
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, sha256_hex("aplusb:vi"));
        assert_ne!(digest, sha256_hex("aplusb:en"));
    }
}
