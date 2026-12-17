//! Shared Redis connection manager, jittered JSON cache helpers, single-flight
//! coalescing, distributed locks (`SET NX PX`), and token revocation blacklist.

use rand::Rng;
use redis::aio::MultiplexedConnection;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use tokio::sync::{Mutex, Notify};

static REDIS_CONN: LazyLock<Mutex<Option<MultiplexedConnection>>> =
    LazyLock::new(|| Mutex::new(None));

static FLIGHT_MAP: LazyLock<Mutex<HashMap<String, Arc<Notify>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static QUEUE_WAKEUP: LazyLock<Notify> = LazyLock::new(Notify::new);

/// Signals the background priority stream scheduler immediately when a new job
/// (`p0`..`p3`) or judge worker capacity becomes available.
pub fn notify_job_queue() {
    QUEUE_WAKEUP.notify_one();
}

/// Awaits either an explicit queue wakeup notification or `timeout`.
pub async fn wait_job_queue_wakeup(timeout: std::time::Duration) {
    let _ = tokio::time::timeout(timeout, QUEUE_WAKEUP.notified()).await;
}

/// Resolves the Redis connection URL from `TYYOJ_REDIS_URL` (falling back to
/// `REDIS_URL`), or defaults to loopback (`redis://127.0.0.1:6379/0`).
pub fn redis_url() -> String {
    let non_empty = |key: &str| {
        std::env::var(key)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    non_empty("TYYOJ_REDIS_URL")
        .or_else(|| non_empty("REDIS_URL"))
        .unwrap_or_else(|| "redis://127.0.0.1:6379/0".to_string())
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
pub async fn coalesce_cached<T, F, Fut>(key: &str, leader_fn: F) -> Option<T>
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
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(10), notify.notified()).await;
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

/// Prefix for cached public problem detail documents (`tyyoj:cache:prob:v2:{code}:{uid}:{revision}:{lang}`).
pub const PROB_CACHE_PREFIX: &str = "tyyoj:cache:prob:v2:";
/// Prefix for cached public problem directory pages (`tyyoj:cache:probs:v1:...`).
pub const PROBS_LIST_CACHE_PREFIX: &str = "tyyoj:cache:probs:v1:";
/// Prefix for cached leaderboard/rankings pages (`tyyoj:cache:ranks:v1:...`).
pub const RANKS_CACHE_PREFIX: &str = "tyyoj:cache:ranks:v1:";
/// Prefix for cached contest scoreboards (`tyyoj:cache:sb:v1:{key}:...`).
pub const SCOREBOARD_CACHE_PREFIX: &str = "tyyoj:cache:sb:v1:";
/// Prefix for cached public contest listings (`tyyoj:cache:contests:v1:...`).
pub const CONTESTS_LIST_CACHE_PREFIX: &str = "tyyoj:cache:contests:v1:";
/// Prefix for cached anonymous SSR initial page payloads (`tyyoj:cache:ssr:v1:...`).
pub const SSR_DATA_CACHE_PREFIX: &str = "tyyoj:cache:ssr:v1:";

/// Invalidates all cached anonymous SSR initial hydration payloads.
pub async fn invalidate_ssr_cache() {
    cache_del_prefix(SSR_DATA_CACHE_PREFIX).await;
}

/// Invalidates all cached translations of a single problem and all public problem directory pages.
pub async fn invalidate_problem_cache(problem_code: &str) {
    cache_del_prefix(&format!("{}{}:", PROB_CACHE_PREFIX, problem_code)).await;
    cache_del_prefix(PROBS_LIST_CACHE_PREFIX).await;
    invalidate_ssr_cache().await;
}

/// Invalidates all cached contest scoreboard views for `contest_key`.
pub async fn invalidate_scoreboard_cache(contest_key: &str) {
    cache_del_prefix(&format!("{}{}:", SCOREBOARD_CACHE_PREFIX, contest_key)).await;
}

/// Invalidates all cached public contest listings and SSR payloads.
pub async fn invalidate_contests_cache() {
    cache_del_prefix(CONTESTS_LIST_CACHE_PREFIX).await;
    invalidate_ssr_cache().await;
}

/// Invalidates all cached global user leaderboard/rankings pages.
pub async fn invalidate_rankings_cache() {
    cache_del_prefix(RANKS_CACHE_PREFIX).await;
    invalidate_ssr_cache().await;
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

/// Canonical priority tier ordering from highest urgency (`p0`) to lowest (`p3`).
pub const PRIORITY_TIERS: &[&str] = &["p0", "p1", "p2", "p3"];

/// Maps logical job tier (`p0`..`p3`) to its canonical Redis Stream key.
pub fn stream_key_for_priority(tier: &str) -> &'static str {
    match tier.trim().to_ascii_lowercase().as_str() {
        "p0" | "ide" => "tyyoj:stream:jobs:p0",
        "p1" | "contest" => "tyyoj:stream:jobs:p1",
        "p3" | "rejudge" => "tyyoj:stream:jobs:p3",
        _ => "tyyoj:stream:jobs:p2",
    }
}

async fn ensure_stream_group(conn: &mut MultiplexedConnection, stream_key: &str) {
    let _group_res: redis::RedisResult<String> = redis::cmd("XGROUP")
        .arg("CREATE")
        .arg(stream_key)
        .arg("judges")
        .arg("0")
        .arg("MKSTREAM")
        .query_async(conn)
        .await;
}

/// Ensures `"judges"` consumer groups exist on all 4 priority job streams (`p0`..`p3`).
pub async fn ensure_priority_stream_groups() {
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    for tier in PRIORITY_TIERS {
        ensure_stream_group(&mut conn, stream_key_for_priority(tier)).await;
    }
}

/// Appends a job entry to the Redis Streams 4-tier priority queue (`P0` Live IDE -> `P3` Rejudge),
/// ensures consumer group `"judges"` exists on the stream, and wakes schedulers immediately.
pub async fn xadd_priority_job(
    tier: &str,
    job_id: i64,
    problem_uid: &str,
    language: &str,
) -> Option<String> {
    let mut conn = get_redis_conn().await?;
    let stream_key = stream_key_for_priority(tier);
    ensure_stream_group(&mut conn, stream_key).await;

    let ts_ms = chrono::Utc::now().timestamp_millis();
    let res: redis::RedisResult<String> = redis::cmd("XADD")
        .arg(stream_key)
        .arg("MAXLEN")
        .arg("~")
        .arg(5000)
        .arg("*")
        .arg("job_id")
        .arg(job_id.to_string())
        .arg("problem_uid")
        .arg(problem_uid)
        .arg("language")
        .arg(language)
        .arg("ts_ms")
        .arg(ts_ms.to_string())
        .query_async(&mut conn)
        .await;

    match res {
        Ok(entry_id) => {
            if job_id > 0 {
                notify_job_queue();
            }
            Some(entry_id)
        }
        Err(_) => {
            invalidate_redis_conn().await;
            None
        }
    }
}

fn redis_value_to_string(v: &redis::Value) -> Option<String> {
    match v {
        redis::Value::BulkString(b) => Some(String::from_utf8_lossy(b).into_owned()),
        redis::Value::SimpleString(s) => Some(s.clone()),
        redis::Value::Int(i) => Some(i.to_string()),
        _ => None,
    }
}

fn extract_stream_entry_job_id(fields: &[redis::Value]) -> i64 {
    let mut i = 0usize;
    while i + 1 < fields.len() {
        if let Some(k) = redis_value_to_string(&fields[i])
            && k == "job_id"
            && let Some(val) = redis_value_to_string(&fields[i + 1])
        {
            return val.trim().parse::<i64>().unwrap_or(0);
        }
        i += 2;
    }
    0
}

fn parse_first_xreadgroup_entry(val: &redis::Value) -> Option<(String, i64)> {
    let streams = match val {
        redis::Value::Array(items) => items,
        _ => return None,
    };
    for stream_item in streams {
        let redis::Value::Array(pair) = stream_item else {
            continue;
        };
        if pair.len() < 2 {
            continue;
        }
        let redis::Value::Array(entries) = &pair[1] else {
            continue;
        };
        for entry in entries {
            let redis::Value::Array(kv) = entry else {
                continue;
            };
            if kv.len() < 2 {
                continue;
            }
            let Some(entry_id) = redis_value_to_string(&kv[0]) else {
                continue;
            };
            let job_id = match &kv[1] {
                redis::Value::Array(fields) => extract_stream_entry_job_id(fields),
                _ => 0,
            };
            return Some((entry_id, job_id));
        }
    }
    None
}

fn parse_first_xautoclaim_entry(val: &redis::Value) -> Option<(String, i64)> {
    let items = match val {
        redis::Value::Array(v) => v,
        _ => return None,
    };
    if items.len() < 2 {
        return None;
    }
    let redis::Value::Array(entries) = &items[1] else {
        return None;
    };
    for entry in entries {
        let redis::Value::Array(kv) = entry else {
            continue;
        };
        if kv.len() < 2 {
            continue;
        }
        let Some(entry_id) = redis_value_to_string(&kv[0]) else {
            continue;
        };
        let job_id = match &kv[1] {
            redis::Value::Array(fields) => extract_stream_entry_job_id(fields),
            _ => 0,
        };
        return Some((entry_id, job_id));
    }
    None
}

/// Reads the next pending or unconsumed job entry across `p0 > p1 > p2 > p3` in strict priority order.
pub async fn xreadgroup_next_priority_job(
    consumer: &str,
    include_pending: bool,
) -> Option<(String, String, i64)> {
    let mut conn = get_redis_conn().await?;
    for tier in PRIORITY_TIERS {
        let stream_key = stream_key_for_priority(tier);
        let cursors: &[&str] = if include_pending { &["0", ">"] } else { &[">"] };
        for cursor in cursors {
            let res: redis::RedisResult<redis::Value> = redis::cmd("XREADGROUP")
                .arg("GROUP")
                .arg("judges")
                .arg(consumer)
                .arg("COUNT")
                .arg(1)
                .arg("STREAMS")
                .arg(stream_key)
                .arg(*cursor)
                .query_async(&mut conn)
                .await;
            match res {
                Ok(v) => {
                    if let Some((entry_id, job_id)) = parse_first_xreadgroup_entry(&v) {
                        return Some(((*tier).to_string(), entry_id, job_id));
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("NOGROUP") {
                        ensure_stream_group(&mut conn, stream_key).await;
                    } else {
                        invalidate_redis_conn().await;
                        return None;
                    }
                }
            }
        }
    }
    None
}

/// Reclaims an idle pending entry (e.g. from a crashed/disconnected judge run) on `tier`.
pub async fn xautoclaim_stale_priority_job(
    tier: &str,
    consumer: &str,
    min_idle_ms: u64,
) -> Option<(String, i64)> {
    let mut conn = get_redis_conn().await?;
    let stream_key = stream_key_for_priority(tier);
    let res: redis::RedisResult<redis::Value> = redis::cmd("XAUTOCLAIM")
        .arg(stream_key)
        .arg("judges")
        .arg(consumer)
        .arg(min_idle_ms)
        .arg("0-0")
        .arg("COUNT")
        .arg(1)
        .query_async(&mut conn)
        .await;
    match res {
        Ok(v) => parse_first_xautoclaim_entry(&v),
        Err(e) => {
            if e.to_string().contains("NOGROUP") {
                ensure_stream_group(&mut conn, stream_key).await;
            } else {
                invalidate_redis_conn().await;
            }
            None
        }
    }
}

/// Acknowledges completion of a stream job entry within the `"judges"` consumer group.
pub async fn xack_priority_job(tier: &str, entry_id: &str) {
    if entry_id.trim().is_empty() {
        return;
    }
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    let stream_key = stream_key_for_priority(tier);
    let res: redis::RedisResult<i64> = redis::cmd("XACK")
        .arg(stream_key)
        .arg("judges")
        .arg(entry_id)
        .query_async(&mut conn)
        .await;
    if res.is_err() {
        invalidate_redis_conn().await;
    }
}

/// Persists live judge worker telemetry in the Redis hash `tyyoj:judges:telemetry`.
pub async fn set_judge_telemetry(judge_name: &str, online: bool, load: f64, ping_ms: f64) {
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    let payload = serde_json::json!({
        "online": online,
        "load": load,
        "ping_ms": ping_ms,
        "updated_at_ms": chrono::Utc::now().timestamp_millis(),
    })
    .to_string();
    let res: redis::RedisResult<i64> = redis::cmd("HSET")
        .arg("tyyoj:judges:telemetry")
        .arg(judge_name)
        .arg(payload)
        .query_async(&mut conn)
        .await;
    if res.is_err() {
        invalidate_redis_conn().await;
    }
}

/// Real-time submission grading progress cached in Redis while a submission is queued or running.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionLiveProgress {
    /// Submission primary key.
    pub submission_id: i64,
    /// Lifecycle stage (`"queued"`, `"compiling"`, `"judging"`, `"done"`).
    pub status: String,
    /// Canonical UI verdict (`"AC"`, `"WA"`, `"TLE"`, `"MLE"`, `"RE"`, `"CE"`, `"OLE"`, `"IR"`, `"IE"`, `"AB"`), or `None` while still evaluating.
    pub result: Option<String>,
    /// Evaluation phase (`"pretest"` or `"full"`).
    #[serde(default = "default_full_phase")]
    pub grading_phase: String,
    /// Whether all pretest cases passed (`Some(true/false)` once evaluated, else `None`).
    #[serde(default)]
    pub pretest_passed: Option<bool>,
    /// Whether pretest points are included in the contest/problem score.
    #[serde(default = "default_true_flag")]
    pub include_pretest_points: bool,
    /// Whether this submission was made in virtual contest mode.
    #[serde(default)]
    pub is_virtual: bool,
    /// 1-based ordinal of the testcase most recently evaluated (or `0` before first testcase completes).
    pub current_case: i32,
    /// Total testcase count resolved for this problem/submission.
    pub total_cases: i32,
    /// Cumulative number of passed (`AC`) testcases so far.
    pub passed_cases: i32,
    /// Problem-scaled points awarded so far (or final scaled score when `status == "done"`).
    pub points: f64,
    /// Maximum achievable score (`problems.points`) for this problem/submission.
    pub max_points: f64,
    /// Raw testcase/subtask points earned so far before scaling to `max_points`.
    #[serde(default)]
    pub case_points: f64,
    /// Raw total testcase/subtask weights evaluated by the judge.
    #[serde(default)]
    pub case_total: f64,
    /// Elapsed runtime metric in milliseconds (`f64`).
    pub time_ms: f64,
    /// Peak memory metric in kibibytes (`i64`).
    pub memory_kb: i64,
    /// Compiler error diagnostic excerpt when `result == Some("CE")` (empty otherwise).
    pub compile_error: String,
}

fn default_full_phase() -> String {
    "full".to_string()
}

fn default_true_flag() -> bool {
    true
}

/// Maps a persisted database verdict code to the public UI `result` value (`"RTE"` -> `"RE"`, `"QU"` / `"?"` -> `None`).
pub fn map_db_verdict_to_result(verdict: &str) -> Option<String> {
    match verdict.trim() {
        "" | "QU" | "?" => None,
        "RTE" => Some("RE".to_string()),
        other => Some(other.to_string()),
    }
}

/// Maps a database verdict string to a standardized lifecycle `status`.
pub fn status_from_db_verdict(verdict: &str) -> &'static str {
    if verdict.trim() == "QU" {
        "queued"
    } else {
        "done"
    }
}

/// Formats Redis key `tyyoj:sub_prog:<submission_id>` holding transient grading telemetry.
pub fn submission_progress_redis_key(submission_id: i64) -> String {
    format!("tyyoj:sub_prog:{}", submission_id)
}

/// Removes stale transient progress and completion/dedupe Redis keys prior to rejudge dispatch.
pub async fn clear_submission_runtime_caches(submission_id: i64) {
    let prog_key = submission_progress_redis_key(submission_id);
    let done_key = format!("tyyoj:sub_done:{}", submission_id);
    cache_del(&prog_key).await;
    cache_del(&done_key).await;
}

/// Stores transient submission judging progress in Redis with a short 5-minute TTL.
pub async fn set_submission_progress(progress: &SubmissionLiveProgress) {
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    let Ok(json_str) = serde_json::to_string(progress) else {
        return;
    };
    let key = submission_progress_redis_key(progress.submission_id);
    let res: redis::RedisResult<String> = redis::cmd("SETEX")
        .arg(&key)
        .arg(300)
        .arg(json_str)
        .query_async(&mut conn)
        .await;
    if res.is_err() {
        invalidate_redis_conn().await;
    }
}

/// Reads transient submission judging progress from Redis when present.
pub async fn get_submission_progress(submission_id: i64) -> Option<SubmissionLiveProgress> {
    let mut conn = get_redis_conn().await?;
    let key = submission_progress_redis_key(submission_id);
    let res: redis::RedisResult<Option<String>> =
        redis::cmd("GET").arg(&key).query_async(&mut conn).await;
    match res {
        Ok(Some(raw)) => serde_json::from_str::<SubmissionLiveProgress>(&raw).ok(),
        Ok(None) => None,
        Err(_) => {
            invalidate_redis_conn().await;
            None
        }
    }
}

/// Publishes structured submission progress JSON to Redis Pub/Sub channels
/// `submission_update` and `submission:<id>`.
pub async fn publish_submission_progress(submission_id: i64, payload: &serde_json::Value) {
    let Some(mut conn) = get_redis_conn().await else {
        return;
    };
    let Ok(msg_str) = serde_json::to_string(payload) else {
        return;
    };
    let res1: redis::RedisResult<i64> = redis::cmd("PUBLISH")
        .arg("submission_update")
        .arg(&msg_str)
        .query_async(&mut conn)
        .await;
    let res2: redis::RedisResult<i64> = redis::cmd("PUBLISH")
        .arg(format!("submission:{}", submission_id))
        .arg(&msg_str)
        .query_async(&mut conn)
        .await;
    if res1.is_err() || res2.is_err() {
        invalidate_redis_conn().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_result_mapping_handles_rte_and_qu() {
        assert_eq!(map_db_verdict_to_result("QU"), None);
        assert_eq!(map_db_verdict_to_result("?"), None);
        assert_eq!(map_db_verdict_to_result("RTE").as_deref(), Some("RE"));
        assert_eq!(map_db_verdict_to_result("AC").as_deref(), Some("AC"));
        assert_eq!(status_from_db_verdict("QU"), "queued");
        assert_eq!(status_from_db_verdict("AC"), "done");
    }

    #[test]
    fn stream_priority_keys_map_all_four_tiers() {
        assert_eq!(stream_key_for_priority("p0"), "tyyoj:stream:jobs:p0");
        assert_eq!(stream_key_for_priority("p1"), "tyyoj:stream:jobs:p1");
        assert_eq!(stream_key_for_priority("p2"), "tyyoj:stream:jobs:p2");
        assert_eq!(stream_key_for_priority("p3"), "tyyoj:stream:jobs:p3");
        assert_eq!(stream_key_for_priority("rejudge"), "tyyoj:stream:jobs:p3");
    }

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
