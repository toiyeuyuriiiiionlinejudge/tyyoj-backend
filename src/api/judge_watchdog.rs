//! Per-judge auto-start watchdog, post-start stabilization verifier, secret-redacted
//! container crash diagnostics collector, and automatic circuit breaker.

use super::podman_socket::{
    InspectedContainer, PodmanContainerSummary, PodmanOpError, fetch_container_logs,
    inspect_container, inspect_container_judge_env, is_judge_container_summary,
    list_all_containers, restart_existing_container, start_existing_container,
    verify_podman_runtime_available,
};
use super::podman_util::podman_bin;
use crate::error::{CapturedErrorContext, ErrorDiagnostics, generate_error_id, redact_secrets};
use crate::middleware::error_logger::persist_error_log;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde_json::json;
use sqlx::{PgPool, Row};
use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

const CONTAINER_LOGS_TAIL_LINES: usize = 80;
const CRASH_REASON_MAX_CHARS: usize = 500;
const CONTAINER_INSPECT_TIMEOUT: Duration = Duration::from_secs(2);

static ACTIVE_JUDGE_ATTEMPTS: OnceLock<Arc<Mutex<HashSet<i32>>>> = OnceLock::new();

fn active_attempts_set() -> &'static Arc<Mutex<HashSet<i32>>> {
    ACTIVE_JUDGE_ATTEMPTS.get_or_init(|| Arc::new(Mutex::new(HashSet::new())))
}

/// RAII concurrency lock preventing concurrent watchdog ticks or manual starts
/// from racing on the same `judge_judge.id`.
pub struct JudgeAttemptGuard {
    judge_id: i32,
}

impl JudgeAttemptGuard {
    pub fn try_acquire(judge_id: i32) -> Option<Self> {
        let mut guard = active_attempts_set().lock().ok()?;
        if !guard.insert(judge_id) {
            return None;
        }
        Some(Self { judge_id })
    }
}

impl Drop for JudgeAttemptGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = active_attempts_set().lock() {
            guard.remove(&self.judge_id);
        }
    }
}

/// Runtime timing parameters resolved from environment variables.
#[derive(Debug, Clone, Copy)]
pub struct WatchdogConfig {
    pub boot_grace_secs: u64,
    pub poll_interval_secs: u64,
    pub disconnect_grace_secs: u64,
    pub verify_secs: u64,
    pub stabilize_secs: u64,
}

fn read_clamped_u64(key: &str, default_val: u64, min_val: u64, max_val: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(min_val, max_val))
        .unwrap_or(default_val)
}

impl WatchdogConfig {
    pub fn from_env() -> Self {
        Self {
            boot_grace_secs: read_clamped_u64("JUDGE_WATCHDOG_BOOT_GRACE_SECS", 20, 1, 300),
            poll_interval_secs: read_clamped_u64("JUDGE_WATCHDOG_INTERVAL_SECS", 15, 1, 300),
            disconnect_grace_secs: read_clamped_u64(
                "JUDGE_WATCHDOG_DISCONNECT_GRACE_SECS",
                15,
                1,
                300,
            ),
            verify_secs: read_clamped_u64("JUDGE_START_VERIFY_SECS", 25, 1, 300),
            stabilize_secs: read_clamped_u64("JUDGE_START_STABILIZE_SECS", 3, 0, 15),
        }
    }
}

/// Validates a custom Podman container name strictly against
/// `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$` (or empty to fall back to judge `name`).
pub fn validate_container_name(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 128 {
        return Err("Container name must be at most 128 characters.");
    }
    if trimmed.contains("..") {
        return Err("Container name cannot contain '..'.");
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("Container name must start with an ASCII letter or digit.");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err("Container name may only contain ASCII letters, digits, '_', '.', and '-'.");
    }
    Ok(trimmed.to_string())
}

/// Clears active crash alert state on currently online judges while preserving historical `system_error_logs`.
pub async fn reconcile_online_judge_crash_states(pool: &PgPool) {
    if let Err(e) = sqlx::query(
        r#"
        UPDATE judge_judge
        SET auto_start_disabled_by_crash = FALSE,
            last_crash_at = NULL,
            last_crash_reason = '',
            last_crash_error_id = ''
        WHERE online = TRUE
          AND (
            auto_start_disabled_by_crash = TRUE
            OR last_crash_at IS NOT NULL
            OR COALESCE(last_crash_reason, '') <> ''
            OR COALESCE(last_crash_error_id, '') <> ''
          )
        "#,
    )
    .execute(pool)
    .await
    {
        warn!(error = %e, "Failed reconciling active crash state for online judges");
    }
}

/// Normalizes serialized active crash fields so online judges never expose stale crash alerts.
pub fn sanitize_crash_fields_for_online(
    online: bool,
    disabled_by_crash: bool,
    last_crash_at: Option<chrono::DateTime<Utc>>,
    last_crash_reason: String,
    last_crash_error_id: String,
) -> (bool, Option<chrono::DateTime<Utc>>, String, String) {
    if online {
        (false, None, String::new(), String::new())
    } else {
        (
            disabled_by_crash,
            last_crash_at,
            last_crash_reason,
            last_crash_error_id,
        )
    }
}

/// Resolves the effective Podman container name, falling back to `judge_name` when blank.
pub fn resolve_effective_container_name(container_name: &str, judge_name: &str) -> String {
    let trimmed = container_name.trim();
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else {
        judge_name.trim().to_string()
    }
}

/// Builds ordered candidate container names when `container_name` override is blank.
pub fn candidate_container_names_for_blank_override(judge_name: &str) -> Vec<String> {
    let trimmed = judge_name.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut cands = Vec::with_capacity(3);
    cands.push(trimmed.to_string());
    if !trimmed.starts_with("tyyoj-judge-") {
        let prefixed = format!("tyyoj-judge-{}", trimmed);
        if !cands.contains(&prefixed) {
            cands.push(prefixed);
        }
    }
    if let Some((stem, suffix)) = trimmed.rsplit_once('-')
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && stem.to_ascii_lowercase().starts_with("tyyoj-judge-")
    {
        let stripped = stem.to_string();
        if !cands.contains(&stripped) {
            cands.push(stripped);
        }
    }
    cands
}

/// Resolves the target Podman container using discovered inventory while never overriding an explicit `container_name`.
pub fn resolve_container_name_with_inventory(
    configured_container_name: &str,
    judge_name: &str,
    inventory: &[PodmanContainerSummary],
) -> (String, Vec<String>, bool) {
    let available_judges: Vec<String> = inventory
        .iter()
        .filter(|c| is_judge_container_summary(c))
        .map(|c| c.name.clone())
        .collect();

    let explicit = configured_container_name.trim();
    if !explicit.is_empty() {
        let exists = inventory.iter().any(|c| c.name == explicit);
        return (explicit.to_string(), available_judges, exists);
    }

    let j = judge_name.trim();
    for cand in candidate_container_names_for_blank_override(j) {
        if inventory.iter().any(|c| c.name == cand) {
            return (cand, available_judges, true);
        }
    }

    if let Some(labeled) = inventory.iter().find(|c| {
        is_judge_container_summary(c)
            && c.labels
                .get("tyyoj.judge_name")
                .is_some_and(|v| v.trim() == j)
    }) {
        return (labeled.name.clone(), available_judges, true);
    }

    (j.to_string(), available_judges, false)
}

/// Async smart resolution that queries Podman containers (and `TYYOJ_JUDGE_NAME` env on blank override).
pub async fn resolve_container_target_smart(
    cli_bin: &str,
    configured_container_name: &str,
    judge_name: &str,
) -> (String, Vec<String>) {
    let inventory = tokio::time::timeout(CONTAINER_INSPECT_TIMEOUT, list_all_containers(cli_bin))
        .await
        .ok()
        .and_then(|res| res.ok())
        .unwrap_or_default();

    let (resolved, available_judges, matched) =
        resolve_container_name_with_inventory(configured_container_name, judge_name, &inventory);

    if !matched && configured_container_name.trim().is_empty() && !available_judges.is_empty() {
        let j = judge_name.trim();
        for cname in &available_judges {
            if let Ok(Some(env_jname)) = tokio::time::timeout(
                CONTAINER_INSPECT_TIMEOUT,
                inspect_container_judge_env(cli_bin, cname),
            )
            .await
                && env_jname == j
            {
                return (cname.clone(), available_judges);
            }
        }
    }

    (resolved, available_judges)
}

/// Classifies an inspected container state as a crash if no longer running or exited abnormally.
pub fn classify_container_failure(insp: &InspectedContainer) -> Option<String> {
    let abnormal_status = matches!(
        insp.status.to_ascii_lowercase().as_str(),
        "exited" | "dead" | "oomkilled" | "removing"
    );
    let non_zero_exit = insp.exit_code.is_some_and(|c| c != 0);
    if insp.running && !abnormal_status && !insp.oom_killed && !non_zero_exit {
        return None;
    }
    let reason = if insp.oom_killed || insp.exit_code == Some(137) {
        "Container exited with code 137 (OOMKilled)".to_string()
    } else if let Some(code) = insp.exit_code {
        if insp.state_error.trim().is_empty() {
            format!(
                "Container exited with code {} (status={})",
                code, insp.status
            )
        } else {
            format!(
                "Container exited with code {}: {}",
                code,
                redact_secrets(&insp.state_error)
            )
        }
    } else if !insp.state_error.trim().is_empty() {
        format!(
            "Container stopped ({}): {}",
            insp.status,
            redact_secrets(&insp.state_error)
        )
    } else {
        format!("Container stopped unexpectedly (status={})", insp.status)
    };
    Some(truncate_reason(&reason))
}

fn truncate_reason(raw: &str) -> String {
    let clean = redact_secrets(raw.trim());
    if clean.chars().count() <= CRASH_REASON_MAX_CHARS {
        clean
    } else {
        let mut s: String = clean.chars().take(CRASH_REASON_MAX_CHARS - 3).collect();
        s.push_str("...");
        s
    }
}

/// Lightweight container runtime status snapshot for admin judge listing.
#[derive(Debug, Clone, serde::Serialize)]
pub struct JudgeRuntimeSnapshot {
    pub reachable: bool,
    pub exists: bool,
    pub container_name: String,
    pub status: Option<String>,
    pub running: Option<bool>,
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
    pub health: Option<String>,
}

/// Inspects the runtime state of `target_container` with a short non-blocking timeout.
pub async fn inspect_judge_runtime_best_effort(
    target_container: &str,
    runtime_reachable: bool,
) -> JudgeRuntimeSnapshot {
    if !runtime_reachable {
        return JudgeRuntimeSnapshot {
            reachable: false,
            exists: false,
            container_name: target_container.to_string(),
            status: None,
            running: None,
            exit_code: None,
            oom_killed: false,
            health: None,
        };
    }
    let cli_bin = podman_bin();
    match tokio::time::timeout(
        CONTAINER_INSPECT_TIMEOUT,
        inspect_container(&cli_bin, target_container),
    )
    .await
    {
        Ok(Ok(Some(insp))) => JudgeRuntimeSnapshot {
            reachable: true,
            exists: true,
            container_name: target_container.to_string(),
            status: Some(insp.status),
            running: Some(insp.running),
            exit_code: insp.exit_code,
            oom_killed: insp.oom_killed,
            health: Some(insp.health),
        },
        Ok(Ok(None)) => JudgeRuntimeSnapshot {
            reachable: true,
            exists: false,
            container_name: target_container.to_string(),
            status: Some("not_found".to_string()),
            running: Some(false),
            exit_code: None,
            oom_killed: false,
            health: None,
        },
        Ok(Err(_)) | Err(_) => JudgeRuntimeSnapshot {
            reachable: false,
            exists: false,
            container_name: target_container.to_string(),
            status: None,
            running: None,
            exit_code: None,
            oom_killed: false,
            health: None,
        },
    }
}

/// Metadata identifying who initiated a start/verify attempt.
#[derive(Debug, Clone)]
pub struct StartTriggerActor {
    pub was_auto_start: bool,
    pub user_id: Option<i64>,
    pub username: String,
    pub client_ip: String,
}

impl StartTriggerActor {
    pub fn watchdog() -> Self {
        Self {
            was_auto_start: true,
            user_id: None,
            username: "system-watchdog".to_string(),
            client_ip: "127.0.0.1".to_string(),
        }
    }

    pub fn manual(user_id: i64, username: &str, client_ip: &str) -> Self {
        Self {
            was_auto_start: false,
            user_id: Some(user_id),
            username: username.to_string(),
            client_ip: client_ip.to_string(),
        }
    }
}

/// Outcome returned from [`execute_judge_start_and_verify`].
#[derive(Debug, Clone)]
pub enum JudgeStartOutcome {
    Started {
        judge_id: i32,
        judge_name: String,
        container_name: String,
        action_taken: String,
    },
    Crashed {
        error_id: String,
        user_message: String,
        admin_detail: String,
        diagnostics: Box<ErrorDiagnostics>,
    },
}

fn is_judge_live_online(judge_name: &str, db_online: bool) -> bool {
    if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
        dispatcher.is_judge_online(judge_name)
    } else {
        db_online
    }
}

async fn check_judge_online_db_or_bridge(pool: &PgPool, judge_id: i32, judge_name: &str) -> bool {
    if let Some(dispatcher) = crate::bridge::get_judge_dispatcher()
        && dispatcher.is_judge_online(judge_name)
    {
        return true;
    }
    sqlx::query_scalar::<_, bool>("SELECT online FROM judge_judge WHERE id = $1")
        .bind(judge_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
        && crate::bridge::get_judge_dispatcher().is_none()
}

async fn publish_redis_judge_crash_alert(
    judge_id: i32,
    judge_name: &str,
    container_name: &str,
    error_id: &str,
    reason: &str,
) {
    let Some(mut conn) = crate::utils::redis_cache::get_redis_conn().await else {
        return;
    };
    let payload = json!({
        "event": "judge_autostart_crash_disabled",
        "judge_id": judge_id,
        "judge_name": judge_name,
        "container_name": container_name,
        "error_id": error_id,
        "reason": redact_secrets(reason),
        "auto_start": false,
        "auto_start_disabled_by_crash": true,
        "timestamp": Utc::now().to_rfc3339(),
    });
    if let Ok(raw) = serde_json::to_string(&payload) {
        let _: redis::RedisResult<i64> = redis::cmd("PUBLISH")
            .arg("tyyoj:judge_alerts")
            .arg(raw)
            .query_async(&mut conn)
            .await;
    }
}

struct CrashContext {
    judge_id: i32,
    judge_name: String,
    target_container: String,
    reason: String,
    step: &'static str,
    podman_http_status: Option<i64>,
    exit_code: Option<i64>,
    inspected: Option<InspectedContainer>,
    logs_tail: Vec<String>,
    hint: String,
    available_containers: Vec<String>,
    actor: StartTriggerActor,
}

async fn trigger_crash_circuit_breaker(pool: &PgPool, ctx: CrashContext) -> JudgeStartOutcome {
    let error_id = generate_error_id();
    let user_msg = "Máy chấm gặp sự cố khi tự khởi động và đã tạm tắt tự khởi động.".to_string();
    let clean_reason = truncate_reason(&ctx.reason);
    let redacted_logs: Vec<String> = ctx
        .logs_tail
        .iter()
        .take(CONTAINER_LOGS_TAIL_LINES)
        .map(|l| redact_secrets(l))
        .collect();
    let stderr_joined = if redacted_logs.is_empty() {
        ctx.inspected
            .as_ref()
            .map(|i| redact_secrets(&i.state_error))
            .filter(|s| !s.is_empty())
    } else {
        Some(redacted_logs.join("\n"))
    };

    let trigger_mode = if ctx.actor.was_auto_start {
        "auto_watchdog"
    } else {
        "manual_admin"
    };
    let admin_detail = redact_secrets(&format!(
        "Judge '{}' (id={}, container='{}', mode={}) failed startup verification: {}. podman_http_status={:?}, container_state={}",
        ctx.judge_name,
        ctx.judge_id,
        ctx.target_container,
        trigger_mode,
        clean_reason,
        ctx.podman_http_status,
        ctx.inspected
            .as_ref()
            .map(|i| format!(
                "status={} running={} exit_code={:?} oom_killed={} health={}",
                i.status, i.running, i.exit_code, i.oom_killed, i.health
            ))
            .unwrap_or_else(|| "unavailable".to_string())
    ));

    let container_state_json = ctx.inspected.as_ref().map(|i| {
        json!({
            "status": i.status,
            "running": i.running,
            "exit_code": i.exit_code,
            "oom_killed": i.oom_killed,
            "error": redact_secrets(&i.state_error),
            "started_at": i.started_at,
            "finished_at": i.finished_at,
            "restart_count": i.restart_count,
            "health": i.health,
        })
    });

    let extra = json!({
        "judge_id": ctx.judge_id,
        "judge_name": ctx.judge_name,
        "container_name": ctx.target_container,
        "trigger_mode": trigger_mode,
        "reason": clean_reason,
        "podman_http_status": ctx.podman_http_status,
        "container_state": container_state_json,
        "container_logs_tail": redacted_logs,
        "available_judge_containers": ctx.available_containers,
        "auto_start": false,
        "auto_start_disabled_by_crash": true,
    });

    let diagnostics = ErrorDiagnostics {
        step: Some(ctx.step.to_string()),
        exit_code: ctx
            .exit_code
            .or_else(|| ctx.inspected.as_ref().and_then(|i| i.exit_code)),
        stderr: stderr_joined,
        stdout: None,
        hint: Some(ctx.hint),
        request_id: None,
        extra: Some(extra),
    };

    let req_method = if ctx.actor.was_auto_start {
        "WATCHDOG"
    } else {
        "POST"
    };
    let req_path = if ctx.actor.was_auto_start {
        format!("/watchdog/judges/{}/auto-start", ctx.judge_id)
    } else {
        format!("/api/v2/admin/judges/{}/start", ctx.judge_id)
    };

    persist_error_log(
        pool,
        &error_id,
        "critical",
        "judge",
        req_method,
        &req_path,
        502,
        ctx.actor.user_id,
        &ctx.actor.username,
        &ctx.actor.client_ip,
        &user_msg,
        &admin_detail,
        &diagnostics.to_redacted_json(),
    )
    .await;

    if let Err(db_err) = sqlx::query(
        r#"
        UPDATE judge_judge
        SET auto_start = FALSE,
            auto_start_disabled_by_crash = TRUE,
            last_crash_at = NOW(),
            last_crash_reason = $2,
            last_crash_error_id = $3
        WHERE id = $1
        "#,
    )
    .bind(ctx.judge_id)
    .bind(&clean_reason)
    .bind(&error_id)
    .execute(pool)
    .await
    {
        error!(
            error = %db_err,
            judge_id = ctx.judge_id,
            "Failed disabling auto_start on crashed judge"
        );
    }

    error!(
        judge_id = ctx.judge_id,
        judge_name = %ctx.judge_name,
        container = %ctx.target_container,
        error_id = %error_id,
        reason = %clean_reason,
        "Judge startup crash detected; auto_start circuit breaker tripped"
    );

    publish_redis_judge_crash_alert(
        ctx.judge_id,
        &ctx.judge_name,
        &ctx.target_container,
        &error_id,
        &clean_reason,
    )
    .await;
    crate::realtime::emit_judge_status_snapshot(pool, Some(&ctx.judge_name), Some(false)).await;

    JudgeStartOutcome::Crashed {
        error_id,
        user_message: user_msg,
        admin_detail,
        diagnostics: Box::new(diagnostics),
    }
}

fn podman_err_reason(prefix: &str, err: &PodmanOpError) -> String {
    if !err.stderr.trim().is_empty() {
        format!("{}: {}", prefix, err.stderr.trim())
    } else {
        format!("{}: {}", prefix, err.admin_detail)
    }
}

/// Runs container inspect/start, post-start verification window (`25s` default),
/// stabilization check (`3s`), and automatic circuit breaker on failure.
pub async fn execute_judge_start_and_verify(
    pool: &PgPool,
    judge_id: i32,
    judge_name: &str,
    configured_container_name: &str,
    actor: StartTriggerActor,
    cfg: WatchdogConfig,
) -> JudgeStartOutcome {
    let cli_bin = podman_bin();

    let _ = sqlx::query("UPDATE judge_judge SET last_auto_start_at = NOW() WHERE id = $1")
        .bind(judge_id)
        .execute(pool)
        .await;

    // 1. Verify Podman runtime socket / CLI availability
    if let Err(err) = verify_podman_runtime_available(&cli_bin).await {
        return trigger_crash_circuit_breaker(
            pool,
            CrashContext {
                judge_id,
                judge_name: judge_name.to_string(),
                target_container: resolve_effective_container_name(
                    configured_container_name,
                    judge_name,
                ),
                reason: podman_err_reason("Podman socket/runtime unreachable", &err),
                step: "connect_podman_runtime",
                podman_http_status: err.exit_code,
                exit_code: err.exit_code,
                inspected: None,
                logs_tail: Vec::new(),
                hint: "Ensure podman.socket is running on host and mounted into backend."
                    .to_string(),
                available_containers: Vec::new(),
                actor,
            },
        )
        .await;
    }

    let (target_container, available_containers) =
        resolve_container_target_smart(&cli_bin, configured_container_name, judge_name).await;

    // 2. Inspect target container
    let initial_insp = match inspect_container(&cli_bin, &target_container).await {
        Ok(Some(insp)) => insp,
        Ok(None) => {
            let hint = if available_containers.is_empty() {
                "Verify container_name matches an existing Podman judge container.".to_string()
            } else {
                format!(
                    "Container '{}' not found. Available judge containers: {}. Select the matching container in Admin -> Judges.",
                    target_container,
                    available_containers.join(", ")
                )
            };
            return trigger_crash_circuit_breaker(
                pool,
                CrashContext {
                    judge_id,
                    judge_name: judge_name.to_string(),
                    target_container: target_container.clone(),
                    reason: format!("Podman container '{}' not found", target_container),
                    step: "inspect_judge_container",
                    podman_http_status: Some(404),
                    exit_code: Some(404),
                    inspected: None,
                    logs_tail: Vec::new(),
                    hint,
                    available_containers,
                    actor,
                },
            )
            .await;
        }
        Err(err) => {
            return trigger_crash_circuit_breaker(
                pool,
                CrashContext {
                    judge_id,
                    judge_name: judge_name.to_string(),
                    target_container,
                    reason: podman_err_reason("Failed inspecting judge container", &err),
                    step: "inspect_judge_container",
                    podman_http_status: err.exit_code,
                    exit_code: err.exit_code,
                    inspected: None,
                    logs_tail: Vec::new(),
                    hint: "Check Podman socket permissions and daemon state.".to_string(),
                    available_containers,
                    actor,
                },
            )
            .await;
        }
    };

    // 3. Start if stopped/exited/created, or restart once if stalled while running/unhealthy
    let mut action_taken = "verify_running".to_string();
    if !initial_insp.running {
        action_taken = "start".to_string();
        if let Err(err) = start_existing_container(&cli_bin, &target_container).await {
            let logs = fetch_container_logs(&cli_bin, &target_container, CONTAINER_LOGS_TAIL_LINES)
                .await
                .unwrap_or_default();
            let post = inspect_container(&cli_bin, &target_container)
                .await
                .ok()
                .flatten();
            return trigger_crash_circuit_breaker(
                pool,
                CrashContext {
                    judge_id,
                    judge_name: judge_name.to_string(),
                    target_container,
                    reason: podman_err_reason("Failed starting container", &err),
                    step: "start_judge_container",
                    podman_http_status: err.exit_code,
                    exit_code: post.as_ref().and_then(|p| p.exit_code).or(err.exit_code),
                    inspected: post,
                    logs_tail: logs,
                    hint: "Inspect container stderr logs and bridge environment configuration."
                        .to_string(),
                    available_containers,
                    actor,
                },
            )
            .await;
        }
    } else if initial_insp.health.eq_ignore_ascii_case("unhealthy") || !actor.was_auto_start {
        action_taken = "restart".to_string();
        if let Err(err) = restart_existing_container(&cli_bin, &target_container).await {
            let logs = fetch_container_logs(&cli_bin, &target_container, CONTAINER_LOGS_TAIL_LINES)
                .await
                .unwrap_or_default();
            let post = inspect_container(&cli_bin, &target_container)
                .await
                .ok()
                .flatten();
            return trigger_crash_circuit_breaker(
                pool,
                CrashContext {
                    judge_id,
                    judge_name: judge_name.to_string(),
                    target_container,
                    reason: podman_err_reason("Failed restarting running judge container", &err),
                    step: "restart_judge_container",
                    podman_http_status: err.exit_code,
                    exit_code: post.as_ref().and_then(|p| p.exit_code).or(err.exit_code),
                    inspected: post,
                    logs_tail: logs,
                    hint: "Inspect stalled judge container logs and TCP bridge connectivity."
                        .to_string(),
                    available_containers,
                    actor,
                },
            )
            .await;
        }
    } else {
        // Container reports `running` while bridge reports offline; wait 2s then restart once if still offline
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !check_judge_online_db_or_bridge(pool, judge_id, judge_name).await {
            action_taken = "restart_stalled".to_string();
            let _ = restart_existing_container(&cli_bin, &target_container).await;
        }
    }

    // 4. Post-start crash & stabilization verification window
    let verify_deadline = Instant::now() + Duration::from_secs(cfg.verify_secs);
    loop {
        match inspect_container(&cli_bin, &target_container).await {
            Ok(None) => {
                return trigger_crash_circuit_breaker(
                    pool,
                    CrashContext {
                        judge_id,
                        judge_name: judge_name.to_string(),
                        target_container: target_container.clone(),
                        reason: format!(
                            "Podman container '{}' disappeared during startup verification",
                            target_container
                        ),
                        step: "verify_judge_container",
                        podman_http_status: Some(404),
                        exit_code: Some(404),
                        inspected: None,
                        logs_tail: Vec::new(),
                        hint: "Check container retention policy or external cleanup.".to_string(),
                        available_containers,
                        actor,
                    },
                )
                .await;
            }
            Ok(Some(insp)) => {
                if let Some(crash_reason) = classify_container_failure(&insp) {
                    let logs = fetch_container_logs(
                        &cli_bin,
                        &target_container,
                        CONTAINER_LOGS_TAIL_LINES,
                    )
                    .await
                    .unwrap_or_default();
                    return trigger_crash_circuit_breaker(
                        pool,
                        CrashContext {
                            judge_id,
                            judge_name: judge_name.to_string(),
                            target_container,
                            reason: crash_reason,
                            step: "verify_judge_container",
                            podman_http_status: Some(200),
                            exit_code: insp.exit_code,
                            inspected: Some(insp),
                            logs_tail: logs,
                            hint: "Review container logs tail, exit code, and memory/OOM limits."
                                .to_string(),
                            available_containers,
                            actor,
                        },
                    )
                    .await;
                }
            }
            Err(err) => {
                warn!(error = %err.admin_detail, container = %target_container, "Transient inspect error during judge verification");
            }
        }

        if check_judge_online_db_or_bridge(pool, judge_id, judge_name).await {
            if cfg.stabilize_secs > 0 {
                tokio::time::sleep(Duration::from_secs(cfg.stabilize_secs)).await;
            }
            let final_insp = inspect_container(&cli_bin, &target_container)
                .await
                .ok()
                .flatten();
            if let Some(ref st) = final_insp
                && let Some(crash_reason) = classify_container_failure(st)
            {
                let logs =
                    fetch_container_logs(&cli_bin, &target_container, CONTAINER_LOGS_TAIL_LINES)
                        .await
                        .unwrap_or_default();
                return trigger_crash_circuit_breaker(
                    pool,
                    CrashContext {
                        judge_id,
                        judge_name: judge_name.to_string(),
                        target_container,
                        reason: crash_reason,
                        step: "stabilize_judge_container",
                        podman_http_status: Some(200),
                        exit_code: st.exit_code,
                        inspected: Some(st.clone()),
                        logs_tail: logs,
                        hint: "Judge crashed right after handshake; inspect stderr logs."
                            .to_string(),
                        available_containers,
                        actor,
                    },
                )
                .await;
            }

            if check_judge_online_db_or_bridge(pool, judge_id, judge_name).await {
                let _ = sqlx::query(
                    r#"
                    UPDATE judge_judge
                    SET auto_start_disabled_by_crash = FALSE,
                        last_crash_at = NULL,
                        last_crash_reason = '',
                        last_crash_error_id = ''
                    WHERE id = $1
                    "#,
                )
                .bind(judge_id)
                .execute(pool)
                .await;
                crate::realtime::emit_judge_status_snapshot(pool, Some(judge_name), Some(true))
                    .await;
                info!(
                    judge_id,
                    judge_name = %judge_name,
                    container = %target_container,
                    action = %action_taken,
                    "Judge container start & bridge verification succeeded"
                );
                return JudgeStartOutcome::Started {
                    judge_id,
                    judge_name: judge_name.to_string(),
                    container_name: target_container,
                    action_taken,
                };
            }
        }

        let now = Instant::now();
        if now >= verify_deadline {
            break;
        }
        let step_wait = Duration::from_secs(2).min(verify_deadline - now);
        tokio::time::sleep(step_wait).await;
    }

    // Window expired without stable bridge registration
    let final_insp = inspect_container(&cli_bin, &target_container)
        .await
        .ok()
        .flatten();
    let logs = fetch_container_logs(&cli_bin, &target_container, CONTAINER_LOGS_TAIL_LINES)
        .await
        .unwrap_or_default();
    let (reason, exit_code) = match final_insp.as_ref().and_then(classify_container_failure) {
        Some(crash_reason) => (crash_reason, final_insp.as_ref().and_then(|i| i.exit_code)),
        None => (
            format!(
                "Judge failed to reconnect to bridge within {}s",
                cfg.verify_secs
            ),
            None,
        ),
    };

    trigger_crash_circuit_breaker(
        pool,
        CrashContext {
            judge_id,
            judge_name: judge_name.to_string(),
            target_container,
            reason,
            step: "verify_judge_bridge_timeout",
            podman_http_status: Some(200),
            exit_code,
            inspected: final_insp,
            logs_tail: logs,
            hint: "Verify TYYOJ_BRIDGE_HOST/PORT/AUTH_KEY env vars match the judge record."
                .to_string(),
            available_containers,
            actor,
        },
    )
    .await
}

/// Converts a crashed [`JudgeStartOutcome`] into an already-logged Axum [`Response`]
/// whose HTTP payload shapes full diagnostics exclusively for privileged admins.
pub fn crash_outcome_into_response(outcome: JudgeStartOutcome) -> Response {
    match outcome {
        JudgeStartOutcome::Started {
            judge_id,
            judge_name,
            container_name,
            action_taken,
        } => Json(json!({
            "status": "success",
            "message": format!("Judge '{}' verified online cleanly (container '{}').", judge_name, container_name),
            "judge_id": judge_id,
            "judge_name": judge_name,
            "container_name": container_name,
            "action_taken": action_taken,
            "online": true,
            "auto_start_disabled_by_crash": false,
        }))
        .into_response(),
        JudgeStartOutcome::Crashed {
            error_id,
            user_message,
            admin_detail,
            diagnostics,
        } => {
            let mut res = (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": user_message,
                    "error_id": error_id,
                })),
            )
                .into_response();
            res.extensions_mut().insert(CapturedErrorContext {
                error_id,
                severity: "critical".to_string(),
                subsystem: "judge".to_string(),
                user_message,
                admin_detail,
                diagnostics: *diagnostics,
                already_logged: true,
            });
            res
        }
    }
}

async fn run_watchdog_tick(pool: &PgPool, cfg: WatchdogConfig) {
    reconcile_online_judge_crash_states(pool).await;

    let rows = match sqlx::query(
        r#"
        SELECT id, name, COALESCE(container_name, '') AS container_name, online
        FROM judge_judge
        WHERE auto_start = TRUE AND is_blocked = FALSE AND desired_state = 'running'
        ORDER BY id ASC
        "#,
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "Judge auto-start watchdog failed querying judge_judge");
            return;
        }
    };

    let now = Utc::now();
    for row in rows {
        let judge_id: i32 = row.get("id");
        let judge_name: String = row.get("name");
        let container_name: String = row.get("container_name");
        let db_online: bool = row.get("online");

        if is_judge_live_online(&judge_name, db_online) {
            continue;
        }

        if let Some(dispatcher) = crate::bridge::get_judge_dispatcher()
            && let Some(disc_at) = dispatcher.last_disconnected_at(&judge_name)
        {
            let elapsed_secs = (now - disc_at).num_seconds();
            if elapsed_secs < cfg.disconnect_grace_secs as i64 {
                continue;
            }
        }

        let Some(attempt_guard) = JudgeAttemptGuard::try_acquire(judge_id) else {
            continue;
        };

        let pool_cloned = pool.clone();
        tokio::spawn(async move {
            let _guard = attempt_guard;
            let still_enabled: Option<bool> = sqlx::query_scalar(
                "SELECT auto_start FROM judge_judge WHERE id = $1 AND is_blocked = FALSE AND desired_state = 'running'",
            )
            .bind(judge_id)
            .fetch_optional(&pool_cloned)
            .await
            .ok()
            .flatten();
            if still_enabled != Some(true) {
                return;
            }
            if let Some(dispatcher) = crate::bridge::get_judge_dispatcher()
                && dispatcher.is_judge_online(&judge_name)
            {
                return;
            }
            let _ = execute_judge_start_and_verify(
                &pool_cloned,
                judge_id,
                &judge_name,
                &container_name,
                StartTriggerActor::watchdog(),
                cfg,
            )
            .await;
        });
    }
}

/// Spawns the background Per-Judge Auto-Start Watchdog loop after a configurable boot grace period.
pub fn spawn_judge_watchdog(pool: PgPool) {
    let cfg = WatchdogConfig::from_env();
    info!(
        boot_grace_secs = cfg.boot_grace_secs,
        poll_interval_secs = cfg.poll_interval_secs,
        disconnect_grace_secs = cfg.disconnect_grace_secs,
        verify_secs = cfg.verify_secs,
        "Spawning Judge Auto-Start Watchdog background task"
    );
    tokio::spawn(async move {
        reconcile_online_judge_crash_states(&pool).await;
        tokio::time::sleep(Duration::from_secs(cfg.boot_grace_secs)).await;
        let mut interval = tokio::time::interval(Duration::from_secs(cfg.poll_interval_secs));
        loop {
            interval.tick().await;
            let live_cfg = WatchdogConfig::from_env();
            run_watchdog_tick(&pool, live_cfg).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_name_validation_rejects_traversal_and_shell_metachars() {
        assert_eq!(validate_container_name("").unwrap(), "");
        assert_eq!(validate_container_name("   ").unwrap(), "");
        assert_eq!(
            validate_container_name("tyyoj-judge-prod").unwrap(),
            "tyyoj-judge-prod"
        );
        assert_eq!(
            validate_container_name("judge_node.1-a").unwrap(),
            "judge_node.1-a"
        );

        assert!(validate_container_name("../evil").is_err());
        assert!(validate_container_name("..").is_err());
        assert!(validate_container_name("; rm -rf /").is_err());
        assert!(validate_container_name("-leading-hyphen").is_err());
        assert!(validate_container_name("bad name").is_err());
        assert!(validate_container_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn resolve_effective_container_name_falls_back_to_judge_name() {
        assert_eq!(
            resolve_effective_container_name("tyyoj-judge-prod", "tyyoj-judge-prod-1"),
            "tyyoj-judge-prod"
        );
        assert_eq!(
            resolve_effective_container_name("", "tyyoj-judge-prod-1"),
            "tyyoj-judge-prod-1"
        );
        assert_eq!(
            resolve_effective_container_name("   ", "tyyoj-judge-1"),
            "tyyoj-judge-1"
        );
    }

    #[test]
    fn classify_container_failure_detects_oom_exits_and_running_healthy() {
        let ok = InspectedContainer {
            status: "running".to_string(),
            running: true,
            exit_code: Some(0),
            oom_killed: false,
            ..Default::default()
        };
        assert_eq!(classify_container_failure(&ok), None);

        let oom = InspectedContainer {
            status: "exited".to_string(),
            running: false,
            exit_code: Some(137),
            oom_killed: true,
            ..Default::default()
        };
        assert_eq!(
            classify_container_failure(&oom).as_deref(),
            Some("Container exited with code 137 (OOMKilled)")
        );

        let sigterm_secret = InspectedContainer {
            status: "exited".to_string(),
            running: false,
            exit_code: Some(1),
            state_error: "bad auth TYYOJ_BRIDGE_AUTH_KEY=supersecretvalue12345".to_string(),
            ..Default::default()
        };
        let reason = classify_container_failure(&sigterm_secret).unwrap();
        assert!(reason.contains("code 1"));
        assert!(!reason.contains("supersecretvalue12345"));
    }

    #[test]
    fn attempt_guard_prevents_concurrent_same_judge_starts_and_releases_on_drop() {
        let jid = 999_001;
        {
            let g1 = JudgeAttemptGuard::try_acquire(jid);
            assert!(g1.is_some());
            let g2 = JudgeAttemptGuard::try_acquire(jid);
            assert!(g2.is_none());
        }
        let g3 = JudgeAttemptGuard::try_acquire(jid);
        assert!(g3.is_some());
    }

    #[test]
    fn smart_container_resolution_handles_replicas_prefixes_and_explicit_overrides() {
        let mut prod_labels = std::collections::BTreeMap::new();
        prod_labels.insert(
            "com.docker.compose.service".to_string(),
            "tyyoj-judge".to_string(),
        );
        let inventory = vec![
            PodmanContainerSummary {
                name: "tyyoj-postgres-prod".to_string(),
                state: "running".to_string(),
                status: "Up 2 days".to_string(),
                image: "docker.io/library/postgres:17-alpine".to_string(),
                labels: Default::default(),
            },
            PodmanContainerSummary {
                name: "tyyoj-judge-prod".to_string(),
                state: "running".to_string(),
                status: "Up 5 hours".to_string(),
                image: "localhost/tyyoj-judge:latest".to_string(),
                labels: prod_labels,
            },
            PodmanContainerSummary {
                name: "tyyoj-judge-tyyoj-judge1".to_string(),
                state: "exited".to_string(),
                status: "Exited (0)".to_string(),
                image: "localhost/tyyoj-judge:latest".to_string(),
                labels: Default::default(),
            },
        ];

        // Non-judge infra containers must be excluded from judge inventory
        let (target1, avail1, found1) =
            resolve_container_name_with_inventory("", "tyyoj-judge-prod-1", &inventory);
        assert!(found1);
        assert_eq!(target1, "tyyoj-judge-prod");
        assert_eq!(avail1, vec!["tyyoj-judge-prod", "tyyoj-judge-tyyoj-judge1"]);

        // Prefixed auto-provisioned judge container lookup
        let (target2, _, found2) =
            resolve_container_name_with_inventory("", "tyyoj-judge1", &inventory);
        assert!(found2);
        assert_eq!(target2, "tyyoj-judge-tyyoj-judge1");

        // Explicit container_name is NEVER overridden even when nonexistent
        let (target3, avail3, found3) = resolve_container_name_with_inventory(
            "tyyoj-nonexistent-crash-test",
            "tyyoj-judge-prod-1",
            &inventory,
        );
        assert!(!found3);
        assert_eq!(target3, "tyyoj-nonexistent-crash-test");
        assert_eq!(avail3.len(), 2);

        // Unrelated judge name with blank override falls back cleanly to itself without guessing
        let (target4, _, found4) =
            resolve_container_name_with_inventory("", "cb-watch-abc123", &inventory);
        assert!(!found4);
        assert_eq!(target4, "cb-watch-abc123");
    }

    #[test]
    fn sanitize_crash_fields_clears_stale_alert_state_when_online() {
        let now = Some(Utc::now());
        let (dis, ts, reason, err_id) = sanitize_crash_fields_for_online(
            true,
            true,
            now,
            "Container not found".to_string(),
            "ERR-20261207-A7C119".to_string(),
        );
        assert!(!dis);
        assert!(ts.is_none());
        assert!(reason.is_empty());
        assert!(err_id.is_empty());

        let (dis_off, ts_off, reason_off, err_off) = sanitize_crash_fields_for_online(
            false,
            true,
            now,
            "Container not found".to_string(),
            "ERR-20261207-A7C119".to_string(),
        );
        assert!(dis_off);
        assert_eq!(ts_off, now);
        assert_eq!(reason_off, "Container not found");
        assert_eq!(err_off, "ERR-20261207-A7C119");
    }
}
