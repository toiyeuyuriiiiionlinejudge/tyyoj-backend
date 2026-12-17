//! Dedicated 1-to-1 Podman container manager for Judges and Live Code IDE Runners,
//! upgrade reconciler, and IDE runner health/auto-start watchdog.

use super::podman_socket::{
    ManagedContainerSpec, inspect_container, inspect_container_env_value,
    inspect_container_raw_json, inspect_local_image_id, is_ide_runner_container_summary,
    list_all_containers, provision_managed_container, resolve_backend_network,
    resolve_backend_problems_volume, restart_existing_container, stop_and_remove_container,
    stop_existing_container, verify_podman_runtime_available,
};
use super::podman_util::{judge_container_name, podman_bin};
use crate::audit::{AuditLogInput, record_admin_audit_best_effort};
use crate::error::{ErrorDiagnostics, generate_error_id, redact_secrets};
use crate::middleware::error_logger::persist_error_log;
use crate::permissions::{AuthUser, extract_client_ip};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tracing::{info, warn};

const DEFAULT_JUDGE_IMAGE: &str = "localhost/tyyoj-judge:latest";
const DEFAULT_IDE_RUNNER_IMAGE: &str = "localhost/tyyoj-ide-runner:latest";
const DEFAULT_IDE_NETWORK: &str = "tyyoj-ide-net";

fn is_privileged_operator(user: &AuthUser) -> bool {
    user.is_owner() || user.admin_tier == "super_admin" || user.is_superuser
}

fn current_env_str() -> String {
    crate::api::v2_routes::current_tyyoj_env().to_string()
}

/// Validates worker slug cleanly against `^[a-zA-Z0-9][a-zA-Z0-9_-]{1,48}$`.
pub fn validate_worker_slug(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 49 {
        return Err("Worker name must be 2 to 49 characters.");
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("Worker name must start with an ASCII letter or digit.");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("Worker name may only contain ASCII letters, digits, '-' and '_'.");
    }
    Ok(trimmed.to_string())
}

pub fn clamp_judge_resources(
    concurrency: Option<i32>,
    memory_limit_mb: Option<i32>,
    cpu_limit: Option<f64>,
    pids_limit: Option<i32>,
) -> (i32, i32, f64, i32) {
    (
        concurrency.unwrap_or(2).clamp(1, 32),
        memory_limit_mb.unwrap_or(2048).clamp(256, 65536),
        cpu_limit.unwrap_or(2.0).clamp(0.5, 64.0),
        pids_limit.unwrap_or(256).clamp(64, 4096),
    )
}

pub fn clamp_ide_resources(
    concurrency: Option<i32>,
    memory_limit_mb: Option<i32>,
    cpu_limit: Option<f64>,
    pids_limit: Option<i32>,
) -> (i32, i32, f64, i32) {
    (
        concurrency.unwrap_or(2).clamp(1, 32),
        memory_limit_mb.unwrap_or(1024).clamp(256, 32768),
        cpu_limit.unwrap_or(1.0).clamp(0.5, 32.0),
        pids_limit.unwrap_or(128).clamp(64, 2048),
    )
}

pub fn default_judge_image() -> String {
    std::env::var("TYYOJ_JUDGE_IMAGE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_JUDGE_IMAGE.to_string())
}

pub fn default_ide_runner_image() -> String {
    std::env::var("TYYOJ_IDE_RUNNER_IMAGE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_IDE_RUNNER_IMAGE.to_string())
}

pub fn default_ide_network() -> String {
    std::env::var("TYYOJ_IDE_NETWORK")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_IDE_NETWORK.to_string())
}

pub fn ide_runner_container_name(name: &str) -> String {
    format!("tyyoj-ide-runner-{name}")
}

fn generate_hex_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Resource constraints for a managed Judge or Live Code IDE Runner container.
#[derive(Debug, Clone, Copy)]
pub struct WorkerLimits {
    pub concurrency: i32,
    pub memory_limit_mb: i32,
    pub cpu_limit: f64,
    pub pids_limit: i32,
}

/// Builds a 1-to-1 [`ManagedContainerSpec`] for a TYYOJ Judge daemon container.
pub async fn build_judge_container_spec(
    cli_bin: &str,
    id: i32,
    name: &str,
    container_name: &str,
    auth_key: &str,
    image_ref: &str,
    limits: WorkerLimits,
) -> ManagedContainerSpec {
    let concurrency = limits.concurrency;
    let memory_limit_mb = limits.memory_limit_mb;
    let cpu_limit = limits.cpu_limit;
    let pids_limit = limits.pids_limit;
    let effective_cname = if container_name.trim().is_empty() {
        judge_container_name(name)
    } else {
        container_name.trim().to_string()
    };
    let network = resolve_backend_network(cli_bin).await;
    let problems_vol = resolve_backend_problems_volume(cli_bin).await;
    let img = if image_ref.trim().is_empty() {
        default_judge_image()
    } else {
        image_ref.trim().to_string()
    };
    let env_mode = current_env_str();
    let bridge_host = if matches!(network.as_str(), "host" | "podman" | "bridge") {
        "127.0.0.1"
    } else {
        "tyyoj-backend"
    };
    let bridge_port = if bridge_host == "127.0.0.1" {
        std::env::var("TYYOJ_BRIDGE_PORT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "9999".to_string())
    } else {
        "9999".to_string()
    };

    ManagedContainerSpec {
        container_name: effective_cname,
        role: "judge".to_string(),
        entity_id: id,
        entity_name: name.to_string(),
        image: img,
        network,
        network_internal: false,
        env_vars: vec![
            format!("TYYOJ_ENV={env_mode}"),
            format!("APP_ENV={env_mode}"),
            format!("TYYOJ_JUDGE_NAME={name}"),
            format!("TYYOJ_JUDGE_KEY={auth_key}"),
            format!("TYYOJ_BRIDGE_AUTH_KEY={auth_key}"),
            format!("TYYOJ_BRIDGE_HOST={bridge_host}"),
            format!("TYYOJ_BRIDGE_PORT={bridge_port}"),
            format!("TYYOJ_JUDGE_CONCURRENCY={concurrency}"),
            "TYYOJ_PROBLEMS_DIR=/var/problems".to_string(),
        ],
        binds: vec![format!("{problems_vol}:/var/problems:ro")],
        memory_limit_mb,
        cpu_limit,
        pids_limit,
        cap_drop: vec!["ALL".to_string()],
        cap_add: vec!["SYS_PTRACE".to_string(), "SYS_ADMIN".to_string()],
        security_opt: vec!["seccomp=unconfined".to_string()],
        read_only_rootfs: true,
        tmpfs_mounts: vec![(
            "/tmp".to_string(),
            "rw,exec,nosuid,nodev,mode=1777,size=1024m".to_string(),
        )],
    }
}

/// Builds a 1-to-1 [`ManagedContainerSpec`] for a Live Code IDE Runner container.
pub fn build_ide_runner_container_spec(
    id: i32,
    name: &str,
    container_name: &str,
    auth_token: &str,
    image_ref: &str,
    limits: WorkerLimits,
) -> ManagedContainerSpec {
    let concurrency = limits.concurrency;
    let memory_limit_mb = limits.memory_limit_mb;
    let cpu_limit = limits.cpu_limit;
    let pids_limit = limits.pids_limit;
    let env_mode = current_env_str();
    let img = if image_ref.trim().is_empty() {
        default_ide_runner_image()
    } else {
        image_ref.trim().to_string()
    };
    ManagedContainerSpec {
        container_name: container_name.to_string(),
        role: "ide-runner".to_string(),
        entity_id: id,
        entity_name: name.to_string(),
        image: img,
        network: default_ide_network(),
        network_internal: true,
        env_vars: vec![
            format!("TYYOJ_ENV={env_mode}"),
            format!("APP_ENV={env_mode}"),
            "IDE_RUNNER_PORT=8090".to_string(),
            "IDE_RUNNER_WORK_DIR=/work".to_string(),
            format!("IDE_RUNNER_SECRET={auth_token}"),
            format!("IDE_RUNNER_CONCURRENCY={concurrency}"),
        ],
        binds: Vec::new(),
        memory_limit_mb,
        cpu_limit,
        pids_limit,
        cap_drop: vec!["ALL".to_string()],
        cap_add: Vec::new(),
        security_opt: vec!["no-new-privileges".to_string()],
        read_only_rootfs: true,
        tmpfs_mounts: vec![
            (
                "/work".to_string(),
                "rw,exec,nosuid,nodev,mode=1777,size=512m".to_string(),
            ),
            (
                "/tmp".to_string(),
                "rw,noexec,nosuid,nodev,mode=1777,size=128m".to_string(),
            ),
        ],
    }
}

/// Ensures `endpoint_url` points cleanly to `/health` and measures latency in ms.
pub async fn probe_ide_runner_health(endpoint_url: &str) -> Option<f64> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(2))
        .build()
        .ok()?;
    let url = format!("{}/health", endpoint_url.trim_end_matches('/'));
    let started = Instant::now();
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.bytes().await.ok()?;
    let ok = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(|s| s == "ok"))
        .unwrap_or(false);
    ok.then(|| started.elapsed().as_secs_f64() * 1000.0)
}

async fn resolve_existing_or_rotated_judge_key(
    pool: &PgPool,
    cli_bin: &str,
    id: i32,
    cname: &str,
) -> Option<String> {
    if let Some(k) = inspect_container_env_value(cli_bin, cname, "TYYOJ_BRIDGE_AUTH_KEY")
        .await
        .or(inspect_container_env_value(cli_bin, cname, "TYYOJ_JUDGE_KEY").await)
    {
        return Some(k);
    }
    // Check legacy non-hashed auth_key only if it wasn't redacted to "sha256:..."
    let stored: Option<String> =
        sqlx::query_scalar("SELECT auth_key FROM judge_judge WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if let Some(ref k) = stored
        && !k.trim().is_empty()
        && !k.starts_with("sha256:")
    {
        return Some(k.trim().to_string());
    }
    None
}

async fn rotate_judge_key_in_db(pool: &PgPool, id: i32) -> Result<String, sqlx::Error> {
    let plaintext = generate_hex_token();
    let hash = tyyoj_shared::safety::sha256_hex(plaintext.as_bytes());
    let prefix = plaintext[..8].to_string();
    let masked_ref = format!("sha256:{}", &hash[..24]);
    sqlx::query(
        "UPDATE judge_judge SET auth_key = $2, auth_key_hash = $3, auth_key_prefix = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(&masked_ref)
    .bind(&hash)
    .bind(&prefix)
    .execute(pool)
    .await?;
    Ok(plaintext)
}

/// `POST /api/v2/admin/judges/{id}/stop`: stops the dedicated Judge Podman container
/// and marks `desired_state = 'stopped'` so watchdog / reconciler do not restart it.
pub async fn stop_admin_judge(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to stop judge containers.",
        );
    }
    let row = match sqlx::query(
        "SELECT name, COALESCE(container_name, '') AS container_name FROM judge_judge WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("Judge not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let name: String = row.get("name");
    let raw_cname: String = row.get("container_name");
    let target_cname = if raw_cname.trim().is_empty() {
        judge_container_name(&name)
    } else {
        raw_cname.trim().to_string()
    };

    let _ = sqlx::query(
        "UPDATE judge_judge SET desired_state = 'stopped', online = FALSE, load = 0.0 WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await;

    if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
        dispatcher.disconnect_judge(&name);
    }
    let cli_bin = podman_bin();
    if let Err(err) = stop_existing_container(&cli_bin, &target_cname).await
        && err.status != StatusCode::NOT_FOUND
    {
        return err.into_app_error("judge").into_response();
    }

    crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), Some(false)).await;
    record_admin_audit_best_effort(
        &pool,
        AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "stop",
            "judge",
            id.to_string(),
            name.clone(),
            format!("Stopped judge container {}", target_cname),
        ),
    )
    .await;

    Json(json!({
        "status": "success",
        "message": format!("Judge {} stopped", name),
        "container_name": target_cname,
        "desired_state": "stopped",
    }))
    .into_response()
}

/// `POST /api/v2/admin/judges/{id}/restart`: restarts a Judge container cleanly.
pub async fn restart_admin_judge(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to restart judge containers.",
        );
    }
    let row = match sqlx::query(
        "SELECT name, COALESCE(container_name, '') AS container_name, is_blocked FROM judge_judge WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("Judge not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let name: String = row.get("name");
    let raw_cname: String = row.get("container_name");
    let is_blocked: bool = row.get("is_blocked");
    if is_blocked {
        return crate::error::bad_req("Judge is blocked; unblock it before restarting.");
    }
    let target_cname = if raw_cname.trim().is_empty() {
        judge_container_name(&name)
    } else {
        raw_cname.trim().to_string()
    };

    let _ = sqlx::query(
        "UPDATE judge_judge SET desired_state = 'running', auto_start_disabled_by_crash = FALSE, last_crash_at = NULL, last_crash_reason = '', last_crash_error_id = '' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await;

    let cli_bin = podman_bin();
    match inspect_container(&cli_bin, &target_cname).await {
        Ok(Some(_)) => {
            if let Err(err) = restart_existing_container(&cli_bin, &target_cname).await {
                return err.into_app_error("judge").into_response();
            }
        }
        Ok(None) => {
            return recreate_judge_inner(&user, &headers, &pool, id, false).await;
        }
        Err(err) => return err.into_app_error("judge").into_response(),
    }

    record_admin_audit_best_effort(
        &pool,
        AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "restart",
            "judge",
            id.to_string(),
            name.clone(),
            format!("Restarted judge container {}", target_cname),
        ),
    )
    .await;

    Json(json!({
        "status": "success",
        "message": format!("Judge {} restarted", name),
        "container_name": target_cname,
        "desired_state": "running",
    }))
    .into_response()
}

/// `POST /api/v2/admin/judges/{id}/recreate`: recreates a Judge's 1-to-1 container
/// from the latest image and current DB resource limits.
pub async fn recreate_admin_judge(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to recreate judge containers.",
        );
    }
    recreate_judge_inner(&user, &headers, &pool, id, true).await
}

async fn recreate_judge_inner(
    user: &AuthUser,
    headers: &HeaderMap,
    pool: &PgPool,
    id: i32,
    is_explicit_recreate: bool,
) -> axum::response::Response {
    let row = match sqlx::query(
        r#"
        SELECT id, name, COALESCE(container_name, '') AS container_name,
               concurrency, memory_limit_mb, cpu_limit, pids_limit,
               COALESCE(image_ref, '') AS image_ref, is_blocked
        FROM judge_judge WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("Judge not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let name: String = row.get("name");
    let raw_cname: String = row.get("container_name");
    let target_cname = if raw_cname.trim().is_empty() {
        judge_container_name(&name)
    } else {
        raw_cname.trim().to_string()
    };
    let is_blocked: bool = row.get("is_blocked");
    let concurrency: i32 = row.get("concurrency");
    let memory_limit_mb: i32 = row.get("memory_limit_mb");
    let cpu_limit: f64 = row.get("cpu_limit");
    let pids_limit: i32 = row.get("pids_limit");
    let image_ref: String = row.get("image_ref");

    let cli_bin = podman_bin();
    let mut rotated_key = None;
    let auth_key = match resolve_existing_or_rotated_judge_key(pool, &cli_bin, id, &target_cname)
        .await
    {
        Some(k) => k,
        None => match rotate_judge_key_in_db(pool, id).await {
            Ok(fresh) => {
                rotated_key = Some(fresh.clone());
                fresh
            }
            Err(e) => {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
        },
    };

    if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
        dispatcher.disconnect_judge(&name);
    }

    let spec = build_judge_container_spec(
        &cli_bin,
        id,
        &name,
        &target_cname,
        &auth_key,
        &image_ref,
        WorkerLimits {
            concurrency,
            memory_limit_mb,
            cpu_limit,
            pids_limit,
        },
    )
    .await;

    let start_now = !is_blocked;
    if let Err(err) = provision_managed_container(&cli_bin, &spec, start_now).await {
        return err.into_app_error("judge").into_response();
    }

    let _ = sqlx::query(
        r#"
        UPDATE judge_judge
        SET container_name = $2,
            image_ref = $3,
            managed_container = TRUE,
            desired_state = CASE WHEN is_blocked THEN 'stopped' ELSE 'running' END,
            auto_start_disabled_by_crash = FALSE,
            last_crash_at = NULL,
            last_crash_reason = '',
            last_crash_error_id = ''
        WHERE id = $1
        "#,
    )
    .bind(id)
    .bind(&spec.container_name)
    .bind(&spec.image)
    .execute(pool)
    .await;

    record_admin_audit_best_effort(
        pool,
        AuditLogInput::for_actor(
            user,
            Some(headers),
            if is_explicit_recreate { "recreate" } else { "start" },
            "judge",
            id.to_string(),
            name.clone(),
            format!("Provisioned judge container {} ({})", spec.container_name, spec.image),
        ),
    )
    .await;

    let mut payload = json!({
        "status": "success",
        "message": format!("Judge {} container recreated and started", name),
        "container_name": spec.container_name,
        "image_ref": spec.image,
    });
    if let Some(obj) = payload.as_object_mut()
        && let Some(k) = rotated_key
    {
        obj.insert("auth_key".into(), json!(k));
    }
    Json(payload).into_response()
}

// ---------------------------------------------------------------------------
// Live Code IDE Runners CRUD, Lifecycle & Watchdog
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateIdeRunnerPayload {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub concurrency: Option<i32>,
    #[serde(default)]
    pub memory_limit_mb: Option<i32>,
    #[serde(default)]
    pub cpu_limit: Option<f64>,
    #[serde(default)]
    pub pids_limit: Option<i32>,
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub start_immediately: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateIdeRunnerPayload {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub concurrency: Option<i32>,
    #[serde(default)]
    pub memory_limit_mb: Option<i32>,
    #[serde(default)]
    pub cpu_limit: Option<f64>,
    #[serde(default)]
    pub pids_limit: Option<i32>,
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub is_blocked: Option<bool>,
    #[serde(default)]
    pub recreate_container: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteQuery {
    #[serde(default)]
    pub force: Option<bool>,
}

fn ide_runner_row_to_json(row: &sqlx::postgres::PgRow) -> serde_json::Value {
    let token: String = row.get("auth_token");
    let token_prefix: String = token.chars().take(8).collect();
    json!({
        "id": row.get::<i32, _>("id"),
        "name": row.get::<String, _>("name"),
        "description": row.get::<String, _>("description"),
        "token_prefix": token_prefix,
        "container_name": row.get::<String, _>("container_name"),
        "endpoint_url": row.get::<String, _>("endpoint_url"),
        "concurrency": row.get::<i32, _>("concurrency"),
        "memory_limit_mb": row.get::<i32, _>("memory_limit_mb"),
        "cpu_limit": row.get::<f64, _>("cpu_limit"),
        "pids_limit": row.get::<i32, _>("pids_limit"),
        "auto_start": row.get::<bool, _>("auto_start"),
        "desired_state": row.get::<String, _>("desired_state"),
        "is_blocked": row.get::<bool, _>("is_blocked"),
        "is_online": row.get::<bool, _>("is_online"),
        "active_jobs": row.get::<i32, _>("active_jobs"),
        "last_heartbeat_at": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_heartbeat_at"),
        "last_ping_ms": row.get::<Option<f64>, _>("last_ping_ms"),
        "last_autostart_attempt_at": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_autostart_attempt_at"),
        "autostart_crash_error_id": row.get::<Option<String>, _>("autostart_crash_error_id"),
        "autostart_crash_reason": row.get::<Option<String>, _>("autostart_crash_reason"),
        "autostart_crashed_at": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("autostart_crashed_at"),
        "image_ref": row.get::<String, _>("image_ref"),
        "created_at": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
        "updated_at": row.get::<chrono::DateTime<chrono::Utc>, _>("updated_at"),
    })
}

/// `GET /api/v2/admin/ide-runners`: lists all managed Live Code IDE runners with live container state.
pub async fn list_ide_runners(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to view Live Code IDE runners.",
        );
    }

    let rows = match sqlx::query(
        "SELECT * FROM ide_runners ORDER BY id ASC",
    )
    .fetch_all(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let cli_bin = podman_bin();
    let runtime_ok = tokio::time::timeout(
        Duration::from_secs(2),
        verify_podman_runtime_available(&cli_bin),
    )
    .await
    .is_ok_and(|r| r.is_ok());

    let inventory = if runtime_ok {
        tokio::time::timeout(Duration::from_secs(2), list_all_containers(&cli_bin))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut set = tokio::task::JoinSet::new();
    for (idx, row) in rows.iter().enumerate() {
        let cname: String = row.get("container_name");
        let cli = cli_bin.clone();
        set.spawn(async move {
            let insp = if runtime_ok {
                tokio::time::timeout(Duration::from_secs(2), inspect_container(&cli, &cname))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .flatten()
            } else {
                None
            };
            (idx, insp)
        });
    }
    let mut inspected_list = vec![None; rows.len()];
    while let Some(Ok((idx, insp))) = set.join_next().await {
        inspected_list[idx] = insp;
    }

    let summary_map: HashMap<String, _> = inventory
        .into_iter()
        .filter(is_ide_runner_container_summary)
        .map(|s| (s.name.clone(), s))
        .collect();

    let data: Vec<serde_json::Value> = rows
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let mut val = ide_runner_row_to_json(row);
            let cname: String = row.get("container_name");
            let runtime = if let Some(insp) = &inspected_list[idx] {
                json!({
                    "exists": true,
                    "running": insp.running,
                    "status": insp.status,
                    "oom_killed": insp.oom_killed,
                    "exit_code": insp.exit_code,
                    "image": summary_map.get(&cname).map(|s| s.image.clone()).unwrap_or_default(),
                })
            } else {
                json!({
                    "exists": false,
                    "running": false,
                    "status": "missing",
                })
            };
            if let Some(obj) = val.as_object_mut() {
                obj.insert("container_runtime".into(), runtime);
            }
            val
        })
        .collect();

    Json(json!({ "status": "success", "data": data })).into_response()
}

/// `POST /api/v2/admin/ide-runners`: creates an IDE runner row and provisions its dedicated Podman container.
pub async fn create_ide_runner(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<CreateIdeRunnerPayload>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to create Live Code IDE runners.",
        );
    }

    let name = match validate_worker_slug(&payload.name) {
        Ok(n) => n,
        Err(msg) => return crate::error::bad_req(msg),
    };
    let description = payload
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| "Isolated Live Code IDE Runner".to_string());
    let description = match crate::utils::sanitize::reject_and_sanitize_title(&description) {
        Ok(clean) => clean,
        Err(err) => return err.into_response(),
    };
    let (concurrency, memory_limit_mb, cpu_limit, pids_limit) = clamp_ide_resources(
        payload.concurrency,
        payload.memory_limit_mb,
        payload.cpu_limit,
        payload.pids_limit,
    );
    let auto_start = payload.auto_start.unwrap_or(true);
    let start_immediately = payload.start_immediately.unwrap_or(true);
    let desired_state = if start_immediately { "running" } else { "stopped" };
    let cname = ide_runner_container_name(&name);
    let endpoint_url = format!("http://{cname}:8090");
    let auth_token = generate_hex_token();
    let image_ref = default_ide_runner_image();

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM ide_runners WHERE name = $1 OR container_name = $2)",
    )
    .bind(&name)
    .bind(&cname)
    .fetch_one(&pool)
    .await
    .unwrap_or(false);
    if exists {
        return crate::error::json_error_msg(
            StatusCode::CONFLICT,
            "An IDE runner with this name or container already exists.",
        );
    }

    let row = match sqlx::query(
        r#"
        INSERT INTO ide_runners (
            name, description, auth_token, container_name, endpoint_url,
            concurrency, memory_limit_mb, cpu_limit, pids_limit,
            auto_start, desired_state, image_ref
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        RETURNING *
        "#,
    )
    .bind(&name)
    .bind(&description)
    .bind(&auth_token)
    .bind(&cname)
    .bind(&endpoint_url)
    .bind(concurrency)
    .bind(memory_limit_mb)
    .bind(cpu_limit)
    .bind(pids_limit)
    .bind(auto_start)
    .bind(desired_state)
    .bind(&image_ref)
    .fetch_one(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let id: i32 = row.get("id");

    let cli_bin = podman_bin();
    let spec = build_ide_runner_container_spec(
        id,
        &name,
        &cname,
        &auth_token,
        &image_ref,
        WorkerLimits {
            concurrency,
            memory_limit_mb,
            cpu_limit,
            pids_limit,
        },
    );

    let mut container_provisioned = false;
    let mut container_error: Option<String> = None;
    match provision_managed_container(&cli_bin, &spec, start_immediately).await {
        Ok(()) => {
            container_provisioned = true;
            if start_immediately {
                // Probe readiness briefly so UI shows live online state immediately
                for _ in 0..8 {
                    if let Some(ms) = probe_ide_runner_health(&endpoint_url).await {
                        let _ = sqlx::query(
                            "UPDATE ide_runners SET is_online = TRUE, last_ping_ms = $2, last_heartbeat_at = NOW(), updated_at = NOW() WHERE id = $1",
                        )
                        .bind(id)
                        .bind(ms)
                        .execute(&pool)
                        .await;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(350)).await;
                }
            }
        }
        Err(err) => {
            container_error = Some(err.admin_detail.clone());
            let err_id = generate_error_id();
            persist_error_log(
                &pool,
                &err_id,
                "error",
                "ide_runner",
                "POST",
                "/api/v2/admin/ide-runners",
                502,
                Some(i64::from(user.id)),
                &user.username,
                extract_client_ip(&headers).as_deref().unwrap_or("127.0.0.1"),
                &err.user_summary,
                &err.admin_detail,
                &ErrorDiagnostics {
                    step: Some(err.step.clone()),
                    exit_code: err.exit_code,
                    stderr: Some(redact_secrets(&err.stderr)),
                    hint: Some(err.hint.clone()),
                    ..Default::default()
                }
                .to_redacted_json(),
            )
            .await;
            let _ = sqlx::query(
                "UPDATE ide_runners SET autostart_crash_error_id = $2, autostart_crash_reason = $3, autostart_crashed_at = NOW(), updated_at = NOW() WHERE id = $1",
            )
            .bind(id)
            .bind(&err_id)
            .bind(&err.admin_detail)
            .execute(&pool)
            .await;
        }
    }

    let fresh_row = sqlx::query("SELECT * FROM ide_runners WHERE id = $1")
        .bind(id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(row);
    let runner_json = ide_runner_row_to_json(&fresh_row);

    record_admin_audit_best_effort(
        &pool,
        AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "create",
            "ide_runner",
            id.to_string(),
            name.clone(),
            format!("Created IDE runner {} ({}MB / {:.1} CPU)", name, memory_limit_mb, cpu_limit),
        )
        .with_snapshots(None, Some(runner_json.clone()), true),
    )
    .await;

    (
        StatusCode::CREATED,
        Json(json!({
            "status": "success",
            "message": format!("IDE runner {} created", name),
            "id": id,
            "runner": runner_json,
            "container_provisioned": container_provisioned,
            "container_error": container_error,
        })),
    )
        .into_response()
}

/// `PUT /api/v2/admin/ide-runners/{id}`: updates IDE runner settings and recreates container if resource limits changed.
pub async fn update_ide_runner(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateIdeRunnerPayload>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to update Live Code IDE runners.",
        );
    }

    let prev = match sqlx::query("SELECT * FROM ide_runners WHERE id = $1")
        .bind(id)
        .fetch_optional(&pool)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("IDE runner not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let before_snap = ide_runner_row_to_json(&prev);

    let name: String = prev.get("name");
    let cname: String = prev.get("container_name");
    let auth_token: String = prev.get("auth_token");
    let image_ref: String = prev.get("image_ref");
    let prev_conc: i32 = prev.get("concurrency");
    let prev_mem: i32 = prev.get("memory_limit_mb");
    let prev_cpu: f64 = prev.get("cpu_limit");
    let prev_pids: i32 = prev.get("pids_limit");
    let desired_state: String = prev.get("desired_state");

    let description = match payload.description {
        Some(ref d) => match crate::utils::sanitize::reject_and_sanitize_title(d) {
            Ok(c) => Some(c),
            Err(e) => return e.into_response(),
        },
        None => None,
    };

    let (next_conc, next_mem, next_cpu, next_pids) = clamp_ide_resources(
        Some(payload.concurrency.unwrap_or(prev_conc)),
        Some(payload.memory_limit_mb.unwrap_or(prev_mem)),
        Some(payload.cpu_limit.unwrap_or(prev_cpu)),
        Some(payload.pids_limit.unwrap_or(prev_pids)),
    );

    let limits_changed = next_conc != prev_conc
        || next_mem != prev_mem
        || (next_cpu - prev_cpu).abs() > 0.01
        || next_pids != prev_pids;

    let updated = match sqlx::query(
        r#"
        UPDATE ide_runners
        SET description = COALESCE($2, description),
            concurrency = $3,
            memory_limit_mb = $4,
            cpu_limit = $5,
            pids_limit = $6,
            auto_start = COALESCE($7, auto_start),
            is_blocked = COALESCE($8, is_blocked),
            is_online = CASE WHEN COALESCE($8, is_blocked) THEN FALSE ELSE is_online END,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(description)
    .bind(next_conc)
    .bind(next_mem)
    .bind(next_cpu)
    .bind(next_pids)
    .bind(payload.auto_start)
    .bind(payload.is_blocked)
    .fetch_one(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let is_blocked: bool = updated.get("is_blocked");
    let endpoint_url: String = updated.get("endpoint_url");
    let mut container_recreated = false;
    if (limits_changed || payload.recreate_container.unwrap_or(false)) && !is_blocked {
        let cli_bin = podman_bin();
        let spec = build_ide_runner_container_spec(
            id,
            &name,
            &cname,
            &auth_token,
            &image_ref,
            WorkerLimits {
                concurrency: next_conc,
                memory_limit_mb: next_mem,
                cpu_limit: next_cpu,
                pids_limit: next_pids,
            },
        );
        let start_now = desired_state == "running";
        if let Err(err) = provision_managed_container(&cli_bin, &spec, start_now).await {
            return err.into_app_error("ide_runner").into_response();
        }
        container_recreated = true;
        if start_now {
            for _ in 0..8 {
                if let Some(ms) = probe_ide_runner_health(&endpoint_url).await {
                    let _ = sqlx::query(
                        "UPDATE ide_runners SET is_online = TRUE, last_ping_ms = $2, last_heartbeat_at = NOW() WHERE id = $1",
                    )
                    .bind(id)
                    .bind(ms)
                    .execute(&pool)
                    .await;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }

    let fresh = sqlx::query("SELECT * FROM ide_runners WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap_or(updated);
    let after_snap = ide_runner_row_to_json(&fresh);

    record_admin_audit_best_effort(
        &pool,
        AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "update",
            "ide_runner",
            id.to_string(),
            name.clone(),
            format!("Updated IDE runner {}", name),
        )
        .with_snapshots(Some(before_snap), Some(after_snap.clone()), true),
    )
    .await;

    Json(json!({
        "status": "success",
        "message": format!("IDE runner {} updated", name),
        "runner": after_snap,
        "container_recreated": container_recreated,
    }))
    .into_response()
}

async fn run_ide_runner_lifecycle(
    user: &AuthUser,
    headers: &HeaderMap,
    pool: &PgPool,
    id: i32,
    action: &'static str,
) -> axum::response::Response {
    if !is_privileged_operator(user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required for IDE runner lifecycle actions.",
        );
    }
    let row = match sqlx::query("SELECT * FROM ide_runners WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("IDE runner not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let name: String = row.get("name");
    let cname: String = row.get("container_name");
    let auth_token: String = row.get("auth_token");
    let endpoint_url: String = row.get("endpoint_url");
    let image_ref: String = row.get("image_ref");
    let concurrency: i32 = row.get("concurrency");
    let memory_limit_mb: i32 = row.get("memory_limit_mb");
    let cpu_limit: f64 = row.get("cpu_limit");
    let pids_limit: i32 = row.get("pids_limit");
    let is_blocked: bool = row.get("is_blocked");
    let cli_bin = podman_bin();

    if action != "stop" && is_blocked {
        return crate::error::bad_req("IDE runner is blocked; unblock it before starting.");
    }

    match action {
        "stop" => {
            let _ = sqlx::query(
                "UPDATE ide_runners SET desired_state = 'stopped', is_online = FALSE, active_jobs = 0, updated_at = NOW() WHERE id = $1",
            )
            .bind(id)
            .execute(pool)
            .await;
            if let Err(err) = stop_existing_container(&cli_bin, &cname).await
                && err.status != StatusCode::NOT_FOUND
            {
                return err.into_app_error("ide_runner").into_response();
            }
        }
        "restart" => {
            let _ = sqlx::query(
                "UPDATE ide_runners SET desired_state = 'running', autostart_crash_error_id = NULL, autostart_crash_reason = NULL, autostart_crashed_at = NULL, updated_at = NOW() WHERE id = $1",
            )
            .bind(id)
            .execute(pool)
            .await;
            if inspect_container(&cli_bin, &cname).await.ok().flatten().is_some() {
                if let Err(err) = restart_existing_container(&cli_bin, &cname).await {
                    return err.into_app_error("ide_runner").into_response();
                }
            } else {
                let spec = build_ide_runner_container_spec(
                    id,
                    &name,
                    &cname,
                    &auth_token,
                    &image_ref,
                    WorkerLimits {
                        concurrency,
                        memory_limit_mb,
                        cpu_limit,
                        pids_limit,
                    },
                );
                if let Err(err) = provision_managed_container(&cli_bin, &spec, true).await {
                    return err.into_app_error("ide_runner").into_response();
                }
            }
        }
        "recreate" | "start" => {
            let _ = sqlx::query(
                "UPDATE ide_runners SET desired_state = 'running', autostart_crash_error_id = NULL, autostart_crash_reason = NULL, autostart_crashed_at = NULL, updated_at = NOW() WHERE id = $1",
            )
            .bind(id)
            .execute(pool)
            .await;
            let exists = inspect_container(&cli_bin, &cname).await.ok().flatten().is_some();
            if action == "recreate" || !exists {
                let target_image = if action == "recreate" {
                    default_ide_runner_image()
                } else {
                    image_ref.clone()
                };
                let spec = build_ide_runner_container_spec(
                    id,
                    &name,
                    &cname,
                    &auth_token,
                    &target_image,
                    WorkerLimits {
                        concurrency,
                        memory_limit_mb,
                        cpu_limit,
                        pids_limit,
                    },
                );
                if let Err(err) = provision_managed_container(&cli_bin, &spec, true).await {
                    return err.into_app_error("ide_runner").into_response();
                }
                let _ = sqlx::query("UPDATE ide_runners SET image_ref = $2 WHERE id = $1")
                    .bind(id)
                    .bind(&spec.image)
                    .execute(pool)
                    .await;
            } else if let Err(err) = super::podman_socket::start_existing_container(&cli_bin, &cname).await {
                return err.into_app_error("ide_runner").into_response();
            }
        }
        _ => {}
    }

    if action != "stop" {
        for _ in 0..10 {
            if let Some(ms) = probe_ide_runner_health(&endpoint_url).await {
                let _ = sqlx::query(
                    "UPDATE ide_runners SET is_online = TRUE, last_ping_ms = $2, last_heartbeat_at = NOW(), updated_at = NOW() WHERE id = $1",
                )
                .bind(id)
                .bind(ms)
                .execute(pool)
                .await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    let fresh = sqlx::query("SELECT * FROM ide_runners WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    record_admin_audit_best_effort(
        pool,
        AuditLogInput::for_actor(
            user,
            Some(headers),
            action,
            "ide_runner",
            id.to_string(),
            name.clone(),
            format!("Executed {} on IDE runner {}", action, name),
        ),
    )
    .await;

    Json(json!({
        "status": "success",
        "message": format!("IDE runner {} {}", name, action),
        "runner": fresh.as_ref().map(ide_runner_row_to_json),
    }))
    .into_response()
}

pub async fn start_ide_runner(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    run_ide_runner_lifecycle(&user, &headers, &pool, id, "start").await
}

pub async fn stop_ide_runner(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    run_ide_runner_lifecycle(&user, &headers, &pool, id, "stop").await
}

pub async fn restart_ide_runner(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    run_ide_runner_lifecycle(&user, &headers, &pool, id, "restart").await
}

pub async fn recreate_ide_runner(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    run_ide_runner_lifecycle(&user, &headers, &pool, id, "recreate").await
}

pub async fn toggle_block_ide_runner(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to block/unblock IDE runners.",
        );
    }
    let res = sqlx::query(
        r#"
        UPDATE ide_runners
        SET is_blocked = NOT is_blocked,
            is_online = CASE WHEN NOT is_blocked THEN FALSE ELSE is_online END,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(row)) => {
            let name: String = row.get("name");
            let blocked: bool = row.get("is_blocked");
            record_admin_audit_best_effort(
                &pool,
                AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "update",
                    "ide_runner",
                    id.to_string(),
                    name.clone(),
                    format!("Set is_blocked={} for IDE runner {}", blocked, name),
                ),
            )
            .await;
            Json(json!({
                "status": "success",
                "is_blocked": blocked,
                "runner": ide_runner_row_to_json(&row),
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("IDE runner not found"),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

pub async fn delete_ide_runner(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    Query(q): Query<DeleteQuery>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to delete IDE runners.",
        );
    }
    let row = match sqlx::query("SELECT name, container_name, is_online FROM ide_runners WHERE id = $1")
        .bind(id)
        .fetch_optional(&pool)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("IDE runner not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let name: String = row.get("name");
    let cname: String = row.get("container_name");
    let online: bool = row.get("is_online");
    if online && !q.force.unwrap_or(false) {
        return crate::error::json_error_msg(
            StatusCode::CONFLICT,
            "Stop the IDE runner first (or pass force=true) before deleting.",
        );
    }

    let cli_bin = podman_bin();
    let _ = stop_and_remove_container(&cli_bin, &cname).await;

    if let Err(e) = sqlx::query("DELETE FROM ide_runners WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    record_admin_audit_best_effort(
        &pool,
        AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "delete",
            "ide_runner",
            id.to_string(),
            name.clone(),
            format!("Deleted IDE runner {} and container {}", name, cname),
        ),
    )
    .await;

    Json(json!({
        "status": "success",
        "message": format!("IDE runner {} deleted", name),
        "container_removed": true,
    }))
    .into_response()
}

/// Reconciles all managed Judge & IDE Runner containers on backend startup or admin trigger:
/// - Recreates/starts containers for workers whose `desired_state = 'running'` when missing/stopped
/// - Rolling-recreates containers whose local image digest updated (e.g. after `update.sh` upgrade).
pub async fn reconcile_managed_containers(pool: &PgPool) -> serde_json::Value {
    let cli_bin = podman_bin();
    if verify_podman_runtime_available(&cli_bin).await.is_err() {
        return json!({ "skipped": true, "reason": "podman_unavailable" });
    }

    let mut judges_reconciled = 0usize;
    let mut runners_reconciled = 0usize;

    // 1. Reconcile managed Judges
    if let Ok(rows) = sqlx::query(
        r#"
        SELECT id, name, COALESCE(container_name, '') AS container_name,
               concurrency, memory_limit_mb, cpu_limit, pids_limit,
               COALESCE(image_ref, '') AS image_ref
        FROM judge_judge
        WHERE managed_container = TRUE AND desired_state = 'running' AND is_blocked = FALSE
        ORDER BY id ASC
        "#,
    )
    .fetch_all(pool)
    .await
    {
        for row in rows {
            let id: i32 = row.get("id");
            let name: String = row.get("name");
            let raw_cname: String = row.get("container_name");
            let cname = if raw_cname.trim().is_empty() {
                judge_container_name(&name)
            } else {
                raw_cname.trim().to_string()
            };
            let image_ref: String = row.get("image_ref");
            let target_img = if image_ref.trim().is_empty() {
                default_judge_image()
            } else {
                image_ref.trim().to_string()
            };
            let current_img_id = inspect_local_image_id(&cli_bin, &target_img).await;
            let raw_insp = inspect_container_raw_json(&cli_bin, &cname).await;

            let container_img_id = raw_insp
                .as_ref()
                .and_then(|v| v.get("Image"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let is_running = raw_insp
                .as_ref()
                .and_then(|v| v.get("State"))
                .and_then(|s| s.get("Running"))
                .and_then(|r| r.as_bool())
                .unwrap_or(false);

            let image_changed = match (&current_img_id, &container_img_id) {
                (Some(cur), Some(existing)) => cur != existing,
                _ => false,
            };

            if raw_insp.is_none() || image_changed {
                if let Some(auth_key) =
                    resolve_existing_or_rotated_judge_key(pool, &cli_bin, id, &cname).await
                {
                    let spec = build_judge_container_spec(
                        &cli_bin,
                        id,
                        &name,
                        &cname,
                        &auth_key,
                        &target_img,
                        WorkerLimits {
                            concurrency: row.get("concurrency"),
                            memory_limit_mb: row.get("memory_limit_mb"),
                            cpu_limit: row.get("cpu_limit"),
                            pids_limit: row.get("pids_limit"),
                        },
                    )
                    .await;
                    if let Err(e) = provision_managed_container(&cli_bin, &spec, true).await {
                        warn!(judge = %name, error = %e.admin_detail, "Failed reconciling judge container");
                    } else {
                        let _ = sqlx::query(
                            "UPDATE judge_judge SET container_name = $2, image_ref = $3 WHERE id = $1",
                        )
                        .bind(id)
                        .bind(&spec.container_name)
                        .bind(&spec.image)
                        .execute(pool)
                        .await;
                        judges_reconciled += 1;
                    }
                }
            } else if !is_running
                && super::podman_socket::start_existing_container(&cli_bin, &cname)
                    .await
                    .is_ok()
            {
                judges_reconciled += 1;
            }
        }
    }

    // 2. Reconcile managed IDE Runners
    if let Ok(rows) = sqlx::query(
        r#"
        SELECT id, name, auth_token, container_name, endpoint_url,
               concurrency, memory_limit_mb, cpu_limit, pids_limit,
               COALESCE(image_ref, '') AS image_ref
        FROM ide_runners
        WHERE desired_state = 'running' AND is_blocked = FALSE
        ORDER BY id ASC
        "#,
    )
    .fetch_all(pool)
    .await
    {
        for row in rows {
            let id: i32 = row.get("id");
            let name: String = row.get("name");
            let auth_token: String = row.get("auth_token");
            let cname: String = row.get("container_name");
            let endpoint_url: String = row.get("endpoint_url");
            let image_ref: String = row.get("image_ref");
            let target_img = if image_ref.trim().is_empty() {
                default_ide_runner_image()
            } else {
                image_ref.trim().to_string()
            };

            let current_img_id = inspect_local_image_id(&cli_bin, &target_img).await;
            let raw_insp = inspect_container_raw_json(&cli_bin, &cname).await;
            let container_img_id = raw_insp
                .as_ref()
                .and_then(|v| v.get("Image"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let is_running = raw_insp
                .as_ref()
                .and_then(|v| v.get("State"))
                .and_then(|s| s.get("Running"))
                .and_then(|r| r.as_bool())
                .unwrap_or(false);

            let image_changed = match (&current_img_id, &container_img_id) {
                (Some(cur), Some(existing)) => cur != existing,
                _ => false,
            };

            let mut touched = false;
            if raw_insp.is_none() || image_changed {
                let spec = build_ide_runner_container_spec(
                    id,
                    &name,
                    &cname,
                    &auth_token,
                    &target_img,
                    WorkerLimits {
                        concurrency: row.get("concurrency"),
                        memory_limit_mb: row.get("memory_limit_mb"),
                        cpu_limit: row.get("cpu_limit"),
                        pids_limit: row.get("pids_limit"),
                    },
                );
                if let Err(e) = provision_managed_container(&cli_bin, &spec, true).await {
                    warn!(runner = %name, error = %e.admin_detail, "Failed reconciling IDE runner container");
                } else {
                    touched = true;
                }
            } else if !is_running
                && super::podman_socket::start_existing_container(&cli_bin, &cname)
                    .await
                    .is_ok()
            {
                touched = true;
            }

            if touched {
                runners_reconciled += 1;
                for _ in 0..8 {
                    if let Some(ms) = probe_ide_runner_health(&endpoint_url).await {
                        let _ = sqlx::query(
                            "UPDATE ide_runners SET is_online = TRUE, last_ping_ms = $2, last_heartbeat_at = NOW(), updated_at = NOW() WHERE id = $1",
                        )
                        .bind(id)
                        .bind(ms)
                        .execute(pool)
                        .await;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    info!(
        judges_reconciled,
        runners_reconciled,
        "Managed Podman container reconciliation completed"
    );
    json!({
        "skipped": false,
        "judges_reconciled": judges_reconciled,
        "runners_reconciled": runners_reconciled,
    })
}

/// `POST /api/v2/admin/containers/reconcile`: triggers immediate container reconciliation.
pub async fn reconcile_managed_containers_handler(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    if !is_privileged_operator(&user) {
        return crate::error::forbidden("Owner or super_admin privileges required.");
    }
    let summary = reconcile_managed_containers(&pool).await;
    Json(json!({ "status": "success", "data": summary })).into_response()
}

/// Spawns startup container reconciler + periodic 10s IDE runner health & auto-start watchdog.
pub fn spawn_ide_runner_watchdog(pool: PgPool) {
    let reconcile_pool = pool.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let _ = reconcile_managed_containers(&reconcile_pool).await;
    });

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            interval.tick().await;
            let Ok(rows) = sqlx::query(
                r#"
                SELECT id, name, auth_token, container_name, endpoint_url,
                       concurrency, memory_limit_mb, cpu_limit, pids_limit,
                       auto_start, desired_state, is_blocked,
                       autostart_crashed_at, image_ref
                FROM ide_runners
                ORDER BY id ASC
                "#,
            )
            .fetch_all(&pool)
            .await
            else {
                continue;
            };

            let cli_bin = podman_bin();
            for row in rows {
                let id: i32 = row.get("id");
                let name: String = row.get("name");
                let auth_token: String = row.get("auth_token");
                let cname: String = row.get("container_name");
                let endpoint_url: String = row.get("endpoint_url");
                let is_blocked: bool = row.get("is_blocked");
                let auto_start: bool = row.get("auto_start");
                let desired_state: String = row.get("desired_state");
                let crashed_at: Option<chrono::DateTime<chrono::Utc>> = row.get("autostart_crashed_at");

                if is_blocked || desired_state != "running" {
                    let _ = sqlx::query(
                        "UPDATE ide_runners SET is_online = FALSE WHERE id = $1 AND is_online = TRUE",
                    )
                    .bind(id)
                    .execute(&pool)
                    .await;
                    continue;
                }

                if let Some(ms) = probe_ide_runner_health(&endpoint_url).await {
                    let _ = sqlx::query(
                        r#"
                        UPDATE ide_runners
                        SET is_online = TRUE,
                            last_ping_ms = $2,
                            last_heartbeat_at = NOW(),
                            autostart_crash_error_id = NULL,
                            autostart_crash_reason = NULL,
                            autostart_crashed_at = NULL
                        WHERE id = $1
                        "#,
                    )
                    .bind(id)
                    .bind(ms)
                    .execute(&pool)
                    .await;
                    continue;
                }

                let _ = sqlx::query(
                    "UPDATE ide_runners SET is_online = FALSE WHERE id = $1 AND is_online = TRUE",
                )
                .bind(id)
                .execute(&pool)
                .await;

                if auto_start && crashed_at.is_none() {
                    let _ = sqlx::query(
                        "UPDATE ide_runners SET last_autostart_attempt_at = NOW() WHERE id = $1",
                    )
                    .bind(id)
                    .execute(&pool)
                    .await;
                    let attempt = match inspect_container(&cli_bin, &cname).await {
                        Ok(Some(_)) => {
                            super::podman_socket::start_existing_container(&cli_bin, &cname).await
                        }
                        _ => {
                            let spec = build_ide_runner_container_spec(
                                id,
                                &name,
                                &cname,
                                &auth_token,
                                row.get::<String, _>("image_ref").as_str(),
                                WorkerLimits {
                                    concurrency: row.get("concurrency"),
                                    memory_limit_mb: row.get("memory_limit_mb"),
                                    cpu_limit: row.get("cpu_limit"),
                                    pids_limit: row.get("pids_limit"),
                                },
                            );
                            provision_managed_container(&cli_bin, &spec, true).await
                        }
                    };
                    if let Err(err) = attempt {
                        let err_id = generate_error_id();
                        persist_error_log(
                            &pool,
                            &err_id,
                            "critical",
                            "ide_runner",
                            "WATCHDOG",
                            &format!("/watchdog/ide-runners/{id}/auto-start"),
                            502,
                            None,
                            "system-watchdog",
                            "127.0.0.1",
                            &err.user_summary,
                            &err.admin_detail,
                            &ErrorDiagnostics {
                                step: Some(err.step.clone()),
                                exit_code: err.exit_code,
                                stderr: Some(redact_secrets(&err.stderr)),
                                hint: Some(err.hint.clone()),
                                ..Default::default()
                            }
                            .to_redacted_json(),
                        )
                        .await;
                        let _ = sqlx::query(
                            "UPDATE ide_runners SET auto_start = FALSE, autostart_crash_error_id = $2, autostart_crash_reason = $3, autostart_crashed_at = NOW() WHERE id = $1",
                        )
                        .bind(id)
                        .bind(&err_id)
                        .bind(&err.admin_detail)
                        .execute(&pool)
                        .await;
                    }
                }
            }
        }
    });
}
