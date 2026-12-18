//! Parallel resumable chunked upload engine (`/api/v2/uploads/sessions/*` and
//! legacy `/api/v2/uploads/*`) using pre-allocated positional `pwrite`, per-chunk
//! and streaming full-file SHA-256 verification, and atomic JSONB resume tracking.

use crate::permissions::AuthUser;
use crate::problems::archive_parser::{sanitize_problem_code, validate_archive_format};
use crate::security::constant_time_eq;
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path as StdPath, PathBuf};
use tyyoj_shared::safety::sha256_hex;
use uuid::Uuid;

pub const MIN_CHUNK_SIZE_BYTES: i32 = 65_536; // 64 KiB
pub const MAX_CHUNK_SIZE_BYTES: i32 = 16 * 1024 * 1024; // 16 MiB
pub const DEFAULT_CHUNK_SIZE_BYTES: i32 = 4 * 1024 * 1024; // 4 MiB
pub const MAX_UPLOAD_TOTAL_BYTES: i64 = 256 * 1024 * 1024; // 256 MiB
pub const MAX_CONCURRENT_SESSIONS_PER_USER: i64 = 5;
const STREAM_HASH_BUF_BYTES: usize = 1024 * 1024; // 1 MiB

/// Reads `TYYOJ_UPLOAD_MAX_CONCURRENCY` (clamped `1..=8`, default `6`).
pub fn max_upload_concurrency() -> usize {
    parse_clamped_usize(
        std::env::var("TYYOJ_UPLOAD_MAX_CONCURRENCY").ok().as_deref(),
        6,
        1,
        8,
    )
}

/// Reads `TYYOJ_UPLOAD_SESSION_TTL_HOURS` (clamped `1..=72`, default `6`).
pub fn upload_session_ttl_hours() -> i64 {
    parse_clamped_usize(
        std::env::var("TYYOJ_UPLOAD_SESSION_TTL_HOURS")
            .ok()
            .as_deref(),
        6,
        1,
        72,
    ) as i64
}

fn parse_clamped_usize(raw: Option<&str>, default: usize, min: usize, max: usize) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(min, max))
        .unwrap_or(default)
}

fn upload_staging_dir(upload_id: Uuid) -> PathBuf {
    let base = std::env::var("TYYOJ_UPLOAD_TMP_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/tmp/tyyoj_uploads".to_string());
    PathBuf::from(base).join(upload_id.to_string())
}

fn staged_file_path(staging_dir: &StdPath) -> PathBuf {
    staging_dir.join("staged.bin")
}

/// Expected byte length for `chunk_index` in `[0, total_chunks)`.
pub fn expected_chunk_byte_len(total_size: i64, chunk_size: i32, chunk_index: i32) -> i64 {
    let offset = (chunk_index as i64).saturating_mul(chunk_size as i64);
    let remaining = total_size.saturating_sub(offset);
    remaining.clamp(0, chunk_size as i64)
}

/// Pre-allocates the staging directory (`0700`) and sparse file (`0600`) at `total_size`.
pub fn preallocate_staging_file(staging_dir: &StdPath, total_size: i64) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(staging_dir)?;
    let _ = std::fs::set_permissions(staging_dir, std::fs::Permissions::from_mode(0o700));
    let file_path = staged_file_path(staging_dir);
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .read(true)
        .mode(0o600)
        .open(&file_path)?;
    file.set_len(total_size as u64)?;
    Ok(file_path)
}

/// Writes `bytes` at `offset` using positional `pwrite(2)` so concurrent workers write safely without locks.
pub fn write_chunk_positional(file_path: &StdPath, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
    let file = OpenOptions::new().write(true).read(true).open(file_path)?;
    file.write_all_at(bytes, offset)
}

/// Computes the full-file SHA-256 hex digest using a 1 MiB streaming buffer.
pub fn stream_file_sha256_and_len(file_path: &StdPath) -> std::io::Result<(String, i64)> {
    let mut file = std::fs::File::open(file_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_HASH_BUF_BYTES];
    let mut total: i64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as i64);
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn normalize_sha256_hex(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let clean = val.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return Ok(None);
    }
    if clean.len() == 64 && clean.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(Some(clean))
    } else {
        Err("SHA-256 digest must be a 64-character lowercase/uppercase hex string.")
    }
}

#[derive(Debug, Deserialize)]
pub struct InitChunkUploadPayload {
    pub purpose: String, // "media" | "problem_data" | "problem_testdata" | "generic"
    pub filename: String,
    pub content_type: Option<String>,
    pub total_size: i64,
    pub chunk_size: Option<i32>,
    #[serde(default, alias = "expected_file_sha256")]
    pub expected_sha256: Option<String>,
    #[serde(default, alias = "target_ref")]
    pub target_code: Option<String>,
    pub target_uid: Option<String>,
    pub archive_format: Option<String>,
    pub auto_populate: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FinalizeUploadPayload {
    #[serde(default, alias = "expected_sha256")]
    pub expected_file_sha256: Option<String>,
}

pub async fn init_chunked_upload(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<InitChunkUploadPayload>,
) -> impl IntoResponse {
    if user.is_banned {
        return crate::error::sanitized_error(StatusCode::FORBIDDEN, "Banned user upload init")
            .into_response();
    }

    let purpose = payload.purpose.trim().to_ascii_lowercase();
    if !matches!(
        purpose.as_str(),
        "media" | "problem_data" | "problem_testdata" | "generic"
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Invalid upload purpose. Expected 'media', 'problem_data', 'problem_testdata', or 'generic'."
            })),
        )
            .into_response();
    }

    if payload.total_size <= 0 || payload.total_size > MAX_UPLOAD_TOTAL_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "File size must be between 1 byte and 256 MB." })),
        )
            .into_response();
    }

    let chunk_size = payload.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE_BYTES);
    if !(MIN_CHUNK_SIZE_BYTES..=MAX_CHUNK_SIZE_BYTES).contains(&chunk_size) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "chunk_size must be between 64 KB and 16 MB." })),
        )
            .into_response();
    }

    let expected_sha256 = match normalize_sha256_hex(payload.expected_sha256.as_deref()) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };

    let mut target_uid = None;
    let mut clean_target_code: Option<String> = None;
    let mut archive_format = "auto".to_string();
    let auto_populate = payload.auto_populate.unwrap_or(true);

    if purpose == "media" {
        if !user.can_access_media() {
            return crate::error::sanitized_error(
                StatusCode::FORBIDDEN,
                "Regular user denied chunked media upload init",
            )
            .into_response();
        }

        let used_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(file_size), 0)::bigint FROM media_files WHERE uploader_id = $1",
        )
        .bind(user.id as i64)
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

        if let Some(quota) = super::media::effective_quota_for_user(
            &user.admin_tier,
            user.media_quota_bytes,
            user.is_staff,
            user.is_superuser,
        ) && used_bytes.saturating_add(payload.total_size) > quota
        {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({ "error": "Storage quota exceeded for your admin tier." })),
            )
                .into_response();
        }
    } else if purpose == "problem_data" || purpose == "problem_testdata" {
        let raw_code = payload.target_code.as_deref().unwrap_or("");
        target_uid = Some(
            match super::problem_data::require_data_editor(&pool, &user, raw_code).await {
                Ok(prob) => prob.uid,
                Err(resp) => return *resp,
            },
        );
        if payload.target_uid.is_some() && target_uid != payload.target_uid {
            return StatusCode::CONFLICT.into_response();
        }
        clean_target_code = sanitize_problem_code(raw_code).ok();
        archive_format =
            match validate_archive_format(payload.archive_format.as_deref().unwrap_or("auto")) {
                Ok(v) => v,
                Err(msg) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": msg })),
                    )
                        .into_response();
                }
            };
    }

    let active_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM upload_sessions WHERE uploader_id = $1 AND status = 'uploading' AND expires_at > NOW()",
    )
    .bind(user.id as i64)
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    if active_sessions >= MAX_CONCURRENT_SESSIONS_PER_USER {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "Too many concurrent upload sessions. Please wait a moment." })),
        )
            .into_response();
    }

    let total_chunks =
        ((payload.total_size + (chunk_size as i64) - 1) / (chunk_size as i64)) as i32;
    let upload_id = Uuid::new_v4();
    let staging_dir = upload_staging_dir(upload_id);
    let staging_dir_clone = staging_dir.clone();
    let total_size = payload.total_size;
    let staged_path = match tokio::task::spawn_blocking(move || {
        preallocate_staging_file(&staging_dir_clone, total_size)
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let safe_filename = payload
        .filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("upload.bin")
        .trim()
        .to_string();
    let filename = if safe_filename.is_empty() {
        "upload.bin".to_string()
    } else {
        safe_filename
    };

    let content_type = payload
        .content_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
        .unwrap_or("application/octet-stream")
        .to_string();

    let ttl_hours = upload_session_ttl_hours();
    let staging_str = staged_path.to_string_lossy().to_string();

    let insert_res = sqlx::query(
        r#"
        INSERT INTO upload_sessions (
            id, uploader_id, purpose, target_code, filename, content_type,
            total_size, chunk_size, total_chunks, expected_sha256, archive_format,
            auto_populate, status, expires_at, target_uid, staging_path, received_chunk_meta
        )
        VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
            'uploading', NOW() + make_interval(hours => $13), $14, $15, '{}'::jsonb
        )
        RETURNING expires_at
        "#,
    )
    .bind(upload_id)
    .bind(user.id as i64)
    .bind(&purpose)
    .bind(&clean_target_code)
    .bind(&filename)
    .bind(&content_type)
    .bind(payload.total_size)
    .bind(chunk_size)
    .bind(total_chunks)
    .bind(&expected_sha256)
    .bind(&archive_format)
    .bind(auto_populate)
    .bind(ttl_hours as i32)
    .bind(target_uid)
    .bind(&staging_str)
    .fetch_one(&pool)
    .await;

    let max_conc = max_upload_concurrency();
    match insert_res {
        Ok(r) => {
            let expires_at = r.get::<chrono::DateTime<chrono::Utc>, _>("expires_at");
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "upload_id": upload_id,
                    "chunk_size": chunk_size,
                    "total_chunks": total_chunks,
                    "max_concurrency": max_conc,
                    "expires_at": expires_at,
                    "data": {
                        "upload_id": upload_id,
                        "purpose": purpose,
                        "filename": filename,
                        "total_size": payload.total_size,
                        "chunk_size": chunk_size,
                        "total_chunks": total_chunks,
                        "max_concurrency": max_conc,
                        "expires_at": expires_at,
                    }
                })),
            )
                .into_response()
        }
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&staging_dir).await;
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

pub async fn get_upload_session_status(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(upload_id): Path<Uuid>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT uploader_id, purpose, target_code, filename, content_type,
               total_size, chunk_size, total_chunks, received_chunks,
               received_chunk_meta, status, expires_at
        FROM upload_sessions
        WHERE id = $1
        "#,
    )
    .bind(upload_id)
    .fetch_optional(&pool)
    .await;

    let r = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Upload session not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let uploader_id: i64 = r.get("uploader_id");
    if uploader_id != user.id as i64 && !user.is_owner() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "User attempted inspection of another user's upload session",
        )
        .into_response();
    }

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "upload_id": upload_id,
            "purpose": r.get::<String, _>("purpose"),
            "target_code": r.get::<Option<String>, _>("target_code"),
            "filename": r.get::<String, _>("filename"),
            "content_type": r.get::<String, _>("content_type"),
            "total_size": r.get::<i64, _>("total_size"),
            "chunk_size": r.get::<i32, _>("chunk_size"),
            "total_chunks": r.get::<i32, _>("total_chunks"),
            "received_chunks": r.get::<Vec<i32>, _>("received_chunks"),
            "received_chunk_meta": r.get::<serde_json::Value, _>("received_chunk_meta"),
            "session_status": r.get::<String, _>("status"),
            "max_concurrency": max_upload_concurrency(),
            "expires_at": r.get::<chrono::DateTime<chrono::Utc>, _>("expires_at"),
        }
    }))
    .into_response()
}

pub async fn upload_chunk_part(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((upload_id, chunk_index)): Path<(Uuid, i32)>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT uploader_id, total_size, chunk_size, total_chunks, status, expires_at, staging_path
        FROM upload_sessions
        WHERE id = $1
        "#,
    )
    .bind(upload_id)
    .fetch_optional(&pool)
    .await;

    let r = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Upload session not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let uploader_id: i64 = r.get("uploader_id");
    let total_size: i64 = r.get("total_size");
    let chunk_size: i32 = r.get("chunk_size");
    let total_chunks: i32 = r.get("total_chunks");
    let status: String = r.get("status");
    let expires_at: chrono::DateTime<chrono::Utc> = r.get("expires_at");
    let staging_path_raw: String = r.get("staging_path");

    if uploader_id != user.id as i64 {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "User attempted upload to another user's session",
        )
        .into_response();
    }
    if status != "uploading" || expires_at <= chrono::Utc::now() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Upload session is no longer active." })),
        )
            .into_response();
    }
    if chunk_index < 0 || chunk_index >= total_chunks {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid chunk index." })),
        )
            .into_response();
    }

    let expected_len = expected_chunk_byte_len(total_size, chunk_size, chunk_index);
    if body.is_empty() || body.len() as i64 != expected_len {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!(
                    "Chunk {} byte size {} does not match expected size {}.",
                    chunk_index,
                    body.len(),
                    expected_len
                )
            })),
        )
            .into_response();
    }

    let actual_hex = sha256_hex(&body);
    if let Some(expected_hdr) = headers.get("x-chunk-sha256").and_then(|v| v.to_str().ok()) {
        let Ok(Some(expected_clean)) = normalize_sha256_hex(Some(expected_hdr)) else {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "CHUNK_CHECKSUM_MISMATCH",
                    "message": "Invalid X-Chunk-SHA256 header format.",
                    "chunk_index": chunk_index
                })),
            )
                .into_response();
        };
        if !constant_time_eq(&expected_clean, &actual_hex) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "CHUNK_CHECKSUM_MISMATCH",
                    "message": "Chunk SHA-256 checksum mismatch.",
                    "chunk_index": chunk_index
                })),
            )
                .into_response();
        }
    }

    let target_file = if staging_path_raw.trim().is_empty() {
        staged_file_path(&upload_staging_dir(upload_id))
    } else {
        PathBuf::from(staging_path_raw)
    };
    if !target_file.exists() {
        let staging_dir = target_file
            .parent()
            .map(StdPath::to_path_buf)
            .unwrap_or_else(|| upload_staging_dir(upload_id));
        let pre = tokio::task::spawn_blocking(move || {
            preallocate_staging_file(&staging_dir, total_size)
        })
        .await;
        if !matches!(pre, Ok(Ok(_))) {
            return crate::error::sanitized_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed re-creating staging file",
            )
            .into_response();
        }
    }

    let offset = (chunk_index as u64).saturating_mul(chunk_size as u64);
    let bytes_len = body.len();
    let bytes_clone = body.clone();
    let write_res = tokio::task::spawn_blocking(move || {
        write_chunk_positional(&target_file, offset, &bytes_clone)
    })
    .await;

    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    }

    let chunk_meta = serde_json::json!({
        "sha256": actual_hex,
        "size": bytes_len,
    });
    if let Err(e) = sqlx::query(
        r#"
        UPDATE upload_sessions
        SET received_chunks = ARRAY(
                SELECT DISTINCT x FROM unnest(array_append(received_chunks, $2)) AS x ORDER BY 1
            ),
            received_chunk_meta = COALESCE(received_chunk_meta, '{}'::jsonb) || jsonb_build_object($3, $4),
            updated_at = NOW()
        WHERE id = $1 AND status = 'uploading'
        "#,
    )
    .bind(upload_id)
    .bind(chunk_index)
    .bind(chunk_index.to_string())
    .bind(&chunk_meta)
    .execute(&pool)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    Json(serde_json::json!({
        "status": "success",
        "chunk_index": chunk_index,
        "bytes_received": bytes_len,
        "sha256": actual_hex,
    }))
    .into_response()
}

pub async fn complete_chunked_upload(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(upload_id): Path<Uuid>,
    body: Bytes,
) -> impl IntoResponse {
    let finalize_payload: FinalizeUploadPayload = if body.is_empty() {
        FinalizeUploadPayload::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "Invalid finalize JSON payload." })),
                )
                    .into_response();
            }
        }
    };

    let row = sqlx::query(
        r#"
        SELECT uploader_id, purpose, target_uid, filename, content_type,
               total_size, total_chunks, received_chunks, expected_sha256,
               archive_format, auto_populate, status, expires_at, staging_path
        FROM upload_sessions
        WHERE id = $1
        "#,
    )
    .bind(upload_id)
    .fetch_optional(&pool)
    .await;

    let r = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Upload session not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let uploader_id: i64 = r.get("uploader_id");
    let purpose: String = r.get("purpose");
    let target_uid: Option<String> = r.get("target_uid");
    let filename: String = r.get("filename");
    let content_type: String = r.get("content_type");
    let total_size: i64 = r.get("total_size");
    let total_chunks: i32 = r.get("total_chunks");
    let received_chunks: Vec<i32> = r.get("received_chunks");
    let stored_expected_sha256: Option<String> = r.get("expected_sha256");
    let archive_format: String = r.get("archive_format");
    let auto_populate: bool = r.get("auto_populate");
    let status: String = r.get("status");
    let expires_at: chrono::DateTime<chrono::Utc> = r.get("expires_at");
    let staging_path_raw: String = r.get("staging_path");

    if uploader_id != user.id as i64 {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "User attempted completion of another user's upload session",
        )
        .into_response();
    }
    if status != "uploading" || expires_at <= chrono::Utc::now() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Upload session is not active." })),
        )
            .into_response();
    }

    for idx in 0..total_chunks {
        if !received_chunks.contains(&idx) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "MISSING_CHUNKS",
                    "message": format!("Missing chunk index {} of {}.", idx, total_chunks),
                    "missing_chunk_index": idx,
                })),
            )
                .into_response();
        }
    }

    let body_expected_sha256 =
        match normalize_sha256_hex(finalize_payload.expected_file_sha256.as_deref()) {
            Ok(v) => v,
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": msg })),
                )
                    .into_response();
            }
        };

    let expected_sha256 = body_expected_sha256.or(stored_expected_sha256);

    let staging_dir = upload_staging_dir(upload_id);
    let staged_file = if staging_path_raw.trim().is_empty() {
        staged_file_path(&staging_dir)
    } else {
        PathBuf::from(&staging_path_raw)
    };

    let verify_path = staged_file.clone();
    let (final_sha256, verified_len) = match tokio::task::spawn_blocking(move || {
        stream_file_sha256_and_len(&verify_path)
    })
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if verified_len != total_size {
        let _ = tokio::fs::remove_dir_all(&staging_dir).await;
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Assembled byte size does not match declared total_size.",
                "expected_size": total_size,
                "actual_size": verified_len
            })),
        )
            .into_response();
    }

    if let Some(ref expected) = expected_sha256 {
        let exp_clean = expected.trim().to_ascii_lowercase();
        if !constant_time_eq(&exp_clean, &final_sha256) {
            let _ = tokio::fs::remove_dir_all(&staging_dir).await;
            let _ = sqlx::query(
                "UPDATE upload_sessions SET status = 'failed', updated_at = NOW() WHERE id = $1",
            )
            .bind(upload_id)
            .execute(&pool)
            .await;
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "FILE_CHECKSUM_MISMATCH",
                    "message": "Full-file SHA-256 verification failed.",
                    "expected_sha256": exp_clean,
                    "actual_sha256": final_sha256,
                })),
            )
                .into_response();
        }
    }

    if purpose == "generic" {
        let _ = sqlx::query(
            "UPDATE upload_sessions SET status = 'completed', updated_at = NOW() WHERE id = $1",
        )
        .bind(upload_id)
        .execute(&pool)
        .await;
        let _ = tokio::fs::remove_dir_all(&staging_dir).await;
        return Json(serde_json::json!({
            "status": "success",
            "data": {
                "upload_id": upload_id,
                "purpose": purpose,
                "filename": filename,
                "total_size": total_size,
                "sha256": final_sha256,
                "status": "completed",
            }
        }))
        .into_response();
    }

    let final_bytes = match tokio::fs::read(&staged_file).await {
        Ok(b) => b,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&staging_dir).await;
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let resp: Response = if purpose == "media" {
        super::media::store_media_bytes(
            &pool,
            &user,
            &headers,
            &filename,
            Some(content_type.as_str()),
            final_bytes,
        )
        .await
    } else {
        let Ok(code) = sqlx::query_scalar::<_, String>("SELECT code FROM problems WHERE uid=$1")
            .bind(&target_uid)
            .fetch_one(&pool)
            .await
        else {
            let _ = tokio::fs::remove_dir_all(&staging_dir).await;
            return StatusCode::CONFLICT.into_response();
        };
        let prob = match super::problem_data::require_data_editor(&pool, &user, &code).await {
            Ok(p) if Some(&p.uid) == target_uid.as_ref() => p,
            Ok(_) => {
                let _ = tokio::fs::remove_dir_all(&staging_dir).await;
                return StatusCode::CONFLICT.into_response();
            }
            Err(resp) => {
                let _ = tokio::fs::remove_dir_all(&staging_dir).await;
                return *resp;
            }
        };

        super::problem_data::process_archive_and_checker_save(
            &pool,
            &user,
            Some(&headers),
            &prob,
            Some(final_bytes),
            filename,
            archive_format,
            auto_populate,
            None,
        )
        .await
    };

    if resp.status().is_success() {
        let _ = sqlx::query(
            "UPDATE upload_sessions SET status = 'completed', updated_at = NOW() WHERE id = $1",
        )
        .bind(upload_id)
        .execute(&pool)
        .await;
    }
    let _ = tokio::fs::remove_dir_all(&staging_dir).await;
    resp
}

pub async fn cancel_chunked_upload(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(upload_id): Path<Uuid>,
) -> impl IntoResponse {
    let row = sqlx::query("SELECT uploader_id, status FROM upload_sessions WHERE id = $1")
        .bind(upload_id)
        .fetch_optional(&pool)
        .await;

    let (uploader_id, status) = match row {
        Ok(Some(r)) => (r.get::<i64, _>("uploader_id"), r.get::<String, _>("status")),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Upload session not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if uploader_id != user.id as i64 && !user.is_owner() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "User attempted canceling another user's upload",
        )
        .into_response();
    }

    if status == "uploading" {
        let _ = sqlx::query(
            "UPDATE upload_sessions SET status = 'canceled', updated_at = NOW() WHERE id = $1",
        )
        .bind(upload_id)
        .execute(&pool)
        .await;
    }
    let _ = tokio::fs::remove_dir_all(upload_staging_dir(upload_id)).await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Upload canceled and staged chunks removed."
    }))
    .into_response()
}

pub async fn purge_expired_upload_sessions(pool: &PgPool) {
    let rows = sqlx::query_scalar::<_, Uuid>(
        "UPDATE upload_sessions SET status = 'expired', updated_at = NOW() WHERE status = 'uploading' AND expires_at < NOW() RETURNING id",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for uid in rows {
        let _ = tokio::fs::remove_dir_all(upload_staging_dir(uid)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_length_math_handles_exact_and_tail_chunks() {
        assert_eq!(expected_chunk_byte_len(12, 5, 0), 5);
        assert_eq!(expected_chunk_byte_len(12, 5, 1), 5);
        assert_eq!(expected_chunk_byte_len(12, 5, 2), 2);
        assert_eq!(expected_chunk_byte_len(10, 5, 1), 5);
    }

    #[test]
    fn concurrency_clamping_stays_within_bounds() {
        assert_eq!(parse_clamped_usize(None, 6, 1, 8), 6);
        assert_eq!(parse_clamped_usize(Some("0"), 6, 1, 8), 1);
        assert_eq!(parse_clamped_usize(Some("99"), 6, 1, 8), 8);
        assert_eq!(parse_clamped_usize(Some("4"), 6, 1, 8), 4);
    }

    #[tokio::test]
    async fn concurrent_out_of_order_pwrite_assembles_exact_sha256() {
        let temp_dir = std::env::temp_dir().join(format!("tyyoj_pwrite_test_{}", Uuid::new_v4()));
        let chunk_size: usize = 65_536;
        let total_size: usize = chunk_size * 3 + 12345;
        let original: Vec<u8> = (0..total_size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let expected_sha = sha256_hex(&original);

        let staged = preallocate_staging_file(&temp_dir, total_size as i64).unwrap();
        let parts: Vec<(usize, u64, Vec<u8>)> = vec![
            (3, (chunk_size * 3) as u64, original[chunk_size * 3..].to_vec()),
            (1, chunk_size as u64, original[chunk_size..chunk_size * 2].to_vec()),
            (0, 0, original[..chunk_size].to_vec()),
            (2, (chunk_size * 2) as u64, original[chunk_size * 2..chunk_size * 3].to_vec()),
        ];

        let mut handles = Vec::new();
        for (_idx, offset, slice) in parts {
            let path = staged.clone();
            handles.push(tokio::task::spawn_blocking(move || {
                write_chunk_positional(&path, offset, &slice).unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let (actual_sha, actual_len) = stream_file_sha256_and_len(&staged).unwrap();
        assert_eq!(actual_len as usize, total_size);
        assert_eq!(actual_sha, expected_sha);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
