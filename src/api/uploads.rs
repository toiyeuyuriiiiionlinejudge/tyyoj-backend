//! Chunked resumable upload endpoints (`/api/v2/uploads/chunked/*`) for large
//! media assets and problem test-data ZIP archives with SHA-256 verification.

use crate::permissions::AuthUser;
use crate::problems::archive_parser::{sanitize_problem_code, validate_archive_format};
use crate::security::constant_time_eq;
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tyyoj_shared::safety::sha256_hex;
use uuid::Uuid;

pub const MIN_CHUNK_SIZE_BYTES: i32 = 1024 * 1024; // 1 MB
pub const MAX_CHUNK_SIZE_BYTES: i32 = 10 * 1024 * 1024; // 10 MB
pub const DEFAULT_CHUNK_SIZE_BYTES: i32 = 2 * 1024 * 1024; // 2 MB
pub const MAX_UPLOAD_TOTAL_BYTES: i64 = 256 * 1024 * 1024; // 256 MB
pub const MAX_CONCURRENT_SESSIONS_PER_USER: i64 = 5;

fn upload_staging_dir(upload_id: Uuid) -> PathBuf {
    let base = std::env::var("TYYOJ_UPLOAD_TMP_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/tmp/tyyoj_uploads".to_string());
    let id_str = upload_id.to_string();
    PathBuf::from(base).join(id_str)
}

fn staging_chunk_path(staging: &std::path::Path, chunk_index: i32) -> PathBuf {
    let part_name = format!("chunk_{}.part", chunk_index);
    staging.join(part_name)
}

#[derive(Debug, Deserialize)]
pub struct InitChunkUploadPayload {
    pub purpose: String, // "media" | "problem_data"
    pub filename: String,
    pub content_type: Option<String>,
    pub total_size: i64,
    pub chunk_size: Option<i32>,
    pub expected_sha256: Option<String>,
    pub target_code: Option<String>,
    pub target_uid: Option<String>,
    pub archive_format: Option<String>,
    pub auto_populate: Option<bool>,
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
    if purpose != "media" && purpose != "problem_data" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid upload purpose. Expected 'media' or 'problem_data'." })),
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
            Json(serde_json::json!({ "error": "chunk_size must be between 1 MB and 10 MB." })),
        )
            .into_response();
    }

    let expected_sha256 = if let Some(ref raw) = payload.expected_sha256 {
        let clean = raw.trim().to_ascii_lowercase();
        if clean.is_empty() {
            None
        } else if clean.len() == 64
            && clean
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            Some(clean)
        } else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "expected_sha256 must be a valid 64-character hex SHA-256 digest." })),
            )
                .into_response();
        }
    } else {
        None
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
    } else {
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
            Json(serde_json::json!({ "error": "Too many requests. Please wait a moment before trying again." })),
        )
            .into_response();
    }

    let total_chunks =
        ((payload.total_size + (chunk_size as i64) - 1) / (chunk_size as i64)) as i32;
    let upload_id = Uuid::new_v4();
    let staging = upload_staging_dir(upload_id);
    if let Err(e) = tokio::fs::create_dir_all(&staging).await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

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

    let insert_res = sqlx::query(
        r#"
        INSERT INTO upload_sessions (
            id, uploader_id, purpose, target_code, filename, content_type,
            total_size, chunk_size, total_chunks, expected_sha256, archive_format,
            auto_populate, status, expires_at, target_uid
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'uploading', NOW() + INTERVAL '2 hours', $13)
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
    .bind(target_uid)
    .fetch_one(&pool)
    .await;

    match insert_res {
        Ok(r) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "status": "success",
                "upload_id": upload_id,
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
                "expires_at": r.get::<chrono::DateTime<chrono::Utc>, _>("expires_at"),
            })),
        )
            .into_response(),
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&staging).await;
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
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
        SELECT uploader_id, chunk_size, total_chunks, status, expires_at
        FROM upload_sessions
        WHERE id = $1
        "#,
    )
    .bind(upload_id)
    .fetch_optional(&pool)
    .await;

    let (uploader_id, chunk_size, total_chunks, status, expires_at) = match row {
        Ok(Some(r)) => (
            r.get::<i64, _>("uploader_id"),
            r.get::<i32, _>("chunk_size"),
            r.get::<i32, _>("total_chunks"),
            r.get::<String, _>("status"),
            r.get::<chrono::DateTime<chrono::Utc>, _>("expires_at"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(
                StatusCode::NOT_FOUND,
                "Upload session not found",
            )
            .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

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
    if body.is_empty() || body.len() > chunk_size as usize {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Chunk payload size is invalid." })),
        )
            .into_response();
    }

    if let Some(expected_hdr) = headers.get("x-chunk-sha256").and_then(|v| v.to_str().ok()) {
        let expected_clean = expected_hdr.trim().to_ascii_lowercase();
        let actual_hex = sha256_hex(&body);
        if !constant_time_eq(&expected_clean, &actual_hex) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Chunk SHA-256 checksum mismatch." })),
            )
                .into_response();
        }
    }

    let staging = upload_staging_dir(upload_id);
    if tokio::fs::create_dir_all(&staging).await.is_err() {
        return crate::error::sanitized_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed creating upload staging dir",
        )
        .into_response();
    }

    let part_path = staging_chunk_path(&staging, chunk_index);
    if let Err(e) = tokio::fs::write(&part_path, &body).await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    if let Err(e) = sqlx::query(
        r#"
        UPDATE upload_sessions
        SET received_chunks = ARRAY(
            SELECT DISTINCT x FROM unnest(array_append(received_chunks, $2)) AS x ORDER BY 1
        )
        WHERE id = $1 AND status = 'uploading'
        "#,
    )
    .bind(upload_id)
    .bind(chunk_index)
    .execute(&pool)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    Json(serde_json::json!({
        "status": "success",
        "chunk_index": chunk_index,
        "bytes_received": body.len(),
    }))
    .into_response()
}

pub async fn complete_chunked_upload(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(upload_id): Path<Uuid>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT uploader_id, purpose, target_uid, filename, content_type,
               total_size, total_chunks, received_chunks, expected_sha256,
               archive_format, auto_populate, status, expires_at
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
            return crate::error::sanitized_error(
                StatusCode::NOT_FOUND,
                "Upload session not found",
            )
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
    let expected_sha256: Option<String> = r.get("expected_sha256");
    let archive_format: String = r.get("archive_format");
    let auto_populate: bool = r.get("auto_populate");
    let status: String = r.get("status");
    let expires_at: chrono::DateTime<chrono::Utc> = r.get("expires_at");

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
                Json(serde_json::json!({ "error": format!("Missing chunk index {} of {}.", idx, total_chunks) })),
            )
                .into_response();
        }
    }

    let staging = upload_staging_dir(upload_id);
    let assembled_path = staging.join("assembled.bin");
    let mut out_file = match tokio::fs::File::create(&assembled_path).await {
        Ok(f) => f,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let mut hasher = Sha256::new();
    let mut assembled_size: i64 = 0;

    for idx in 0..total_chunks {
        let part_path = staging_chunk_path(&staging, idx);
        let mut part_file = match tokio::fs::File::open(&part_path).await {
            Ok(f) => f,
            Err(_) => {
                let _ = tokio::fs::remove_dir_all(&staging).await;
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("Missing staged chunk file {}.", idx) })),
                )
                    .into_response();
            }
        };
        let mut buf = vec![0u8; 65536];
        loop {
            match part_file.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    assembled_size += n as i64;
                    if assembled_size > MAX_UPLOAD_TOTAL_BYTES {
                        let _ = tokio::fs::remove_dir_all(&staging).await;
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(serde_json::json!({ "error": "Assembled file exceeds 256 MB limit." })),
                        )
                            .into_response();
                    }
                    hasher.update(&buf[..n]);
                    if out_file.write_all(&buf[..n]).await.is_err() {
                        let _ = tokio::fs::remove_dir_all(&staging).await;
                        return crate::error::sanitized_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Failed assembling upload chunk",
                        )
                        .into_response();
                    }
                }
                Err(e) => {
                    let _ = tokio::fs::remove_dir_all(&staging).await;
                    return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                        .into_response();
                }
            }
        }
    }
    let _ = out_file.flush().await;
    drop(out_file);

    if assembled_size != total_size {
        let _ = tokio::fs::remove_dir_all(&staging).await;
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Assembled byte size does not match declared total_size." })),
        )
            .into_response();
    }

    let final_sha256 = hex::encode(hasher.finalize());
    if let Some(ref expected) = expected_sha256 {
        let exp_clean = expected.trim().to_ascii_lowercase();
        if !constant_time_eq(&exp_clean, &final_sha256) {
            let _ = tokio::fs::remove_dir_all(&staging).await;
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Full-file SHA-256 verification failed." })),
            )
                .into_response();
        }
    }

    let final_bytes = match tokio::fs::read(&assembled_path).await {
        Ok(b) => b,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&staging).await;
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if purpose == "media" {
        let resp = super::media::store_media_bytes(
            &pool,
            &user,
            &headers,
            &filename,
            Some(content_type.as_str()),
            final_bytes,
        )
        .await;
        if resp.status().is_success() {
            let _ = sqlx::query("UPDATE upload_sessions SET status = 'completed' WHERE id = $1")
                .bind(upload_id)
                .execute(&pool)
                .await;
        }
        let _ = tokio::fs::remove_dir_all(&staging).await;
        return resp;
    }

    let Ok(code) = sqlx::query_scalar::<_, String>("SELECT code FROM problems WHERE uid=$1")
        .bind(&target_uid)
        .fetch_one(&pool)
        .await
    else {
        return StatusCode::CONFLICT.into_response();
    };
    let prob = match super::problem_data::require_data_editor(&pool, &user, &code).await {
        Ok(p) if Some(&p.uid) == target_uid.as_ref() => p,
        Ok(_) => return StatusCode::CONFLICT.into_response(),
        Err(resp) => {
            let _ = tokio::fs::remove_dir_all(&staging).await;
            return *resp;
        }
    };

    let resp = super::problem_data::process_archive_and_checker_save(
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
    .await;
    if resp.status().is_success() {
        let _ = sqlx::query("UPDATE upload_sessions SET status = 'completed' WHERE id = $1")
            .bind(upload_id)
            .execute(&pool)
            .await;
    }
    let _ = tokio::fs::remove_dir_all(&staging).await;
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
            return crate::error::sanitized_error(
                StatusCode::NOT_FOUND,
                "Upload session not found",
            )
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
        let _ = sqlx::query("UPDATE upload_sessions SET status = 'canceled' WHERE id = $1")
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
        "UPDATE upload_sessions SET status = 'expired' WHERE status = 'uploading' AND expires_at < NOW() RETURNING id",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for uid in rows {
        let _ = tokio::fs::remove_dir_all(upload_staging_dir(uid)).await;
    }
}
