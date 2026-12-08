//! Universal Media Library handlers supporting 64-char hex file IDs,
//! admin-tier storage quota accounting, customizable base URLs, and safe serving.

use crate::permissions::AuthUser;
use axum::{
    body::Body,
    extract::{FromRequest, Multipart, Path, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::path::PathBuf;

pub const DEFAULT_SUPER_ADMIN_QUOTA: i64 = 10 * 1024 * 1024 * 1024; // 10 GB
pub const DEFAULT_CONTENT_ADMIN_QUOTA: i64 = 2 * 1024 * 1024 * 1024; // 2 GB
pub const DEFAULT_CURATOR_QUOTA: i64 = 512 * 1024 * 1024; // 512 MB
pub const MAX_MEDIA_FILE_BYTES: usize = 256 * 1024 * 1024; // 256 MB

pub fn media_storage_dir() -> PathBuf {
    let raw = std::env::var("TYYOJ_MEDIA_DIR").unwrap_or_else(|_| "assets/media_files".to_string());
    PathBuf::from(raw)
}

pub fn default_quota_for_tier(tier: &str) -> Option<i64> {
    match tier {
        "owner" => None,
        "super_admin" => Some(DEFAULT_SUPER_ADMIN_QUOTA),
        "content_admin" => Some(DEFAULT_CONTENT_ADMIN_QUOTA),
        "curator" => Some(DEFAULT_CURATOR_QUOTA),
        _ => Some(0),
    }
}

pub fn effective_quota_for_user(
    tier: &str,
    db_quota: Option<i64>,
    is_staff: bool,
    is_superuser: bool,
) -> Option<i64> {
    if tier == "owner" {
        return None;
    }
    if matches!(tier, "super_admin" | "content_admin" | "curator") {
        return db_quota.or_else(|| default_quota_for_tier(tier));
    }
    if is_staff || is_superuser {
        return db_quota.or(Some(DEFAULT_CURATOR_QUOTA));
    }
    Some(0)
}

pub async fn get_media_base_url(pool: &PgPool) -> String {
    let val: Option<String> = sqlx::query_scalar("SELECT value FROM misc_config WHERE key = 'media_base_url'")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    val.unwrap_or_default().trim().trim_end_matches('/').to_string()
}

pub fn resolve_effective_base_url(configured: &str, headers: &HeaderMap) -> String {
    let clean = configured.trim().trim_end_matches('/');
    if !clean.is_empty() {
        return clean.to_string();
    }

    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https")
        .unwrap_or_else(|| "http".to_string());

    let raw_host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost")
        .trim();

    let host = if !raw_host.is_empty()
        && raw_host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        raw_host
    } else {
        "localhost"
    };

    format!("{}://{}", proto, host)
}

/// Validates the admin-configurable `Media Base URL` via [`tyyoj_shared::safety::validate_http_base_url`].
pub fn validate_media_base_url(raw: &str) -> Result<String, &'static str> {
    tyyoj_shared::safety::validate_http_base_url(raw)
}

pub fn is_valid_hex64(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn generate_hex64_id() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("file.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '"' | ';' | '\r' | '\n') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let final_name = cleaned.trim().to_string();
    if final_name.is_empty() {
        "file.bin".to_string()
    } else if final_name.len() > 180 {
        final_name.chars().take(180).collect()
    } else {
        final_name
    }
}

fn infer_content_type(provided: Option<&str>, filename: &str) -> String {
    if let Some(raw) = provided {
        let base = raw.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if !base.is_empty()
            && base.contains('/')
            && !base.contains('\r')
            && !base.contains('\n')
            && base != "application/octet-stream"
        {
            return base;
        }
    }

    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".webp") {
        "image/webp".to_string()
    } else if lower.ends_with(".png") {
        "image/png".to_string()
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg".to_string()
    } else if lower.ends_with(".gif") {
        "image/gif".to_string()
    } else if lower.ends_with(".pdf") {
        "application/pdf".to_string()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_string()
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html".to_string()
    } else if lower.ends_with(".zip") {
        "application/zip".to_string()
    } else if lower.ends_with(".json") {
        "application/json".to_string()
    } else if lower.ends_with(".mp4") {
        "video/mp4".to_string()
    } else if lower.ends_with(".mp3") {
        "audio/mpeg".to_string()
    } else if lower.ends_with(".txt") || lower.ends_with(".md") || lower.ends_with(".cpp") || lower.ends_with(".py") {
        "text/plain; charset=utf-8".to_string()
    } else {
        "application/octet-stream".to_string()
    }
}

fn is_safe_inline_media(content_type: &str, filename: &str) -> bool {
    let mime = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let lower_name = filename.to_ascii_lowercase();
    if [".html", ".htm", ".svg", ".xhtml", ".xml", ".js", ".mjs"]
        .iter()
        .any(|ext| lower_name.ends_with(ext))
    {
        return false;
    }
    matches!(
        mime.as_str(),
        "image/png" | "image/jpeg" | "image/webp" | "image/gif" | "application/pdf"
    )
}

/// Validates magic-byte headers whenever a claimed filename or MIME type denotes
/// a raster image (`png`, `jpg`/`jpeg`, `webp`, `gif`) or `pdf`, blocking spoofed payloads.
pub fn validate_claimed_media_magic(
    content_type: &str,
    filename: &str,
    bytes: &[u8],
) -> Result<(), &'static str> {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let lower = filename.to_ascii_lowercase();

    let is_png = mime == "image/png" || lower.ends_with(".png");
    let is_jpeg = mime == "image/jpeg" || mime == "image/jpg" || lower.ends_with(".jpg") || lower.ends_with(".jpeg");
    let is_webp = mime == "image/webp" || lower.ends_with(".webp");
    let is_gif = mime == "image/gif" || lower.ends_with(".gif");
    let is_pdf = mime == "application/pdf" || lower.ends_with(".pdf");

    if is_png {
        return if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            Ok(())
        } else {
            Err("Invalid PNG file signature (magic bytes mismatch).")
        };
    }
    if is_jpeg {
        return if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
            Ok(())
        } else {
            Err("Invalid JPEG file signature (magic bytes mismatch).")
        };
    }
    if is_webp {
        return if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            Ok(())
        } else {
            Err("Invalid WEBP file signature (magic bytes mismatch).")
        };
    }
    if is_gif {
        return if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
            Ok(())
        } else {
            Err("Invalid GIF file signature (magic bytes mismatch).")
        };
    }
    if is_pdf {
        return if bytes.starts_with(b"%PDF-") {
            Ok(())
        } else {
            Err("Invalid PDF file signature (expected %PDF- header).")
        };
    }
    if mime.starts_with("image/") && mime != "image/svg+xml" {
        return Err("Unsupported image format. Allowed raster formats: PNG, JPEG, WEBP, GIF.");
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct UpdateBaseUrlPayload {
    pub media_base_url: String,
}

pub async fn get_media_base_url_handler(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !user.can_access_media() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Regular user denied media base URL access",
        )
        .into_response();
    }
    let configured = get_media_base_url(&pool).await;
    let effective = resolve_effective_base_url(&configured, &headers);
    Json(serde_json::json!({
        "status": "success",
        "data": {
            "media_base_url": configured,
            "effective_base_url": effective,
        }
    }))
    .into_response()
}

pub async fn update_media_base_url_handler(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateBaseUrlPayload>,
) -> impl IntoResponse {
    if !user.is_owner() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Non-owner denied media_base_url update",
        )
        .into_response();
    }

    let validated = match validate_media_base_url(&payload.media_base_url) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };

    let before_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO misc_config (key, value, updated_at)
        VALUES ('media_base_url', $1, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        "#,
    )
    .bind(&validated)
    .execute(&pool)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let _ = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'update_media_base_url', 'misc_config', NULL, $2)",
    )
    .bind(user.id)
    .bind(serde_json::json!({ "media_base_url": validated }))
    .execute(&pool)
    .await;

    let after_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "update",
            "site_settings",
            "global",
            "Platform Settings",
            "Updated media_base_url",
        )
        .with_snapshots(Some(before_snap), Some(after_snap), true),
    )
    .await;

    let effective = resolve_effective_base_url(&validated, &headers);
    Json(serde_json::json!({
        "status": "success",
        "message": "Media Base URL updated successfully",
        "data": {
            "media_base_url": validated,
            "effective_base_url": effective,
        }
    }))
    .into_response()
}

pub async fn list_media_files(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !user.can_access_media() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Regular user denied media library access",
        )
        .into_response();
    }

    let configured_base = get_media_base_url(&pool).await;
    let effective_base = resolve_effective_base_url(&configured_base, &headers);

    let used_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(file_size), 0)::bigint FROM media_files WHERE uploader_id = $1",
    )
    .bind(user.id as i64)
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    let total_used_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(file_size), 0)::bigint FROM media_files",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or(used_bytes);

    let quota_bytes = effective_quota_for_user(
        &user.admin_tier,
        user.media_quota_bytes,
        user.is_staff,
        user.is_superuser,
    );
    let unlimited = user.is_owner();
    let remaining_bytes = quota_bytes.map(|q| (q - used_bytes).max(0));

    let rows_res = if user.is_owner() {
        sqlx::query(
            r#"
            SELECT m.id, m.uploader_id, u.username AS uploader_username, m.original_filename,
                   m.content_type, m.file_size, m.sha256_hash, m.created_at
            FROM media_files m
            JOIN users u ON m.uploader_id = u.id
            ORDER BY m.created_at DESC
            LIMIT 500
            "#,
        )
        .fetch_all(&pool)
        .await
    } else {
        sqlx::query(
            r#"
            SELECT m.id, m.uploader_id, u.username AS uploader_username, m.original_filename,
                   m.content_type, m.file_size, m.sha256_hash, m.created_at
            FROM media_files m
            JOIN users u ON m.uploader_id = u.id
            WHERE m.uploader_id = $1
            ORDER BY m.created_at DESC
            LIMIT 500
            "#,
        )
        .bind(user.id as i64)
        .fetch_all(&pool)
        .await
    };

    match rows_res {
        Ok(rows) => {
            let files: Vec<_> = rows
                .into_iter()
                .map(|r| {
                    let id: String = r.get("id");
                    let rel = format!("/media/{}", id);
                    let abs = format!("{}{}", effective_base, rel);
                    serde_json::json!({
                        "id": id,
                        "uploader_id": r.get::<i64, _>("uploader_id"),
                        "uploader_username": r.get::<String, _>("uploader_username"),
                        "original_filename": r.get::<String, _>("original_filename"),
                        "content_type": r.get::<String, _>("content_type"),
                        "file_size": r.get::<i64, _>("file_size"),
                        "sha256_hash": r.get::<String, _>("sha256_hash"),
                        "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                        "relative_url": rel,
                        "absolute_url": abs,
                    })
                })
                .collect();

            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "files": files,
                    "quota": {
                        "admin_tier": user.admin_tier,
                        "is_owner": user.is_owner(),
                        "unlimited": unlimited,
                        "quota_bytes": quota_bytes,
                        "used_bytes": used_bytes,
                        "total_used_bytes": total_used_bytes,
                        "remaining_bytes": remaining_bytes,
                    },
                    "media_base_url": configured_base,
                    "effective_base_url": effective_base,
                }
            }))
            .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

pub async fn store_media_bytes(
    pool: &PgPool,
    user: &AuthUser,
    headers: &HeaderMap,
    raw_filename: &str,
    provided_mime: Option<&str>,
    file_bytes: Vec<u8>,
) -> Response {
    let file_size = file_bytes.len() as i64;

    let user_row = sqlx::query(
        "SELECT admin_tier, media_quota_bytes, is_staff, is_superuser FROM users WHERE id = $1",
    )
    .bind(user.id)
    .fetch_one(pool)
    .await;

    let (tier, db_quota, is_staff, is_superuser) = match user_row {
        Ok(r) => (
            r.get::<String, _>("admin_tier"),
            r.get::<Option<i64>, _>("media_quota_bytes"),
            r.get::<bool, _>("is_staff"),
            r.get::<bool, _>("is_superuser"),
        ),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
        }
    };

    if tier == "none" && !is_staff && !is_superuser {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Regular user denied media upload",
        )
        .into_response();
    }

    let used_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(file_size), 0)::bigint FROM media_files WHERE uploader_id = $1",
    )
    .bind(user.id as i64)
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    if let Some(quota_bytes) = effective_quota_for_user(&tier, db_quota, is_staff, is_superuser)
        && used_bytes.saturating_add(file_size) > quota_bytes {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({ "error": "Storage quota exceeded for your admin tier." })),
            )
                .into_response();
        }

    let original_filename = sanitize_filename(raw_filename);
    let content_type = infer_content_type(provided_mime, &original_filename);
    if let Err(reason) = validate_claimed_media_magic(&content_type, &original_filename, &file_bytes)
    {
        return crate::error::AppError::bad_request("media", reason, reason).into_response();
    }
    let id = generate_hex64_id();

    let mut hasher = Sha256::new();
    hasher.update(&file_bytes);
    let sha256_hash = hex::encode(hasher.finalize());

    let dir = media_storage_dir();
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let target_path = dir.join(&id);
    if let Err(e) = tokio::fs::write(&target_path, &file_bytes).await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    let stored_path_str = target_path.to_string_lossy().to_string();

    let inserted = sqlx::query(
        r#"
        INSERT INTO media_files (id, uploader_id, original_filename, stored_path, content_type, file_size, sha256_hash)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING created_at
        "#,
    )
    .bind(&id)
    .bind(user.id as i64)
    .bind(&original_filename)
    .bind(&stored_path_str)
    .bind(&content_type)
    .bind(file_size)
    .bind(&sha256_hash)
    .fetch_one(pool)
    .await;

    let created_at = match inserted {
        Ok(r) => r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
        Err(e) => {
            let _ = tokio::fs::remove_file(&target_path).await;
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let configured_base = get_media_base_url(pool).await;
    let effective_base = resolve_effective_base_url(&configured_base, headers);
    let relative_url = format!("/media/{}", id);
    let absolute_url = format!("{}{}", effective_base, relative_url);

    crate::audit::record_admin_audit_best_effort(
        pool,
        crate::audit::AuditLogInput::for_actor(
            user,
            Some(headers),
            "create",
            "media",
            id.clone(),
            original_filename.clone(),
            format!("Uploaded media '{}' ({} bytes)", original_filename, file_size),
        )
        .with_snapshots(None, None, false)
        .with_metadata(serde_json::json!({
            "original_filename": original_filename,
            "content_type": content_type,
            "file_size": file_size,
            "sha256_hash": sha256_hash,
            "relative_url": relative_url,
        })),
    )
    .await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "success",
            "id": id,
            "original_filename": original_filename,
            "content_type": content_type,
            "file_size": file_size,
            "sha256_hash": sha256_hash,
            "created_at": created_at,
            "relative_url": relative_url,
            "absolute_url": absolute_url,
            "url": relative_url,
        })),
    )
        .into_response()
}

pub async fn upload_media(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    req: Request,
) -> impl IntoResponse {
    if !user.can_access_media() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Regular user denied media upload",
        )
        .into_response();
    }

    let req_content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let (file_bytes, raw_filename, provided_mime) =
        if req_content_type.to_ascii_lowercase().starts_with("multipart/form-data") {
            let mut multipart = match Multipart::from_request(req, &pool).await {
                Ok(m) => m,
                Err(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "Invalid multipart upload payload." })),
                    )
                        .into_response();
                }
            };

            let mut found_bytes: Option<Vec<u8>> = None;
            let mut found_name = String::new();
            let mut found_mime: Option<String> = None;

            while let Ok(Some(field)) = multipart.next_field().await {
                let field_name = field.name().unwrap_or_default().to_string();
                let fname = field.file_name().map(|s| s.to_string());
                let fmime = field.content_type().map(|s| s.to_string());
                if field_name == "file" || fname.is_some() || found_bytes.is_none() {
                    match field.bytes().await {
                        Ok(b) => {
                            if b.len() > MAX_MEDIA_FILE_BYTES {
                                return (
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    Json(serde_json::json!({ "error": "Uploaded file exceeds 256 MB maximum limit." })),
                                )
                                    .into_response();
                            }
                            if !b.is_empty() || fname.is_some() {
                                found_bytes = Some(b.to_vec());
                                if let Some(n) = fname {
                                    found_name = n;
                                }
                                found_mime = fmime;
                                if field_name == "file" {
                                    break;
                                }
                            }
                        }
                        Err(_) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": "Failed to read uploaded file." })),
                            )
                                .into_response();
                        }
                    }
                }
            }

            match found_bytes {
                Some(b) => (b, found_name, found_mime),
                None => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "No file provided in upload request." })),
                    )
                        .into_response();
                }
            }
        } else {
            let bytes = match axum::body::to_bytes(req.into_body(), MAX_MEDIA_FILE_BYTES).await {
                Ok(b) => b.to_vec(),
                Err(_) => {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Json(serde_json::json!({ "error": "Uploaded file exceeds 256 MB maximum limit." })),
                    )
                        .into_response();
                }
            };
            let hdr_name = headers
                .get("x-filename")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("upload.bin")
                .to_string();
            let mime = if req_content_type.is_empty() {
                None
            } else {
                Some(req_content_type)
            };
            (bytes, hdr_name, mime)
        };

    store_media_bytes(
        &pool,
        &user,
        &headers,
        &raw_filename,
        provided_mime.as_deref(),
        file_bytes,
    )
    .await
}

pub async fn delete_media_file(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !user.can_access_media() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Regular user denied media deletion",
        )
        .into_response();
    }
    if !is_valid_hex64(&id) {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Invalid media ID format")
            .into_response();
    }

    let row = sqlx::query("SELECT uploader_id, stored_path, original_filename, file_size FROM media_files WHERE id = $1")
        .bind(&id)
        .fetch_optional(&pool)
        .await;

    let (uploader_id, stored_path, orig_name, file_size) = match row {
        Ok(Some(r)) => (
            r.get::<i64, _>("uploader_id"),
            r.get::<String, _>("stored_path"),
            r.get::<String, _>("original_filename"),
            r.get::<i64, _>("file_size"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Media file not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if !user.is_owner() && uploader_id != user.id as i64 {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Lower admin cannot delete another uploader's media",
        )
        .into_response();
    }

    if let Err(e) = sqlx::query("DELETE FROM media_files WHERE id = $1")
        .bind(&id)
        .execute(&pool)
        .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let _ = tokio::fs::remove_file(&stored_path).await;

    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "delete",
            "media",
            id.clone(),
            orig_name.clone(),
            format!("Deleted media '{}' ({} bytes)", orig_name, file_size),
        )
        .with_snapshots(None, None, false)
        .with_metadata(serde_json::json!({
            "original_filename": orig_name,
            "file_size": file_size,
        })),
    )
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Media file deleted successfully"
    }))
    .into_response()
}

pub async fn serve_media_file(
    State(pool): State<PgPool>,
    Path(id): Path<String>,
) -> Response {
    if !is_valid_hex64(&id) {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Invalid media file ID")
            .into_response();
    }

    let row = sqlx::query(
        "SELECT original_filename, stored_path, content_type FROM media_files WHERE id = $1",
    )
    .bind(&id)
    .fetch_optional(&pool)
    .await;

    let (original_filename, stored_path, content_type) = match row {
        Ok(Some(r)) => (
            r.get::<String, _>("original_filename"),
            r.get::<String, _>("stored_path"),
            r.get::<String, _>("content_type"),
        ),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Media record missing")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let bytes = match tokio::fs::read(&stored_path).await {
        Ok(b) => b,
        Err(_) => {
            let fallback = media_storage_dir().join(&id);
            match tokio::fs::read(&fallback).await {
                Ok(b) => b,
                Err(_) => {
                    return crate::error::sanitized_error(
                        StatusCode::NOT_FOUND,
                        "Media file missing from storage",
                    )
                    .into_response();
                }
            }
        }
    };

    let safe_name = sanitize_filename(&original_filename);
    let disposition = if is_safe_inline_media(&content_type, &safe_name) {
        format!("inline; filename=\"{}\"", safe_name)
    } else {
        format!("attachment; filename=\"{}\"", safe_name)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
