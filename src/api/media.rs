//! Universal Media Library handlers supporting 64-char hex file IDs,
//! admin-tier storage quota accounting, customizable base URLs, and safe serving.

use crate::permissions::AuthUser;
use axum::{
    Json,
    body::Body,
    extract::{FromRequest, Multipart, Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

pub const MAX_MEDIA_FILE_BYTES: usize = 256 * 1024 * 1024; // 256 MB

static MEDIA_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn media_http_client() -> &'static reqwest::Client {
    MEDIA_HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(45))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

fn media_service_url() -> String {
    std::env::var("TYYOJ_MEDIA_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8081".to_string())
}

fn internal_service_secret() -> String {
    std::env::var("TYYOJ_INTERNAL_BROADCAST_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tyyoj-internal-realtime-secret".to_string())
}

pub fn media_storage_dir() -> PathBuf {
    let raw = std::env::var("TYYOJ_MEDIA_DIR").unwrap_or_else(|_| "assets/media_files".to_string());
    PathBuf::from(raw)
}

pub fn default_quota_for_tier(tier: &str) -> Option<i64> {
    match tier {
        "owner" | "super_admin" | "content_admin" | "curator" | "none" => None,
        _ => Some(0),
    }
}

/// Resolves authoritative storage quota for legacy admin callers (defaults regular unverified users to 0).
pub fn effective_quota_for_user(
    tier: &str,
    db_quota: Option<i64>,
    is_staff: bool,
    is_superuser: bool,
) -> Option<i64> {
    tyyoj_shared::resolve_effective_storage_quota_bytes(
        tier,
        is_staff,
        is_superuser,
        false,
        None,
        db_quota,
        tyyoj_shared::VERIFIED_STORAGE_QUOTA_BYTES,
    )
}

/// Resolves authoritative storage quota across Owner/Admin/Staff (unlimited),
/// Verified Users (`50 MiB`), Unverified Users (`0`), and optional per-user overrides.
pub fn effective_storage_quota_for_user(
    tier: &str,
    storage_quota_override: Option<i64>,
    legacy_media_quota_override: Option<i64>,
    is_staff: bool,
    is_superuser: bool,
    is_verified: bool,
    configured_verified_quota: i64,
) -> Option<i64> {
    tyyoj_shared::resolve_effective_storage_quota_bytes(
        tier,
        is_staff,
        is_superuser,
        is_verified,
        storage_quota_override,
        legacy_media_quota_override,
        configured_verified_quota,
    )
}

/// Reads the configured Verified User storage quota from `misc_config`, defaulting to 50 MiB.
pub async fn get_verified_storage_quota_bytes(pool: &PgPool) -> i64 {
    sqlx::query_scalar::<_, String>(
        "SELECT value FROM misc_config WHERE key = 'verified_storage_quota_bytes'",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .and_then(|s| s.trim().parse::<i64>().ok())
    .filter(|&v| v > 0)
    .unwrap_or(tyyoj_shared::VERIFIED_STORAGE_QUOTA_BYTES)
}

/// Reads the placeholder SMTP verification status from `misc_config` (`"in_development"`).
pub async fn get_smtp_verification_status(pool: &PgPool) -> String {
    sqlx::query_scalar::<_, String>(
        "SELECT value FROM misc_config WHERE key = 'smtp_verification_status'",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| tyyoj_shared::SMTP_VERIFICATION_STATUS_IN_DEVELOPMENT.to_string())
}

/// Compressed lossless WebP output returned by `tyyoj-media /internal/compress-webp`.
#[derive(Debug, Clone)]
pub struct CompressedWebpOutput {
    pub webp_bytes: Vec<u8>,
    pub original_size_bytes: i64,
    pub size_bytes: i64,
    pub width: i32,
    pub height: i32,
    pub is_animated: bool,
}

/// Persisted media asset metadata returned by personal vault and chat attachment uploaders.
#[derive(Debug, Clone)]
pub struct StoredMediaAsset {
    pub id: String,
    pub original_filename: String,
    pub mime_type: String,
    pub source_context: String,
    pub original_size_bytes: i64,
    pub size_bytes: i64,
    pub width: i32,
    pub height: i32,
    pub is_animated: bool,
    pub sha256_hash: String,
    pub relative_url: String,
    pub absolute_url: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Sends validated raster image bytes to `tyyoj-media /internal/compress-webp`
/// and verifies lossless WebP output headers and magic bytes.
pub async fn compress_image_via_tyyoj_media(
    raw_bytes: &[u8],
) -> Result<CompressedWebpOutput, (StatusCode, serde_json::Value)> {
    if raw_bytes.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "code": "EMPTY_FILE", "error": "Uploaded image is empty." }),
        ));
    }
    if raw_bytes.len() > tyyoj_shared::MAX_RAW_MEDIA_UPLOAD_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::json!({
                "code": "RAW_FILE_TOO_LARGE",
                "error": "Uploaded image exceeds the 20 MiB raw input limit."
            }),
        ));
    }
    if tyyoj_shared::detect_raster_image_format(raw_bytes).is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            serde_json::json!({
                "code": "UNSUPPORTED_IMAGE_FORMAT",
                "error": "Only PNG, JPEG, WebP, GIF, and BMP images are supported."
            }),
        ));
    }

    let endpoint = format!("{}/internal/compress-webp", media_service_url());
    let resp = media_http_client()
        .post(&endpoint)
        .header("content-type", "application/octet-stream")
        .header("x-tyyoj-internal-key", internal_service_secret())
        .body(raw_bytes.to_vec())
        .send()
        .await
        .map_err(|e| {
            tracing::error!("Failed reaching tyyoj-media compress-webp endpoint: {}", e);
            (
                StatusCode::BAD_GATEWAY,
                serde_json::json!({
                    "code": "MEDIA_SERVICE_UNAVAILABLE",
                    "error": "Image optimization service is temporarily unavailable."
                }),
            )
        })?;

    let status = resp.status();
    if !status.is_success() {
        let code = if status == StatusCode::PAYLOAD_TOO_LARGE {
            StatusCode::PAYLOAD_TOO_LARGE
        } else if status.is_client_error() {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::BAD_GATEWAY
        };
        let body_text = resp.text().await.unwrap_or_default();
        tracing::warn!(
            "tyyoj-media compress-webp returned {}: {}",
            status,
            body_text
        );
        return Err((
            code,
            serde_json::json!({
                "code": "IMAGE_COMPRESSION_FAILED",
                "error": if code == StatusCode::PAYLOAD_TOO_LARGE {
                    "Uploaded image exceeds maximum raw size."
                } else if code == StatusCode::BAD_REQUEST {
                    "Unsupported or malformed raster image."
                } else {
                    "Image optimization service failed to process upload."
                }
            }),
        ));
    }

    let parse_hdr_i64 = |hdrs: &reqwest::header::HeaderMap, name: &str| -> Option<i64> {
        hdrs.get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<i64>().ok())
    };
    let width = parse_hdr_i64(resp.headers(), "x-media-width")
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(0);
    let height = parse_hdr_i64(resp.headers(), "x-media-height")
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(0);
    let is_animated = resp
        .headers()
        .get("x-media-animated")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    let webp_bytes = resp
        .bytes()
        .await
        .map_err(|e| {
            tracing::error!(
                "Failed reading tyyoj-media compressed response bytes: {}",
                e
            );
            (
                StatusCode::BAD_GATEWAY,
                serde_json::json!({
                    "code": "MEDIA_SERVICE_ERROR",
                    "error": "Failed reading compressed image stream."
                }),
            )
        })?
        .to_vec();

    if webp_bytes.len() < 12 || &webp_bytes[0..4] != b"RIFF" || &webp_bytes[8..12] != b"WEBP" {
        return Err((
            StatusCode::BAD_GATEWAY,
            serde_json::json!({
                "code": "INVALID_WEBP_OUTPUT",
                "error": "Compressed output failed WebP verification."
            }),
        ));
    }

    let size_bytes = webp_bytes.len() as i64;
    Ok(CompressedWebpOutput {
        webp_bytes,
        original_size_bytes: raw_bytes.len() as i64,
        size_bytes,
        width: width.max(0),
        height: height.max(0),
        is_animated,
    })
}

fn inspect_raster_dimensions_best_effort(bytes: &[u8]) -> (i32, i32, bool) {
    if bytes.is_empty() || bytes.len() > tyyoj_shared::MAX_RAW_MEDIA_UPLOAD_BYTES {
        return (0, 0, false);
    }
    let Some(fmt_name) = tyyoj_shared::detect_raster_image_format(bytes) else {
        return (0, 0, false);
    };
    let is_animated = match fmt_name {
        "webp" => bytes.windows(4).any(|w| w == b"ANIM"),
        "gif" => {
            bytes
                .windows(3)
                .filter(|w| *w == [0x21, 0xf9, 0x04])
                .count()
                > 1
        }
        _ => false,
    };
    let img_fmt = match fmt_name {
        "png" => image::ImageFormat::Png,
        "jpeg" => image::ImageFormat::Jpeg,
        "webp" => image::ImageFormat::WebP,
        "gif" => image::ImageFormat::Gif,
        "bmp" => image::ImageFormat::Bmp,
        _ => return (0, 0, is_animated),
    };
    if let Ok((w, h)) =
        image::ImageReader::with_format(Cursor::new(bytes), img_fmt).into_dimensions()
    {
        (w as i32, h as i32, is_animated)
    } else {
        (0, 0, is_animated)
    }
}

/// Computes a user's current storage quota & usage snapshot.
pub async fn fetch_user_media_quota_summary(pool: &PgPool, user: &AuthUser) -> serde_json::Value {
    let configured_verified_quota = get_verified_storage_quota_bytes(pool).await;
    let smtp_status = get_smtp_verification_status(pool).await;
    let row = sqlx::query(
        r#"
        SELECT COALESCE(u.admin_tier, 'none') AS admin_tier,
               u.is_staff,
               u.is_superuser,
               u.is_verified,
               u.verified_at,
               COALESCE(u.verified_method, '') AS verified_method,
               u.storage_quota_bytes,
               u.media_quota_bytes,
               COALESCE((
                   SELECT SUM(COALESCE(NULLIF(m.size_bytes, 0), m.file_size))::bigint
                   FROM media_files m
                   WHERE COALESCE(m.owner_user_id, m.uploader_id) = u.id
               ), 0)::bigint AS used_bytes
        FROM users u
        WHERE u.id = $1
        "#,
    )
    .bind(user.id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    match row {
        Some(r) => {
            let tier: String = r.get("admin_tier");
            let is_staff: bool = r.get("is_staff");
            let is_superuser: bool = r.get("is_superuser");
            let is_verified: bool = r.get("is_verified");
            let verified_at: Option<chrono::DateTime<chrono::Utc>> = r.get("verified_at");
            let verified_method: String = r.get("verified_method");
            let storage_override: Option<i64> = r.get("storage_quota_bytes");
            let media_override: Option<i64> = r.get("media_quota_bytes");
            let used_bytes: i64 = r.get("used_bytes");
            let quota_bytes = effective_storage_quota_for_user(
                &tier,
                storage_override,
                media_override,
                is_staff,
                is_superuser,
                is_verified,
                configured_verified_quota,
            );
            let is_unlimited = quota_bytes.is_none();
            let remaining_bytes = quota_bytes.map(|q| (q - used_bytes).max(0));
            let can_upload = is_unlimited || quota_bytes.unwrap_or(0) > 0;
            serde_json::json!({
                "is_verified": is_verified,
                "verified_at": verified_at,
                "verified_method": verified_method,
                "smtp_status": smtp_status,
                "is_unlimited": is_unlimited,
                "can_upload": can_upload,
                "used_bytes": used_bytes,
                "quota_bytes": quota_bytes,
                "remaining_bytes": remaining_bytes,
            })
        }
        None => serde_json::json!({
            "is_verified": user.is_verified,
            "verified_at": null,
            "verified_method": "",
            "smtp_status": smtp_status,
            "is_unlimited": false,
            "can_upload": false,
            "used_bytes": 0,
            "quota_bytes": 0,
            "remaining_bytes": 0,
        }),
    }
}

pub async fn get_media_base_url(pool: &PgPool) -> String {
    let val: Option<String> =
        sqlx::query_scalar("SELECT value FROM misc_config WHERE key = 'media_base_url'")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    val.unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string()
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
    tyyoj_shared::is_valid_hex64(id)
}

pub fn generate_hex64_id() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("file.bin").trim();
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
        let base = raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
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
    } else if lower.ends_with(".txt")
        || lower.ends_with(".md")
        || lower.ends_with(".cpp")
        || lower.ends_with(".py")
    {
        "text/plain; charset=utf-8".to_string()
    } else {
        "application/octet-stream".to_string()
    }
}

fn is_safe_inline_media(content_type: &str, filename: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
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
    let is_jpeg = mime == "image/jpeg"
        || mime == "image/jpg"
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg");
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

#[derive(Debug, Default, Deserialize)]
pub struct AdminMediaQuery {
    pub source: Option<String>,
    pub q: Option<String>,
}

pub async fn list_media_files(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(query): Query<AdminMediaQuery>,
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
    let configured_verified_quota = get_verified_storage_quota_bytes(&pool).await;

    let used_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(COALESCE(NULLIF(size_bytes, 0), file_size)), 0)::bigint FROM media_files WHERE COALESCE(owner_user_id, uploader_id) = $1",
    )
    .bind(user.id)
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    let total_used_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(COALESCE(NULLIF(size_bytes, 0), file_size)), 0)::bigint FROM media_files",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or(used_bytes);

    let quota_bytes = effective_storage_quota_for_user(
        &user.admin_tier,
        user.storage_quota_bytes,
        user.media_quota_bytes,
        user.is_staff,
        user.is_superuser,
        user.is_verified,
        configured_verified_quota,
    );
    let unlimited = quota_bytes.is_none();
    let remaining_bytes = quota_bytes.map(|q| (q - used_bytes).max(0));

    let source_filter: Option<&str> = match query
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
    {
        Some(s) if s.eq_ignore_ascii_case("admin") => Some("admin"),
        Some(s) if s.eq_ignore_ascii_case("public_vault") || s.eq_ignore_ascii_case("vault") => {
            Some("public_vault")
        }
        Some(s) if s.eq_ignore_ascii_case("chat") => Some("chat"),
        _ => None,
    };
    let search_pattern = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", super::v2_routes::escape_like_pattern(s)));

    let rows_res = if user.is_privileged_admin() {
        sqlx::query(
            r#"
            SELECT m.id, m.uploader_id,
                   COALESCE(m.owner_user_id, m.uploader_id::int) AS owner_user_id,
                   COALESCE(ou.username, uu.username) AS owner_username,
                   uu.username AS uploader_username,
                   COALESCE(m.source_context, 'admin') AS source_context,
                   m.original_filename,
                   m.content_type,
                   COALESCE(NULLIF(m.mime_type, ''), m.content_type) AS mime_type,
                   m.file_size,
                   CASE WHEN m.original_size_bytes > 0 THEN m.original_size_bytes ELSE m.file_size END AS original_size_bytes,
                   CASE WHEN m.size_bytes > 0 THEN m.size_bytes ELSE m.file_size END AS size_bytes,
                   m.width, m.height, m.is_animated,
                   m.sha256_hash, m.created_at
            FROM media_files m
            JOIN users uu ON m.uploader_id = uu.id
            LEFT JOIN users ou ON m.owner_user_id = ou.id
            WHERE ($1::text IS NULL OR COALESCE(m.source_context, 'admin') = $1)
              AND ($2::text IS NULL OR m.original_filename ILIKE $2 ESCAPE '\' OR COALESCE(ou.username, uu.username) ILIKE $2 ESCAPE '\')
            ORDER BY m.created_at DESC
            LIMIT 500
            "#,
        )
        .bind(source_filter)
        .bind(search_pattern.as_deref())
        .fetch_all(&pool)
        .await
    } else {
        sqlx::query(
            r#"
            SELECT m.id, m.uploader_id,
                   COALESCE(m.owner_user_id, m.uploader_id::int) AS owner_user_id,
                   COALESCE(ou.username, uu.username) AS owner_username,
                   uu.username AS uploader_username,
                   COALESCE(m.source_context, 'admin') AS source_context,
                   m.original_filename,
                   m.content_type,
                   COALESCE(NULLIF(m.mime_type, ''), m.content_type) AS mime_type,
                   m.file_size,
                   CASE WHEN m.original_size_bytes > 0 THEN m.original_size_bytes ELSE m.file_size END AS original_size_bytes,
                   CASE WHEN m.size_bytes > 0 THEN m.size_bytes ELSE m.file_size END AS size_bytes,
                   m.width, m.height, m.is_animated,
                   m.sha256_hash, m.created_at
            FROM media_files m
            JOIN users uu ON m.uploader_id = uu.id
            LEFT JOIN users ou ON m.owner_user_id = ou.id
            WHERE COALESCE(m.owner_user_id, m.uploader_id::int) = $1
              AND ($2::text IS NULL OR COALESCE(m.source_context, 'admin') = $2)
              AND ($3::text IS NULL OR m.original_filename ILIKE $3 ESCAPE '\')
            ORDER BY m.created_at DESC
            LIMIT 500
            "#,
        )
        .bind(user.id)
        .bind(source_filter)
        .bind(search_pattern.as_deref())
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
                    let orig_sz = r.get::<i64, _>("original_size_bytes");
                    let final_sz = r.get::<i64, _>("size_bytes");
                    serde_json::json!({
                        "id": id,
                        "uploader_id": r.get::<i64, _>("uploader_id"),
                        "owner_user_id": r.get::<i32, _>("owner_user_id"),
                        "owner_username": r.get::<String, _>("owner_username"),
                        "uploader_username": r.get::<String, _>("uploader_username"),
                        "source_context": r.get::<String, _>("source_context"),
                        "original_filename": r.get::<String, _>("original_filename"),
                        "content_type": r.get::<String, _>("content_type"),
                        "mime_type": r.get::<String, _>("mime_type"),
                        "file_size": r.get::<i64, _>("file_size"),
                        "original_size_bytes": orig_sz,
                        "size_bytes": final_sz,
                        "compression_saved_bytes": orig_sz.saturating_sub(final_sz),
                        "width": r.get::<i32, _>("width"),
                        "height": r.get::<i32, _>("height"),
                        "is_animated": r.get::<bool, _>("is_animated"),
                        "sha256_hash": r.get::<String, _>("sha256_hash"),
                        "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                        "relative_url": rel,
                        "absolute_url": abs,
                        "url": rel,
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

/// Inserts a compressed lossless WebP image into disk and `media_files` under a strict
/// PostgreSQL `FOR UPDATE` quota transaction, used by `/api/v2/media/me/upload` and chat uploads.
pub async fn store_compressed_webp_for_user(
    pool: &PgPool,
    user: &AuthUser,
    headers: &HeaderMap,
    raw_filename: &str,
    source_context: tyyoj_shared::MediaSourceContext,
    raw_bytes: &[u8],
) -> Result<StoredMediaAsset, (StatusCode, serde_json::Value)> {
    let configured_verified_quota = get_verified_storage_quota_bytes(pool).await;

    let precheck_row = sqlx::query(
        r#"
        SELECT COALESCE(admin_tier, 'none') AS admin_tier,
               is_staff,
               is_superuser,
               is_verified,
               storage_quota_bytes,
               media_quota_bytes
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(user.id)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        tracing::error!("Failed verifying uploader eligibility: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "Failed to verify account quota status." }),
        )
    })?;

    let tier: String = precheck_row.get("admin_tier");
    let is_staff: bool = precheck_row.get("is_staff");
    let is_superuser: bool = precheck_row.get("is_superuser");
    let is_verified: bool = precheck_row.get("is_verified");
    let storage_override: Option<i64> = precheck_row.get("storage_quota_bytes");
    let legacy_override: Option<i64> = precheck_row.get("media_quota_bytes");

    let pre_quota = effective_storage_quota_for_user(
        &tier,
        storage_override,
        legacy_override,
        is_staff,
        is_superuser,
        is_verified,
        configured_verified_quota,
    );
    if pre_quota == Some(0) && !is_verified && !is_staff && !is_superuser && tier == "none" {
        return Err((
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "code": "VERIFIED_ROLE_REQUIRED",
                "error": "Account verification is required to upload personal or chat images."
            }),
        ));
    }

    let compressed = compress_image_via_tyyoj_media(raw_bytes).await?;

    let mut tx = pool.begin().await.map_err(|e| {
        tracing::error!("Failed starting media upload transaction: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "Database transaction error." }),
        )
    })?;

    let locked_user = sqlx::query(
        r#"
        SELECT COALESCE(admin_tier, 'none') AS admin_tier,
               is_staff,
               is_superuser,
               is_verified,
               storage_quota_bytes,
               media_quota_bytes
        FROM users
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("Failed locking user row for quota check: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "Database lock error." }),
        )
    })?;

    let locked_tier: String = locked_user.get("admin_tier");
    let locked_staff: bool = locked_user.get("is_staff");
    let locked_su: bool = locked_user.get("is_superuser");
    let locked_verified: bool = locked_user.get("is_verified");
    let locked_storage_ov: Option<i64> = locked_user.get("storage_quota_bytes");
    let locked_media_ov: Option<i64> = locked_user.get("media_quota_bytes");

    let quota_opt = effective_storage_quota_for_user(
        &locked_tier,
        locked_storage_ov,
        locked_media_ov,
        locked_staff,
        locked_su,
        locked_verified,
        configured_verified_quota,
    );

    if quota_opt == Some(0)
        && !locked_verified
        && !locked_staff
        && !locked_su
        && locked_tier == "none"
    {
        return Err((
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "code": "VERIFIED_ROLE_REQUIRED",
                "error": "Account verification is required to upload images."
            }),
        ));
    }

    let used_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(COALESCE(NULLIF(size_bytes, 0), file_size)), 0)::bigint FROM media_files WHERE COALESCE(owner_user_id, uploader_id::int) = $1",
    )
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await
    .unwrap_or(0);

    if let Some(quota_bytes) = quota_opt
        && used_bytes.saturating_add(compressed.size_bytes) > quota_bytes
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::json!({
                "code": "STORAGE_QUOTA_EXCEEDED",
                "error": "Your 50 MB personal storage quota has been exceeded.",
                "used_bytes": used_bytes,
                "quota_bytes": quota_bytes,
                "required_bytes": compressed.size_bytes,
                "remaining_bytes": (quota_bytes - used_bytes).max(0),
            }),
        ));
    }

    let clean_base = sanitize_filename(raw_filename);
    let stem = clean_base
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(&clean_base);
    let final_filename = if stem.trim().is_empty() {
        "image.webp".to_string()
    } else {
        format!("{}.webp", stem.trim())
    };

    let id = generate_hex64_id();
    let mut hasher = Sha256::new();
    hasher.update(&compressed.webp_bytes);
    let sha256_hash = hex::encode(hasher.finalize());

    let dir = media_storage_dir();
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        tracing::error!("Failed creating media storage dir: {}", e);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "Failed preparing storage directory." }),
        ));
    }
    let target_path = dir.join(&id);
    if let Err(e) = tokio::fs::write(&target_path, &compressed.webp_bytes).await {
        tracing::error!("Failed writing compressed WebP file: {}", e);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "Failed persisting compressed image." }),
        ));
    }
    let stored_path_str = target_path.to_string_lossy().to_string();

    let created_at = match sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
        r#"
        INSERT INTO media_files (
            id, uploader_id, owner_user_id, source_context, original_filename, stored_path,
            content_type, mime_type, file_size, original_size_bytes, size_bytes,
            width, height, is_animated, sha256_hash
        )
        VALUES ($1, $2, $3, $4, $5, $6, 'image/webp', 'image/webp', $7, $8, $7, $9, $10, $11, $12)
        RETURNING created_at
        "#,
    )
    .bind(&id)
    .bind(user.id as i64)
    .bind(user.id)
    .bind(source_context.as_str())
    .bind(&final_filename)
    .bind(&stored_path_str)
    .bind(compressed.size_bytes)
    .bind(compressed.original_size_bytes)
    .bind(compressed.width)
    .bind(compressed.height)
    .bind(compressed.is_animated)
    .bind(&sha256_hash)
    .fetch_one(&mut *tx)
    .await
    {
        Ok(ts) => ts,
        Err(e) => {
            let _ = tokio::fs::remove_file(&target_path).await;
            tracing::error!("Failed inserting personal media DB row: {}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": "Failed saving media record." }),
            ));
        }
    };

    if let Err(e) = tx.commit().await {
        let _ = tokio::fs::remove_file(&target_path).await;
        tracing::error!("Failed committing personal media transaction: {}", e);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "Failed committing upload." }),
        ));
    }

    let configured_base = get_media_base_url(pool).await;
    let effective_base = resolve_effective_base_url(&configured_base, headers);
    let relative_url = format!("/media/{}", id);
    let absolute_url = format!("{}{}", effective_base, relative_url);

    Ok(StoredMediaAsset {
        id,
        original_filename: final_filename,
        mime_type: "image/webp".to_string(),
        source_context: source_context.as_str().to_string(),
        original_size_bytes: compressed.original_size_bytes,
        size_bytes: compressed.size_bytes,
        width: compressed.width,
        height: compressed.height,
        is_animated: compressed.is_animated,
        sha256_hash,
        relative_url,
        absolute_url,
        created_at,
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct MyMediaQuery {
    pub q: Option<String>,
    pub source: Option<String>,
    pub page: Option<i64>,
    pub limit: Option<i64>,
}

/// `GET /api/v2/media/me` — returns caller verification & quota summary plus paginated personal/chat WebP uploads.
pub async fn list_my_media(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(query): Query<MyMediaQuery>,
) -> impl IntoResponse {
    let summary = fetch_user_media_quota_summary(&pool, &user).await;
    let configured_base = get_media_base_url(&pool).await;
    let effective_base = resolve_effective_base_url(&configured_base, &headers);
    let (page, limit, offset) = crate::error::pagination_bounds(query.page, query.limit, 40, 100);

    let source_filter: Option<&str> = match query
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
    {
        Some(s) if s.eq_ignore_ascii_case("public_vault") || s.eq_ignore_ascii_case("vault") => {
            Some("public_vault")
        }
        Some(s) if s.eq_ignore_ascii_case("chat") => Some("chat"),
        _ => None,
    };
    let search_pattern = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", super::v2_routes::escape_like_pattern(s)));

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM media_files m
        WHERE COALESCE(m.owner_user_id, m.uploader_id::int) = $1
          AND ($2::text IS NULL OR COALESCE(m.source_context, 'admin') = $2)
          AND ($3::text IS NULL OR m.original_filename ILIKE $3 ESCAPE '\')
        "#,
    )
    .bind(user.id)
    .bind(source_filter)
    .bind(search_pattern.as_deref())
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    let rows = match sqlx::query(
        r#"
        SELECT m.id,
               COALESCE(m.source_context, 'admin') AS source_context,
               m.original_filename,
               COALESCE(NULLIF(m.mime_type, ''), m.content_type) AS mime_type,
               CASE WHEN m.original_size_bytes > 0 THEN m.original_size_bytes ELSE m.file_size END AS original_size_bytes,
               CASE WHEN m.size_bytes > 0 THEN m.size_bytes ELSE m.file_size END AS size_bytes,
               m.width, m.height, m.is_animated, m.sha256_hash, m.created_at
        FROM media_files m
        WHERE COALESCE(m.owner_user_id, m.uploader_id::int) = $1
          AND ($2::text IS NULL OR COALESCE(m.source_context, 'admin') = $2)
          AND ($3::text IS NULL OR m.original_filename ILIKE $3 ESCAPE '\')
        ORDER BY m.created_at DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(user.id)
    .bind(source_filter)
    .bind(search_pattern.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let items: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let id: String = r.get("id");
            let rel = format!("/media/{}", id);
            let abs = format!("{}{}", effective_base, rel);
            let orig_sz = r.get::<i64, _>("original_size_bytes");
            let size_bytes = r.get::<i64, _>("size_bytes");
            serde_json::json!({
                "id": id,
                "source_context": r.get::<String, _>("source_context"),
                "original_filename": r.get::<String, _>("original_filename"),
                "mime_type": r.get::<String, _>("mime_type"),
                "original_size_bytes": orig_sz,
                "size_bytes": size_bytes,
                "file_size": size_bytes,
                "compression_saved_bytes": orig_sz.saturating_sub(size_bytes),
                "width": r.get::<i32, _>("width"),
                "height": r.get::<i32, _>("height"),
                "is_animated": r.get::<bool, _>("is_animated"),
                "sha256_hash": r.get::<String, _>("sha256_hash"),
                "url": rel,
                "relative_url": rel,
                "absolute_url": abs,
                "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            })
        })
        .collect();

    let mut data_obj = match summary {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    data_obj.insert("items".into(), serde_json::json!(items));
    data_obj.insert("total".into(), serde_json::json!(total));
    data_obj.insert("page".into(), serde_json::json!(page));
    data_obj.insert("limit".into(), serde_json::json!(limit));
    data_obj.insert("has_next".into(), serde_json::json!(offset + limit < total));

    let payload = serde_json::Value::Object(data_obj);
    let mut top = match payload.clone() {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    top.insert("status".into(), serde_json::json!("success"));
    top.insert("data".into(), payload);
    Json(serde_json::Value::Object(top)).into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct UploadMyMediaQuery {
    pub source_context: Option<String>,
}

/// `POST /api/v2/media/me/upload` — Verified/Staff personal vault & chat lossless WebP uploader.
pub async fn upload_my_media(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(query): Query<UploadMyMediaQuery>,
    req: Request,
) -> impl IntoResponse {
    let context = match query.source_context.as_deref() {
        Some("chat") => tyyoj_shared::MediaSourceContext::Chat,
        Some("public_vault") | Some("vault") | None | Some("") => {
            tyyoj_shared::MediaSourceContext::PublicVault
        }
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid source_context. Allowed: public_vault, chat." })),
            )
                .into_response();
        }
    };

    let req_content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let (file_bytes, raw_filename) = if req_content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        let mut multipart = match Multipart::from_request(req, &pool).await {
            Ok(m) => m,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "Invalid multipart image payload." })),
                )
                    .into_response();
            }
        };
        let mut found_bytes: Option<Vec<u8>> = None;
        let mut found_name = String::from("image.webp");
        while let Ok(Some(field)) = multipart.next_field().await {
            let field_name = field.name().unwrap_or_default().to_string();
            let fname = field.file_name().map(|s| s.to_string());
            if field_name == "file" || fname.is_some() || found_bytes.is_none() {
                match field.bytes().await {
                    Ok(b) => {
                        if b.len() > tyyoj_shared::MAX_RAW_MEDIA_UPLOAD_BYTES {
                            return (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                Json(serde_json::json!({
                                    "code": "RAW_FILE_TOO_LARGE",
                                    "error": "Uploaded image exceeds the 20 MiB raw input limit."
                                })),
                            )
                                .into_response();
                        }
                        if !b.is_empty() || fname.is_some() {
                            found_bytes = Some(b.to_vec());
                            if let Some(n) = fname {
                                found_name = n;
                            }
                            if field_name == "file" {
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "Failed to read uploaded image." })),
                        )
                            .into_response();
                    }
                }
            }
        }
        match found_bytes {
            Some(b) => (b, found_name),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "No image file provided." })),
                )
                    .into_response();
            }
        }
    } else {
        let bytes = match axum::body::to_bytes(
            req.into_body(),
            tyyoj_shared::MAX_RAW_MEDIA_UPLOAD_BYTES + 1,
        )
        .await
        {
            Ok(b) => b.to_vec(),
            Err(_) => {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(serde_json::json!({
                        "code": "RAW_FILE_TOO_LARGE",
                        "error": "Uploaded image exceeds the 20 MiB raw input limit."
                    })),
                )
                    .into_response();
            }
        };
        let hdr_name = headers
            .get("x-filename")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("upload.png")
            .to_string();
        (bytes, hdr_name)
    };

    match store_compressed_webp_for_user(
        &pool,
        &user,
        &headers,
        &raw_filename,
        context,
        &file_bytes,
    )
    .await
    {
        Ok(asset) => {
            let quota = fetch_user_media_quota_summary(&pool, &user).await;
            let saved = asset.original_size_bytes.saturating_sub(asset.size_bytes);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "media_id": asset.id,
                    "id": asset.id,
                    "url": asset.relative_url,
                    "relative_url": asset.relative_url,
                    "absolute_url": asset.absolute_url,
                    "mime_type": asset.mime_type,
                    "original_filename": asset.original_filename,
                    "source_context": asset.source_context,
                    "original_size_bytes": asset.original_size_bytes,
                    "size_bytes": asset.size_bytes,
                    "file_size": asset.size_bytes,
                    "width": asset.width,
                    "height": asset.height,
                    "is_animated": asset.is_animated,
                    "sha256_hash": asset.sha256_hash,
                    "compression_saved_bytes": saved,
                    "created_at": asset.created_at,
                    "quota": quota,
                })),
            )
                .into_response()
        }
        Err((status, body)) => (status, Json(body)).into_response(),
    }
}

/// `DELETE /api/v2/media/me/{id}` — deletes an asset owned by caller (or privileged admin) and reclaims quota.
pub async fn delete_my_media(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !is_valid_hex64(&id) {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Invalid media ID format")
            .into_response();
    }

    let row = sqlx::query(
        "SELECT uploader_id, owner_user_id, stored_path FROM media_files WHERE id = $1",
    )
    .bind(&id)
    .fetch_optional(&pool)
    .await;

    let (uploader_id, owner_user_id, stored_path) = match row {
        Ok(Some(r)) => (
            r.get::<i64, _>("uploader_id"),
            r.get::<Option<i32>, _>("owner_user_id"),
            r.get::<String, _>("stored_path"),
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

    let is_owner = owner_user_id == Some(user.id)
        || (owner_user_id.is_none() && uploader_id == user.id as i64);
    if !is_owner && !user.is_privileged_admin() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "You do not have permission to delete this media file.",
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
    let quota = fetch_user_media_quota_summary(&pool, &user).await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Media file deleted successfully",
        "quota": quota,
    }))
    .into_response()
}

pub async fn store_media_bytes(
    pool: &PgPool,
    user: &AuthUser,
    headers: &HeaderMap,
    raw_filename: &str,
    provided_mime: Option<&str>,
    file_bytes: Vec<u8>,
) -> Response {
    let mut file_bytes = file_bytes;
    let mut original_filename = sanitize_filename(raw_filename);
    let mut content_type = infer_content_type(provided_mime, &original_filename);
    if let Err(reason) =
        validate_claimed_media_magic(&content_type, &original_filename, &file_bytes)
    {
        return crate::error::AppError::bad_request("media", reason, reason).into_response();
    }

    let original_size_bytes = file_bytes.len() as i64;
    let want_webp_opt = headers
        .get("x-tyyoj-compress-webp")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    let (width, height, is_animated) =
        if want_webp_opt && tyyoj_shared::detect_raster_image_format(&file_bytes).is_some() {
            match compress_image_via_tyyoj_media(&file_bytes).await {
                Ok(out) => {
                    file_bytes = out.webp_bytes;
                    content_type = "image/webp".to_string();
                    let stem = original_filename
                        .rsplit_once('.')
                        .map(|(s, _)| s)
                        .unwrap_or(&original_filename);
                    original_filename = format!(
                        "{}.webp",
                        if stem.trim().is_empty() {
                            "image"
                        } else {
                            stem.trim()
                        }
                    );
                    (out.width, out.height, out.is_animated)
                }
                Err((status, body)) => return (status, Json(body)).into_response(),
            }
        } else {
            inspect_raster_dimensions_best_effort(&file_bytes)
        };

    let file_size = file_bytes.len() as i64;
    let configured_verified_quota = get_verified_storage_quota_bytes(pool).await;

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let user_row = sqlx::query(
        "SELECT admin_tier, storage_quota_bytes, media_quota_bytes, is_staff, is_superuser, is_verified FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await;

    let (tier, storage_ov, db_quota, is_staff, is_superuser, is_verified) = match user_row {
        Ok(r) => (
            r.get::<String, _>("admin_tier"),
            r.get::<Option<i64>, _>("storage_quota_bytes"),
            r.get::<Option<i64>, _>("media_quota_bytes"),
            r.get::<bool, _>("is_staff"),
            r.get::<bool, _>("is_superuser"),
            r.get::<bool, _>("is_verified"),
        ),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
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
        "SELECT COALESCE(SUM(COALESCE(NULLIF(size_bytes, 0), file_size)), 0)::bigint FROM media_files WHERE COALESCE(owner_user_id, uploader_id::int) = $1",
    )
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await
    .unwrap_or(0);

    if let Some(quota_bytes) = effective_storage_quota_for_user(
        &tier,
        storage_ov,
        db_quota,
        is_staff,
        is_superuser,
        is_verified,
        configured_verified_quota,
    ) && used_bytes.saturating_add(file_size) > quota_bytes
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({ "error": "Storage quota exceeded for your admin tier." })),
        )
            .into_response();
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
        INSERT INTO media_files (
            id, uploader_id, owner_user_id, source_context, original_filename, stored_path,
            content_type, mime_type, file_size, original_size_bytes, size_bytes,
            width, height, is_animated, sha256_hash
        )
        VALUES ($1, $2, $3, 'admin', $4, $5, $6, $7, $8, $9, $8, $10, $11, $12, $13)
        RETURNING created_at
        "#,
    )
    .bind(&id)
    .bind(user.id as i64)
    .bind(user.id)
    .bind(&original_filename)
    .bind(&stored_path_str)
    .bind(&content_type)
    .bind(&content_type)
    .bind(file_size)
    .bind(original_size_bytes)
    .bind(width)
    .bind(height)
    .bind(is_animated)
    .bind(&sha256_hash)
    .fetch_one(&mut *tx)
    .await;

    let created_at = match inserted {
        Ok(r) => r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
        Err(e) => {
            let _ = tokio::fs::remove_file(&target_path).await;
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    if let Err(e) = tx.commit().await {
        let _ = tokio::fs::remove_file(&target_path).await;
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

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
            format!(
                "Uploaded media '{}' ({} bytes)",
                original_filename, file_size
            ),
        )
        .with_snapshots(None, None, false)
        .with_metadata(serde_json::json!({
            "original_filename": original_filename,
            "content_type": content_type,
            "file_size": file_size,
            "original_size_bytes": original_size_bytes,
            "width": width,
            "height": height,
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
            "source_context": "admin",
            "original_filename": original_filename,
            "content_type": content_type,
            "mime_type": content_type,
            "file_size": file_size,
            "original_size_bytes": original_size_bytes,
            "size_bytes": file_size,
            "compression_saved_bytes": original_size_bytes.saturating_sub(file_size),
            "width": width,
            "height": height,
            "is_animated": is_animated,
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

    let (file_bytes, raw_filename, provided_mime) = if req_content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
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

    let row = sqlx::query("SELECT uploader_id, owner_user_id, stored_path, original_filename, file_size FROM media_files WHERE id = $1")
        .bind(&id)
        .fetch_optional(&pool)
        .await;

    let (uploader_id, owner_user_id, stored_path, orig_name, file_size) = match row {
        Ok(Some(r)) => (
            r.get::<i64, _>("uploader_id"),
            r.get::<Option<i32>, _>("owner_user_id"),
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

    if !user.is_privileged_admin()
        && uploader_id != user.id as i64
        && owner_user_id != Some(user.id)
    {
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
    crate::permissions::OptionalAuthUser(viewer): crate::permissions::OptionalAuthUser,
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

    // Check the session cookie on iframe requests as well as bearer tokens.
    // A shared PDF is readable through any independently authorized statement.
    let pdf = content_type == "application/pdf"
        || original_filename.to_ascii_lowercase().ends_with(".pdf");
    if pdf {
        let statements = match sqlx::query(
            "SELECT id,author_id,is_public,is_organization_private,organization_id::bigint AS organization_id,publish_date FROM problems WHERE split_part(split_part(pdf_url,'?',1),'#',1) LIKE '%/media/' || $1"
        ).bind(&id).fetch_all(&pool).await {
            Ok(rows) => rows,
            Err(e) => return crate::error::err_resp(StatusCode::INTERNAL_SERVER_ERROR,e),
        };
        let mut allowed = statements.is_empty();
        for problem in statements {
            if !super::problem_access::resolve(&pool, &problem, viewer.as_ref(), None, None, false)
                .await
                .denied()
            {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return StatusCode::FORBIDDEN.into_response();
        }
    }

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
        .header(
            header::CACHE_CONTROL,
            if pdf {
                "private, no-store"
            } else {
                "public, max-age=31536000, immutable"
            },
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
