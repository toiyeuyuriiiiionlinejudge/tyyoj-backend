//! Authenticated User Custom Background Wallpaper upload (`max 8 MiB`, PNG/JPEG/WebP),
//! EXIF-stripped proportional scaling (`max 1920x1080`) + WebP encoding under
//! `/var/media/backgrounds/<sha256>.webp`, opacity/blur settings, deletion, and immutable serving.

use crate::error::{bad_req, err_resp, forbidden, not_found};
use crate::permissions::AuthUser;
use axum::{
    Json,
    body::Body,
    extract::{Multipart, Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use image::{DynamicImage, ImageReader, imageops::FilterType};
use serde::Deserialize;
use sqlx::{PgPool, Row};
use std::io::Cursor;
use std::path::PathBuf;
use tyyoj_shared::safety::sha256_hex;

/// Maximum raw upload payload accepted for custom backgrounds (8 MiB).
pub const MAX_BACKGROUND_UPLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Maximum output width when scaling wallpapers proportionally.
pub const MAX_BACKGROUND_WIDTH: u32 = 1920;
/// Maximum output height when scaling wallpapers proportionally.
pub const MAX_BACKGROUND_HEIGHT: u32 = 1080;
/// Upper bound on decoded source dimensions to prevent decompression bombs.
const MAX_SOURCE_IMAGE_DIM: u32 = 12_000;
/// WebP lossy compression quality target (`0..=100`).
const BACKGROUND_WEBP_QUALITY: f32 = 85.0;
/// Minimum allowed glass overlay opacity percentage.
pub const MIN_BG_OPACITY: i16 = 20;
/// Maximum allowed glass overlay opacity percentage.
pub const MAX_BG_OPACITY: i16 = 95;
/// Minimum allowed background blur radius (pixels).
pub const MIN_BG_BLUR: i16 = 0;
/// Maximum allowed background blur radius (pixels).
pub const MAX_BG_BLUR: i16 = 24;

/// Resolves the directory where processed custom background `.webp` files reside.
///
/// Honors `TYYOJ_BACKGROUNDS_DIR` when configured; otherwise defaults to `/var/media/backgrounds`.
pub fn background_storage_dir() -> PathBuf {
    if let Ok(val) = std::env::var("TYYOJ_BACKGROUNDS_DIR") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from("/var/media/backgrounds")
}

/// Decodes a verified PNG/JPEG/WebP image, strips all EXIF/XMP/IPTC metadata via RGBA8
/// extraction, scales proportionally down to at most `1920x1080` (without upscaling),
/// and encodes cleanly as WebP.
pub fn process_background_to_webp(
    raw_bytes: &[u8],
) -> Result<(Vec<u8>, u32, u32, String), &'static str> {
    let format = super::avatars::detect_safe_raster_format(raw_bytes, false)?;

    let dim_reader = ImageReader::with_format(Cursor::new(raw_bytes), format);
    let (w, h) = dim_reader
        .into_dimensions()
        .map_err(|_| "Uploaded wallpaper could not be parsed as a valid raster image.")?;
    if w == 0 || h == 0 || w > MAX_SOURCE_IMAGE_DIM || h > MAX_SOURCE_IMAGE_DIM {
        return Err("Wallpaper dimensions must be between 1x1 and 12000x12000 pixels.");
    }

    let decoded = ImageReader::with_format(Cursor::new(raw_bytes), format)
        .decode()
        .map_err(|_| "Uploaded wallpaper image is corrupt or unsupported.")?;
    // Extracting RGBA8 strips EXIF, GPS, IPTC, XMP, and arbitrary comment chunks.
    let rgba_img = DynamicImage::ImageRgba8(decoded.to_rgba8());

    let scale = (MAX_BACKGROUND_WIDTH as f64 / w as f64)
        .min(MAX_BACKGROUND_HEIGHT as f64 / h as f64)
        .min(1.0);
    let target_w = ((w as f64 * scale).round() as u32).clamp(1, MAX_BACKGROUND_WIDTH);
    let target_h = ((h as f64 * scale).round() as u32).clamp(1, MAX_BACKGROUND_HEIGHT);

    let final_img = if target_w < w || target_h < h {
        rgba_img.resize_exact(target_w, target_h, FilterType::Lanczos3)
    } else {
        rgba_img
    };

    let rgba_buf = final_img.to_rgba8();
    let encoded = webp::Encoder::from_rgba(rgba_buf.as_raw(), target_w, target_h)
        .encode(BACKGROUND_WEBP_QUALITY);
    let webp_bytes = encoded.to_vec();
    let hash_hex = sha256_hex(&webp_bytes);

    Ok((webp_bytes, target_w, target_h, hash_hex))
}

fn background_file_path(dir: &std::path::Path, hex_id: &str) -> PathBuf {
    let file_name = format!("{}.webp", hex_id);
    dir.join(file_name)
}

async fn delete_unreferenced_background(pool: &PgPool, url: &str) {
    let trimmed = url.trim();
    let Some(filename) = trimmed.strip_prefix("/backgrounds/") else {
        return;
    };
    let Some(hex_id) = filename.strip_suffix(".webp") else {
        return;
    };
    if !super::media::is_valid_hex64(hex_id) {
        return;
    }

    let ref_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM profiles WHERE background_url = $1")
            .bind(trimmed)
            .fetch_one(pool)
            .await
            .unwrap_or(1);

    if ref_count == 0 {
        let path = background_file_path(&background_storage_dir(), hex_id);
        let _ = tokio::fs::remove_file(path).await;
    }
}

/// `POST /api/v2/me/background`
///
/// Accepts `multipart/form-data` with field `background` (or `file`, max 8 MiB),
/// validates PNG/JPEG/WebP magic bytes, strips EXIF, downscales to `<= 1920x1080`,
/// encodes to WebP under `/var/media/backgrounds/<sha256>.webp`, and updates `profiles`.
pub async fn upload_background(
    user: AuthUser,
    State(pool): State<PgPool>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    if user.is_banned {
        return forbidden("Banned accounts cannot update their profile wallpaper.");
    }

    let mut raw_bytes: Option<Vec<u8>> = None;
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        if name == "background" || name == "file" {
            let bytes = match field.bytes().await {
                Ok(b) => b,
                Err(_) => return bad_req("Failed to read uploaded background payload."),
            };
            if bytes.len() > MAX_BACKGROUND_UPLOAD_BYTES {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(serde_json::json!({
                        "error": "Background image exceeds 8 MiB maximum limit."
                    })),
                )
                    .into_response();
            }
            raw_bytes = Some(bytes.to_vec());
            break;
        }
    }

    let Some(bytes) = raw_bytes else {
        return bad_req("Missing required 'background' multipart field.");
    };

    let processed = tokio::task::spawn_blocking(move || process_background_to_webp(&bytes)).await;
    let (webp_bytes, width, height, hash_hex) = match processed {
        Ok(Ok(res)) => res,
        Ok(Err(msg)) => return bad_req(msg),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let storage_dir = background_storage_dir();
    if let Err(e) = tokio::fs::create_dir_all(&storage_dir).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let target_path = background_file_path(&storage_dir, &hash_hex);
    let wrote_new_file = !target_path.exists();
    if wrote_new_file && let Err(e) = tokio::fs::write(&target_path, &webp_bytes).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let new_url = format!("/backgrounds/{}.webp", hash_hex);
    super::user_settings::ensure_profile_row(&pool, user.id).await;

    let prev_url: String =
        sqlx::query_scalar("SELECT COALESCE(background_url, '') FROM profiles WHERE user_id = $1")
            .bind(user.id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();

    let updated = sqlx::query(
        r#"
        UPDATE profiles
        SET background_url = $2
        WHERE user_id = $1
        RETURNING background_url, background_opacity, background_blur
        "#,
    )
    .bind(user.id)
    .bind(&new_url)
    .fetch_one(&pool)
    .await;

    let row = match updated {
        Ok(r) => r,
        Err(e) => {
            if wrote_new_file {
                let _ = tokio::fs::remove_file(&target_path).await;
            }
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    };

    if !prev_url.is_empty() && prev_url != new_url {
        delete_unreferenced_background(&pool, &prev_url).await;
    }

    Json(serde_json::json!({
        "status": "success",
        "background_url": row.get::<String, _>("background_url"),
        "background_opacity": row.get::<i16, _>("background_opacity"),
        "background_blur": row.get::<i16, _>("background_blur"),
        "width": width,
        "height": height,
        "format": "webp",
        "file_size": webp_bytes.len(),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct BackgroundSettingsPayload {
    pub background_opacity: Option<i16>,
    pub background_blur: Option<i16>,
}

/// `PUT /api/v2/me/background/settings`
///
/// Updates `background_opacity` (`20..=95`) and `background_blur` (`0..=24`).
pub async fn update_background_settings(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<BackgroundSettingsPayload>,
) -> impl IntoResponse {
    if user.is_banned {
        return forbidden("Banned accounts cannot modify wallpaper settings.");
    }

    if let Some(op) = payload.background_opacity
        && !(MIN_BG_OPACITY..=MAX_BG_OPACITY).contains(&op)
    {
        return bad_req("background_opacity must be between 20 and 95.");
    }
    if let Some(bl) = payload.background_blur
        && !(MIN_BG_BLUR..=MAX_BG_BLUR).contains(&bl)
    {
        return bad_req("background_blur must be between 0 and 24.");
    }

    super::user_settings::ensure_profile_row(&pool, user.id).await;

    let updated = sqlx::query(
        r#"
        UPDATE profiles
        SET background_opacity = COALESCE($2, background_opacity),
            background_blur = COALESCE($3, background_blur)
        WHERE user_id = $1
        RETURNING COALESCE(background_url, '') AS background_url, background_opacity, background_blur
        "#,
    )
    .bind(user.id)
    .bind(payload.background_opacity)
    .bind(payload.background_blur)
    .fetch_one(&pool)
    .await;

    match updated {
        Ok(row) => Json(serde_json::json!({
            "status": "success",
            "background_url": row.get::<String, _>("background_url"),
            "background_opacity": row.get::<i16, _>("background_opacity"),
            "background_blur": row.get::<i16, _>("background_blur"),
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `DELETE /api/v2/me/background`
///
/// Clears the user's custom background URL and removes the prior WebP file if unreferenced.
pub async fn delete_background(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    if user.is_banned {
        return forbidden("Banned accounts cannot modify their profile wallpaper.");
    }

    super::user_settings::ensure_profile_row(&pool, user.id).await;
    let prev_url: String =
        sqlx::query_scalar("SELECT COALESCE(background_url, '') FROM profiles WHERE user_id = $1")
            .bind(user.id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();

    let updated = sqlx::query(
        r#"
        UPDATE profiles
        SET background_url = ''
        WHERE user_id = $1
        RETURNING background_opacity, background_blur
        "#,
    )
    .bind(user.id)
    .fetch_one(&pool)
    .await;

    let row = match updated {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !prev_url.is_empty() {
        delete_unreferenced_background(&pool, &prev_url).await;
    }

    Json(serde_json::json!({
        "status": "success",
        "background_url": "",
        "background_opacity": row.get::<i16, _>("background_opacity"),
        "background_blur": row.get::<i16, _>("background_blur"),
    }))
    .into_response()
}

/// `GET /backgrounds/{file}`
///
/// Strictly validates `^[0-9a-f]{64}\.webp$` filename format, preventing path traversal,
/// and serves WebP wallpapers with immutable caching and `X-Content-Type-Options: nosniff`.
pub async fn serve_background_file(Path(file): Path<String>) -> Response {
    let Some(hex_id) = file.strip_suffix(".webp") else {
        return not_found("Background not found.");
    };
    if !super::media::is_valid_hex64(hex_id) {
        return not_found("Background not found.");
    }

    let disk_path = background_file_path(&background_storage_dir(), hex_id);
    let Ok(bytes) = tokio::fs::read(&disk_path).await else {
        return not_found("Background not found.");
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/webp")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_DISPOSITION,
            format!("inline; filename=\"{}.webp\"", hex_id),
        )
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, ImageFormat, Rgba};

    #[test]
    fn downscales_4k_image_proportionally_to_1080p_webp() {
        let img = ImageBuffer::from_pixel(3840, 2160, Rgba([30, 41, 59, 255]));
        let mut png_bytes = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();

        let (webp_bytes, w, h, hash) = process_background_to_webp(&png_bytes).unwrap();
        assert_eq!(w, 1920);
        assert_eq!(h, 1080);
        assert_eq!(hash.len(), 64);
        assert!(webp_bytes.starts_with(b"RIFF"));
        assert_eq!(&webp_bytes[8..12], b"WEBP");
    }

    #[test]
    fn downscales_tall_portrait_image_preserving_aspect_ratio() {
        let img = ImageBuffer::from_pixel(1000, 3000, Rgba([244, 114, 182, 255]));
        let mut png_bytes = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();

        let (_webp, w, h, _hash) = process_background_to_webp(&png_bytes).unwrap();
        assert_eq!(w, 360);
        assert_eq!(h, 1080);
    }

    #[test]
    fn rejects_svg_and_gif_wallpapers() {
        assert!(
            process_background_to_webp(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>").is_err()
        );
        let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;";
        assert!(process_background_to_webp(gif).is_err());
    }
}
