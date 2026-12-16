//! Authenticated User Avatar upload, 1:1 square crop + `min(dim, 512)` WebP
//! processing, deletion, and strict static WebP serving handlers.

use crate::error::{bad_req, err_resp, forbidden, not_found};
use crate::permissions::AuthUser;
use axum::{
    Json,
    body::Body,
    extract::{Multipart, Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use image::{DynamicImage, ImageFormat, ImageReader, imageops::FilterType};
use sqlx::PgPool;
use std::io::Cursor;
use std::path::PathBuf;

/// Maximum raw upload payload accepted for a user avatar (8 MiB).
pub const MAX_AVATAR_UPLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Maximum output square dimension enforced on server-processed WebP avatars.
pub const MAX_AVATAR_DIM: u32 = 512;
/// Upper bound on decoded source image dimensions to prevent decompression bombs.
const MAX_SOURCE_IMAGE_DIM: u32 = 12_000;
/// WebP lossy compression quality target (`0..=100`).
const AVATAR_WEBP_QUALITY: f32 = 85.0;

/// Resolves the filesystem directory where processed avatar `.webp` files reside.
///
/// Honors `TYYOJ_AVATARS_DIR` when configured; otherwise defaults to `/var/media/avatars`.
pub fn avatar_storage_dir() -> PathBuf {
    if let Ok(val) = std::env::var("TYYOJ_AVATARS_DIR") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from("/var/media/avatars")
}

/// Verifies magic bytes and explicitly rejects SVG, XML, and HTML polyglot payloads
/// before delegating decoding to `image`.
pub(crate) fn detect_safe_raster_format(
    bytes: &[u8],
    allow_gif: bool,
) -> Result<ImageFormat, &'static str> {
    if bytes.is_empty() {
        return Err("Image file is empty.");
    }

    let head_len = bytes.len().min(512);
    let head_lower = String::from_utf8_lossy(&bytes[..head_len])
        .trim_start()
        .to_ascii_lowercase();
    if head_lower.starts_with("<svg")
        || head_lower.starts_with("<?xml")
        || head_lower.starts_with("<!doctype")
        || head_lower.starts_with("<html")
        || head_lower.starts_with("<script")
        || head_lower.contains("<svg")
        || head_lower.contains("<script")
    {
        return Err("SVG, HTML, and XML payloads are strictly rejected.");
    }

    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Ok(ImageFormat::Png)
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Ok(ImageFormat::Jpeg)
    } else if allow_gif && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        Ok(ImageFormat::Gif)
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Ok(ImageFormat::WebP)
    } else if allow_gif {
        Err("Unsupported avatar image format. Allowed formats: PNG, JPEG, WebP, GIF.")
    } else {
        Err("Unsupported image format. Allowed formats: PNG, JPEG, WebP.")
    }
}

/// Decodes a verified raster image, strips all metadata, crops a 1:1 square
/// (`C = min(W, H)` centered or caller-specified square clamped within bounds),
/// resizes to `S = min(C, 512)` without upscaling, and encodes lossless-metadata WebP.
///
/// # Arguments
/// * `raw_bytes` - Raw image bytes verified against raster magic signatures.
/// * `crop` - Optional `(x, y, size)` square crop rectangle in source pixels.
///
/// # Returns
/// `(webp_bytes, final_square_dimension)` on success.
pub fn process_avatar_to_webp(
    raw_bytes: &[u8],
    crop: Option<(u32, u32, u32)>,
) -> Result<(Vec<u8>, u32), &'static str> {
    let format = detect_safe_raster_format(raw_bytes, true)?;

    let dim_reader = ImageReader::with_format(Cursor::new(raw_bytes), format);
    let (w, h) = dim_reader
        .into_dimensions()
        .map_err(|_| "Uploaded avatar could not be parsed as a valid raster image.")?;
    if w == 0 || h == 0 || w > MAX_SOURCE_IMAGE_DIM || h > MAX_SOURCE_IMAGE_DIM {
        return Err("Avatar image dimensions must be between 1x1 and 12000x12000 pixels.");
    }

    let decoded = ImageReader::with_format(Cursor::new(raw_bytes), format)
        .decode()
        .map_err(|_| "Uploaded avatar image is corrupt or unsupported.")?;
    // Extracting RGBA8 strips EXIF, IPTC, XMP, and arbitrary comment metadata chunks.
    let rgba_img = DynamicImage::ImageRgba8(decoded.to_rgba8());

    let (crop_x, crop_y, crop_size) = match crop {
        Some((rx, ry, rsize)) => {
            let x = rx.min(w.saturating_sub(1));
            let y = ry.min(h.saturating_sub(1));
            let max_avail = (w - x).min(h - y).max(1);
            let s = rsize.max(1).min(max_avail);
            (x, y, s)
        }
        None => {
            let s = w.min(h);
            ((w - s) / 2, (h - s) / 2, s)
        }
    };

    let cropped = rgba_img.crop_imm(crop_x, crop_y, crop_size, crop_size);
    let target_dim = crop_size.min(MAX_AVATAR_DIM);
    let final_img = if crop_size > target_dim {
        cropped.resize_exact(target_dim, target_dim, FilterType::Lanczos3)
    } else {
        cropped
    };

    let rgba_buf = final_img.to_rgba8();
    let encoded = webp::Encoder::from_rgba(rgba_buf.as_raw(), target_dim, target_dim)
        .encode(AVATAR_WEBP_QUALITY);
    Ok((encoded.to_vec(), target_dim))
}

fn avatar_file_path(dir: &std::path::Path, id: &str) -> PathBuf {
    let filename = format!("{}.webp", id);
    dir.join(filename)
}

async fn delete_avatar_file_if_valid(old_id: Option<&str>) {
    if let Some(id) = old_id
        && super::media::is_valid_hex64(id)
    {
        let dir = avatar_storage_dir();
        let old_path = avatar_file_path(&dir, id);
        let _ = tokio::fs::remove_file(old_path).await;
    }
}

/// `POST /api/v2/user/settings/avatar`
///
/// Accepts `multipart/form-data` with field `avatar` (max 8 MiB) plus optional
/// `crop_x`, `crop_y`, and `crop_size` integer coordinates, writes the server-cropped
/// WebP file to `/var/media/avatars/<64_char_id>.webp`, and updates `profiles`.
pub async fn upload_avatar(
    user: AuthUser,
    State(pool): State<PgPool>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    if user.is_banned {
        return forbidden("Banned accounts cannot update their profile avatar.");
    }

    let mut raw_bytes: Option<Vec<u8>> = None;
    let mut crop_x: Option<u32> = None;
    let mut crop_y: Option<u32> = None;
    let mut crop_size: Option<u32> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "avatar" => {
                let bytes = match field.bytes().await {
                    Ok(b) => b,
                    Err(_) => return bad_req("Failed to read uploaded avatar payload."),
                };
                if bytes.len() > MAX_AVATAR_UPLOAD_BYTES {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Json(serde_json::json!({ "error": "Avatar upload exceeds 8 MiB maximum limit." })),
                    )
                        .into_response();
                }
                raw_bytes = Some(bytes.to_vec());
            }
            "crop_x" | "crop_y" | "crop_size" => {
                if let Ok(text) = field.text().await {
                    let parsed = text.trim().parse::<u32>().ok();
                    match name.as_str() {
                        "crop_x" => crop_x = parsed,
                        "crop_y" => crop_y = parsed,
                        "crop_size" => crop_size = parsed,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let Some(bytes) = raw_bytes else {
        return bad_req("Missing required 'avatar' multipart field.");
    };
    let crop_opt = match (crop_x, crop_y, crop_size) {
        (Some(x), Some(y), Some(s)) => Some((x, y, s)),
        (None, None, None) => None,
        _ => {
            return bad_req(
                "Crop parameters crop_x, crop_y, and crop_size must all be valid non-negative integers.",
            );
        }
    };

    let processed =
        tokio::task::spawn_blocking(move || process_avatar_to_webp(&bytes, crop_opt)).await;
    let (webp_bytes, final_dim) = match processed {
        Ok(Ok(res)) => res,
        Ok(Err(msg)) => return bad_req(msg),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let storage_dir = avatar_storage_dir();
    if let Err(e) = tokio::fs::create_dir_all(&storage_dir).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let new_id = super::media::generate_hex64_id();
    let target_path = avatar_file_path(&storage_dir, &new_id);
    if let Err(e) = tokio::fs::write(&target_path, &webp_bytes).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let file_size = webp_bytes.len() as i64;
    let avatar_url = format!("/avatars/{}.webp", new_id);

    super::user_settings::ensure_profile_row(&pool, user.id).await;
    let old_id: Option<String> =
        sqlx::query_scalar("SELECT avatar_id FROM profiles WHERE user_id = $1")
            .bind(user.id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten()
            .flatten();

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            let _ = tokio::fs::remove_file(&target_path).await;
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    };

    if let Err(e) = sqlx::query(
        "INSERT INTO user_avatars (id, user_id, width, height, file_size) VALUES ($1, $2, $3, $3, $4)",
    )
    .bind(&new_id)
    .bind(user.id)
    .bind(final_dim as i32)
    .bind(file_size)
    .execute(&mut *tx)
    .await
    {
        let _ = tx.rollback().await;
        let _ = tokio::fs::remove_file(&target_path).await;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) =
        sqlx::query("UPDATE profiles SET avatar_id = $2, avatar_url = $3 WHERE user_id = $1")
            .bind(user.id)
            .bind(&new_id)
            .bind(&avatar_url)
            .execute(&mut *tx)
            .await
    {
        let _ = tx.rollback().await;
        let _ = tokio::fs::remove_file(&target_path).await;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Some(ref prev) = old_id {
        let _ = sqlx::query("DELETE FROM user_avatars WHERE id = $1")
            .bind(prev.trim())
            .execute(&mut *tx)
            .await;
    }

    if let Err(e) = tx.commit().await {
        let _ = tokio::fs::remove_file(&target_path).await;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    delete_avatar_file_if_valid(old_id.as_deref().map(str::trim)).await;

    Json(serde_json::json!({
        "status": "success",
        "avatar_id": new_id,
        "avatar_url": avatar_url,
        "width": final_dim,
        "height": final_dim,
        "format": "webp",
        "file_size": file_size,
    }))
    .into_response()
}

/// `DELETE /api/v2/user/settings/avatar`
///
/// Clears the authenticated user's custom avatar and removes the stored WebP file.
pub async fn delete_avatar(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    if user.is_banned {
        return forbidden("Banned accounts cannot modify their profile avatar.");
    }

    super::user_settings::ensure_profile_row(&pool, user.id).await;
    let old_id: Option<String> =
        sqlx::query_scalar("SELECT avatar_id FROM profiles WHERE user_id = $1")
            .bind(user.id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten()
            .flatten();

    if let Err(e) =
        sqlx::query("UPDATE profiles SET avatar_id = NULL, avatar_url = '' WHERE user_id = $1")
            .bind(user.id)
            .execute(&pool)
            .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let _ = sqlx::query("DELETE FROM user_avatars WHERE user_id = $1")
        .bind(user.id)
        .execute(&pool)
        .await;

    delete_avatar_file_if_valid(old_id.as_deref().map(str::trim)).await;

    Json(serde_json::json!({
        "status": "success",
        "avatar_url": ""
    }))
    .into_response()
}

/// `GET /avatars/{file}`
///
/// Validates exact `^[0-9a-f]{64}\.webp$` filename format, preventing path traversal,
/// and serves the processed avatar with `image/webp` and `X-Content-Type-Options: nosniff`.
pub async fn serve_avatar_file(Path(file): Path<String>) -> Response {
    let Some(id) = file.strip_suffix(".webp") else {
        return not_found("Avatar not found.");
    };
    if !super::media::is_valid_hex64(id) {
        return not_found("Avatar not found.");
    }

    let dir = avatar_storage_dir();
    let disk_path = avatar_file_path(&dir, id);
    let Ok(bytes) = tokio::fs::read(&disk_path).await else {
        return not_found("Avatar not found.");
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/webp")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_DISPOSITION,
            format!("inline; filename=\"{}.webp\"", id),
        )
        .header(header::CACHE_CONTROL, "public, max-age=604800, immutable")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgba};

    #[test]
    fn downscales_rectangular_image_to_512_square_webp() {
        let img = ImageBuffer::from_pixel(1200, 800, Rgba([225, 29, 72, 255]));
        let mut png_bytes = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();

        let (webp_bytes, dim) = process_avatar_to_webp(&png_bytes, None).unwrap();
        assert_eq!(dim, 512);
        assert!(webp_bytes.starts_with(b"RIFF"));
        assert_eq!(&webp_bytes[8..12], b"WEBP");

        let decoded = ImageReader::with_format(Cursor::new(&webp_bytes), ImageFormat::WebP)
            .decode()
            .unwrap();
        assert_eq!(decoded.width(), 512);
        assert_eq!(decoded.height(), 512);
    }

    #[test]
    fn small_rectangular_image_crops_without_upscaling() {
        let img = ImageBuffer::from_pixel(300, 200, Rgba([16, 185, 129, 255]));
        let mut jpg_bytes = Vec::new();
        DynamicImage::ImageRgb8(DynamicImage::ImageRgba8(img).to_rgb8())
            .write_to(&mut Cursor::new(&mut jpg_bytes), ImageFormat::Jpeg)
            .unwrap();

        let (webp_bytes, dim) = process_avatar_to_webp(&jpg_bytes, None).unwrap();
        assert_eq!(dim, 200);
        let decoded = ImageReader::with_format(Cursor::new(&webp_bytes), ImageFormat::WebP)
            .decode()
            .unwrap();
        assert_eq!(decoded.width(), 200);
        assert_eq!(decoded.height(), 200);
    }

    #[test]
    fn rejects_svg_and_html_polyglot_payloads() {
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
        assert!(process_avatar_to_webp(svg, None).is_err());
        let html = b"<html><script>alert(1)</script></html>";
        assert!(process_avatar_to_webp(html, None).is_err());
    }
}
