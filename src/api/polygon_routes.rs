//! Legacy Codeforces/Polygon multipart package import endpoint (`/api/problems/import/polygon`).

use crate::permissions::AuthUser;
use axum::{
    Json, Router,
    extract::{Multipart, State},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
};
use sqlx::{PgPool, Row};

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/import/polygon", post(import_polygon))
        .with_state(pool)
}

async fn import_polygon(
    user: AuthUser,
    State(pool): State<PgPool>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    if !user.is_superuser
        && user.admin_tier != "owner"
        && user.admin_tier != "super_admin"
        && !user.has_perm("edit_all_problem")
        && !user.has_perm("edit_own_problem")
    {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Problem creation permission required to import Polygon packages",
        )
        .into_response();
    }

    let mut problem_code = String::new();
    let mut package_name = String::new();
    let mut zip_bytes: Vec<u8> = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        if name == "code" {
            problem_code = field.text().await.unwrap_or_default();
        } else if name == "package" || name == "file" {
            package_name = field.file_name().unwrap_or("polygon_pkg.zip").to_string();
            zip_bytes = field.bytes().await.unwrap_or_default().to_vec();
        }
    }

    if problem_code.is_empty() {
        problem_code = format!("polygon_imported_{}", user.id);
    }

    let clean_code = match crate::api::problem_meta::validate_code(&problem_code) {
        Ok(c) => c,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };
    if let Err(err) = crate::utils::sanitize::reject_script_injection(&package_name) {
        return err.into_response();
    }

    let mut expected = None;
    if let Ok(Some(existing)) = sqlx::query("SELECT id, author_id FROM problems WHERE code = $1")
        .bind(&clean_code)
        .fetch_optional(&pool)
        .await
    {
        let prob_id: i32 = existing.get("id");
        expected = Some(prob_id);
        let author_id: Option<i32> = existing.get("author_id");
        if !crate::api::problem_meta::can_user_edit_problem(&pool, prob_id, author_id, &user).await
        {
            return crate::error::sanitized_error(
                StatusCode::FORBIDDEN,
                "Permission denied to overwrite existing problem",
            )
            .into_response();
        }
    }

    let desc = format!(
        "Imported from Polygon package: {} ({} bytes)",
        crate::utils::sanitize::sanitize_rich_text(&package_name),
        zip_bytes.len()
    );

    let res = sqlx::query(
        r#"
        INSERT INTO problems (code, name, description, points, time_limit, memory_limit, is_public, author_id)
        VALUES ($1, $2, $3, 100, 1.0, 65536, FALSE, $4)
        ON CONFLICT (code) DO UPDATE
        SET description = EXCLUDED.description WHERE problems.id=$5
        "#,
    )
    .bind(&clean_code)
    .bind(format!("Polygon Problem: {}", clean_code))
    .bind(desc)
    .bind(user.id).bind(expected)
    .execute(&pool)
    .await;

    match res {
        Ok(r) if r.rows_affected() == 0 => StatusCode::CONFLICT.into_response(),
        Ok(_) => {
            crate::utils::redis_cache::invalidate_problem_cache(&clean_code).await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Successfully imported Polygon package for code {}", clean_code),
                "code": clean_code,
                "package_bytes": zip_bytes.len()
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!("Polygon import DB error: {}", e);
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}
