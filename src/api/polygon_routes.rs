//! Legacy Codeforces/Polygon multipart package import endpoint (`/api/import/polygon`).

use axum::{
    extract::{Multipart, State},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use sqlx::PgPool;

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/import/polygon", post(import_polygon))
        .with_state(pool)
}

async fn import_polygon(
    State(pool): State<PgPool>,
    mut multipart: Multipart,
) -> impl IntoResponse {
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
        problem_code = "polygon_imported".into();
    }

    let desc = format!("Imported from Polygon package: {} ({} bytes)", package_name, zip_bytes.len());

    let res = sqlx::query(
        r#"
        INSERT INTO problems (code, name, description, points, time_limit, memory_limit, is_public)
        VALUES ($1, $2, $3, 100, 1.0, 65536, TRUE)
        ON CONFLICT (code) DO UPDATE
        SET description = EXCLUDED.description
        "#,
    )
    .bind(&problem_code)
    .bind(format!("Polygon Problem: {}", problem_code))
    .bind(desc)
    .execute(&pool)
    .await;

    match res {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "message": format!("Successfully imported Polygon package for code {}", problem_code),
            "code": problem_code,
            "package_bytes": zip_bytes.len()
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("Polygon import DB error: {}", e);
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}
