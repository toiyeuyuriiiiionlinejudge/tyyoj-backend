use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use sqlx::{PgPool, Row};

#[derive(Debug, Deserialize)]
pub struct ImpersonatePayload {
    pub target_username: String,
}

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/impersonate", post(impersonate))
        .route("/rejudge/{id}", post(rejudge))
        .route("/system", get(system_info))
        .with_state(pool)
}

async fn impersonate(
    State(pool): State<PgPool>,
    Json(payload): Json<ImpersonatePayload>,
) -> impl IntoResponse {
    let target = sqlx::query(
        r#"
        SELECT id, username, email, is_staff, is_superuser
        FROM users
        WHERE username = $1
        "#,
    )
    .bind(&payload.target_username)
    .fetch_optional(&pool)
    .await;

    match target {
        Ok(Some(u)) => Json(serde_json::json!({
            "status": "success",
            "message": format!("Impersonating user {}", u.get::<String, _>("username")),
            "impersonated_user": {
                "id": u.get::<i32, _>("id"),
                "username": u.get::<String, _>("username"),
                "email": u.get::<String, _>("email"),
                "is_staff": u.get::<bool, _>("is_staff")
            }
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Target user not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn rejudge(State(pool): State<PgPool>, Path(id): Path<i32>) -> impl IntoResponse {
    let result = sqlx::query(
        r#"
        UPDATE submissions
        SET verdict = 'QU', points = 0.0, time_taken = 0.0, memory_taken = 0
        WHERE id = $1
        "#,
    )
    .bind(id)
    .execute(&pool)
    .await;

    match result {
        Ok(res) if res.rows_affected() > 0 => Json(serde_json::json!({
            "status": "success",
            "message": format!("Submission {} queued for rejudging", id)
        }))
        .into_response(),
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn system_info() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "online",
        "service": "tyyoj-backend",
        "version": "0.1.0",
        "runtime": "Rust 1.100.0 (edition 2024)",
        "framework": "Axum 0.8",
        "database": "PostgreSQL 17/18/19",
        "bridge_port": 9999,
    }))
}
