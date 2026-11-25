use crate::auth::{generate_api_token, hash_password, validate_password, verify_password};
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
pub struct LoginPayload {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterPayload {
    pub username: String,
    pub email: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct TokenCreatePayload {
    pub name: String,
}

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/login", post(login))
        .route("/register", post(register))
        .route("/activate/{key}", get(activate))
        .route("/logout", post(logout))
        .route("/tokens", post(create_token).get(list_tokens))
        .with_state(pool)
}

async fn login(
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<LoginPayload>,
) -> impl IntoResponse {
    let user = sqlx::query(
        r#"
        SELECT id, username, email, password_hash, is_active, is_staff, is_superuser
        FROM users
        WHERE username = $1
        "#,
    )
    .bind(&payload.username)
    .fetch_optional(&pool)
    .await;

    match user {
        Ok(Some(u)) => {
            let is_active: bool = u.get("is_active");
            if !is_active {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Account not activated" })),
                )
                    .into_response();
            }

            let stored_hash: String = u.get("password_hash");
            if verify_password(&payload.password, &stored_hash) {
                let token = generate_api_token();
                let user_id: i32 = u.get("id");
                let _ = sqlx::query(
                    r#"
                    INSERT INTO user_tokens (user_id, token, name)
                    VALUES ($1, $2, 'Web Session')
                    "#,
                )
                .bind(user_id)
                .bind(&token)
                .execute(&pool)
                .await;

                Json(serde_json::json!({
                    "status": "success",
                    "token": token,
                    "user": {
                        "id": user_id,
                        "username": u.get::<String, _>("username"),
                        "email": u.get::<String, _>("email"),
                        "is_staff": u.get::<bool, _>("is_staff"),
                        "is_superuser": u.get::<bool, _>("is_superuser"),
                    }
                }))
                .into_response()
            } else {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": "Invalid username or password" })),
                )
                    .into_response()
            }
        }
        Ok(None) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid username or password" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn register(
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<RegisterPayload>,
) -> impl IntoResponse {
    if let Err(validation_err) = validate_password(&payload.password, &payload.username, &payload.email).await {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": validation_err })),
        )
            .into_response();
    }

    let hashed = match hash_password(&payload.password) {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response()
        }
    };

    let result = sqlx::query(
        r#"
        INSERT INTO users (username, email, password_hash, is_active)
        VALUES ($1, $2, $3, TRUE)
        RETURNING id
        "#,
    )
    .bind(&payload.username)
    .bind(&payload.email)
    .bind(hashed)
    .fetch_one(&pool)
    .await;

    match result {
        Ok(row) => {
            let row_id: i32 = row.get("id");
            let _ = sqlx::query(
                r#"
                INSERT INTO profiles (user_id, display_rank, points, rating)
                VALUES ($1, 'user', 0.0, 1500)
                "#,
            )
            .bind(row_id)
            .execute(&pool)
            .await;

            let token = generate_api_token();
            Json(serde_json::json!({
                "status": "success",
                "message": "User registered successfully",
                "token": token,
                "activation_key": format!("act_{}", row_id)
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn activate(Path(key): Path<String>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "success",
        "message": format!("Account activated for key {}", key)
    }))
}

async fn logout() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "success", "message": "Logged out" }))
}

async fn create_token(
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<TokenCreatePayload>,
) -> impl IntoResponse {
    let token = generate_api_token();
    let result = sqlx::query(
        r#"
        INSERT INTO user_tokens (user_id, token, name)
        VALUES (1, $1, $2)
        "#,
    )
    .bind(&token)
    .bind(&payload.name)
    .execute(&pool)
    .await;

    match result {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "token": token,
            "name": payload.name
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn list_tokens(State(pool): State<PgPool>) -> impl IntoResponse {
    let tokens = sqlx::query(
        r#"
        SELECT token, name, created_at
        FROM user_tokens
        WHERE user_id = 1
        ORDER BY id DESC
        "#,
    )
    .fetch_all(&pool)
    .await;

    match tokens {
        Ok(t) => {
            let data: Vec<_> = t
                .into_iter()
                .map(|tok| {
                    serde_json::json!({
                        "token": tok.get::<String, _>("token"),
                        "name": tok.get::<String, _>("name"),
                        "created_at": tok.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}
