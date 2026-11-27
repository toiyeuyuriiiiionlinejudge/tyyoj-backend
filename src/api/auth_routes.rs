//! Authentication, registration, activation, API token minting, and session
//! cookie routes (`/api/auth/*`, `/api/v2/auth/*`).

use crate::auth::{generate_api_token, hash_password, validate_password, verify_password};
use crate::error::sanitized_error;
use crate::middleware::rate_limit::{check_account_lockout, clear_failed_login, record_failed_login};
use crate::permissions::{extract_token_from_headers, AuthUser};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use sqlx::{PgPool, Row};

fn build_session_cookie(headers: &HeaderMap, token: &str, max_age_secs: i64) -> String {
    let is_https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("https"))
        .unwrap_or(false);
    let secure_attr = if is_https { "; Secure" } else { "" };
    format!(
        "tyyoj_session={}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{}",
        token, max_age_secs, secure_attr
    )
}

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
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<LoginPayload>,
) -> axum::response::Response {
    let username_trimmed = payload.username.trim();
    if username_trimmed.is_empty() {
        return sanitized_error(StatusCode::UNAUTHORIZED, "Invalid username or password").into_response();
    }

    if let Some(retry_after) = check_account_lockout(username_trimmed).await {
        let mut resp = sanitized_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Account temporarily locked due to repeated failed logins",
        )
        .into_response();
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }

    let user = sqlx::query(
        r#"
        SELECT id, username, email, password_hash, is_active, is_staff, is_superuser,
               COALESCE(admin_tier, 'none') AS admin_tier, media_quota_bytes
        FROM users
        WHERE username = $1
        "#,
    )
    .bind(username_trimmed)
    .fetch_optional(&pool)
    .await;

    match user {
        Ok(Some(u)) => {
            let is_active: bool = u.get("is_active");
            if !is_active {
                return sanitized_error(StatusCode::FORBIDDEN, "Account not activated").into_response();
            }

            let stored_hash: String = u.get("password_hash");
            if verify_password(&payload.password, &stored_hash) {
                clear_failed_login(username_trimmed).await;
                let token = generate_api_token();
                let user_id: i32 = u.get("id");
                if let Err(e) = sqlx::query(
                    r#"
                    INSERT INTO user_tokens (user_id, token, name)
                    VALUES ($1, $2, 'Web Session')
                    "#,
                )
                .bind(user_id)
                .bind(&token)
                .execute(&pool)
                .await
                {
                    tracing::error!("Failed to create web session token: {}", e);
                    return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Session creation failed").into_response();
                }

                let mut resp = Json(serde_json::json!({
                    "status": "success",
                    "token": token,
                    "user": {
                        "id": user_id,
                        "username": u.get::<String, _>("username"),
                        "email": u.get::<String, _>("email"),
                        "is_staff": u.get::<bool, _>("is_staff"),
                        "is_superuser": u.get::<bool, _>("is_superuser"),
                        "admin_tier": u.get::<String, _>("admin_tier"),
                        "media_quota_bytes": u.get::<Option<i64>, _>("media_quota_bytes"),
                    }
                }))
                .into_response();
                let cookie = build_session_cookie(&headers, &token, 2_592_000);
                if let Ok(hv) = HeaderValue::from_str(&cookie) {
                    resp.headers_mut().insert(header::SET_COOKIE, hv);
                }
                resp
            } else {
                record_failed_login(username_trimmed).await;
                sanitized_error(StatusCode::UNAUTHORIZED, "Invalid username or password").into_response()
            }
        }
        Ok(None) => {
            record_failed_login(username_trimmed).await;
            sanitized_error(StatusCode::UNAUTHORIZED, "Invalid username or password").into_response()
        }
        Err(e) => {
            tracing::error!("Login DB query failed: {}", e);
            sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Authentication service unavailable").into_response()
        }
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
        Err(e) => {
            tracing::warn!("User registration failed: {}", e);
            sanitized_error(
                StatusCode::BAD_REQUEST,
                "Registration failed: username or email is unavailable",
            )
            .into_response()
        }
    }
}

async fn activate(Path(_key): Path<String>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "success",
        "message": "Account activation processed"
    }))
}

async fn logout(State(pool): State<PgPool>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(token) = extract_token_from_headers(&headers) {
        let _ = sqlx::query("DELETE FROM user_tokens WHERE token = $1")
            .bind(&token)
            .execute(&pool)
            .await;
    }
    let mut resp = Json(serde_json::json!({ "status": "success", "message": "Logged out" }))
        .into_response();
    let clear_cookie = build_session_cookie(&headers, "", 0);
    if let Ok(hv) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn create_token(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<TokenCreatePayload>,
) -> axum::response::Response {
    let clean_name = payload.name.trim();
    if clean_name.is_empty() || clean_name.len() > 80 {
        return sanitized_error(StatusCode::BAD_REQUEST, "Token name must be 1..80 characters")
            .into_response();
    }
    let token = generate_api_token();
    let result = sqlx::query(
        r#"
        INSERT INTO user_tokens (user_id, token, name)
        VALUES ($1, $2, $3)
        "#,
    )
    .bind(user.id)
    .bind(&token)
    .bind(clean_name)
    .execute(&pool)
    .await;

    match result {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "token": token,
            "name": clean_name
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("Failed to create API token for user {}: {}", user.id, e);
            sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to create API token")
                .into_response()
        }
    }
}

async fn list_tokens(user: AuthUser, State(pool): State<PgPool>) -> axum::response::Response {
    let tokens = sqlx::query(
        r#"
        SELECT id, name, created_at
        FROM user_tokens
        WHERE user_id = $1
        ORDER BY id DESC
        "#,
    )
    .bind(user.id)
    .fetch_all(&pool)
    .await;

    match tokens {
        Ok(t) => {
            let data: Vec<_> = t
                .into_iter()
                .map(|tok| {
                    serde_json::json!({
                        "id": tok.get::<i32, _>("id"),
                        "name": tok.get::<String, _>("name"),
                        "created_at": tok.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => {
            tracing::error!("Failed to list API tokens for user {}: {}", user.id, e);
            sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to list API tokens")
                .into_response()
        }
    }
}
