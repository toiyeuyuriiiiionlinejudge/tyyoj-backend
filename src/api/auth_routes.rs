//! Authentication, registration, activation, API token minting, and session
//! cookie routes (`/api/auth/*`, `/api/v2/auth/*`).

use crate::auth::{generate_api_token, hash_password, validate_password, verify_password};
use crate::error::{json_error_msg, sanitized_error};
use crate::middleware::rate_limit::{
    check_account_lockout, clear_failed_login, record_failed_login,
};
use crate::permissions::{AuthUser, extract_token_from_headers};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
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

fn attach_session_cookie(
    resp: &mut axum::response::Response,
    headers: &HeaderMap,
    token: &str,
    max_age_secs: i64,
) {
    let cookie = build_session_cookie(headers, token, max_age_secs);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
}

fn is_valid_email(email: &str) -> bool {
    if email.is_empty()
        || email.chars().count() > 254
        || email.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

/// Request payload for `POST /api/auth/login` and `/api/v2/auth/login`.
#[derive(Debug, Deserialize)]
pub struct LoginPayload {
    pub username: String,
    pub password: String,
}

/// Request payload for `POST /api/auth/register` and `/api/v2/auth/register`.
#[derive(Debug, Deserialize)]
pub struct RegisterPayload {
    pub username: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub confirm_password: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
}

/// Request payload for `POST /api/auth/tokens`.
#[derive(Debug, Deserialize)]
pub struct TokenCreatePayload {
    pub name: String,
}

/// Builds the `/api/auth` and `/api/v2/auth` sub-router.
pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/login", post(login))
        .route("/register", post(register))
        .route("/activate/{key}", get(activate))
        .route("/logout", post(logout))
        .route("/tokens", post(create_token).get(list_tokens))
        .route("/verification-status", get(verification_status))
        .route(
            "/verification/smtp/request",
            post(request_smtp_verification),
        )
        .with_state(pool)
}

/// Authenticates a user by username and raw password, returning a bearer token
/// and `tyyoj_session` `HttpOnly` cookie.
pub(crate) async fn login(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<LoginPayload>,
) -> axum::response::Response {
    let username_trimmed = payload.username.trim();
    if username_trimmed.is_empty() {
        return json_error_msg(StatusCode::UNAUTHORIZED, "Invalid username or password");
    }

    if let Some(retry_after) = check_account_lockout(username_trimmed).await {
        let mut resp = json_error_msg(
            StatusCode::TOO_MANY_REQUESTS,
            "Account temporarily locked due to repeated failed logins",
        );
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }

    let user = sqlx::query(
        r#"
        SELECT u.id, u.username, u.email, u.password_hash, u.is_active, u.is_banned, u.is_staff, u.is_superuser,
               u.is_verified, u.verified_at, COALESCE(u.verified_method, '') AS verified_method,
               COALESCE(u.admin_tier, 'none') AS admin_tier, u.media_quota_bytes, u.storage_quota_bytes,
               COALESCE(p.rating, 0) AS rating,
               COALESCE(p.ip_allowlist, '') AS ip_allowlist
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        WHERE u.username = $1
        "#,
    )
    .bind(username_trimmed)
    .fetch_optional(&pool)
    .await;

    match user {
        Ok(Some(u)) => {
            let is_active: bool = u.get("is_active");
            if !is_active {
                return json_error_msg(StatusCode::FORBIDDEN, "Account not activated");
            }
            let is_banned: bool = u.get("is_banned");
            if is_banned {
                return json_error_msg(StatusCode::FORBIDDEN, "Account is banned");
            }
            let client_ip = crate::permissions::extract_client_ip(&headers);
            let ip_allowlist: String = u.get("ip_allowlist");
            if !crate::permissions::ip_matches_allowlist(client_ip.as_deref(), &ip_allowlist) {
                return json_error_msg(
                    StatusCode::FORBIDDEN,
                    "Access denied: client IP is not in account allowlist",
                );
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
                    return sanitized_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Session creation failed",
                    )
                    .into_response();
                }

                let _ = sqlx::query("UPDATE users SET last_login = NOW() WHERE id = $1")
                    .bind(user_id)
                    .execute(&pool)
                    .await;
                let ip_val = client_ip.unwrap_or_default();
                let _ = sqlx::query(
                    r#"
                    UPDATE profiles
                    SET last_access_time = NOW(),
                        last_ip = CASE WHEN $2 <> '' THEN $2 ELSE last_ip END
                    WHERE user_id = $1
                    "#,
                )
                .bind(user_id)
                .bind(&ip_val)
                .execute(&pool)
                .await;

                let mut resp = Json(serde_json::json!({
                    "status": "success",
                    "token": token,
                    "user": {
                        "id": user_id,
                        "username": u.get::<String, _>("username"),
                        "email": u.get::<String, _>("email"),
                        "is_staff": u.get::<bool, _>("is_staff"),
                        "is_superuser": u.get::<bool, _>("is_superuser"),
                        "is_verified": u.get::<bool, _>("is_verified"),
                        "verified_at": u.get::<Option<chrono::DateTime<chrono::Utc>>, _>("verified_at"),
                        "verified_method": u.get::<String, _>("verified_method"),
                        "admin_tier": u.get::<String, _>("admin_tier"),
                        "media_quota_bytes": u.get::<Option<i64>, _>("storage_quota_bytes").or_else(|| u.get::<Option<i64>, _>("media_quota_bytes")),
                        "rating": u.get::<i32, _>("rating"),
                    }
                }))
                .into_response();
                attach_session_cookie(&mut resp, &headers, &token, 2_592_000);
                resp
            } else {
                record_failed_login(username_trimmed).await;
                json_error_msg(StatusCode::UNAUTHORIZED, "Invalid username or password")
            }
        }
        Ok(None) => {
            record_failed_login(username_trimmed).await;
            json_error_msg(StatusCode::UNAUTHORIZED, "Invalid username or password")
        }
        Err(e) => {
            tracing::error!("Login DB query failed: {}", e);
            sanitized_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication service unavailable",
            )
            .into_response()
        }
    }
}

/// Registers a new user account when public registration is open, persists profile
/// and session token records, and sets the `tyyoj_session` `HttpOnly` cookie.
pub(crate) async fn register(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<RegisterPayload>,
) -> axum::response::Response {
    if !super::admin_routes::is_registration_open(&pool).await {
        return json_error_msg(
            StatusCode::FORBIDDEN,
            "Public account registration is currently disabled.",
        );
    }

    let clean_username = payload.username.trim();
    let clean_email = payload.email.trim();
    let clean_first = payload.first_name.as_deref().map(str::trim).unwrap_or("");
    let clean_last = payload.last_name.as_deref().map(str::trim).unwrap_or("");

    // Never run script-injection sanitization on raw passwords so special characters remain valid.
    for field in [clean_username, clean_email, clean_first, clean_last] {
        if let Err(err) = crate::utils::sanitize::reject_script_injection(field) {
            return err.into_response();
        }
    }

    if clean_username.is_empty()
        || clean_username.chars().count() > 150
        || clean_username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return json_error_msg(
            StatusCode::BAD_REQUEST,
            "Username must be 1 to 150 non-whitespace characters.",
        );
    }
    if clean_first.chars().count() > 150 || clean_last.chars().count() > 150 {
        return json_error_msg(
            StatusCode::BAD_REQUEST,
            "First name and last name must be at most 150 characters.",
        );
    }
    if !is_valid_email(clean_email) {
        return json_error_msg(
            StatusCode::BAD_REQUEST,
            "Please enter a valid email address.",
        );
    }
    if let Some(ref cp) = payload.confirm_password
        && cp != &payload.password
    {
        return json_error_msg(StatusCode::BAD_REQUEST, "Passwords do not match.");
    }

    if let Err(validation_err) =
        validate_password(&payload.password, clean_username, clean_email).await
    {
        return json_error_msg(StatusCode::BAD_REQUEST, validation_err);
    }

    let dup_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($2))",
    )
    .bind(clean_username)
    .bind(clean_email)
    .fetch_one(&pool)
    .await
    .unwrap_or(false);
    if dup_exists {
        return json_error_msg(StatusCode::BAD_REQUEST, "Username or email already exists.");
    }

    let hashed = match hash_password(&payload.password) {
        Ok(h) => h,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let row = match sqlx::query(
        r#"
        INSERT INTO users (username, email, password_hash, first_name, last_name, is_active)
        VALUES ($1, $2, $3, $4, $5, TRUE)
        RETURNING id
        "#,
    )
    .bind(clean_username)
    .bind(clean_email)
    .bind(&hashed)
    .bind(clean_first)
    .bind(clean_last)
    .fetch_one(&mut *tx)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            let is_unique = matches!(
                &e,
                sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505")
            );
            if is_unique {
                return json_error_msg(
                    StatusCode::BAD_REQUEST,
                    "Username or email already exists.",
                );
            }
            tracing::warn!("User registration failed: {}", e);
            return sanitized_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Registration failed due to a database error",
            )
            .into_response();
        }
    };

    let row_id: i32 = row.get("id");
    let default_math_engine = crate::branding::default_math_engine(&pool).await;
    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO profiles (user_id, display_rank, points, rating, math_engine)
        VALUES ($1, 'user', 0.0, 0, $2)
        ON CONFLICT (user_id) DO NOTHING
        "#,
    )
    .bind(row_id)
    .bind(default_math_engine)
    .execute(&mut *tx)
    .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let token = generate_api_token();
    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO user_tokens (user_id, token, name)
        VALUES ($1, $2, 'web-session')
        "#,
    )
    .bind(row_id)
    .bind(&token)
    .execute(&mut *tx)
    .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    if let Err(e) = tx.commit().await {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let mut resp = Json(serde_json::json!({
        "status": "success",
        "message": "User registered successfully",
        "token": token,
        "activation_key": format!("act_{}", row_id),
        "user": {
            "id": row_id,
            "username": clean_username,
            "email": clean_email,
            "first_name": clean_first,
            "last_name": clean_last,
            "is_staff": false,
            "is_superuser": false,
            "is_verified": false,
            "verified_at": null,
            "verified_method": "",
            "is_active": true,
            "is_banned": false,
            "is_muted": false,
            "admin_tier": "none",
            "rating": 0
        }
    }))
    .into_response();
    attach_session_cookie(&mut resp, &headers, &token, 2_592_000);
    resp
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
        crate::utils::redis_cache::revoke_token(&token, 86400 * 30).await;
    }
    let mut resp =
        Json(serde_json::json!({ "status": "success", "message": "Logged out" })).into_response();
    attach_session_cookie(&mut resp, &headers, "", 0);
    resp
}

async fn create_token(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<TokenCreatePayload>,
) -> axum::response::Response {
    let clean_name = payload.name.trim();
    if clean_name.is_empty() || clean_name.len() > 80 {
        return sanitized_error(
            StatusCode::BAD_REQUEST,
            "Token name must be 1..80 characters",
        )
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
            sanitized_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to create API token",
            )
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
            sanitized_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to list API tokens",
            )
            .into_response()
        }
    }
}

/// `GET /api/v2/auth/verification-status` — returns caller Verified status, storage quota, and SMTP placeholder state.
async fn verification_status(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let mut inner = super::media::fetch_user_media_quota_summary(&pool, &user).await;
    let smtp_status = inner
        .get("smtp_status")
        .and_then(|v| v.as_str())
        .unwrap_or(tyyoj_shared::SMTP_VERIFICATION_STATUS_IN_DEVELOPMENT)
        .to_string();
    let smtp_obj = serde_json::json!({
        "available": false,
        "status": smtp_status,
    });
    if let Some(obj) = inner.as_object_mut() {
        obj.insert("smtp_verification".into(), smtp_obj.clone());
    }

    Json(serde_json::json!({
        "status": "success",
        "is_verified": inner.get("is_verified").cloned().unwrap_or(serde_json::json!(user.is_verified)),
        "verified_at": inner.get("verified_at").cloned().unwrap_or(serde_json::Value::Null),
        "verified_method": inner.get("verified_method").cloned().unwrap_or(serde_json::json!("")),
        "smtp_status": smtp_status,
        "smtp_verification": smtp_obj,
        "is_unlimited": inner.get("is_unlimited").cloned().unwrap_or(serde_json::json!(false)),
        "can_upload": inner.get("can_upload").cloned().unwrap_or(serde_json::json!(false)),
        "used_bytes": inner.get("used_bytes").cloned().unwrap_or(serde_json::json!(0)),
        "quota_bytes": inner.get("quota_bytes").cloned().unwrap_or(serde_json::Value::Null),
        "remaining_bytes": inner.get("remaining_bytes").cloned().unwrap_or(serde_json::Value::Null),
        "data": inner,
    }))
    .into_response()
}

/// `POST /api/v2/auth/verification/smtp/request` — SMTP verification placeholder (`501 Not Implemented`).
async fn request_smtp_verification(
    _user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let smtp_status = super::media::get_smtp_verification_status(&pool).await;
    let msg = "Email (SMTP) verification is currently in development. Administrators can verify accounts manually.";
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({
            "code": "SMTP_VERIFICATION_IN_DEVELOPMENT",
            "status": smtp_status,
            "smtp_status": smtp_status,
            "available": false,
            "message": msg,
            "error": msg,
        })),
    )
        .into_response()
}
