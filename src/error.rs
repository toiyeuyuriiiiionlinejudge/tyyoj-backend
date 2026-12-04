//! Centralized HTTP error sanitization, response builders, serde deserialization
//! helpers, and bounded pagination utilities for Axum route handlers.

use axum::{
    extract::{rejection::JsonRejection, FromRequest, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

/// Maps standard HTTP status codes to safe, generic user-facing error messages.
///
/// # Arguments
/// * `status` - HTTP response status returned to the client.
///
/// # Returns
/// Static non-leaky error description suitable for public API responses.
pub fn generic_error_message(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "Invalid request. Please check your input and try again.",
        StatusCode::UNAUTHORIZED => "Please sign in to access this feature.",
        StatusCode::FORBIDDEN => "You do not have permission to perform this action.",
        StatusCode::NOT_FOUND => "The requested resource could not be found.",
        StatusCode::UNPROCESSABLE_ENTITY => {
            "Submitted data could not be processed. Please review your input."
        }
        StatusCode::TOO_MANY_REQUESTS => {
            "Too many requests. Please wait a moment before trying again."
        }
        StatusCode::INTERNAL_SERVER_ERROR
        | StatusCode::BAD_GATEWAY
        | StatusCode::SERVICE_UNAVAILABLE => {
            "An unexpected server error occurred. Please try again later."
        }
        _ => "An unexpected server error occurred. Please try again later.",
    }
}

/// Logs internal error details server-side via `tracing::error!` and returns
/// a sanitized JSON `{ "error": ... }` tuple preserving external status codes.
///
/// # Arguments
/// * `status` - HTTP status code sent in the response.
/// * `internal_log` - Detailed internal reason recorded only in server logs.
pub fn sanitized_error(
    status: StatusCode,
    internal_log: impl std::fmt::Display,
) -> (StatusCode, Json<Value>) {
    tracing::error!(status = %status, internal_detail = %internal_log, "API Error");
    (status, Json(json!({ "error": generic_error_message(status) })))
}

/// Converts [`sanitized_error`] directly into an Axum [`Response`].
pub fn err_resp(status: StatusCode, internal_log: impl std::fmt::Display) -> Response {
    sanitized_error(status, internal_log).into_response()
}

/// Builds a JSON `{ "error": msg }` [`Response`] with the given status code.
pub fn json_error_msg(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

/// Shorthand for a `400 Bad Request` JSON validation error response.
pub fn bad_req(msg: &str) -> Response {
    json_error_msg(StatusCode::BAD_REQUEST, msg)
}

/// Shorthand for a `403 Forbidden` JSON authorization error response.
pub fn forbidden(msg: &str) -> Response {
    json_error_msg(StatusCode::FORBIDDEN, msg)
}

/// Shorthand for a `404 Not Found` JSON error response.
pub fn not_found(msg: &str) -> Response {
    json_error_msg(StatusCode::NOT_FOUND, msg)
}

/// Deserializes an explicit JSON `null` as `Some(None)` while preserving
/// omitted fields as `None`, enabling partial PATCH-style nullable updates.
pub fn deserialize_double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

/// Computes normalized `(page, limit, offset)` pagination bounds.
///
/// # Arguments
/// * `page` - Requested 1-based page number (defaults to `1`, clamped >= `1`).
/// * `limit` - Requested page size (defaults to `default_limit`, clamped `1..=max_limit`).
/// * `default_limit` - Default rows returned when `limit` is omitted.
/// * `max_limit` - Maximum rows permitted per page.
///
/// # Returns
/// Tuple `(page, limit, offset)` ready to bind to SQL `LIMIT`/`OFFSET` clauses.
pub fn pagination_bounds(
    page: Option<i64>,
    limit: Option<i64>,
    default_limit: i64,
    max_limit: i64,
) -> (i64, i64, i64) {
    let resolved_page = page.unwrap_or(1).max(1);
    let resolved_limit = limit.unwrap_or(default_limit).clamp(1, max_limit);
    let offset = (resolved_page - 1) * resolved_limit;
    (resolved_page, resolved_limit, offset)
}

/// Wrapper around Axum's `Json` extractor that suppresses Serde parse details
/// and responds with [`sanitized_error`] instead of leaking field schemas.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppJson<T>(pub T);

impl<S, T> FromRequest<S> for AppJson<T>
where
    axum::Json<T>: FromRequest<S, Rejection = JsonRejection>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(AppJson(value)),
            Err(rejection) => {
                let status = rejection.status();
                Err(sanitized_error(status, rejection).into_response())
            }
        }
    }
}
