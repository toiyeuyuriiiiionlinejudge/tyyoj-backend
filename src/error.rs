use axum::{
    extract::{rejection::JsonRejection, FromRequest, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

/// Maps standard HTTP status codes to safe, generic user-facing error messages.
pub fn generic_error_message(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "Invalid request. Please check your input and try again.",
        StatusCode::UNAUTHORIZED => "Please sign in to access this feature.",
        StatusCode::FORBIDDEN => "You do not have permission to perform this action.",
        StatusCode::NOT_FOUND => "The requested resource could not be found.",
        StatusCode::UNPROCESSABLE_ENTITY => "Submitted data could not be processed. Please review your input.",
        StatusCode::TOO_MANY_REQUESTS => "Too many requests. Please wait a moment before trying again.",
        StatusCode::INTERNAL_SERVER_ERROR | StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE => {
            "An unexpected server error occurred. Please try again later."
        }
        _ => "An unexpected server error occurred. Please try again later.",
    }
}

/// Logs internal error details server-side via tracing::error! and returns a sanitized generic response.
pub fn sanitized_error(status: StatusCode, internal_log: impl std::fmt::Display) -> (StatusCode, Json<Value>) {
    tracing::error!(status = %status, internal_detail = %internal_log, "API Error");
    (status, Json(json!({ "error": generic_error_message(status) })))
}

/// A wrapper around Axum's Json extractor that suppresses Serde deserialization errors
/// and returns sanitized generic error responses.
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
