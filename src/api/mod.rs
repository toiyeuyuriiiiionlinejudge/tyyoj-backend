pub mod admin_routes;
pub mod auth_routes;
pub mod contests;
pub mod media;
pub mod organizations;
pub mod polygon_routes;
pub mod problem_data;
pub mod problem_meta;
pub mod uploads;
pub mod user_settings;
pub mod v2_routes;

use axum::{
    extract::DefaultBodyLimit,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use sqlx::PgPool;

async fn api_fallback() -> impl IntoResponse {
    crate::error::sanitized_error(StatusCode::NOT_FOUND, "API route not found")
}

pub fn create_api_router(pool: PgPool) -> Router {
    Router::new()
        .route(
            "/api/media/upload",
            post(media::upload_media)
                .layer(DefaultBodyLimit::max(260 * 1024 * 1024))
                .with_state(pool.clone()),
        )
        .route(
            "/media/{id}",
            get(media::serve_media_file).with_state(pool.clone()),
        )
        .nest("/api/v2/admin", admin_routes::router(pool.clone()))
        .nest("/api/admin", admin_routes::router(pool.clone()))
        .nest("/api/v2", v2_routes::router(pool.clone()))
        .nest("/api/auth", auth_routes::router(pool.clone()))
        .nest("/api/v2/auth", auth_routes::router(pool.clone()))
        .nest("/api/problems", polygon_routes::router(pool.clone()))
        .nest("/api", v2_routes::router(pool))
        .fallback(api_fallback)
}
