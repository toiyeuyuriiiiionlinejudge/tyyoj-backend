//! Top-level Axum router assembly composing authentication, public v2 API,
//! admin hierarchy, media library, chunked uploads, and fallback handlers.

pub mod admin_routes;
pub mod admin_users;
pub mod audit_logs;
pub mod auth_routes;
pub mod avatars;
pub mod backgrounds;
pub mod blog;
pub mod chat;
pub mod cloudflared;
pub mod contests;
pub mod entity_lookup;
pub mod ide_cloud;
pub mod judge_watchdog;
pub mod media;
pub mod organizations;
pub mod podman_socket;
pub mod podman_util;
pub mod polygon_routes;
pub mod problem_data;
pub mod problem_meta;
pub mod pvp;
pub mod system_logs;
pub mod uploads;
pub mod user_settings;
pub mod v2_routes;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post, put},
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
        .route("/avatars/{file}", get(avatars::serve_avatar_file))
        .route(
            "/backgrounds/{file}",
            get(backgrounds::serve_background_file),
        )
        .route(
            "/api/v2/me/background",
            post(backgrounds::upload_background)
                .delete(backgrounds::delete_background)
                .layer(DefaultBodyLimit::max(9 * 1024 * 1024))
                .with_state(pool.clone()),
        )
        .route(
            "/api/me/background",
            post(backgrounds::upload_background)
                .delete(backgrounds::delete_background)
                .layer(DefaultBodyLimit::max(9 * 1024 * 1024))
                .with_state(pool.clone()),
        )
        .route(
            "/api/v2/me/background/settings",
            put(backgrounds::update_background_settings).with_state(pool.clone()),
        )
        .route(
            "/api/me/background/settings",
            put(backgrounds::update_background_settings).with_state(pool.clone()),
        )
        .route(
            "/api/v2/user/settings/avatar",
            post(avatars::upload_avatar)
                .delete(avatars::delete_avatar)
                .layer(DefaultBodyLimit::max(9 * 1024 * 1024))
                .with_state(pool.clone()),
        )
        .route(
            "/api/user/settings/avatar",
            post(avatars::upload_avatar)
                .delete(avatars::delete_avatar)
                .layer(DefaultBodyLimit::max(9 * 1024 * 1024))
                .with_state(pool.clone()),
        )
        .route(
            "/api/v2/client-errors",
            post(system_logs::record_client_error).with_state(pool.clone()),
        )
        .route(
            "/api/client-errors",
            post(system_logs::record_client_error).with_state(pool.clone()),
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
mod problem_access;
mod shortnames;
