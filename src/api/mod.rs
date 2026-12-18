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
pub mod contest_lock;
pub mod contests;
pub mod entity_lookup;
pub mod ide_cloud;
pub mod judge_watchdog;
pub mod managed_runners;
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
    handler::Handler,
    routing::{get, post, put},
};
use sqlx::PgPool;

pub fn create_api_router(pool: PgPool) -> Router {
    Router::new()
        .route(
            "/api/v2/site/config",
            get(crate::branding::get_public_site_config).with_state(pool.clone()),
        )
        .route(
            "/api/site/config",
            get(crate::branding::get_public_site_config).with_state(pool.clone()),
        )
        .route(
            "/api/v2/admin/branding",
            put(crate::branding::update_admin_branding).with_state(pool.clone()),
        )
        .route(
            "/api/admin/branding",
            put(crate::branding::update_admin_branding).with_state(pool.clone()),
        )
        .route(
            "/api/v2/admin/branding/upload",
            post(crate::branding::upload_branding_asset)
                .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
                .with_state(pool.clone()),
        )
        .route(
            "/api/admin/branding/upload",
            post(crate::branding::upload_branding_asset)
                .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
                .with_state(pool.clone()),
        )
        .route("/branding/{file}", get(crate::branding::serve_branding_asset))
        .route(
            "/logo.webp",
            get(|| crate::branding::serve_branding_asset(axum::extract::Path("logo.webp".to_string()))),
        )
        .route(
            "/og-image.png",
            get(|| crate::branding::serve_branding_asset(axum::extract::Path("og-image.png".to_string()))),
        )
        .route(
            "/favicon-32.png",
            get(|| crate::branding::serve_branding_asset(axum::extract::Path("favicon-32.png".to_string()))),
        )
        .route(
            "/apple-touch-icon.png",
            get(|| {
                crate::branding::serve_branding_asset(axum::extract::Path(
                    "apple-touch-icon.png".to_string(),
                ))
            }),
        )
        .route(
            "/icon-192.png",
            get(|| crate::branding::serve_branding_asset(axum::extract::Path("icon-192.png".to_string()))),
        )
        .route(
            "/icon-512.png",
            get(|| crate::branding::serve_branding_asset(axum::extract::Path("icon-512.png".to_string()))),
        )
        .route("/favicon.ico", get(crate::branding::serve_favicon_ico))
        .route(
            "/site.webmanifest",
            get(crate::branding::serve_site_manifest).with_state(pool.clone()),
        )
        .route(
            "/robots.txt",
            get(crate::seo::serve_robots_txt).with_state(pool.clone()),
        )
        .route(
            "/sitemap.xml",
            get(crate::seo::serve_sitemap_xml).with_state(pool.clone()),
        )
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
        .nest("/api", v2_routes::router(pool.clone()))
        .fallback_service(crate::seo::render_ssr_html.with_state(pool))
}
mod problem_access;
pub(crate) mod shortnames;
