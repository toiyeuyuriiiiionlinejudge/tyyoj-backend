pub mod admin_routes;
pub mod auth_routes;
pub mod polygon_routes;
pub mod v2_routes;

use axum::Router;
use sqlx::PgPool;

pub fn create_api_router(pool: PgPool) -> Router {
    Router::new()
        .nest("/api/v2", v2_routes::router(pool.clone()))
        .nest("/api/auth", auth_routes::router(pool.clone()))
        .nest("/api/admin", admin_routes::router(pool.clone()))
        .nest("/api/problems", polygon_routes::router(pool))
}
