use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::info;

mod api;
mod auth;
mod bridge;
mod db;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    info!("Starting Toi Yêu Yuriiiii Online Judge (TYYOJ) Backend Service...");

    // Connect to PostgreSQL
    let database_url = std::env::var("TYYOJ_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://tyyoj:tyyoj@localhost:5432/tyyoj".to_string());
    
    info!("Connecting to PostgreSQL database at {}", database_url);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(20)
        .connect(&database_url)
        .await?;

    // Run SQL migrations via raw sql
    info!("Applying PostgreSQL migrations...");
    let schema_sql = include_str!("../migrations/001_initial_schema.sql");
    sqlx::raw_sql(schema_sql).execute(&pool).await?;

    // Seed fixtures (demo.json, languages, navbar, admin user)
    db::seed_database(&pool).await?;

    // Start TCP Bridge listener for judges on port 9999
    let (bridge_server, _events_rx) = bridge::BridgeServer::bind("0.0.0.0:9999").await?;
    tokio::spawn(bridge_server.run());

    // Build Axum HTTP router with all endpoints mounted under /api
    let app = api::create_api_router(pool)
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());

    // Listen on internal port 8000 (proxied via Nginx on port 80)
    let bind_addr: SocketAddr = "0.0.0.0:8000".parse().unwrap();
    info!("TYYOJ Backend HTTP API listening on {}", bind_addr);

    let listener = TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
