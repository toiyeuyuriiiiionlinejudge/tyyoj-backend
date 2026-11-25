use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::info;

mod api;
mod auth;
mod bridge;
mod db;
pub mod error;
pub mod ide_runner;
pub mod permissions;
pub mod problems;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    info!("Starting Toi Yêu Yuri Online Judge (TYYOJ) Backend Service...");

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
    let remediation_sql = include_str!("../migrations/002_remediation_schema.sql");
    sqlx::raw_sql(remediation_sql).execute(&pool).await?;
    let testcases_sql = include_str!("../migrations/003_submission_testcases.sql");
    sqlx::raw_sql(testcases_sql).execute(&pool).await?;
    let theme_sql = include_str!("../migrations/004_profile_theme.sql");
    sqlx::raw_sql(theme_sql).execute(&pool).await?;
    let judge_sql = include_str!("../migrations/005_judge_and_profile_lang.sql");
    sqlx::raw_sql(judge_sql).execute(&pool).await?;
    let content_translations_sql = include_str!("../migrations/006_content_translations.sql");
    sqlx::raw_sql(content_translations_sql).execute(&pool).await?;
    let full_problem_metadata_sql = include_str!("../migrations/007_full_problem_metadata.sql");
    sqlx::raw_sql(full_problem_metadata_sql).execute(&pool).await?;
    let problem_test_data_sql = include_str!("../migrations/008_problem_test_data.sql");
    sqlx::raw_sql(problem_test_data_sql).execute(&pool).await?;
    let full_orgs_sql = include_str!("../migrations/009_full_organizations.sql");
    sqlx::raw_sql(full_orgs_sql).execute(&pool).await?;
    let user_settings_sql = include_str!("../migrations/010_user_settings_and_custom_script.sql");
    sqlx::raw_sql(user_settings_sql).execute(&pool).await?;

    // Seed fixtures (demo.json, languages, navbar, admin user)
    db::seed_database(&pool).await?;

    // Start TCP Bridge listener for judges on port 9999
    let (bridge_server, _events_rx, dispatcher) = bridge::BridgeServer::bind("0.0.0.0:9999").await?;
    bridge::set_judge_dispatcher(dispatcher);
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
