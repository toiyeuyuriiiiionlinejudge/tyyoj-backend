//! Primary entrypoint for the TYYOJ backend API server: applies PostgreSQL
//! migrations, runs fixture seeding, spawns the TCP judge bridge and chunk
//! cleanup worker, and exposes Axum REST + rate-limited HTTP routes.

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
pub mod middleware;
pub mod permissions;
pub mod problems;
pub mod realtime;
pub mod security;
pub mod utils;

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
    let admin_media_sql = include_str!("../migrations/011_admin_tiers_and_media_library.sql");
    sqlx::raw_sql(admin_media_sql).execute(&pool).await?;
    let chunked_uploads_sql = include_str!("../migrations/012_chunked_uploads.sql");
    sqlx::raw_sql(chunked_uploads_sql).execute(&pool).await?;
    let full_contests_sql = include_str!("../migrations/013_full_contest_system.sql");
    sqlx::raw_sql(full_contests_sql).execute(&pool).await?;
    let user_avatars_sql = include_str!("../migrations/014_user_avatars.sql");
    sqlx::raw_sql(user_avatars_sql).execute(&pool).await?;
    let judge_prov_sql = include_str!("../migrations/015_judge_gui_provisioning.sql");
    sqlx::raw_sql(judge_prov_sql).execute(&pool).await?;

    if let Err(e) = tokio::fs::create_dir_all(api::avatars::avatar_storage_dir()).await {
        tracing::warn!(error = %e, "Failed to pre-create avatar storage directory");
    }

    // Background expired chunk upload session cleanup every 5 minutes
    let cleanup_pool = pool.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            interval.tick().await;
            api::uploads::purge_expired_upload_sessions(&cleanup_pool).await;
        }
    });

    // Seed fixtures (demo.json, languages, navbar, admin user)
    db::seed_database(&pool).await?;

    // Start TCP Bridge listener for judges on port 9999
    let (bridge_server, mut events_rx, dispatcher) =
        bridge::BridgeServer::bind("0.0.0.0:9999", pool.clone()).await?;
    bridge::set_judge_dispatcher(dispatcher);
    tokio::spawn(bridge_server.run());

    // Synchronize live judge connect/disconnect events with PostgreSQL & Socket.IO realtime rooms
    let bridge_pool = pool.clone();
    tokio::spawn(async move {
        use std::collections::HashMap;
        let mut active_counts: HashMap<String, usize> = HashMap::new();
        loop {
            match events_rx.recv().await {
                Ok(ev) => {
                    if let Some(jname) = ev.strip_prefix("judge_connected:") {
                        let count = active_counts.entry(jname.to_string()).or_insert(0);
                        *count += 1;
                        let _ = sqlx::query(
                            "UPDATE judge_judge SET online = TRUE, start_time = NOW(), load = 0.0 WHERE name = $1",
                        )
                        .bind(jname)
                        .execute(&bridge_pool)
                        .await;
                        realtime::emit_judge_status_snapshot(&bridge_pool, Some(jname), Some(true)).await;
                    } else if let Some(jname) = ev.strip_prefix("judge_disconnected:") {
                        let remaining = if let Some(c) = active_counts.get_mut(jname) {
                            *c = c.saturating_sub(1);
                            *c
                        } else {
                            0
                        };
                        if remaining == 0 {
                            let _ = sqlx::query(
                                "UPDATE judge_judge SET online = FALSE, load = 0.0 WHERE name = $1",
                            )
                            .bind(jname)
                            .execute(&bridge_pool)
                            .await;
                            realtime::emit_judge_status_snapshot(&bridge_pool, Some(jname), Some(false)).await;
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    // Build Axum HTTP router with all endpoints mounted under /api + global sliding-window rate limiter
    let app = api::create_api_router(pool.clone())
        .layer(axum::middleware::from_fn_with_state(
            pool,
            middleware::rate_limit::rate_limit_middleware,
        ))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());

    // Listen on internal port 8000 (proxied via Nginx on port 80)
    let bind_addr: SocketAddr = "0.0.0.0:8000".parse().unwrap();
    info!("TYYOJ Backend HTTP API listening on {}", bind_addr);

    let listener = TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
