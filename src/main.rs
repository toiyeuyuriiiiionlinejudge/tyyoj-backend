//! Primary entrypoint for the TYYOJ backend API server: applies PostgreSQL
//! migrations, runs fixture seeding, spawns the TCP judge bridge and chunk
//! cleanup worker, and exposes Axum REST + rate-limited HTTP routes.

use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::info;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, format::Writer};
use tracing_subscriber::registry::LookupSpan;

mod api;
pub mod audit;
mod auth;
pub mod branding;
mod bridge;
mod db;
pub mod error;
pub mod ide_runner;
pub mod middleware;
pub mod permissions;
pub mod problems;
pub mod realtime;
pub mod security;
pub mod seo;
pub mod utils;

/// Visitor collecting tracing event fields into a JSON object map.
struct JsonFieldVisitor(serde_json::Map<String, serde_json::Value>);

impl tracing::field::Visit for JsonFieldVisitor {
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.0
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        self.0.insert(
            field.name().to_string(),
            serde_json::json!(value.to_string()),
        );
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(
            field.name().to_string(),
            serde_json::json!(format!("{:?}", value)),
        );
    }
}

/// Minimal single-line JSON log formatter emitting `timestamp`, `level`, `target`, and `fields`.
struct JsonLogFormatter;

impl<S, N> FormatEvent<S, N> for JsonLogFormatter
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut visitor = JsonFieldVisitor(serde_json::Map::new());
        event.record(&mut visitor);
        let meta = event.metadata();
        let line = serde_json::json!({
            "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "level": meta.level().as_str(),
            "target": meta.target(),
            "fields": visitor.0,
        });
        writeln!(writer, "{}", line)
    }
}

/// Initializes process tracing in either single-line JSON (`TYYOJ_LOG_FORMAT=json`) or default text mode.
fn init_tracing() {
    let use_json = std::env::var("TYYOJ_LOG_FORMAT")
        .map(|v| v.trim().eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    if use_json {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .event_format(JsonLogFormatter)
            .init();
    } else {
        tracing_subscriber::fmt::init();
    }
}

/// Resolves the PostgreSQL connection string from `TYYOJ_DATABASE_URL`, falling back to `DATABASE_URL`.
fn resolve_database_url() -> String {
    let non_empty = |key: &str| {
        std::env::var(key)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    non_empty("TYYOJ_DATABASE_URL")
        .or_else(|| non_empty("DATABASE_URL"))
        .unwrap_or_else(|| "postgres://tyyoj:tyyoj@localhost:5432/tyyoj".to_string())
}

/// Applies embedded SQLx schema migrations (`001_initial_schema.sql`).
async fn apply_migrations(pool: &sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();

    let args: Vec<String> = std::env::args().collect();
    let migrate_only = args.iter().any(|a| a == "--migrate-only");
    let seed_only = args.iter().any(|a| a == "--seed-only");

    info!("Starting Toi Yêu Yuri Online Judge (TYYOJ) Backend Service...");

    let runtime_env = api::v2_routes::current_tyyoj_env();
    info!(environment = %runtime_env, "TYYOJ runtime environment initialized");

    // Connect to PostgreSQL
    let database_url = resolve_database_url();

    // Refuse starting a test-mode server against the production/primary database
    let db_name = database_url
        .split('?')
        .next()
        .unwrap_or(&database_url)
        .rsplit('/')
        .next()
        .unwrap_or("");
    if runtime_env == "test" && db_name == "tyyoj" {
        return Err("Refusing to start backend with TYYOJ_ENV=test against primary database 'tyyoj'; use 'tyyoj_test'".into());
    }

    info!("Connecting to PostgreSQL database '{}'", db_name);
    let db_max_conns: u32 = std::env::var("TYYOJ_DB_MAX_CONNS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|v| v.clamp(5, 200))
        .unwrap_or(50);

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(db_max_conns)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .idle_timeout(std::time::Duration::from_secs(300))
        .connect(&database_url)
        .await?;

    // Run consolidated SQLx migration (`001_initial_schema.sql`)
    info!("Applying PostgreSQL SQLx migrations...");
    apply_migrations(&pool).await?;

    if let Err(e) = tokio::fs::create_dir_all(api::avatars::avatar_storage_dir()).await {
        tracing::warn!(error = %e, "Failed to pre-create avatar storage directory");
    }
    if let Err(e) = tokio::fs::create_dir_all(api::backgrounds::background_storage_dir()).await {
        tracing::warn!(error = %e, "Failed to pre-create background storage directory");
    }
    if let Err(e) = tokio::fs::create_dir_all(branding::branding_storage_dir()).await {
        tracing::warn!(error = %e, "Failed to pre-create branding storage directory");
    }

    branding::sync_env_config_defaults(&pool).await;

    if migrate_only && !seed_only {
        info!("Database migrations completed successfully (--migrate-only); exiting.");
        return Ok(());
    }

    // Seed fixtures (production owner-only or dev/test demo dataset)
    db::seed_database(&pool).await?;

    if seed_only {
        info!("Database migrations and seeding completed successfully (--seed-only); exiting.");
        return Ok(());
    }

    // Reset stale online markers left over from previous runs
    let _ = sqlx::query("UPDATE judge_judge SET online = FALSE, load = 0.0 WHERE online = TRUE")
        .execute(&pool)
        .await;
    let _ = sqlx::query(
        "UPDATE ide_runners SET is_online = FALSE, active_jobs = 0 WHERE is_online = TRUE OR active_jobs <> 0",
    )
    .execute(&pool)
    .await;

    // Background expired chunk upload session cleanup every 5 minutes
    let cleanup_pool = pool.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            interval.tick().await;
            api::uploads::purge_expired_upload_sessions(&cleanup_pool).await;
        }
    });

    // Start TCP Bridge listener for judges (default port 9999)
    let bridge_port: u16 = std::env::var("TYYOJ_BRIDGE_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(9999);
    let bridge_bind = format!("0.0.0.0:{}", bridge_port);
    let (bridge_server, mut events_rx, dispatcher) =
        bridge::BridgeServer::bind(&bridge_bind, pool.clone()).await?;
    bridge::set_judge_dispatcher(dispatcher);
    tokio::spawn(bridge_server.run());
    api::v2_routes::spawn_priority_job_scheduler(pool.clone());
    api::contests::spawn_contest_system_test_scheduler(pool.clone());
    api::judge_watchdog::spawn_judge_watchdog(pool.clone());
    api::managed_runners::spawn_ide_runner_watchdog(pool.clone());
    api::pvp::spawn_pvp_watchdog(pool.clone());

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
                            r#"
                            INSERT INTO judge_judge (
                                name, auth_key, auth_key_prefix, is_blocked, online, start_time, load,
                                auto_start_disabled_by_crash, last_crash_at, last_crash_reason, last_crash_error_id
                            )
                            VALUES ($1, '', 'env', FALSE, TRUE, NOW(), 0.0, FALSE, NULL, '', '')
                            ON CONFLICT (name) DO UPDATE SET
                                online = TRUE,
                                start_time = NOW(),
                                load = 0.0,
                                auto_start_disabled_by_crash = FALSE,
                                last_crash_at = NULL,
                                last_crash_reason = '',
                                last_crash_error_id = ''
                            "#,
                        )
                        .bind(jname)
                        .execute(&bridge_pool)
                        .await;
                        utils::redis_cache::set_judge_telemetry(jname, true, 0.0, 0.0).await;
                        realtime::emit_judge_status_snapshot(&bridge_pool, Some(jname), Some(true))
                            .await;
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
                            utils::redis_cache::set_judge_telemetry(jname, false, 0.0, 0.0).await;
                            realtime::emit_judge_status_snapshot(
                                &bridge_pool,
                                Some(jname),
                                Some(false),
                            )
                            .await;
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    // Build Axum HTTP router with all endpoints mounted under /api + global rate limiter + error logging/shaping
    let app = api::create_api_router(pool.clone())
        .layer(axum::middleware::from_fn_with_state(
            pool.clone(),
            middleware::rate_limit::rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            pool,
            middleware::error_logger::error_logger_middleware,
        ))
        .layer(axum::middleware::from_fn(
            |req: axum::extract::Request, next: axum::middleware::Next| async move {
                let private =
                    crate::permissions::extract_token_from_headers(req.headers()).is_some();
                let mut response = next.run(req).await;
                if private {
                    response.headers_mut().insert(
                        axum::http::header::CACHE_CONTROL,
                        axum::http::HeaderValue::from_static("private, no-store"),
                    );
                }
                response
            },
        ))
        .layer(tower_http::compression::CompressionLayer::new())
        .layer(tower_http::decompression::RequestDecompressionLayer::new())
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());

    // Listen on internal API port (default 8000, proxied via Nginx on port 7729)
    let api_port: u16 = std::env::var("TYYOJ_API_PORT")
        .or_else(|_| std::env::var("PORT"))
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(8000);
    let bind_addr: SocketAddr = format!("0.0.0.0:{}", api_port).parse().unwrap();
    info!("TYYOJ Backend HTTP API listening on {}", bind_addr);

    let listener = TcpListener::bind(bind_addr).await?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = terminate.recv() => {},
                _ = tokio::signal::ctrl_c() => {},
            }
            info!("Stopping HTTP listener and draining requests");
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn json_log_formatter_emits_single_line_json_fields() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer_buf = SharedBuf(Arc::clone(&buf));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .event_format(JsonLogFormatter)
            .with_writer(move || writer_buf.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(port = 7729, "hello json logs");
        });

        let raw = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert!(parsed.get("timestamp").and_then(|v| v.as_str()).is_some());
        assert_eq!(parsed.get("level").and_then(|v| v.as_str()), Some("INFO"));
        assert!(parsed.get("target").and_then(|v| v.as_str()).is_some());
        assert_eq!(parsed["fields"]["port"], serde_json::json!(7729));
        assert_eq!(
            parsed["fields"]["message"],
            serde_json::json!("hello json logs")
        );
    }
}
