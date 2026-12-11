//! Primary entrypoint for the TYYOJ backend API server: applies PostgreSQL
//! migrations, runs fixture seeding, spawns the TCP judge bridge and chunk
//! cleanup worker, and exposes Axum REST + rate-limited HTTP routes.

use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::info;
use tracing_subscriber::fmt::{format::Writer, FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

mod api;
pub mod audit;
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

/// Visitor collecting tracing event fields into a JSON object map.
struct JsonFieldVisitor(serde_json::Map<String, serde_json::Value>);

impl tracing::field::Visit for JsonFieldVisitor {
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.0.insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0.insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        self.0
            .insert(field.name().to_string(), serde_json::json!(value.to_string()));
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

/// Known immutable SHA-384 digests of prior `001_consolidated_schema.sql` baselines
/// (pre-012 `rating DEFAULT 1500`, pre-013 `difficulty_rating DEFAULT 800`,
/// pre-014 pretest schema, pre-015 judge auto-start circuit breaker schema,
/// pre-016 admin audit logs schema, pre-017 PvP & Daily Check-In schema,
/// pre-018 PvP ready-check schema, and pre-019 Verified/Media/Chat schema).
const LEGACY_CONSOLIDATED_SCHEMA_SHA384_LIST: [[u8; 48]; 8] = [
    [
        0x21, 0x20, 0x5d, 0xde, 0x5f, 0xfa, 0x2a, 0xcc,
        0xf5, 0x68, 0x13, 0xa8, 0x43, 0xa1, 0xc4, 0x7a,
        0xb6, 0x9d, 0x6c, 0x4a, 0xd6, 0xaf, 0x47, 0xb1,
        0x9e, 0xd2, 0x01, 0x82, 0x98, 0x26, 0x42, 0x5c,
        0x17, 0x44, 0x8c, 0xb7, 0x14, 0xf6, 0x7c, 0x3b,
        0x8b, 0x47, 0x0c, 0x3a, 0x95, 0x15, 0x43, 0x04,
    ],
    [
        0x32, 0xf8, 0x61, 0x4e, 0x6e, 0x7d, 0x49, 0xbc,
        0xd2, 0xb0, 0xd5, 0xbd, 0x59, 0x6f, 0x78, 0x18,
        0x22, 0xd3, 0xb4, 0x28, 0x85, 0x7a, 0xf6, 0x97,
        0xcf, 0x37, 0x3d, 0x60, 0x0a, 0x5c, 0x09, 0x20,
        0x72, 0xe8, 0xb6, 0x69, 0x60, 0x53, 0xe8, 0xd5,
        0x3f, 0x80, 0x59, 0xe5, 0xbd, 0xce, 0x63, 0x6c,
    ],
    [
        0xcf, 0x97, 0xa8, 0xbb, 0x8c, 0xf0, 0x5e, 0x74,
        0xea, 0x38, 0x3d, 0x4a, 0x4f, 0x14, 0x9c, 0xec,
        0x06, 0x32, 0x44, 0xf2, 0xd9, 0x85, 0x2c, 0x5e,
        0xd2, 0x57, 0xec, 0x2e, 0xbb, 0x3f, 0x04, 0x55,
        0x39, 0x7f, 0xd2, 0x8f, 0x05, 0x04, 0xc8, 0x87,
        0x7e, 0x2d, 0x30, 0xad, 0xce, 0x60, 0x8d, 0x88,
    ],
    [
        0xb5, 0x4a, 0x8a, 0x60, 0x1c, 0xb5, 0x6f, 0xa1,
        0x3c, 0xef, 0xfc, 0xda, 0x0a, 0x28, 0x93, 0x06,
        0xba, 0xed, 0x3a, 0xd3, 0xde, 0xff, 0x80, 0xb3,
        0x3e, 0xa6, 0x83, 0xda, 0xcc, 0x1f, 0x78, 0x80,
        0x9f, 0xdf, 0xeb, 0xea, 0x32, 0x1e, 0xd2, 0x1f,
        0x2f, 0xa9, 0x8d, 0xac, 0x5e, 0x8a, 0xf7, 0x9d,
    ],
    [
        0x1d, 0x2f, 0x25, 0x43, 0x96, 0x81, 0xa8, 0xee,
        0x7c, 0x4d, 0x8a, 0xed, 0x58, 0xcd, 0xb2, 0x0e,
        0x6a, 0x05, 0x79, 0xbc, 0xbd, 0x82, 0xe8, 0xcb,
        0x97, 0x15, 0xf7, 0x7d, 0x7a, 0x86, 0xb2, 0x4c,
        0x03, 0x6f, 0xe2, 0x45, 0x37, 0xd2, 0xee, 0xd0,
        0x65, 0x01, 0x54, 0x46, 0x99, 0xd1, 0x37, 0x7a,
    ],
    [
        0xf4, 0x40, 0x94, 0x15, 0x87, 0x55, 0x03, 0x2b,
        0x33, 0x0b, 0x22, 0x66, 0x86, 0xc4, 0x29, 0x9a,
        0xb4, 0x4d, 0x88, 0x78, 0xe2, 0x96, 0xb0, 0xfe,
        0xca, 0x56, 0x0d, 0x8a, 0x98, 0x08, 0xac, 0x76,
        0x88, 0xdd, 0x05, 0x10, 0x12, 0x43, 0x27, 0xf4,
        0xc3, 0x56, 0xeb, 0x55, 0x1b, 0xb7, 0x61, 0x61,
    ],
    [
        0xc8, 0x84, 0xac, 0xc8, 0x72, 0x46, 0x3f, 0xd5,
        0xcf, 0x1b, 0xe2, 0x88, 0xb3, 0xad, 0x28, 0x22,
        0xb1, 0x3c, 0xa7, 0xa8, 0x2d, 0x48, 0x2d, 0x83,
        0x05, 0xc3, 0x53, 0x70, 0x84, 0x88, 0xc9, 0xfb,
        0x18, 0x7a, 0x22, 0x9d, 0x70, 0xf4, 0x77, 0x43,
        0x8a, 0x3e, 0x5a, 0xb8, 0x16, 0x5f, 0x8e, 0x05,
    ],
    [
        0xba, 0x32, 0x8b, 0x1c, 0xe6, 0x0d, 0x3d, 0x7c,
        0x9c, 0x1b, 0x5f, 0x6d, 0x9c, 0x6e, 0x20, 0x6d,
        0xaf, 0x9f, 0x59, 0x85, 0x77, 0x2c, 0x8f, 0x69,
        0xab, 0xdd, 0xca, 0x89, 0x08, 0x32, 0x8b, 0xff,
        0x8d, 0xcb, 0x4c, 0x0f, 0xa8, 0xf0, 0x32, 0xb7,
        0x46, 0xd3, 0xc3, 0xcb, 0xd4, 0xc2, 0xcc, 0x34,
    ],
];

/// Applies all embedded SQLx migrations against `pool`.
///
/// Reconciles prior immutable SHA-384 checksums of `001_consolidated_schema.sql`
/// when upgrading existing databases so `012` and `013` execute cleanly.
async fn apply_migrations(pool: &sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    let migrator = sqlx::migrate!("./migrations");
    if let Some(m1) = migrator.iter().find(|m| m.version == 1) {
        let table_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
        )
        .fetch_one(pool)
        .await
        .unwrap_or(false);

        if table_exists {
            let new_checksum: &[u8] = m1.checksum.as_ref();
            for legacy_sha in &LEGACY_CONSOLIDATED_SCHEMA_SHA384_LIST {
                let _ = sqlx::query(
                    "UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 1 AND checksum = $2 AND checksum <> $1",
                )
                .bind(new_checksum)
                .bind(&legacy_sha[..])
                .execute(pool)
                .await?;
            }
        }
    }
    migrator.run(pool).await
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

    // Run consolidated SQLx migration (`001_consolidated_schema.sql`)
    info!("Applying PostgreSQL SQLx migrations...");
    apply_migrations(&pool).await?;

    if let Err(e) = tokio::fs::create_dir_all(api::avatars::avatar_storage_dir()).await {
        tracing::warn!(error = %e, "Failed to pre-create avatar storage directory");
    }
    if let Err(e) = tokio::fs::create_dir_all(api::backgrounds::background_storage_dir()).await {
        tracing::warn!(error = %e, "Failed to pre-create background storage directory");
    }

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

    // Reset stale online markers left over from previous runs or baseline schema seed
    let _ = sqlx::query("UPDATE judge_judge SET online = FALSE, load = 0.0 WHERE online = TRUE")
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
                            utils::redis_cache::set_judge_telemetry(jname, false, 0.0, 0.0).await;
                            realtime::emit_judge_status_snapshot(&bridge_pool, Some(jname), Some(false)).await;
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
    axum::serve(listener, app).await?;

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
        assert_eq!(parsed["fields"]["message"], serde_json::json!("hello json logs"));
    }
}
