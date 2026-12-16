//! Shared edit preconditions. Previously released URLs have no aliases.
use sqlx::PgPool;
pub fn reserved(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "new"
            | "create"
            | "edit"
            | "admin"
            | "delete"
            | "search"
            | "settings"
            | "api"
            | "tags"
            | "categories"
    )
}

pub async fn stale(
    pool: &PgPool,
    table: &str,
    old: &str,
    new: &str,
    id: i32,
    expected: Option<i32>,
) -> bool {
    if let Some(given) = expected {
        return given != id;
    }
    old != new
        || sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM released_shortnames WHERE kind=$1 AND previous=$2)",
        )
        .bind(table)
        .bind(old)
        .fetch_one(pool)
        .await
        .unwrap_or(true)
}

pub async fn changed(kind: &str, id: i32, old: &str, new: &str) {
    if old == new {
        // Visibility and roles can change without changing the URL.
        if matches!(kind, "contest" | "organization" | "problem") {
            crate::realtime::spawn_emit(
                "problem_access_changed",
                vec!["contests_feed".into()],
                serde_json::json!({"entity_type":kind,"entity_id":id}),
            );
        }
        return;
    }
    if kind == "contest" {
        for name in [old, new] {
            crate::utils::redis_cache::invalidate_scoreboard_cache(name).await;
        }
    }
    if kind == "problem" || kind == "problem_group" {
        crate::utils::redis_cache::invalidate_problem_cache(old).await;
        crate::utils::redis_cache::invalidate_problem_cache(new).await;
        crate::utils::redis_cache::cache_del_prefix(
            crate::utils::redis_cache::SCOREBOARD_CACHE_PREFIX,
        )
        .await;
    }
    crate::realtime::spawn_emit(
        "entity_shortname_changed",
        vec!["contests_feed".into()],
        serde_json::json!({"entity_type":kind,"entity_id":id}),
    );
}

/// Return the SPA shell with a real 404 for missing URLs. Only nginx can
/// interpret X-Accel-Redirect; resource content always comes from the normal API.
pub async fn browser_route(
    axum::extract::State(pool): axum::extract::State<PgPool>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::{http::StatusCode, response::IntoResponse};
    let path = headers
        .get("x-tyyoj-path")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    let group = headers.get("x-tyyoj-group").and_then(|h| h.to_str().ok());
    let (stmt, value) = match parts.as_slice() {
        ["problem", code] => ("SELECT EXISTS(SELECT FROM problems WHERE code=$1)", *code),
        ["organization", slug] => (
            "SELECT EXISTS(SELECT FROM organizations WHERE slug=$1)",
            *slug,
        ),
        ["blog", slug] => (
            "SELECT EXISTS(SELECT FROM blogs WHERE (slug=$1 OR id::text=$1) AND deleted_at IS NULL)",
            *slug,
        ),
        ["contest", key] => (
            "SELECT EXISTS(SELECT FROM contests WHERE key=$1 AND deleted_at IS NULL)",
            *key,
        ),
        ["contest", key, "problem", code] => (
            "SELECT EXISTS(SELECT FROM contests c JOIN contest_problems cp ON c.id=cp.contest_id JOIN problems p ON p.id=cp.problem_id WHERE c.key||'/'||p.code=$1 AND c.deleted_at IS NULL)",
            &*format!("{key}/{code}"),
        ),
        ["problems"] if group.is_some() => (
            "SELECT EXISTS(SELECT FROM problem_groups WHERE shortname=$1)",
            group.unwrap_or_default(),
        ),
        _ => ("SELECT $1::text=''", ""),
    };
    match sqlx::query_scalar::<_, bool>(stmt)
        .bind(value)
        .fetch_one(&pool)
        .await
    {
        Ok(true) => [("x-accel-redirect", "/index.html")].into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => crate::error::err_resp(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

/// Separate old in-flight cache writers from reads after a rename commits.
pub async fn revision(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT revision FROM url_revision WHERE singleton")
        .fetch_one(pool)
        .await
        .unwrap_or_else(|_| rand::random::<i64>())
}
