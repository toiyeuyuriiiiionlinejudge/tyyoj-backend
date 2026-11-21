use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

#[derive(Debug, Serialize, Deserialize)]
pub struct PaginationQuery {
    pub page: Option<i64>,
    pub limit: Option<i64>,
}

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/users", get(list_users))
        .route("/user/{username}", get(get_user))
        .route("/problems", get(list_problems))
        .route("/problem/{code}", get(get_problem))
        .route("/contests", get(list_contests))
        .route("/contest/{key}", get(get_contest))
        .route("/submissions", get(list_submissions))
        .route("/submission/{id}", get(get_submission))
        .route("/languages", get(list_languages))
        .route("/navbar", get(list_navbar))
        .with_state(pool)
}

async fn list_users(
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(50).clamp(1, 100);
    let offset = (params.page.unwrap_or(1) - 1) * limit;

    let rows = sqlx::query(
        r#"
        SELECT u.id, u.username, u.email, u.is_staff, p.display_rank, p.points, p.rating
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        ORDER BY p.points DESC
        LIMIT $1 OFFSET $2
        "#,
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(users) => {
            let data: Vec<_> = users
                .into_iter()
                .map(|u| {
                    serde_json::json!({
                        "id": u.get::<i32, _>("id"),
                        "username": u.get::<String, _>("username"),
                        "display_rank": u.get::<Option<String>, _>("display_rank").unwrap_or_else(|| "user".into()),
                        "points": u.get::<Option<f64>, _>("points").unwrap_or(0.0),
                        "rating": u.get::<Option<i32>, _>("rating").unwrap_or(1500),
                        "is_staff": u.get::<bool, _>("is_staff"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn get_user(State(pool): State<PgPool>, Path(username): Path<String>) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT u.id, u.username, u.email, u.date_joined, p.display_rank, p.points, p.rating, p.about
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        WHERE u.username = $1
        "#,
    )
    .bind(username)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(u)) => Json(serde_json::json!({
            "status": "success",
            "data": {
                "id": u.get::<i32, _>("id"),
                "username": u.get::<String, _>("username"),
                "display_rank": u.get::<Option<String>, _>("display_rank").unwrap_or_else(|| "user".into()),
                "points": u.get::<Option<f64>, _>("points").unwrap_or(0.0),
                "rating": u.get::<Option<i32>, _>("rating").unwrap_or(1500),
                "about": u.get::<Option<String>, _>("about").unwrap_or_default(),
                "date_joined": u.get::<chrono::DateTime<chrono::Utc>, _>("date_joined"),
            }
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "User not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn list_problems(
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(50).clamp(1, 100);
    let offset = (params.page.unwrap_or(1) - 1) * limit;

    let rows = sqlx::query(
        r#"
        SELECT code, name, points, time_limit, memory_limit
        FROM problems
        WHERE is_public = TRUE
        ORDER BY code ASC
        LIMIT $1 OFFSET $2
        "#,
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(problems) => {
            let data: Vec<_> = problems
                .into_iter()
                .map(|p| {
                    serde_json::json!({
                        "code": p.get::<String, _>("code"),
                        "name": p.get::<String, _>("name"),
                        "points": p.get::<i32, _>("points"),
                        "time_limit": p.get::<f64, _>("time_limit"),
                        "memory_limit": p.get::<i32, _>("memory_limit"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn get_problem(State(pool): State<PgPool>, Path(code): Path<String>) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT code, name, description, points, time_limit, memory_limit
        FROM problems
        WHERE code = $1 AND is_public = TRUE
        "#,
    )
    .bind(code)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(p)) => Json(serde_json::json!({
            "status": "success",
            "data": {
                "code": p.get::<String, _>("code"),
                "name": p.get::<String, _>("name"),
                "description": p.get::<String, _>("description"),
                "points": p.get::<i32, _>("points"),
                "time_limit": p.get::<f64, _>("time_limit"),
                "memory_limit": p.get::<i32, _>("memory_limit"),
            }
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Problem not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn list_contests(State(pool): State<PgPool>) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT key, name, description, start_time, end_time, format, is_frozen, is_rated
        FROM contests
        ORDER BY start_time DESC
        LIMIT 50
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(contests) => {
            let data: Vec<_> = contests
                .into_iter()
                .map(|c| {
                    serde_json::json!({
                        "key": c.get::<String, _>("key"),
                        "name": c.get::<String, _>("name"),
                        "description": c.get::<String, _>("description"),
                        "start_time": c.get::<chrono::DateTime<chrono::Utc>, _>("start_time"),
                        "end_time": c.get::<chrono::DateTime<chrono::Utc>, _>("end_time"),
                        "format": c.get::<String, _>("format"),
                        "is_frozen": c.get::<bool, _>("is_frozen"),
                        "is_rated": c.get::<bool, _>("is_rated"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn get_contest(State(pool): State<PgPool>, Path(key): Path<String>) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT key, name, description, start_time, end_time, format, is_frozen, is_rated
        FROM contests
        WHERE key = $1
        "#,
    )
    .bind(key)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(c)) => Json(serde_json::json!({
            "status": "success",
            "data": {
                "key": c.get::<String, _>("key"),
                "name": c.get::<String, _>("name"),
                "description": c.get::<String, _>("description"),
                "start_time": c.get::<chrono::DateTime<chrono::Utc>, _>("start_time"),
                "end_time": c.get::<chrono::DateTime<chrono::Utc>, _>("end_time"),
                "format": c.get::<String, _>("format"),
                "is_frozen": c.get::<bool, _>("is_frozen"),
                "is_rated": c.get::<bool, _>("is_rated"),
            }
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Contest not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn list_submissions(State(pool): State<PgPool>) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT s.id, u.username, p.code as problem_code, s.language, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        JOIN problems p ON s.problem_id = p.id
        ORDER BY s.id DESC
        LIMIT 50
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(submissions) => {
            let data: Vec<_> = submissions
                .into_iter()
                .map(|s| {
                    serde_json::json!({
                        "id": s.get::<i32, _>("id"),
                        "username": s.get::<String, _>("username"),
                        "problem": s.get::<String, _>("problem_code"),
                        "language": s.get::<String, _>("language"),
                        "verdict": s.get::<String, _>("verdict"),
                        "points": s.get::<f64, _>("points"),
                        "time_taken": s.get::<f64, _>("time_taken"),
                        "memory_taken": s.get::<i32, _>("memory_taken"),
                        "submitted_at": s.get::<chrono::DateTime<chrono::Utc>, _>("submitted_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn get_submission(State(pool): State<PgPool>, Path(id): Path<i32>) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT s.id, u.username, p.code as problem_code, s.language, s.source_code, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        JOIN problems p ON s.problem_id = p.id
        WHERE s.id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(s)) => Json(serde_json::json!({
            "status": "success",
            "data": {
                "id": s.get::<i32, _>("id"),
                "username": s.get::<String, _>("username"),
                "problem": s.get::<String, _>("problem_code"),
                "language": s.get::<String, _>("language"),
                "source_code": s.get::<String, _>("source_code"),
                "verdict": s.get::<String, _>("verdict"),
                "points": s.get::<f64, _>("points"),
                "time_taken": s.get::<f64, _>("time_taken"),
                "memory_taken": s.get::<i32, _>("memory_taken"),
                "submitted_at": s.get::<chrono::DateTime<chrono::Utc>, _>("submitted_at"),
            }
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn list_languages(State(pool): State<PgPool>) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT id, key, name, short_name, common_name, ace_mode
        FROM languages
        ORDER BY id ASC
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(langs) => {
            let data: Vec<_> = langs
                .into_iter()
                .map(|l| {
                    serde_json::json!({
                        "id": l.get::<i32, _>("id"),
                        "key": l.get::<String, _>("key"),
                        "name": l.get::<String, _>("name"),
                        "short_name": l.get::<String, _>("short_name"),
                        "common_name": l.get::<String, _>("common_name"),
                        "ace_mode": l.get::<String, _>("ace_mode"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn list_navbar(State(pool): State<PgPool>) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT key, label, path, order_num
        FROM navbar
        ORDER BY order_num ASC
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(items) => {
            let data: Vec<_> = items
                .into_iter()
                .map(|i| {
                    serde_json::json!({
                        "key": i.get::<String, _>("key"),
                        "label": i.get::<String, _>("label"),
                        "path": i.get::<String, _>("path"),
                        "order": i.get::<i32, _>("order_num"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}
