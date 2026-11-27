//! Internal HTTP publisher forwarding real-time domain events and judge
//! telemetry snapshots from the Rust backend to the Socket.IO broadcast server.

use sqlx::{PgPool, Row};
use std::sync::OnceLock;
use std::time::Duration;

static REALTIME_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn http_client() -> &'static reqwest::Client {
    REALTIME_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

fn realtime_broadcast_url() -> String {
    std::env::var("TYYOJ_REALTIME_INTERNAL_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:3000/internal/broadcast".to_string())
}

fn realtime_secret() -> String {
    std::env::var("TYYOJ_INTERNAL_BROADCAST_SECRET")
        .unwrap_or_else(|_| "tyyoj-internal-realtime-secret".to_string())
}

pub fn spawn_emit(event: &str, rooms: Vec<String>, payload: serde_json::Value) {
    let url = realtime_broadcast_url();
    let secret = realtime_secret();
    let body = serde_json::json!({
        "event": event,
        "rooms": rooms,
        "payload": payload,
    });
    let Ok(json_body) = serde_json::to_string(&body) else {
        return;
    };

    tokio::spawn(async move {
        let _ = http_client()
            .post(&url)
            .header("content-type", "application/json")
            .header("x-tyyoj-internal-key", &secret)
            .body(json_body)
            .send()
            .await;
    });
}

pub async fn emit_judge_status_snapshot(
    pool: &PgPool,
    changed_judge: Option<&str>,
    online_override: Option<bool>,
) {
    let rows = sqlx::query(
        r#"
        SELECT name, is_blocked, online, start_time, ping_ms, load, description, storage_roots, grading_slots, languages
        FROM judge_judge
        ORDER BY id ASC
        "#,
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut judges = Vec::with_capacity(rows.len());
    let mut matched_telemetry: Option<(f64, f64, String, i32, serde_json::Value)> = None;

    for j in rows {
        let name: String = j.get("name");
        let online: bool = j.get("online");
        let ping_ms: f64 = j.get("ping_ms");
        let load: f64 = j.get("load");
        let start_time: Option<chrono::DateTime<chrono::Utc>> = j.get("start_time");
        let is_blocked: bool = j.get("is_blocked");
        let description: String = j.get("description");
        let storage_roots: String = j.get("storage_roots");
        let grading_slots: i32 = j.get("grading_slots");
        let languages: serde_json::Value = j.get("languages");

        if changed_judge == Some(name.as_str()) {
            matched_telemetry = Some((
                ping_ms,
                load,
                storage_roots.clone(),
                grading_slots,
                languages.clone(),
            ));
        }

        judges.push(serde_json::json!({
            "name": name,
            "online": online,
            "ping_ms": ping_ms,
            "load": load,
            "start_time": start_time,
            "is_blocked": is_blocked,
            "description": description,
            "storage_roots": storage_roots,
            "grading_slots": grading_slots,
            "languages": languages,
        }));
    }

    let (ping_ms, load, storage_roots, grading_slots, languages) = matched_telemetry.unwrap_or((
        0.5,
        0.0,
        "/var/problems".to_string(),
        1,
        serde_json::json!(["c", "cpp", "python3", "rust", "go", "java"]),
    ));

    spawn_emit(
        "judge_status_update",
        vec![],
        serde_json::json!({
            "judges": judges,
            "changed_judge": changed_judge,
            "online": online_override,
            "ping_ms": ping_ms,
            "load": load,
            "storage_roots": storage_roots,
            "grading_slots": grading_slots,
            "languages": languages,
        }),
    );
}

pub async fn emit_submission_by_id(pool: &PgPool, submission_id: i32) {
    let row = sqlx::query(
        r#"
        SELECT s.id, s.user_id, u.username, COALESCE(p.avatar_url, '') AS avatar_url, pr.code AS problem_code, s.language,
               s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at,
               s.contest_id, c.key AS contest_key
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        LEFT JOIN profiles p ON u.id = p.user_id
        JOIN problems pr ON s.problem_id = pr.id
        LEFT JOIN contests c ON s.contest_id = c.id
        WHERE s.id = $1
        "#,
    )
    .bind(submission_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    if let Some(r) = row {
        let user_id: i32 = r.get("user_id");
        let username: String = r.get("username");
        let avatar_url: String = r.get("avatar_url");
        let problem_code: String = r.get("problem_code");
        let language: String = r.get("language");
        let verdict: String = r.get("verdict");
        let points: f64 = r.get("points");
        let time_taken: f64 = r.get("time_taken");
        let memory_taken: i32 = r.get("memory_taken");
        let submitted_at: chrono::DateTime<chrono::Utc> = r.get("submitted_at");
        let contest_id: Option<i32> = r.get("contest_id");
        let contest_key: Option<String> = r.get("contest_key");

        let mut rooms = vec![
            "submissions_feed".to_string(),
            format!("submission:{}", submission_id),
            format!("user:{}", user_id),
        ];
        if let Some(ref ck) = contest_key {
            rooms.push(format!("contest:{}", ck));
        }

        spawn_emit(
            "submission_update",
            rooms,
            serde_json::json!({
                "id": submission_id,
                "problem": problem_code,
                "problem_code": problem_code,
                "user": username,
                "username": username,
                "avatar_url": avatar_url,
                "language": language,
                "verdict": verdict,
                "points": points,
                "time_taken": time_taken,
                "memory_taken": memory_taken,
                "submitted_at": submitted_at,
                "contest_id": contest_id,
                "contest_key": contest_key,
            }),
        );

        if let Some(ref ck) = contest_key {
            emit_scoreboard_update(ck);
        }
    }
}

pub fn emit_scoreboard_update(contest_key: &str) {
    spawn_emit(
        "scoreboard_update",
        vec![format!("contest:{}", contest_key), "contests_feed".to_string()],
        serde_json::json!({
            "contest_key": contest_key,
        }),
    );
}

pub fn emit_contest_update(contest_key: Option<&str>, action: &str) {
    let mut rooms = vec!["contests_feed".to_string()];
    if let Some(ck) = contest_key {
        rooms.push(format!("contest:{}", ck));
    }
    spawn_emit(
        "contest_update",
        rooms,
        serde_json::json!({
            "contest_key": contest_key,
            "action": action,
        }),
    );
}
