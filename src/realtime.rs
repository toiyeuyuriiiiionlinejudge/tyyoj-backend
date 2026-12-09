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
        SELECT id, name, is_blocked, online, start_time, ping_ms, load, description,
               storage_roots, grading_slots, languages,
               auto_start, container_name, auto_start_disabled_by_crash,
               last_auto_start_at, last_crash_at, last_crash_reason, last_crash_error_id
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
        let id: i32 = j.get("id");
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
        let auto_start: bool = j.get("auto_start");
        let container_name: String = j.get("container_name");
        let (auto_start_disabled_by_crash, last_crash_at, last_crash_reason, last_crash_error_id) =
            crate::api::judge_watchdog::sanitize_crash_fields_for_online(
                online,
                j.get::<bool, _>("auto_start_disabled_by_crash"),
                j.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_crash_at"),
                j.get::<String, _>("last_crash_reason"),
                j.get::<String, _>("last_crash_error_id"),
            );
        let last_auto_start_at: Option<chrono::DateTime<chrono::Utc>> = j.get("last_auto_start_at");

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
            "id": id,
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
            "auto_start": auto_start,
            "container_name": container_name,
            "effective_container_name": if container_name.trim().is_empty() { name.clone() } else { container_name.clone() },
            "auto_start_disabled_by_crash": auto_start_disabled_by_crash,
            "last_auto_start_at": last_auto_start_at,
            "last_crash_at": last_crash_at,
            "last_crash_reason": last_crash_reason,
            "last_crash_error_id": last_crash_error_id,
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

struct SubmissionRealtimeMeta {
    submission_id: i32,
    public_id: String,
    user_id: i32,
    username: String,
    avatar_url: String,
    problem_code: String,
    language: String,
    verdict: String,
    points: f64,
    time_taken: f64,
    memory_taken: i32,
    total_cases: i32,
    passed_cases: i32,
    max_points: f64,
    case_points: f64,
    case_total: f64,
    compile_error: String,
    submitted_at: chrono::DateTime<chrono::Utc>,
    contest_id: Option<i32>,
    contest_key: Option<String>,
    grading_phase: String,
    pretest_passed: Option<bool>,
    include_pretest_points: bool,
    is_virtual: bool,
    is_prob_public: bool,
    is_contest_public: bool,
    is_pvp_active: bool,
    is_frozen: bool,
    allow_view_feedback: bool,
}

impl SubmissionRealtimeMeta {
    fn build_payload(&self, progress: &crate::utils::redis_cache::SubmissionLiveProgress, masked: bool, include_compile_error: bool) -> serde_json::Value {
        let short_id = self.public_id.get(..7).unwrap_or(self.public_id.as_str());
        if masked {
            return serde_json::json!({
                "id": self.submission_id,
                "submission_id": self.submission_id as i64,
                "public_id": self.public_id,
                "short_id": short_id,
                "problem": self.problem_code,
                "problem_code": self.problem_code,
                "user": self.username,
                "username": self.username,
                "avatar_url": self.avatar_url,
                "language": self.language,
                "grading_phase": self.grading_phase,
                "pretest_passed": serde_json::Value::Null,
                "include_pretest_points": self.include_pretest_points,
                "is_virtual": self.is_virtual,
                "status": "done",
                "result": serde_json::Value::Null,
                "verdict": "?",
                "current_case": 0,
                "total_cases": 0,
                "passed_cases": 0,
                "points": 0.0,
                "max_points": 0.0,
                "case_points": 0.0,
                "case_total": 0.0,
                "time_ms": 0.0,
                "time_taken": 0.0,
                "memory_kb": 0,
                "memory_taken": 0,
                "compile_error": "",
                "submitted_at": self.submitted_at,
                "contest_id": self.contest_id,
                "contest_key": self.contest_key,
            });
        }

        let verdict_tag = if progress.status == "done" {
            self.verdict.as_str()
        } else {
            "QU"
        };
        serde_json::json!({
            "id": self.submission_id,
            "submission_id": progress.submission_id,
            "public_id": self.public_id,
            "short_id": short_id,
            "problem": self.problem_code,
            "problem_code": self.problem_code,
            "user": self.username,
            "username": self.username,
            "avatar_url": self.avatar_url,
            "language": self.language,
            "grading_phase": if !progress.grading_phase.is_empty() { progress.grading_phase.as_str() } else { self.grading_phase.as_str() },
            "pretest_passed": progress.pretest_passed.or(self.pretest_passed),
            "include_pretest_points": progress.include_pretest_points,
            "is_virtual": progress.is_virtual || self.is_virtual,
            "status": progress.status,
            "result": progress.result,
            "verdict": verdict_tag,
            "current_case": progress.current_case,
            "total_cases": progress.total_cases,
            "passed_cases": progress.passed_cases,
            "points": progress.points,
            "max_points": progress.max_points,
            "case_points": progress.case_points,
            "case_total": progress.case_total,
            "time_ms": progress.time_ms,
            "time_taken": (progress.time_ms / 1000.0),
            "memory_kb": progress.memory_kb,
            "memory_taken": progress.memory_kb,
            "compile_error": if include_compile_error { progress.compile_error.as_str() } else { "" },
            "submitted_at": self.submitted_at,
            "contest_id": self.contest_id,
            "contest_key": self.contest_key,
        })
    }

    async fn emit(&self, progress: &crate::utils::redis_cache::SubmissionLiveProgress) {
        crate::utils::redis_cache::set_submission_progress(progress).await;

        let owner_payload = self.build_payload(progress, false, true);
        spawn_emit(
            "submission_update",
            vec![format!("user:{}", self.user_id)],
            owner_payload,
        );

        let is_terminal_or_queue = progress.status == "queued" || progress.status == "done";

        if !self.is_pvp_active && self.is_prob_public && self.is_contest_public {
            let public_payload = self.build_payload(progress, self.is_frozen, self.allow_view_feedback);
            crate::utils::redis_cache::publish_submission_progress(
                progress.submission_id,
                &public_payload,
            )
            .await;

            let mut public_rooms = vec![
                format!("submission:{}", self.submission_id),
                format!("submission:{}", self.public_id),
            ];
            if is_terminal_or_queue {
                public_rooms.push("submissions_feed".to_string());
                if let Some(ref ck) = self.contest_key {
                    public_rooms.push(format!("contest:{}", ck));
                }
            }
            spawn_emit("submission_update", public_rooms, public_payload);
        } else if !self.is_pvp_active
            && let Some(ref ck) = self.contest_key
            && self.is_contest_public
        {
            let contest_payload = self.build_payload(progress, self.is_frozen, false);
            let mut rooms = vec![
                format!("submission:{}", self.submission_id),
                format!("submission:{}", self.public_id),
            ];
            if is_terminal_or_queue {
                rooms.push(format!("contest:{}", ck));
            }
            spawn_emit("submission_update", rooms, contest_payload);
        }

        if progress.status == "done"
            && let Some(ref ck) = self.contest_key
            && self.is_contest_public
        {
            emit_scoreboard_update(ck);
        }
    }
}

async fn load_submission_realtime_meta(
    pool: &PgPool,
    submission_id: i32,
) -> Option<SubmissionRealtimeMeta> {
    let row = sqlx::query(
        r#"
        SELECT s.id, s.public_id, s.user_id, u.username, COALESCE(p.avatar_url, '') AS avatar_url, pr.code AS problem_code,
               pr.is_public, pr.is_organization_private, pr.publish_date, pr.allow_view_feedback,
               pr.points::double precision AS problem_points,
               s.language, s.verdict, s.points, s.time_taken, s.memory_taken,
               s.total_cases, s.passed_cases, s.max_points, s.case_points, s.case_total,
               s.compile_error, s.submitted_at,
               s.grading_phase, s.pretest_passed, s.include_pretest_points, s.is_virtual,
               s.contest_id, c.key AS contest_key,
               COALESCE(c.is_public, TRUE) AS contest_is_public,
               COALESCE(c.is_private, FALSE) AS contest_is_private,
               COALESCE(c.is_private_users, FALSE) AS contest_is_private_users,
               COALESCE(c.is_organization_private, FALSE) AS contest_is_org_private,
               c.frozen_last_minutes, c.end_time AS contest_end_time,
               c.is_frozen AS contest_is_frozen, c.freeze_time AS contest_freeze_time,
               COALESCE(pm.status = 'active', FALSE) AS is_pvp_active
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        LEFT JOIN profiles p ON u.id = p.user_id
        JOIN problems pr ON s.problem_id = pr.id
        LEFT JOIN contests c ON s.contest_id = c.id AND c.deleted_at IS NULL
        LEFT JOIN pvp_matches pm ON s.pvp_match_id = pm.id
        WHERE s.id = $1
        "#,
    )
    .bind(submission_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    let submitted_at: chrono::DateTime<chrono::Utc> = row.get("submitted_at");
    let prob_is_public: bool = row.get("is_public");
    let prob_is_org_private: bool = row.get("is_organization_private");
    let prob_publish_date: chrono::DateTime<chrono::Utc> = row.get("publish_date");
    let contest_id: Option<i32> = row.get("contest_id");
    let contest_is_public: bool = row.get("contest_is_public");
    let contest_is_private: bool = row.get("contest_is_private");
    let contest_is_private_users: bool = row.get("contest_is_private_users");
    let contest_is_org_private: bool = row.get("contest_is_org_private");
    let frozen_last: Option<i32> = row.get("frozen_last_minutes");
    let contest_end: Option<chrono::DateTime<chrono::Utc>> = row.get("contest_end_time");
    let contest_is_frozen: Option<bool> = row.get("contest_is_frozen");
    let contest_freeze_time: Option<chrono::DateTime<chrono::Utc>> = row.get("contest_freeze_time");

    let now = chrono::Utc::now();
    let is_prob_public = prob_is_public && !prob_is_org_private && prob_publish_date <= now;
    let is_contest_public = contest_id.is_none()
        || (contest_is_public && !contest_is_private && !contest_is_private_users && !contest_is_org_private);
    let is_frozen = if let (Some(_cid), Some(end_ts)) = (contest_id, contest_end)
        && now < end_ts
    {
        let mins = frozen_last.unwrap_or(0);
        if mins > 0 {
            let freeze_start = end_ts - chrono::Duration::minutes(mins as i64);
            now >= freeze_start && submitted_at >= freeze_start
        } else if let Some(ft) = contest_freeze_time {
            now >= ft && submitted_at >= ft
        } else {
            contest_is_frozen.unwrap_or(false)
        }
    } else {
        false
    };

    let prob_points: f64 = row.get("problem_points");
    let sub_max_points: f64 = row.get("max_points");
    let resolved_max_points = if prob_points > 0.0 {
        prob_points
    } else if sub_max_points > 0.0 {
        sub_max_points
    } else {
        100.0
    };

    Some(SubmissionRealtimeMeta {
        submission_id,
        public_id: row.get("public_id"),
        user_id: row.get("user_id"),
        username: row.get("username"),
        avatar_url: row.get("avatar_url"),
        problem_code: row.get("problem_code"),
        language: row.get("language"),
        verdict: row.get("verdict"),
        points: row.get("points"),
        time_taken: row.get("time_taken"),
        memory_taken: row.get("memory_taken"),
        total_cases: row.get("total_cases"),
        passed_cases: row.get("passed_cases"),
        max_points: resolved_max_points,
        case_points: row.get("case_points"),
        case_total: row.get("case_total"),
        compile_error: row.get("compile_error"),
        submitted_at,
        contest_id,
        contest_key: row.get("contest_key"),
        grading_phase: row.get("grading_phase"),
        pretest_passed: row.get("pretest_passed"),
        include_pretest_points: row.get("include_pretest_points"),
        is_virtual: row.get("is_virtual"),
        is_prob_public,
        is_contest_public,
        is_pvp_active: row.get("is_pvp_active"),
        is_frozen,
        allow_view_feedback: row.get("allow_view_feedback"),
    })
}

/// Emits a live judging progress update (storing in Redis, publishing over Redis Pub/Sub,
/// and broadcasting over Socket.IO respecting visibility/freeze policy).
pub async fn emit_submission_progress(
    pool: &PgPool,
    progress: &crate::utils::redis_cache::SubmissionLiveProgress,
) {
    if let Some(meta) = load_submission_realtime_meta(pool, progress.submission_id as i32).await {
        meta.emit(progress).await;
    }
}

pub async fn emit_submission_by_id(pool: &PgPool, submission_id: i32) {
    let Some(meta) = load_submission_realtime_meta(pool, submission_id).await else {
        return;
    };
    let live_opt = crate::utils::redis_cache::get_submission_progress(submission_id as i64).await;
    let progress = if meta.verdict != "QU" {
        crate::utils::redis_cache::SubmissionLiveProgress {
            submission_id: submission_id as i64,
            status: "done".to_string(),
            result: crate::utils::redis_cache::map_db_verdict_to_result(&meta.verdict),
            grading_phase: meta.grading_phase.clone(),
            pretest_passed: meta.pretest_passed,
            include_pretest_points: meta.include_pretest_points,
            is_virtual: meta.is_virtual,
            current_case: live_opt
                .as_ref()
                .map(|p| p.current_case.max(meta.total_cases))
                .unwrap_or(meta.total_cases),
            total_cases: meta.total_cases,
            passed_cases: meta.passed_cases,
            points: meta.points,
            max_points: meta.max_points,
            case_points: meta.case_points,
            case_total: meta.case_total,
            time_ms: (meta.time_taken * 1000.0 * 1000.0).round() / 1000.0,
            memory_kb: meta.memory_taken as i64,
            compile_error: meta.compile_error.clone(),
        }
    } else if let Some(live) = live_opt {
        live
    } else {
        crate::utils::redis_cache::SubmissionLiveProgress {
            submission_id: submission_id as i64,
            status: "queued".to_string(),
            result: None,
            grading_phase: meta.grading_phase.clone(),
            pretest_passed: meta.pretest_passed,
            include_pretest_points: meta.include_pretest_points,
            is_virtual: meta.is_virtual,
            current_case: 0,
            total_cases: meta.total_cases,
            passed_cases: meta.passed_cases,
            points: meta.points,
            max_points: meta.max_points,
            case_points: meta.case_points,
            case_total: meta.case_total,
            time_ms: (meta.time_taken * 1000.0 * 1000.0).round() / 1000.0,
            memory_kb: meta.memory_taken as i64,
            compile_error: String::new(),
        }
    };
    meta.emit(&progress).await;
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

/// Broadcasts contest system-test progress or completion to the contest room and feed.
pub fn emit_contest_system_test_status(contest_key: &str, payload: serde_json::Value) {
    spawn_emit(
        "system_test_update",
        vec![format!("contest:{}", contest_key), "contests_feed".to_string()],
        payload,
    );
}

/// Emits an `"anticheat_flag"` Socket.IO event to the `contest_admin:<contest_id>` room.
pub fn emit_contest_anticheat_flag(contest_id: i32, payload: serde_json::Value) {
    spawn_emit(
        "anticheat_flag",
        vec![format!("contest_admin:{}", contest_id)],
        payload,
    );
}

/// Emits an `"anticheat_ban"` Socket.IO event to `contest_admin:<contest_id>` and `user:<user_id>`.
pub fn emit_contest_anticheat_ban(contest_id: i32, user_id: i32, payload: serde_json::Value) {
    spawn_emit(
        "anticheat_ban",
        vec![
            format!("contest_admin:{}", contest_id),
            format!("user:{}", user_id),
        ],
        payload,
    );
}
