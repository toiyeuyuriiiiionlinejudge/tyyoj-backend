//! Live IDE Execution Runner Proxy (`POST /api/v2/ide/run`).
//!
//! Forwards authenticated Live IDE single runs and up-to-10 testcase batch runs
//! over an internal-only HTTP boundary (`tyyoj-ide-net`) to the dedicated
//! `tyyoj-ide-runner` service (`port 8090`), enforcing user bans, problem visibility,
//! and DB problem limits. Runner connectivity errors, missing compilers, or `IE`
//! verdicts are mapped strictly to `AppError` (`subsystem = "ide"`) so
//! `error_logger_middleware` persists diagnostics into `system_error_logs` while
//! returning only safe `error_id` references to regular users.

use axum::{
    extract::{Json, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::error::{AppError, ErrorDiagnostics};
use crate::permissions::{AuthUser, OptionalAuthUser};

const MAX_CODE_BYTES: usize = 128 * 1024;
const MAX_INPUT_BYTES: usize = 1024 * 1024;
const MAX_BATCH_CASES: usize = 10;

/// Single custom testcase entry accepted by `POST /api/v2/ide/run`.
#[derive(Debug, Deserialize)]
pub struct IdeTestcaseInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub input: String,
    #[serde(default, alias = "expected_output")]
    pub expected: Option<String>,
}

/// Request payload for `POST /api/v2/ide/run`.
#[derive(Debug, Deserialize)]
pub struct IdeRunRequest {
    pub language: String,
    #[serde(alias = "code")]
    pub source_code: String,
    #[serde(default, alias = "input")]
    pub stdin: String,
    #[serde(default)]
    pub problem_code: Option<String>,
    #[serde(default)]
    pub contest_key: Option<String>,
    #[serde(default)]
    pub time_limit: Option<f64>,
    #[serde(default)]
    pub memory_limit: Option<u64>,
    #[serde(default, alias = "tests")]
    pub testcases: Option<Vec<IdeTestcaseInput>>,
}

/// Per-testcase result entry returned to the frontend and E2E clients.
#[derive(Debug, Serialize)]
pub struct IdeTestcaseResult {
    pub id: String,
    pub status: String,
    pub stdout: String,
    pub stderr: String,
    pub compile_output: String,
    pub time_used: f64,
    pub memory_used: u64,
    pub time_ms: u64,
    pub memory_kb: u64,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passed: Option<bool>,
}

/// Public JSON response shape for `POST /api/v2/ide/run`.
#[derive(Debug, Serialize)]
pub struct IdeRunResponse {
    pub status: String,
    pub stdout: String,
    pub stderr: String,
    pub compile_output: String,
    pub time_used: f64,
    pub memory_used: u64,
    pub time_ms: u64,
    pub memory_kb: u64,
    pub exit_code: i32,
    pub applied_time_limit: f64,
    pub applied_memory_limit: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<IdeTestcaseResult>>,
}

#[derive(Debug, Serialize)]
struct ProxyRunnerTestInput<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: &'a Option<String>,
    input: &'a str,
}

#[derive(Debug, Serialize)]
struct ProxyRunnerRequest<'a> {
    language: &'a str,
    code: &'a str,
    time_limit_ms: u64,
    memory_limit_mb: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    input: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tests: Option<Vec<ProxyRunnerTestInput<'a>>>,
}

#[derive(Debug, Deserialize)]
struct ProxyRunnerCaseResponse {
    id: Option<String>,
    status: String,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    compile_output: String,
    #[serde(default)]
    time_ms: u64,
    #[serde(default)]
    memory_kb: u64,
    #[serde(default)]
    exit_code: i32,
}

#[derive(Debug, Deserialize)]
struct ProxyRunnerResponse {
    status: String,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    compile_output: String,
    #[serde(default)]
    time_ms: u64,
    #[serde(default)]
    memory_kb: u64,
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    results: Option<Vec<ProxyRunnerCaseResponse>>,
}

fn shared_http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(45))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

static ROUND_ROBIN_SEQ: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone)]
struct CandidateRunner {
    id: Option<i32>,
    name: String,
    endpoint_url: String,
    auth_token: String,
    active_jobs: i32,
    concurrency: i32,
}

fn rank_candidate_runners(mut runners: Vec<CandidateRunner>, rr_cursor: usize) -> Vec<CandidateRunner> {
    let n = runners.len();
    if n <= 1 {
        return runners;
    }
    runners.rotate_left(rr_cursor % n);
    runners.sort_by(|a, b| {
        let a_avail = a.active_jobs < a.concurrency.max(1);
        let b_avail = b.active_jobs < b.concurrency.max(1);
        b_avail.cmp(&a_avail).then_with(|| {
            let a_ratio = f64::from(a.active_jobs) / f64::from(a.concurrency.max(1));
            let b_ratio = f64::from(b.active_jobs) / f64::from(b.concurrency.max(1));
            a_ratio
                .partial_cmp(&b_ratio)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    runners
}

struct ActiveRunnerJobGuard {
    pool: PgPool,
    runner_id: Option<i32>,
}

impl ActiveRunnerJobGuard {
    async fn acquire(pool: &PgPool, runner_id: Option<i32>) -> Self {
        if let Some(id) = runner_id {
            let _ = sqlx::query("UPDATE ide_runners SET active_jobs = active_jobs + 1 WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }
        Self {
            pool: pool.clone(),
            runner_id,
        }
    }
}

impl Drop for ActiveRunnerJobGuard {
    fn drop(&mut self) {
        if let Some(id) = self.runner_id {
            let pool = self.pool.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = sqlx::query(
                        "UPDATE ide_runners SET active_jobs = GREATEST(active_jobs - 1, 0) WHERE id = $1",
                    )
                    .bind(id)
                    .execute(&pool)
                    .await;
                });
            }
        }
    }
}

/// Returns `true` when `IDE_RUNNER_URL` or `TYYOJ_IDE_RUNNER_URL` is explicitly configured
/// for standalone/legacy single-runner deployments without rows in `ide_runners`.
pub fn has_explicit_legacy_runner_env() -> bool {
    std::env::var("IDE_RUNNER_URL")
        .or_else(|_| std::env::var("TYYOJ_IDE_RUNNER_URL"))
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn no_ide_runner_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error_code": "NO_IDE_RUNNER_AVAILABLE",
            "error": "No Live Code IDE runner is currently online. Please create or start an IDE runner in Admin -> Judges & Runners.",
            "error_vi": "Chưa có máy chạy Live Code IDE nào đang hoạt động. Vui lòng tạo hoặc khởi động máy chạy trong Quản trị -> Máy chấm.",
        })),
    )
        .into_response()
}

async fn select_candidate_runners(pool: &PgPool) -> Vec<CandidateRunner> {
    let rows = sqlx::query(
        r#"
        SELECT id, name, endpoint_url, auth_token, active_jobs, concurrency
        FROM ide_runners
        WHERE is_online = TRUE AND is_blocked = FALSE
        ORDER BY id ASC
        "#,
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    if !rows.is_empty() {
        let list: Vec<CandidateRunner> = rows
            .into_iter()
            .map(|r| CandidateRunner {
                id: Some(r.get("id")),
                name: r.get("name"),
                endpoint_url: r.get("endpoint_url"),
                auth_token: r.get("auth_token"),
                active_jobs: r.get("active_jobs"),
                concurrency: r.get("concurrency"),
            })
            .collect();
        let seq = ROUND_ROBIN_SEQ.fetch_add(1, Ordering::Relaxed);
        return rank_candidate_runners(list, seq);
    }

    let configured_count: i64 = sqlx::query_scalar("SELECT COUNT(*)::bigint FROM ide_runners")
        .fetch_one(pool)
        .await
        .unwrap_or(0);
    if configured_count == 0
        && has_explicit_legacy_runner_env()
        && let Ok(secret) = resolve_runner_secret()
    {
        return vec![CandidateRunner {
            id: None,
            name: "legacy-env-runner".to_string(),
            endpoint_url: resolve_runner_base_url(),
            auth_token: secret,
            active_jobs: 0,
            concurrency: 2,
        }];
    }
    Vec::new()
}

fn resolve_runner_base_url() -> String {
    let raw = std::env::var("IDE_RUNNER_URL")
        .or_else(|_| std::env::var("TYYOJ_IDE_RUNNER_URL"))
        .unwrap_or_else(|_| "http://127.0.0.1:8090".to_string());
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "http://127.0.0.1:8090".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_production_env() -> bool {
    std::env::var("TYYOJ_ENV")
        .or_else(|_| std::env::var("APP_ENV"))
        .map(|v| {
            let l = v.trim().to_ascii_lowercase();
            l == "production" || l == "prod"
        })
        .unwrap_or(false)
}

fn resolve_runner_secret() -> Result<String, &'static str> {
    if let Ok(s) =
        std::env::var("IDE_RUNNER_SECRET").or_else(|_| std::env::var("TYYOJ_IDE_RUNNER_SECRET"))
    {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if is_production_env() {
        Err("IDE_RUNNER_SECRET is not configured in production environment")
    } else {
        Ok("tyyoj-dev-ide-runner-secret".to_string())
    }
}

/// Probes the dedicated `tyyoj-ide-runner` health endpoint for `/api/health`.
pub async fn ping_ide_runner() -> bool {
    let url = format!("{}/health", resolve_runner_base_url());
    let Ok(resp) = tokio::time::timeout(
        Duration::from_secs(2),
        shared_http_client().get(&url).send(),
    )
    .await
    else {
        return false;
    };
    let Ok(resp) = resp else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(bytes) = resp.bytes().await else {
        return false;
    };
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(|s| s == "ok"))
        .unwrap_or(false)
}

/// Normalizes language identifiers to canonical keys supported by `tyyoj-ide-runner`.
pub fn canonical_ide_language(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cpp_themis" | "cpp-themis" | "c++_themis" | "c++14_themis" | "themis" => {
            Some("cpp_themis")
        }
        "cpp14" | "c++14" | "cpp" | "c++" => Some("CPP14"),
        "cpp17" | "c++17" => Some("CPP17"),
        "cpp20" | "c++20" => Some("CPP20"),
        "c11" | "c" => Some("C11"),
        "python3" | "python" | "py3" | "py" => Some("PY3"),
        "java" | "java21" => Some("JAVA21"),
        "pascal" | "fpc" | "pas" | "pp" => Some("PAS"),
        _ => None,
    }
}

/// Maps `tyyoj-ide-runner` internal verdicts (`RE`) to API-compatible labels (`RTE`).
pub fn map_runner_status_to_api(raw: &str) -> &'static str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "OK" => "OK",
        "CE" => "CE",
        "RE" | "RTE" | "WA" | "SIG" => "RTE",
        "TLE" => "TLE",
        "MLE" => "MLE",
        "OLE" => "OLE",
        _ => "IE",
    }
}

/// Trims trailing horizontal whitespace per line and trailing empty lines, matching
/// standard judge whitespace-tolerant output comparison.
pub fn normalize_output_compare(actual: &str, expected: &str) -> bool {
    fn norm(s: &str) -> Vec<String> {
        let mut lines: Vec<String> = s
            .replace("\r\n", "\n")
            .lines()
            .map(|l| l.trim_end().to_string())
            .collect();
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines
    }
    norm(actual) == norm(expected)
}

async fn resolve_ide_limits(
    pool: &PgPool,
    user: &AuthUser,
    problem_code: Option<&str>,
    client_time_limit: Option<f64>,
    client_memory_limit_mb: Option<u64>,
) -> Result<(u64, u64), Box<Response>> {
    if let Some(code) = problem_code.map(str::trim).filter(|c| !c.is_empty()) {
        let p_res = sqlx::query(
            "SELECT id, time_limit::double precision AS time_limit, memory_limit, is_public, author_id, is_organization_private, organization_id::bigint AS organization_id, publish_date FROM problems WHERE code = $1",
        )
        .bind(code)
        .fetch_optional(pool)
        .await;

        return match p_res {
            Ok(Some(p)) => {
                let prob_id: i32 = p.get("id");
                let is_public: bool = p.get("is_public");
                let author_id: Option<i32> = p.get("author_id");
                let is_org_private: bool = p.get("is_organization_private");
                let org_id: Option<i64> = p.get("organization_id");
                let publish_date: chrono::DateTime<chrono::Utc> = p.get("publish_date");

                if crate::api::problem_meta::is_user_banned_from_problem(pool, prob_id, user.id)
                    .await
                {
                    return Err(Box::new(
                        crate::error::sanitized_error(
                            StatusCode::FORBIDDEN,
                            "User banned on target problem attempted Live IDE run",
                        )
                        .into_response(),
                    ));
                }

                if !crate::api::problem_meta::can_user_view_problem(
                    pool,
                    prob_id,
                    is_public,
                    author_id,
                    is_org_private,
                    org_id,
                    publish_date,
                    Some(user),
                )
                .await
                {
                    return Err(Box::new(
                        crate::error::sanitized_error(
                            StatusCode::FORBIDDEN,
                            "Unauthorized user attempted Live IDE run on restricted problem",
                        )
                        .into_response(),
                    ));
                }

                let tl: f64 = p.get("time_limit");
                let ml_kb: i32 = p.get("memory_limit");
                let time_ms = ((tl * 1000.0).round() as u64).clamp(250, 10_000);
                let mem_mb = ((ml_kb as f64 / 1024.0).ceil() as u64).clamp(16, 512);
                Ok((time_ms, mem_mb))
            }
            Ok(None) => Err(Box::new(
                crate::error::sanitized_error(
                    StatusCode::NOT_FOUND,
                    "Problem not found for Live IDE run",
                )
                .into_response(),
            )),
            Err(e) => Err(Box::new(
                crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            )),
        };
    }

    let mut default_time_s = 2.0_f64;
    let mut default_mem_kb = 262144_i64;
    if let Ok(rows) = sqlx::query(
        "SELECT key, value FROM misc_config WHERE key IN ('default_time_limit', 'default_memory_limit')",
    )
    .fetch_all(pool)
    .await
    {
        for r in rows {
            let key: String = r.get("key");
            let val: String = r.get("value");
            if key == "default_time_limit"
                && let Ok(parsed) = val.trim().parse::<f64>()
                && parsed.is_finite()
                && parsed > 0.0
            {
                default_time_s = parsed;
            } else if key == "default_memory_limit"
                && let Ok(parsed) = val.trim().parse::<i64>()
                && parsed > 0
            {
                default_mem_kb = parsed;
            }
        }
    }

    let max_mem_mb = ((default_mem_kb as f64 / 1024.0).ceil() as u64).clamp(16, 512);
    let eff_time_s = client_time_limit
        .filter(|t| t.is_finite() && *t > 0.0)
        .map(|t| t.clamp(0.25, 10.0))
        .unwrap_or(default_time_s);
    let eff_mem_mb = client_memory_limit_mb
        .map(|m| m.clamp(16, 512))
        .unwrap_or(max_mem_mb);
    let time_ms = ((eff_time_s * 1000.0).round() as u64).clamp(250, 10_000);
    Ok((time_ms, eff_mem_mb))
}

fn ide_service_error(
    step: &str,
    admin_detail: String,
    stderr: Option<String>,
    extra: Value,
) -> AppError {
    AppError::with_diagnostics(
        StatusCode::BAD_GATEWAY,
        "ide",
        "Live IDE execution service is temporarily unavailable.",
        admin_detail,
        ErrorDiagnostics {
            step: Some(step.to_string()),
            stderr,
            hint: Some(
                "Verify tyyoj-ide-runner container health, IDE_RUNNER_URL, and IDE_RUNNER_SECRET."
                    .to_string(),
            ),
            extra: Some(extra),
            ..Default::default()
        },
    )
}

/// Handles `POST /api/v2/ide/run`: validates permissions, code/inputs, applies problem limits,
/// delegates execution to `tyyoj-ide-runner`, and reports runner IE failures via `AppError`.
pub async fn run_live_ide(
    OptionalAuthUser(auth): OptionalAuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<IdeRunRequest>,
) -> impl IntoResponse {
    let Some(user) = auth else {
        return AppError::with_diagnostics(
            StatusCode::UNAUTHORIZED,
            "ide",
            "Please sign in to use the Live IDE.",
            "Unauthenticated request to POST /api/v2/ide/run",
            ErrorDiagnostics::default(),
        )
        .into_response();
    };

    if user.is_banned {
        return crate::error::sanitized_error(StatusCode::FORBIDDEN, "Banned user denied IDE run")
            .into_response();
    }

    let Some(lang) = canonical_ide_language(&payload.language) else {
        return AppError::bad_request(
            "ide",
            "Unsupported programming language for Live IDE.",
            format!("Unsupported Live IDE language: {}", payload.language),
        )
        .into_response();
    };

    if payload.source_code.trim().is_empty() {
        return AppError::bad_request("ide", "Source code cannot be empty.", "Empty source code")
            .into_response();
    }
    if payload.source_code.len() > MAX_CODE_BYTES {
        return AppError::bad_request(
            "ide",
            "Source code exceeds the 128 KiB Live IDE limit.",
            format!(
                "Source size {} bytes > {}",
                payload.source_code.len(),
                MAX_CODE_BYTES
            ),
        )
        .into_response();
    }
    if payload.stdin.len() > MAX_INPUT_BYTES {
        return AppError::bad_request(
            "ide",
            "Standard input exceeds the 1 MiB limit.",
            format!(
                "Stdin size {} bytes > {}",
                payload.stdin.len(),
                MAX_INPUT_BYTES
            ),
        )
        .into_response();
    }

    if let Some(ref cases) = payload.testcases {
        if cases.len() > MAX_BATCH_CASES {
            return AppError::bad_request(
                "ide",
                "At most 10 testcases can be executed in a single Live IDE batch run.",
                format!("Batch testcase count {} > {}", cases.len(), MAX_BATCH_CASES),
            )
            .into_response();
        }
        for (idx, tc) in cases.iter().enumerate() {
            if tc.input.len() > MAX_INPUT_BYTES {
                return AppError::bad_request(
                    "ide",
                    format!("Testcase #{} input exceeds the 1 MiB limit.", idx + 1),
                    format!(
                        "Testcase {} input size {} > {}",
                        idx + 1,
                        tc.input.len(),
                        MAX_INPUT_BYTES
                    ),
                )
                .into_response();
            }
        }
    }

    let (time_limit_ms, memory_limit_mb) = match resolve_ide_limits(
        &pool,
        &user,
        payload.problem_code.as_deref(),
        payload.time_limit,
        payload.memory_limit,
    )
    .await
    {
        Ok(limits) => limits,
        Err(resp) => return *resp,
    };

    let candidates = select_candidate_runners(&pool).await;
    if candidates.is_empty() {
        return no_ide_runner_response();
    }

    let tests_proxy = payload.testcases.as_ref().map(|cases| {
        cases
            .iter()
            .map(|c| ProxyRunnerTestInput {
                id: &c.id,
                input: c.input.as_str(),
            })
            .collect::<Vec<_>>()
    });
    let stdin_proxy = if tests_proxy.is_some() {
        None
    } else {
        Some(payload.stdin.as_str())
    };

    let runner_req = ProxyRunnerRequest {
        language: lang,
        code: payload.source_code.as_str(),
        time_limit_ms,
        memory_limit_mb,
        input: stdin_proxy,
        tests: tests_proxy,
    };

    let body_bytes = match serde_json::to_vec(&runner_req) {
        Ok(b) => b,
        Err(err) => {
            return ide_service_error(
                "ide_runner_serialize",
                format!("Failed serializing Live IDE payload: {}", err),
                None,
                json!({ "language": lang }),
            )
            .into_response();
        }
    };

    let mut chosen_base_url = String::new();
    let mut raw_bytes_opt: Option<Vec<u8>> = None;
    let mut last_connect_err: Option<(String, String)> = None;

    for candidate in &candidates {
        let _guard = ActiveRunnerJobGuard::acquire(&pool, candidate.id).await;
        let run_url = format!("{}/run", candidate.endpoint_url.trim_end_matches('/'));
        chosen_base_url = candidate.endpoint_url.clone();
        let resp = match shared_http_client()
            .post(&run_url)
            .header("Content-Type", "application/json")
            .header("X-IDE-Runner-Secret", &candidate.auth_token)
            .body(body_bytes.clone())
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                if let Some(rid) = candidate.id {
                    let _ = sqlx::query("UPDATE ide_runners SET is_online = FALSE WHERE id = $1")
                        .bind(rid)
                        .execute(&pool)
                        .await;
                }
                tracing::warn!(runner = %candidate.name, error = %err, "IDE runner unreachable, failing over if another runner is available");
                last_connect_err = Some((run_url, err.to_string()));
                continue;
            }
        };

        let http_status = resp.status();
        let raw_bytes = match resp.bytes().await {
            Ok(b) => b.to_vec(),
            Err(err) => {
                if let Some(rid) = candidate.id {
                    let _ = sqlx::query("UPDATE ide_runners SET is_online = FALSE WHERE id = $1")
                        .bind(rid)
                        .execute(&pool)
                        .await;
                }
                last_connect_err = Some((run_url, err.to_string()));
                continue;
            }
        };
        if http_status.is_server_error() {
            if let Some(rid) = candidate.id {
                let _ = sqlx::query("UPDATE ide_runners SET is_online = FALSE WHERE id = $1")
                    .bind(rid)
                    .execute(&pool)
                    .await;
            }
            let preview = String::from_utf8_lossy(&raw_bytes)
                .chars()
                .take(512)
                .collect::<String>();
            last_connect_err = Some((run_url, format!("HTTP {} {}", http_status.as_u16(), preview)));
            continue;
        }
        if !http_status.is_success() {
            let body_text = String::from_utf8_lossy(&raw_bytes);
            return ide_service_error(
                "ide_runner_http_status",
                format!(
                    "tyyoj-ide-runner returned unexpected HTTP {} ({})",
                    http_status.as_u16(),
                    run_url
                ),
                Some(body_text.chars().take(1024).collect()),
                json!({ "http_status": http_status.as_u16(), "runner_url": chosen_base_url, "language": lang }),
            )
            .into_response();
        }
        raw_bytes_opt = Some(raw_bytes);
        break;
    }

    let Some(raw_bytes) = raw_bytes_opt else {
        if let Some((run_url, detail)) = last_connect_err {
            return ide_service_error(
                "ide_runner_http_connect",
                format!("All online IDE runners failed during execution (last tried {}): {}", run_url, detail),
                Some(detail),
                json!({ "runner_url": chosen_base_url, "language": lang, "problem_code": payload.problem_code }),
            )
            .into_response();
        }
        return no_ide_runner_response();
    };
    let base_url = chosen_base_url;
    let run_url = format!("{}/run", base_url.trim_end_matches('/'));

    let runner_res: ProxyRunnerResponse = match serde_json::from_slice(&raw_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            return ide_service_error(
                "ide_runner_decode",
                format!("Invalid JSON payload received ({}): {}", run_url, err),
                Some(err.to_string()),
                json!({ "runner_url": base_url, "language": lang }),
            )
            .into_response();
        }
    };

    let mapped_status = map_runner_status_to_api(&runner_res.status);
    if mapped_status == "IE" {
        return ide_service_error(
            "ide_runner_internal_error",
            format!(
                "tyyoj-ide-runner reported IE (exit_code={}): {}",
                runner_res.exit_code,
                runner_res.stderr.chars().take(512).collect::<String>()
            ),
            if runner_res.stderr.trim().is_empty() {
                None
            } else {
                Some(runner_res.stderr.clone())
            },
            json!({
                "runner_url": base_url,
                "language": lang,
                "problem_code": payload.problem_code,
                "contest_key": payload.contest_key,
                "exit_code": runner_res.exit_code,
            }),
        )
        .into_response();
    }

    let expected_list: Vec<Option<String>> = payload
        .testcases
        .as_ref()
        .map(|cases| cases.iter().map(|c| c.expected.clone()).collect())
        .unwrap_or_default();

    let mut mapped_results: Option<Vec<IdeTestcaseResult>> = None;
    if let Some(raw_cases) = runner_res.results {
        let mut out_cases = Vec::with_capacity(raw_cases.len());
        for (idx, tc) in raw_cases.into_iter().enumerate() {
            let st = map_runner_status_to_api(&tc.status);
            if st == "IE" {
                return ide_service_error(
                    "ide_runner_case_internal_error",
                    format!(
                        "tyyoj-ide-runner testcase #{} reported IE: {}",
                        idx + 1,
                        tc.stderr.chars().take(512).collect::<String>()
                    ),
                    if tc.stderr.trim().is_empty() {
                        None
                    } else {
                        Some(tc.stderr)
                    },
                    json!({ "case_index": idx, "language": lang }),
                )
                .into_response();
            }
            let expected = expected_list.get(idx).cloned().flatten();
            let is_match = expected
                .as_deref()
                .map(|exp| st == "OK" && normalize_output_compare(&tc.stdout, exp));
            let case_time_s = (tc.time_ms as f64 / 1000.0 * 1000.0).round() / 1000.0;
            out_cases.push(IdeTestcaseResult {
                id: tc.id.unwrap_or_else(|| format!("test-{}", idx + 1)),
                status: st.to_string(),
                stdout: tc.stdout,
                stderr: tc.stderr,
                compile_output: tc.compile_output,
                time_used: case_time_s,
                memory_used: tc.memory_kb,
                time_ms: tc.time_ms,
                memory_kb: tc.memory_kb,
                exit_code: tc.exit_code,
                expected: expected.clone(),
                expected_output: expected,
                matched: is_match,
                passed: is_match,
            });
        }
        mapped_results = Some(out_cases);
    }

    let time_s = (runner_res.time_ms as f64 / 1000.0 * 1000.0).round() / 1000.0;
    let applied_time_s = (time_limit_ms as f64 / 1000.0 * 1000.0).round() / 1000.0;

    (
        StatusCode::OK,
        Json(IdeRunResponse {
            status: mapped_status.to_string(),
            stdout: runner_res.stdout,
            stderr: runner_res.stderr,
            compile_output: runner_res.compile_output,
            time_used: time_s,
            memory_used: runner_res.memory_kb,
            time_ms: runner_res.time_ms,
            memory_kb: runner_res.memory_kb,
            exit_code: runner_res.exit_code,
            applied_time_limit: applied_time_s,
            applied_memory_limit: memory_limit_mb,
            results: mapped_results,
        }),
    )
        .into_response()
}

/// Compiled custom checker validation outcome returned by `tyyoj-ide-runner`.
#[derive(Debug, Clone)]
pub struct CheckerCompileOutcome {
    pub valid: bool,
    pub status: String,
    pub compile_time_ms: u64,
    pub compiler_output: String,
    pub binary_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize)]
struct RunnerCompileCheckerResponse {
    valid: bool,
    status: String,
    #[serde(default)]
    compile_time_ms: u64,
    #[serde(default)]
    compiler_output: String,
    #[serde(default)]
    binary_hex: Option<String>,
}

/// Delegates immediate compilation of a custom C++/C/Pascal checker source file
/// to the managed Live Code IDE runner pool (`POST /compile-checker`), with least-loaded failover.
pub async fn compile_checker_code_for_pool(
    pool: &PgPool,
    filename: &str,
    source_code: &str,
) -> Result<CheckerCompileOutcome, Box<AppError>> {
    let candidates = select_candidate_runners(pool).await;
    if candidates.is_empty() {
        return Err(Box::new(AppError::with_diagnostics(
            StatusCode::SERVICE_UNAVAILABLE,
            "problem",
            "No online Live Code IDE runner is available to compile the custom checker.",
            "No active runner row found in ide_runners (configured=0 or all offline/blocked).",
            ErrorDiagnostics {
                step: Some("checker_runner_unavailable".into()),
                hint: Some("Create or start an IDE runner in Admin -> Judges & Runners.".into()),
                ..Default::default()
            },
        )));
    }

    let req_bytes = serde_json::to_vec(&json!({
        "filename": filename,
        "source_code": source_code,
    }))
    .unwrap_or_default();

    let mut last_err: Option<Box<AppError>> = None;
    for candidate in &candidates {
        let _guard = ActiveRunnerJobGuard::acquire(pool, candidate.id).await;
        let url = format!("{}/compile-checker", candidate.endpoint_url.trim_end_matches('/'));
        let resp = match tokio::time::timeout(
            Duration::from_secs(30),
            shared_http_client()
                .post(&url)
                .header("x-ide-runner-secret", &candidate.auth_token)
                .header("content-type", "application/json")
                .body(req_bytes.clone())
                .send(),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                if let Some(rid) = candidate.id {
                    let _ = sqlx::query("UPDATE ide_runners SET is_online = FALSE WHERE id = $1")
                        .bind(rid)
                        .execute(pool)
                        .await;
                }
                last_err = Some(Box::new(ide_service_error(
                    "checker_runner_unreachable",
                    format!("Failed contacting {} for checker compilation: {}", url, e),
                    Some(e.to_string()),
                    json!({ "filename": filename }),
                )));
                continue;
            }
            Err(_) => {
                last_err = Some(Box::new(ide_service_error(
                    "checker_runner_timeout",
                    format!("Timed out contacting {} for checker compilation", url),
                    None,
                    json!({ "filename": filename }),
                )));
                continue;
            }
        };

        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| {
            Box::new(ide_service_error(
                "checker_runner_read",
                format!("Failed reading checker compile response ({url}): {e}"),
                Some(e.to_string()),
                json!({ "filename": filename, "http_status": status.as_u16() }),
            ))
        })?;
        if status.is_server_error() {
            if let Some(rid) = candidate.id {
                let _ = sqlx::query("UPDATE ide_runners SET is_online = FALSE WHERE id = $1")
                    .bind(rid)
                    .execute(pool)
                    .await;
            }
            let preview = String::from_utf8_lossy(&bytes).chars().take(512).collect::<String>();
            last_err = Some(Box::new(ide_service_error(
                "checker_runner_http_error",
                format!("Runner returned HTTP {} during checker compilation: {}", status, preview),
                Some(preview),
                json!({ "filename": filename, "http_status": status.as_u16() }),
            )));
            continue;
        }
        if !status.is_success() {
            let preview = String::from_utf8_lossy(&bytes).chars().take(512).collect::<String>();
            return Err(Box::new(ide_service_error(
                "checker_runner_http_error",
                format!("Runner returned HTTP {} during checker compilation: {}", status, preview),
                Some(preview),
                json!({ "filename": filename, "http_status": status.as_u16() }),
            )));
        }

        let parsed: RunnerCompileCheckerResponse = serde_json::from_slice(&bytes).map_err(|e| {
            Box::new(ide_service_error(
                "checker_runner_json",
                format!("Invalid JSON returned by checker compiler ({url}): {e}"),
                Some(e.to_string()),
                json!({ "filename": filename }),
            ))
        })?;

        let binary_bytes = match parsed.binary_hex {
            Some(ref hex_str) if parsed.valid => {
                Some(tyyoj_shared::safety::decode_hex(hex_str).map_err(|e| {
                    Box::new(AppError::internal(
                        "problem",
                        format!("Failed decoding compiled checker binary: {}", e),
                        Some("decode_checker_binary"),
                        None,
                    ))
                })?)
            }
            _ => None,
        };

        return Ok(CheckerCompileOutcome {
            valid: parsed.valid,
            status: parsed.status,
            compile_time_ms: parsed.compile_time_ms,
            compiler_output: parsed.compiler_output,
            binary_bytes,
        });
    }

    Err(last_err.unwrap_or_else(|| {
        Box::new(ide_service_error(
            "checker_runner_unavailable",
            "All online IDE runners failed compiling custom checker.".to_string(),
            None,
            json!({ "filename": filename }),
        ))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_re_to_rte_and_normalizes_whitespace() {
        assert_eq!(map_runner_status_to_api("RE"), "RTE");
        assert_eq!(map_runner_status_to_api("OK"), "OK");
        assert_eq!(map_runner_status_to_api("IE"), "IE");
        assert!(normalize_output_compare("42   \r\n\r\n", "42\n"));
        assert!(!normalize_output_compare("41\n", "42\n"));
    }

    #[test]
    fn load_balancer_picks_least_loaded_then_round_robin() {
        let mk = |id: i32, active: i32, conc: i32| CandidateRunner {
            id: Some(id),
            name: format!("r{id}"),
            endpoint_url: format!("http://r{id}:8090"),
            auth_token: "tok".into(),
            active_jobs: active,
            concurrency: conc,
        };
        let list = vec![mk(1, 2, 2), mk(2, 0, 2), mk(3, 1, 4)];
        let ordered = rank_candidate_runners(list, 0);
        // r2 has 0/2 = 0.0, r3 has 1/4 = 0.25, r1 is full (2/2)
        assert_eq!(ordered.iter().map(|r| r.id.unwrap()).collect::<Vec<_>>(), vec![2, 3, 1]);

        let tied = vec![mk(10, 0, 2), mk(20, 0, 2)];
        let rot0 = rank_candidate_runners(tied.clone(), 0);
        let rot1 = rank_candidate_runners(tied, 1);
        assert_eq!(rot0[0].id, Some(10));
        assert_eq!(rot1[0].id, Some(20));
    }

    #[test]
    fn recognizes_cpp_themis_in_ide_language_canonicalizer() {
        assert_eq!(canonical_ide_language("cpp_themis"), Some("cpp_themis"));
        assert_eq!(canonical_ide_language("CPP_THEMIS"), Some("cpp_themis"));
        assert_eq!(canonical_ide_language("cpp14"), Some("CPP14"));
    }
}
