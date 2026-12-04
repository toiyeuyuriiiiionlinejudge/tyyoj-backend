//! Live IDE code runner endpoint (`/api/v2/ide/run`) executing single snippets or
//! up to 10-testcase batches inside isolated `--network=none` Podman containers.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use tokio::process::Command;
use uuid::Uuid;

use crate::permissions::AuthUser;

const MAX_IDE_CODE_BYTES: usize = 128 * 1024;
const MAX_IDE_INPUT_BYTES: usize = 1024 * 1024;
const MAX_BATCH_TESTCASES: usize = 10;
const MAX_STDOUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
pub struct IdeTestcaseInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub input: String,
    #[serde(default)]
    pub expected: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct IdeRunRequest {
    pub language: String,
    pub code: String,
    pub input: Option<String>,
    pub problem_code: Option<String>,
    pub time_limit: Option<f64>,
    pub memory_limit: Option<i64>, // MB
    #[serde(default)]
    pub tests: Option<Vec<IdeTestcaseInput>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdeTestcaseResult {
    pub id: String,
    pub status: String,
    pub stdout: String,
    pub stderr: String,
    pub compile_output: String,
    pub time_used: f64,
    pub memory_used: i64,
    pub time_ms: i64,
    pub memory_kb: i64,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct IdeRunResponse {
    pub status: String, // "OK", "CE", "TLE", "MLE", "RTE", "OLE"
    pub stdout: String,
    pub stderr: String,
    pub compile_output: String,
    pub time_used: f64, // seconds
    pub memory_used: i64, // KB
    pub time_ms: i64,
    pub memory_kb: i64,
    pub exit_code: i32,
    pub applied_time_limit: f64,
    pub applied_memory_limit: i64, // MB
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<IdeTestcaseResult>>,
}

fn normalize_output_compare(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').map(str::trim_end).collect();
    let mut end = lines.len();
    while end > 0 && lines[end - 1].is_empty() {
        end -= 1;
    }
    lines[..end].join("\n")
}

async fn resolve_ide_limits(
    pool: &PgPool,
    user: &AuthUser,
    req: &IdeRunRequest,
) -> Result<(f64, i64), Box<Response>> {
    if let Some(ref code) = req.problem_code {
        let p_res = sqlx::query(
            "SELECT id, time_limit, memory_limit, is_public, author_id, is_organization_private, organization_id::bigint AS organization_id FROM problems WHERE code = $1",
        )
        .bind(code)
        .fetch_optional(pool)
        .await;

        match p_res {
            Ok(Some(p)) => {
                let prob_id: i32 = p.get("id");
                let is_public: bool = p.get("is_public");
                let author_id: Option<i32> = p.get("author_id");
                let is_org_private: bool = p.get("is_organization_private");
                let org_id: Option<i64> = p.get("organization_id");

                if crate::api::problem_meta::is_user_banned_from_problem(pool, prob_id, user.id)
                    .await
                {
                    return Err(Box::new(
                        crate::error::sanitized_error(
                            StatusCode::FORBIDDEN,
                            "User banned from this problem attempted Live IDE run",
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
                let ml_mb = ((ml_kb as f64) / 1024.0).ceil() as i64;
                Ok((tl.clamp(0.5, 10.0), ml_mb.clamp(16, 512)))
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
        }
    } else {
        let tl = req.time_limit.unwrap_or(2.0).clamp(0.5, 5.0);
        let ml = req.memory_limit.unwrap_or(256).clamp(16, 512);
        Ok((tl, ml))
    }
}

async fn prepare_language_workspace(
    temp_dir: &str,
    lang_upper: &str,
    raw_language: &str,
    code: &str,
    applied_memory_limit: i64,
) -> Result<(Option<String>, String), Box<Response>> {
    let (filename, compile_cmd, run_cmd) = match lang_upper {
        "CPP" | "CPP14" | "CPP20" | "CPP23" => (
            "code.cpp",
            Some("g++ -O3 -std=c++14 code.cpp -o prog".to_string()),
            "./prog < input.txt".to_string(),
        ),
        "C" | "C11" => (
            "code.c",
            Some("gcc -O3 -std=c11 code.c -o prog".to_string()),
            "./prog < input.txt".to_string(),
        ),
        "PAS" | "PP" | "PASCAL" => (
            "code.pas",
            Some("fpc -O2 code.pas -oprog".to_string()),
            "./prog < input.txt".to_string(),
        ),
        "JAVA" => (
            "Main.java",
            Some("javac Main.java".to_string()),
            format!("java -Xmx{}m Main < input.txt", applied_memory_limit),
        ),
        "PY3" | "PYTHON" | "PY" | "PYTHON3" => (
            "code.py",
            None,
            "python3 code.py < input.txt".to_string(),
        ),
        _ => {
            return Err(Box::new(
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!("Unsupported language: {}", raw_language)
                    })),
                )
                    .into_response(),
            ));
        }
    };

    let src_path = format!("{}/{}", temp_dir, filename);
    tokio::fs::write(&src_path, code).await.map_err(|e| {
        Box::new(crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response())
    })?;
    let _ = std::fs::set_permissions(&src_path, std::fs::Permissions::from_mode(0o666));
    Ok((compile_cmd, run_cmd))
}

async fn compile_in_sandbox(
    temp_dir: &str,
    compile_cmd: &str,
) -> Result<(), (String, String, i32)> {
    let compile_container = format!("tyyoj_ide_compile_{}", Uuid::new_v4());
    let compile_fut = Command::new("podman")
        .current_dir(temp_dir)
        .args([
            "run",
            "--rm",
            "--name",
            &compile_container,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=32",
            "--memory=512m",
            "--memory-swap=512m",
            "--user",
            "65534:65534",
            "-v",
            "/usr:/usr:ro",
            "-v",
            "/lib:/lib:ro",
            "-v",
            "/lib64:/lib64:ro",
            "-v",
            "/bin:/bin:ro",
            "-v",
            "/etc:/etc:ro",
            "-v",
            &format!("{}:/work:rw", temp_dir),
            "-w",
            "/work",
            "tyyoj-runner:latest",
            "sh",
            "-c",
            compile_cmd,
        ])
        .output();

    match tokio::time::timeout(Duration::from_secs(15), compile_fut).await {
        Ok(Ok(out)) => {
            if out.status.success() {
                Ok(())
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                let combined = match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
                    (false, false) => format!("{}\n{}", stdout.trim_end(), stderr.trim_end()),
                    (false, true) => stdout.clone(),
                    (true, _) => stderr.clone(),
                };
                let code = out.status.code().unwrap_or(1);
                Err((stderr, combined, code))
            }
        }
        Ok(Err(e)) => {
            tracing::error!("IDE compilation execution failure: {}", e);
            Err((
                "IDE compilation service unavailable".to_string(),
                "IDE compilation service unavailable".to_string(),
                -1,
            ))
        }
        Err(_) => {
            let _ = Command::new("podman")
                .args(["kill", &compile_container])
                .output()
                .await;
            let msg = "Compilation timed out (15s limit)".to_string();
            Err((msg.clone(), msg, 124))
        }
    }
}

struct SandboxExecCtx<'a> {
    temp_dir: &'a str,
    run_cmd: &'a str,
    problem_code: Option<&'a str>,
    lang_upper: &'a str,
    applied_time_limit: f64,
    applied_memory_limit: i64,
}

async fn run_single_case_in_sandbox(
    ctx: &SandboxExecCtx<'_>,
    input_content: &str,
    tc_id: String,
    expected: Option<String>,
) -> Result<IdeTestcaseResult, Box<Response>> {
    let input_path = format!("{}/input.txt", ctx.temp_dir);
    tokio::fs::write(&input_path, input_content)
        .await
        .map_err(|e| {
            Box::new(crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response())
        })?;
    let _ = std::fs::set_permissions(&input_path, std::fs::Permissions::from_mode(0o666));

    let container_name = format!("tyyoj-ide-{}", Uuid::new_v4());
    let timed_run_cmd = format!("/usr/bin/time -f \"RESOURCE: %e %M\" sh -c \"{}\"", ctx.run_cmd);
    let memory_str = format!("{}m", ctx.applied_memory_limit);

    let child = match Command::new("podman")
        .current_dir(ctx.temp_dir)
        .args([
            "run",
            "--rm",
            "--name",
            &container_name,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=32",
            "--memory",
            &memory_str,
            "--memory-swap",
            &memory_str,
            "--cpus=1.0",
            "--user",
            "65534:65534",
            "-v",
            "/usr:/usr:ro",
            "-v",
            "/lib:/lib:ro",
            "-v",
            "/lib64:/lib64:ro",
            "-v",
            "/bin:/bin:ro",
            "-v",
            "/etc:/etc:ro",
            "-v",
            &format!("{}:/work:rw", ctx.temp_dir),
            "-w",
            "/work",
            "tyyoj-runner:latest",
            "sh",
            "-c",
            &timed_run_cmd,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("IDE runner spawn failure: {}", e);
            return Err(Box::new(
                crate::error::sanitized_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "IDE sandbox runner unavailable",
                )
                .into_response(),
            ));
        }
    };

    let timeout_duration = Duration::from_secs_f64(ctx.applied_time_limit + 1.2);
    let stream_entry = crate::utils::redis_cache::xadd_priority_job(
        "p0",
        0,
        ctx.problem_code.unwrap_or("live-ide"),
        ctx.lang_upper,
    )
    .await;
    let res = tokio::time::timeout(timeout_duration, child.wait_with_output()).await;
    if let Some(ref entry_id) = stream_entry {
        crate::utils::redis_cache::xack_priority_job("p0", entry_id).await;
    }

    if res.is_err() {
        let _ = Command::new("podman")
            .args(["kill", &container_name])
            .output()
            .await;
        let tle_msg = format!("Time limit exceeded ({}s)", ctx.applied_time_limit);
        let time_ms = (ctx.applied_time_limit * 1000.0).round() as i64;
        return Ok(IdeTestcaseResult {
            id: tc_id,
            status: "TLE".to_string(),
            stdout: String::new(),
            stderr: tle_msg,
            compile_output: String::new(),
            time_used: ctx.applied_time_limit,
            memory_used: 0,
            time_ms,
            memory_kb: 0,
            exit_code: 124,
            matched: expected.as_ref().map(|_| false),
            expected,
        });
    }

    match res {
        Ok(Ok(output)) => {
            let exit_code = output.status.code().unwrap_or(-1);
            let mut raw_stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let raw_stderr = String::from_utf8_lossy(&output.stderr).to_string();

            let mut parsed_time = 0.0;
            let mut parsed_mem = 0i64;
            let mut clean_stderr_lines = Vec::new();

            for line in raw_stderr.lines() {
                if line.starts_with("RESOURCE:") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 3 {
                        if let Ok(t) = parts[1].parse::<f64>() {
                            parsed_time = t;
                        }
                        if let Ok(m) = parts[2].parse::<i64>() {
                            parsed_mem = m;
                        }
                    }
                } else {
                    clean_stderr_lines.push(line);
                }
            }

            let cleaned_stderr = clean_stderr_lines.join("\n");
            let status = if raw_stdout.len() > MAX_IDE_INPUT_BYTES {
                raw_stdout.truncate(MAX_STDOUT_BYTES);
                "OLE"
            } else if exit_code == 137 {
                "MLE"
            } else if exit_code == 0 {
                if raw_stdout.len() > MAX_STDOUT_BYTES {
                    raw_stdout.truncate(MAX_STDOUT_BYTES);
                    "OLE"
                } else {
                    "OK"
                }
            } else {
                "RTE"
            };

            let matched = expected.as_ref().map(|exp| {
                status == "OK" && normalize_output_compare(&raw_stdout) == normalize_output_compare(exp)
            });

            Ok(IdeTestcaseResult {
                id: tc_id,
                status: status.to_string(),
                stdout: raw_stdout,
                stderr: cleaned_stderr,
                compile_output: String::new(),
                time_used: parsed_time,
                memory_used: parsed_mem,
                time_ms: (parsed_time * 1000.0).round() as i64,
                memory_kb: parsed_mem,
                exit_code,
                expected,
                matched,
            })
        }
        Ok(Err(e)) => Err(Box::new(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("Execution failed: {}", e) })),
            )
                .into_response(),
        )),
        Err(_) => unreachable!(),
    }
}

pub async fn run_live_ide(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(req): crate::error::AppJson<IdeRunRequest>,
) -> impl IntoResponse {
    if user.is_banned {
        return crate::error::sanitized_error(StatusCode::FORBIDDEN, "Banned user denied IDE run")
            .into_response();
    }

    if req.code.len() > MAX_IDE_CODE_BYTES {
        return crate::error::bad_req("Source code exceeds 128 KiB limit.");
    }

    if let Some(ref tests) = req.tests {
        if tests.len() > MAX_BATCH_TESTCASES {
            return crate::error::bad_req("Batch execution supports at most 10 testcases per run.");
        }
        for tc in tests {
            if tc.input.len() > MAX_IDE_INPUT_BYTES {
                return crate::error::bad_req("Testcase input exceeds 1 MiB limit.");
            }
        }
    } else if req.input.as_ref().is_some_and(|inp| inp.len() > MAX_IDE_INPUT_BYTES) {
        return crate::error::bad_req("Input exceeds 1 MiB limit.");
    }

    let (applied_time_limit, applied_memory_limit) = match resolve_ide_limits(&pool, &user, &req).await {
        Ok(limits) => limits,
        Err(resp) => return *resp,
    };

    let run_id = Uuid::new_v4().to_string();
    let temp_dir = format!("/tmp/tyyoj_ide_{}", run_id);
    if let Err(e) = tokio::fs::create_dir_all(&temp_dir).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Failed to create workspace: {}", e) })),
        )
            .into_response();
    }
    let _ = std::fs::set_permissions(&temp_dir, std::fs::Permissions::from_mode(0o777));

    let lang_upper = req.language.to_uppercase();
    let (compile_cmd, run_cmd) = match prepare_language_workspace(
        &temp_dir,
        &lang_upper,
        &req.language,
        &req.code,
        applied_memory_limit,
    )
    .await
    {
        Ok(pair) => pair,
        Err(resp) => {
            let _ = tokio::fs::remove_dir_all(&temp_dir).await;
            return *resp;
        }
    };

    let is_batch = req.tests.as_ref().is_some_and(|t| !t.is_empty());

    if let Some(ref c_cmd) = compile_cmd
        && let Err((stderr, compile_output, exit_code)) = compile_in_sandbox(&temp_dir, c_cmd).await
    {
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
        if exit_code == -1 {
            return crate::error::sanitized_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IDE compilation service unavailable",
            )
            .into_response();
        }
        let batch_results = if is_batch {
            req.tests.as_ref().map(|tests| {
                tests
                    .iter()
                    .enumerate()
                    .map(|(idx, tc)| IdeTestcaseResult {
                        id: tc.id.clone().unwrap_or_else(|| format!("test-{}", idx + 1)),
                        status: "CE".to_string(),
                        stdout: String::new(),
                        stderr: stderr.clone(),
                        compile_output: compile_output.clone(),
                        time_used: 0.0,
                        memory_used: 0,
                        time_ms: 0,
                        memory_kb: 0,
                        exit_code,
                        matched: tc.expected.as_ref().map(|_| false),
                        expected: tc.expected.clone(),
                    })
                    .collect()
            })
        } else {
            None
        };
        return Json(IdeRunResponse {
            status: "CE".to_string(),
            stdout: String::new(),
            stderr,
            compile_output,
            time_used: 0.0,
            memory_used: 0,
            time_ms: 0,
            memory_kb: 0,
            exit_code,
            applied_time_limit,
            applied_memory_limit,
            results: batch_results,
        })
        .into_response();
    }

    let exec_ctx = SandboxExecCtx {
        temp_dir: &temp_dir,
        run_cmd: &run_cmd,
        problem_code: req.problem_code.as_deref(),
        lang_upper: &lang_upper,
        applied_time_limit,
        applied_memory_limit,
    };

    if let Some(tests) = req.tests.filter(|t| !t.is_empty()) {
        let mut results = Vec::with_capacity(tests.len());
        let mut overall_status = "OK".to_string();
        let mut max_time = 0.0f64;
        let mut max_mem = 0i64;

        for (idx, tc) in tests.into_iter().enumerate() {
            let tc_id = tc.id.unwrap_or_else(|| format!("test-{}", idx + 1));
            match run_single_case_in_sandbox(&exec_ctx, &tc.input, tc_id, tc.expected).await {
                Ok(res) => {
                    if res.time_used > max_time {
                        max_time = res.time_used;
                    }
                    if res.memory_used > max_mem {
                        max_mem = res.memory_used;
                    }
                    if overall_status == "OK" && res.status != "OK" {
                        overall_status = res.status.clone();
                    }
                    results.push(res);
                }
                Err(resp) => {
                    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
                    return *resp;
                }
            }
        }

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
        let first = &results[0];
        return Json(IdeRunResponse {
            status: overall_status,
            stdout: first.stdout.clone(),
            stderr: first.stderr.clone(),
            compile_output: String::new(),
            time_used: max_time,
            memory_used: max_mem,
            time_ms: (max_time * 1000.0).round() as i64,
            memory_kb: max_mem,
            exit_code: first.exit_code,
            applied_time_limit,
            applied_memory_limit,
            results: Some(results),
        })
        .into_response();
    }

    let input_content = req.input.unwrap_or_default();
    let single = run_single_case_in_sandbox(&exec_ctx, &input_content, "test-1".to_string(), None).await;

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;

    match single {
        Ok(res) => Json(IdeRunResponse {
            status: res.status,
            stdout: res.stdout,
            stderr: res.stderr,
            compile_output: String::new(),
            time_used: res.time_used,
            memory_used: res.memory_used,
            time_ms: res.time_ms,
            memory_kb: res.memory_kb,
            exit_code: res.exit_code,
            applied_time_limit,
            applied_memory_limit,
            results: None,
        })
        .into_response(),
        Err(resp) => *resp,
    }
}
