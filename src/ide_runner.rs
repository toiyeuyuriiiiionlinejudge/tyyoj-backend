use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Command;
use uuid::Uuid;

use crate::permissions::AuthUser;

#[derive(Debug, Deserialize)]
pub struct IdeRunRequest {
    pub language: String,
    pub code: String,
    pub input: Option<String>,
    pub problem_code: Option<String>,
    pub time_limit: Option<f64>,
    pub memory_limit: Option<i64>, // MB
}

#[derive(Debug, Serialize)]
pub struct IdeRunResponse {
    pub status: String, // "OK", "CE", "TLE", "MLE", "RTE", "OLE"
    pub stdout: String,
    pub stderr: String,
    pub time_used: f64, // seconds
    pub memory_used: i64, // KB
    pub applied_time_limit: f64,
    pub applied_memory_limit: i64, // MB
}

static RATE_LIMITER: LazyLock<Mutex<HashMap<i32, Vec<Instant>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn check_rate_limit(user_id: i32) -> bool {
    let mut map = RATE_LIMITER.lock().unwrap();
    let now = Instant::now();
    let timestamps = map.entry(user_id).or_default();
    timestamps.retain(|&t| now.duration_since(t) < Duration::from_secs(60));
    if timestamps.len() >= 10 {
        return false;
    }
    timestamps.push(now);
    true
}

pub async fn run_live_ide(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(req): crate::error::AppJson<IdeRunRequest>,
) -> impl IntoResponse {
    // 1. Check if user is banned
    if user.is_banned {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Account is banned" })),
        )
            .into_response();
    }

    // 2. Sliding window rate limit (10 runs / 60 seconds per user, superusers exempt)
    if !user.is_superuser && !check_rate_limit(user.id) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "Rate limit exceeded. Maximum 10 runs per minute."
            })),
        )
            .into_response();
    }

    // 3. Determine time & memory limits + access & ban enforcement
    let (applied_time_limit, applied_memory_limit) = if let Some(ref code) = req.problem_code {
        let p_res = sqlx::query(
            "SELECT id, time_limit, memory_limit, is_public, author_id, is_organization_private, organization_id::bigint AS organization_id FROM problems WHERE code = $1",
        )
        .bind(code)
        .fetch_optional(&pool)
        .await;

        match p_res {
            Ok(Some(p)) => {
                let prob_id: i32 = p.get("id");
                let is_public: bool = p.get("is_public");
                let author_id: Option<i32> = p.get("author_id");
                let is_org_private: bool = p.get("is_organization_private");
                let org_id: Option<i64> = p.get("organization_id");

                if crate::api::problem_meta::is_user_banned_from_problem(&pool, prob_id, user.id).await {
                    return crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "User banned from this problem attempted Live IDE run",
                    )
                    .into_response();
                }

                if !crate::api::problem_meta::can_user_view_problem(
                    &pool,
                    prob_id,
                    is_public,
                    author_id,
                    is_org_private,
                    org_id,
                    Some(&user),
                )
                .await
                {
                    return crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "Unauthorized user attempted Live IDE run on restricted problem",
                    )
                    .into_response();
                }

                let tl: f64 = p.get("time_limit");
                let ml_kb: i32 = p.get("memory_limit");
                let ml_mb = ((ml_kb as f64) / 1024.0).ceil() as i64;
                (tl.clamp(0.5, 10.0), ml_mb.clamp(16, 512))
            }
            Ok(None) => {
                return crate::error::sanitized_error(
                    StatusCode::NOT_FOUND,
                    "Problem not found for Live IDE run",
                )
                .into_response();
            }
            Err(e) => {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
        }
    } else {
        let tl = req.time_limit.unwrap_or(2.0).clamp(0.5, 5.0);
        let ml = req.memory_limit.unwrap_or(256).clamp(16, 512);
        (tl, ml)
    };

    // 4. Set up temporary directory
    let run_id = Uuid::new_v4().to_string();
    let temp_dir = format!("/tmp/tyyoj_ide_{}", run_id);
    if let Err(e) = tokio::fs::create_dir_all(&temp_dir).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Failed to create workspace: {}", e) })),
        )
            .into_response();
    }

    // Set permissions to 0777 so container user 65534:65534 can read/write
    let _ = std::fs::set_permissions(&temp_dir, std::fs::Permissions::from_mode(0o777));

    let lang_upper = req.language.to_uppercase();
    let input_content = req.input.unwrap_or_default();
    let input_path = format!("{}/input.txt", temp_dir);
    let _ = tokio::fs::write(&input_path, &input_content).await;
    let _ = std::fs::set_permissions(&input_path, std::fs::Permissions::from_mode(0o666));

    let container_name = format!("tyyoj-ide-{}", run_id);

    // 5. Language compilation and runner configuration
    let (compile_cmd, run_cmd) = match lang_upper.as_str() {
        "CPP" | "CPP14" | "CPP20" | "CPP23" => {
            let src_path = format!("{}/code.cpp", temp_dir);
            let _ = tokio::fs::write(&src_path, &req.code).await;
            let _ = std::fs::set_permissions(&src_path, std::fs::Permissions::from_mode(0o666));
            let compile = Some("g++ -O3 -std=c++14 code.cpp -o prog".to_string());
            let run = "./prog < input.txt".to_string();
            (compile, run)
        }
        "C" | "C11" => {
            let src_path = format!("{}/code.c", temp_dir);
            let _ = tokio::fs::write(&src_path, &req.code).await;
            let _ = std::fs::set_permissions(&src_path, std::fs::Permissions::from_mode(0o666));
            let compile = Some("gcc -O3 -std=c11 code.c -o prog".to_string());
            let run = "./prog < input.txt".to_string();
            (compile, run)
        }
        "PAS" | "PP" | "PASCAL" => {
            let src_path = format!("{}/code.pas", temp_dir);
            let _ = tokio::fs::write(&src_path, &req.code).await;
            let _ = std::fs::set_permissions(&src_path, std::fs::Permissions::from_mode(0o666));
            let compile = Some("fpc -O2 code.pas -oprog".to_string());
            let run = "./prog < input.txt".to_string();
            (compile, run)
        }
        "JAVA" => {
            let src_path = format!("{}/Main.java", temp_dir);
            let _ = tokio::fs::write(&src_path, &req.code).await;
            let _ = std::fs::set_permissions(&src_path, std::fs::Permissions::from_mode(0o666));
            let compile = Some("javac Main.java".to_string());
            let run = format!("java -Xmx{}m Main < input.txt", applied_memory_limit);
            (compile, run)
        }
        "PY3" | "PYTHON" | "PY" | "PYTHON3" => {
            let src_path = format!("{}/code.py", temp_dir);
            let _ = tokio::fs::write(&src_path, &req.code).await;
            let _ = std::fs::set_permissions(&src_path, std::fs::Permissions::from_mode(0o666));
            let compile = None;
            let run = "python3 code.py < input.txt".to_string();
            (compile, run)
        }
        _ => {
            let _ = tokio::fs::remove_dir_all(&temp_dir).await;
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("Unsupported language: {}", req.language)
                })),
            )
                .into_response();
        }
    };

    // 6. Compile if required
    if let Some(c_cmd) = compile_cmd {
        let compile_output = Command::new("podman")
            .args([
                "run",
                "--rm",
                "--network=none",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=32",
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
                &c_cmd,
            ])
            .output()
            .await;

        match compile_output {
            Ok(out) => {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
                    return Json(IdeRunResponse {
                        status: "CE".to_string(),
                        stdout,
                        stderr,
                        time_used: 0.0,
                        memory_used: 0,
                        applied_time_limit,
                        applied_memory_limit,
                    })
                    .into_response();
                }
            }
            Err(e) => {
                let _ = tokio::fs::remove_dir_all(&temp_dir).await;
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": format!("Compilation execution failure: {}", e)
                    })),
                )
                    .into_response();
            }
        }
    }

    // 7. Execute runner inside isolated container
    let timed_run_cmd = format!("/usr/bin/time -f \"RESOURCE: %e %M\" sh -c \"{}\"", run_cmd);
    let memory_str = format!("{}m", applied_memory_limit);

    let mut child = match Command::new("podman")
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
            &format!("{}:/work:rw", temp_dir),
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
            let _ = tokio::fs::remove_dir_all(&temp_dir).await;
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("Runner spawn failure: {}", e)
                })),
            )
                .into_response();
        }
    };

    let timeout_duration = Duration::from_secs_f64(applied_time_limit + 1.2);
    let res = tokio::time::timeout(timeout_duration, child.wait_with_output()).await;

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;

    match res {
        Ok(Ok(output)) => {
            let exit_code = output.status.code().unwrap_or(-1);
            let mut raw_stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let mut raw_stderr = String::from_utf8_lossy(&output.stderr).to_string();

            // Parse RESOURCE: %e %M from stderr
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

            // Check output size limit (64 KiB)
            let max_bytes = 64 * 1024;
            let status = if raw_stdout.len() > 1024 * 1024 {
                raw_stdout.truncate(max_bytes);
                "OLE"
            } else if exit_code == 137 {
                "MLE"
            } else if exit_code == 0 {
                if raw_stdout.len() > max_bytes {
                    raw_stdout.truncate(max_bytes);
                    "OLE"
                } else {
                    "OK"
                }
            } else {
                "RTE"
            };

            Json(IdeRunResponse {
                status: status.to_string(),
                stdout: raw_stdout,
                stderr: cleaned_stderr,
                time_used: parsed_time,
                memory_used: parsed_mem,
                applied_time_limit,
                applied_memory_limit,
            })
            .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("Execution failed: {}", e)
            })),
        )
            .into_response(),
        Err(_) => {
            // TLE: Container timed out - force kill container
            let _ = Command::new("podman")
                .args(["kill", &container_name])
                .output()
                .await;

            Json(IdeRunResponse {
                status: "TLE".to_string(),
                stdout: "".to_string(),
                stderr: format!("Time limit exceeded ({}s)", applied_time_limit),
                time_used: applied_time_limit,
                memory_used: 0,
                applied_time_limit,
                applied_memory_limit,
            })
            .into_response()
        }
    }
}
