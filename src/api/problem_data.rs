//! Problem test-data administration handlers (ZIP inspection/extraction,
//! `init.yml` synthesis, ordered testcases, custom checkers, and ZIP download).

use crate::error::{deserialize_double_option, err_resp as sanitized_error, AppError, ErrorDiagnostics};
use crate::permissions::AuthUser;
use crate::problems::archive_parser::{
    build_zip_from_files, normalize_and_synthesize_yaml, parse_archive_structure, problem_dir_for,
    safe_extract_zip, sanitize_problem_code, sanitize_zip_entry_path, validate_archive_format,
    validate_checker, validate_grader, validate_io_filename, validate_io_method,
    ProblemTestcaseRow, SynthesizeManifestConfig, MAX_ZIP_UPLOAD_BYTES,
};
use axum::{
    body::Body,
    extract::{Multipart, Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use sqlx::{PgPool, Row};
use std::fs;
use std::path::PathBuf;

pub const DEFAULT_OUTPUT_LIMIT_MAX_BYTES: i64 = 512 * 1024 * 1024; // 512 MB cap

pub struct AuthorizedProblem {
    pub id: i32,
    pub code: String,
    pub name: String,
    pub partial_points: bool,
    pub short_circuit: bool,
    pub testcase_visibility: String,
}

#[derive(Debug, Deserialize)]
pub struct SaveProblemDataPayload {
    pub grader: Option<String>,
    pub io_method: Option<String>,
    pub io_input_file: Option<String>,
    pub io_output_file: Option<String>,
    pub checker: Option<String>,
    pub checker_args: Option<String>,
    pub custom_checker_file: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub output_limit_length: Option<Option<i64>>,
    pub clear_zip: Option<bool>,
    pub short_circuit: Option<bool>,
    pub partial_points: Option<bool>,
    pub testcase_visibility: Option<String>,
    pub testcases: Option<Vec<ProblemTestcaseRow>>,
}

pub async fn require_data_editor(
    pool: &PgPool,
    user: &AuthUser,
    code: &str,
) -> Result<AuthorizedProblem, Box<Response>> {
    if user.is_banned {
        return Err(Box::new(sanitized_error(StatusCode::FORBIDDEN, "Banned user")));
    }

    let safe_code = match sanitize_problem_code(code) {
        Ok(c) => c,
        Err(msg) => {
            return Err(Box::new((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response()));
        }
    };

    let row = sqlx::query(
        r#"
        SELECT id, code, name, author_id, partial_points, short_circuit, testcase_visibility
        FROM problems
        WHERE code = $1
        "#,
    )
    .bind(&safe_code)
    .fetch_optional(pool)
    .await
    .map_err(|e| Box::new(sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)))?;

    let p = match row {
        Some(r) => r,
        None => return Err(Box::new(sanitized_error(StatusCode::NOT_FOUND, "Problem not found"))),
    };

    let problem_id: i32 = p.get("id");
    let author_id: Option<i32> = p.get("author_id");

    let allowed =
        super::problem_meta::can_user_edit_problem(pool, problem_id, author_id, user).await;

    if !allowed {
        return Err(Box::new(sanitized_error(
            StatusCode::FORBIDDEN,
            "Missing problem edit permission",
        )));
    }

    Ok(AuthorizedProblem {
        id: problem_id,
        code: p.get("code"),
        name: p.get("name"),
        partial_points: p.get("partial_points"),
        short_circuit: p.get("short_circuit"),
        testcase_visibility: p.get("testcase_visibility"),
    })
}

async fn load_problem_data_response(
    pool: &PgPool,
    prob: &AuthorizedProblem,
) -> Result<serde_json::Value, Box<Response>> {
    let data_row = sqlx::query(
        r#"
        SELECT zip_filename, zip_size, archive_format, grader, io_method,
               io_input_file, io_output_file, checker, checker_args,
               custom_checker_file, output_limit_length, archive_files,
               generated_yaml, updated_at
        FROM problem_data
        WHERE problem_id = $1
        "#,
    )
    .bind(prob.id as i64)
    .fetch_optional(pool)
    .await
    .map_err(|e| Box::new(sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)))?;

    let tc_rows = sqlx::query(
        r#"
        SELECT id, order_index, case_type, input_file, output_file, points, is_pretest, batch_number
        FROM problem_testcases
        WHERE problem_id = $1
        ORDER BY order_index ASC, id ASC
        "#,
    )
    .bind(prob.id as i64)
    .fetch_all(pool)
    .await
    .map_err(|e| Box::new(sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)))?;

    let testcases: Vec<ProblemTestcaseRow> = tc_rows
        .into_iter()
        .map(|r| ProblemTestcaseRow {
            id: r.get("id"),
            order_index: r.get("order_index"),
            case_type: r.get("case_type"),
            input_file: r.get("input_file"),
            output_file: r.get("output_file"),
            points: r.get("points"),
            is_pretest: r.get("is_pretest"),
            batch_number: r.get("batch_number"),
        })
        .collect();

    if let Some(d) = data_row {
        let zip_filename: String = d.get("zip_filename");
        let zip_download_url = if !zip_filename.is_empty() {
            format!("/api/v2/admin/problems/{}/data/download", prob.code)
        } else {
            String::new()
        };
        Ok(serde_json::json!({
            "status": "success",
            "data": {
                "problem_id": prob.id,
                "problem_code": prob.code,
                "problem_name": prob.name,
                "zip_filename": zip_filename,
                "zip_size": d.get::<i64, _>("zip_size"),
                "zip_download_url": zip_download_url,
                "archive_format": d.get::<String, _>("archive_format"),
                "grader": d.get::<String, _>("grader"),
                "io_method": d.get::<String, _>("io_method"),
                "io_input_file": d.get::<String, _>("io_input_file"),
                "io_output_file": d.get::<String, _>("io_output_file"),
                "checker": d.get::<String, _>("checker"),
                "checker_args": d.get::<String, _>("checker_args"),
                "custom_checker_file": d.get::<String, _>("custom_checker_file"),
                "output_limit_length": d.get::<Option<i64>, _>("output_limit_length"),
                "archive_files": d.get::<Vec<String>, _>("archive_files"),
                "generated_yaml": d.get::<String, _>("generated_yaml"),
                "updated_at": d.get::<chrono::DateTime<chrono::Utc>, _>("updated_at"),
                "short_circuit": prob.short_circuit,
                "partial_points": prob.partial_points,
                "testcase_visibility": prob.testcase_visibility,
                "testcases": testcases,
            }
        }))
    } else {
        let (_, default_yaml) = normalize_and_synthesize_yaml(
            SynthesizeManifestConfig {
                zip_filename: "",
                grader: "standard",
                io_method: "standard",
                io_input_file: "",
                io_output_file: "",
                checker: "standard",
                checker_args: "",
                custom_checker_file: "",
                output_limit_length: None,
                short_circuit: prob.short_circuit,
                partial_points: prob.partial_points,
            },
            Vec::new(),
        )
        .unwrap_or_default();

        Ok(serde_json::json!({
            "status": "success",
            "data": {
                "problem_id": prob.id,
                "problem_code": prob.code,
                "problem_name": prob.name,
                "zip_filename": "",
                "zip_size": 0,
                "zip_download_url": "",
                "archive_format": "auto",
                "grader": "standard",
                "io_method": "standard",
                "io_input_file": "",
                "io_output_file": "",
                "checker": "standard",
                "checker_args": "",
                "custom_checker_file": "",
                "output_limit_length": null,
                "archive_files": [],
                "generated_yaml": default_yaml,
                "updated_at": chrono::Utc::now(),
                "short_circuit": prob.short_circuit,
                "partial_points": prob.partial_points,
                "testcase_visibility": prob.testcase_visibility,
                "testcases": testcases,
            }
        }))
    }
}

/// Regenerates `init.yml` and `problem_data.generated_yaml` when problem-level
/// `short_circuit` or `partial_points` is changed via the metadata editor.
pub async fn resync_problem_init_yaml(pool: &PgPool, problem_id: i32, problem_code: &str) {
    let Ok(Some(prob)) = sqlx::query(
        "SELECT partial_points, short_circuit FROM problems WHERE id = $1",
    )
    .bind(problem_id)
    .fetch_optional(pool)
    .await
    else {
        return;
    };
    let partial_points: bool = prob.get("partial_points");
    let short_circuit: bool = prob.get("short_circuit");

    let Ok(Some(pd)) = sqlx::query(
        r#"
        SELECT zip_filename, grader, io_method, io_input_file, io_output_file,
               checker, checker_args, custom_checker_file, output_limit_length
        FROM problem_data
        WHERE problem_id = $1
        "#,
    )
    .bind(problem_id as i64)
    .fetch_optional(pool)
    .await
    else {
        return;
    };

    let existing_tcs = sqlx::query(
        r#"
        SELECT id, order_index, case_type, input_file, output_file, points, is_pretest, batch_number
        FROM problem_testcases
        WHERE problem_id = $1
        ORDER BY order_index ASC, id ASC
        "#,
    )
    .bind(problem_id as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| ProblemTestcaseRow {
        id: r.get("id"),
        order_index: r.get("order_index"),
        case_type: r.get("case_type"),
        input_file: r.get("input_file"),
        output_file: r.get("output_file"),
        points: r.get("points"),
        is_pretest: r.get("is_pretest"),
        batch_number: r.get("batch_number"),
    })
    .collect();

    let zip_filename: String = pd.get("zip_filename");
    let grader: String = pd.get("grader");
    let io_method: String = pd.get("io_method");
    let io_input_file: String = pd.get("io_input_file");
    let io_output_file: String = pd.get("io_output_file");
    let checker: String = pd.get("checker");
    let checker_args: String = pd.get("checker_args");
    let custom_checker_file: String = pd.get("custom_checker_file");
    let output_limit_length: Option<i64> = pd.get("output_limit_length");

    if let Ok((_, yaml)) = normalize_and_synthesize_yaml(
        SynthesizeManifestConfig {
            zip_filename: &zip_filename,
            grader: &grader,
            io_method: &io_method,
            io_input_file: &io_input_file,
            io_output_file: &io_output_file,
            checker: &checker,
            checker_args: &checker_args,
            custom_checker_file: &custom_checker_file,
            output_limit_length,
            short_circuit,
            partial_points,
        },
        existing_tcs,
    ) {
        if let Ok(dest_dir) = problem_dir_for(problem_code) {
            let _ = fs::create_dir_all(&dest_dir);
            let _ = fs::write(dest_dir.join("init.yml"), &yaml);
        }
        let _ = sqlx::query(
            "UPDATE problem_data SET generated_yaml = $2, updated_at = NOW() WHERE problem_id = $1",
        )
        .bind(problem_id as i64)
        .bind(&yaml)
        .execute(pool)
        .await;
        if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
            dispatcher.notify_problem_updated(problem_code);
        }
    }
}

pub async fn get_problem_data(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let prob = match require_data_editor(&pool, &user, &code).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    match load_problem_data_response(&pool, &prob).await {
        Ok(json) => Json(json).into_response(),
        Err(resp) => *resp,
    }
}

pub async fn download_problem_zip(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let prob = match require_data_editor(&pool, &user, &code).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    let row = sqlx::query("SELECT zip_filename FROM problem_data WHERE problem_id = $1")
        .bind(prob.id as i64)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();

    let zip_name = row
        .map(|r| r.get::<String, _>("zip_filename"))
        .unwrap_or_default();
    if zip_name.is_empty() {
        return sanitized_error(StatusCode::NOT_FOUND, "No archive available");
    }

    let clean_name = std::path::Path::new(&zip_name)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| format!("{}-data.zip", prob.code));
    let dir = match problem_dir_for(&prob.code) {
        Ok(d) => d,
        Err(_) => return sanitized_error(StatusCode::BAD_REQUEST, "Invalid problem code"),
    };
    let archive_path = dir.join(".archive").join(&clean_name);
    let bytes = match fs::read(&archive_path) {
        Ok(b) => b,
        Err(_) => return sanitized_error(StatusCode::NOT_FOUND, "Archive file missing on disk"),
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", clean_name.replace('"', "")),
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Response build error"))
}

pub async fn upload_problem_data_zip(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let prob = match require_data_editor(&pool, &user, &code).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    let mut requested_format = "auto".to_string();
    let mut auto_populate = true;
    let mut zip_bytes: Option<Vec<u8>> = None;
    let mut zip_filename = String::new();
    let mut checker_bytes: Option<Vec<u8>> = None;
    let mut checker_filename = String::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "format" => {
                let raw = field.text().await.unwrap_or_else(|_| "auto".into());
                match validate_archive_format(&raw) {
                    Ok(v) => requested_format = v,
                    Err(msg) => {
                        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                }
            }
            "auto_populate" => {
                let raw = field.text().await.unwrap_or_else(|_| "true".into());
                auto_populate = !matches!(raw.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no");
            }
            "zip_file" | "file" => {
                zip_filename = field
                    .file_name()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("{}-data.zip", prob.code));
                match field.bytes().await {
                    Ok(b) => {
                        if b.len() > MAX_ZIP_UPLOAD_BYTES {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": "ZIP archive exceeds maximum limit of 256 MB." })),
                            )
                                .into_response();
                        }
                        if !b.is_empty() {
                            zip_bytes = Some(b.to_vec());
                        }
                    }
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "Failed to read uploaded ZIP payload." })),
                        )
                            .into_response();
                    }
                }
            }
            "custom_checker" => {
                checker_filename = field
                    .file_name()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "check.cpp".to_string());
                match field.bytes().await {
                    Ok(b) => {
                        if b.len() > 2 * 1024 * 1024 {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": "Custom checker file exceeds 2 MB limit." })),
                            )
                                .into_response();
                        }
                        if !b.is_empty() {
                            checker_bytes = Some(b.to_vec());
                        }
                    }
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "Failed to read custom checker upload." })),
                        )
                            .into_response();
                    }
                }
            }
            _ => {}
        }
    }

    if zip_bytes.is_none() && checker_bytes.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Please select a ZIP archive or custom checker file to upload." })),
        )
            .into_response();
    }

    process_archive_and_checker_save(
        &pool,
        &prob,
        zip_bytes,
        zip_filename,
        requested_format,
        auto_populate,
        checker_bytes.map(|b| (checker_filename, b)),
    )
    .await
}

pub async fn build_problem_data_zip(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let prob = match require_data_editor(&pool, &user, &code).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    let mut requested_format = "auto".to_string();
    let mut auto_populate = true;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_bytes = 0usize;

    while let Ok(Some(field)) = multipart.next_field().await {
        let field_name = field.name().unwrap_or_default().to_string();
        match field_name.as_str() {
            "format" => {
                let raw = field.text().await.unwrap_or_else(|_| "auto".into());
                if let Ok(v) = validate_archive_format(&raw) {
                    requested_format = v;
                }
            }
            "auto_populate" => {
                let raw = field.text().await.unwrap_or_else(|_| "true".into());
                auto_populate = !matches!(raw.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no");
            }
            _ => {
                let filename = match field.file_name() {
                    Some(f) if !f.is_empty() => f.to_string(),
                    _ => continue,
                };
                if let Err(msg) = sanitize_zip_entry_path(&filename) {
                    return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
                }
                match field.bytes().await {
                    Ok(b) => {
                        total_bytes += b.len();
                        if total_bytes > MAX_ZIP_UPLOAD_BYTES {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": "Combined upload exceeds 256 MB limit." })),
                            )
                                .into_response();
                        }
                        files.push((filename, b.to_vec()));
                    }
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "Failed reading uploaded testcase file." })),
                        )
                            .into_response();
                    }
                }
            }
        }
    }

    let zip_bytes = match build_zip_from_files(files) {
        Ok(z) => z,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    let zip_filename = format!("{}-data.zip", prob.code);
    process_archive_and_checker_save(
        &pool,
        &prob,
        Some(zip_bytes),
        zip_filename,
        requested_format,
        auto_populate,
        None,
    )
    .await
}

pub async fn process_archive_and_checker_save(
    pool: &PgPool,
    prob: &AuthorizedProblem,
    zip_bytes: Option<Vec<u8>>,
    zip_filename: String,
    requested_format: String,
    auto_populate: bool,
    custom_checker: Option<(String, Vec<u8>)>,
) -> Response {
    // Load existing state to preserve settings if partial update / auto_populate=false
    let existing = sqlx::query(
        r#"
        SELECT zip_filename, zip_size, archive_format, grader, io_method,
               io_input_file, io_output_file, checker, checker_args,
               custom_checker_file, output_limit_length, archive_files
        FROM problem_data
        WHERE problem_id = $1
        "#,
    )
    .bind(prob.id as i64)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let mut cur_zip_filename = existing
        .as_ref()
        .map(|r| r.get::<String, _>("zip_filename"))
        .unwrap_or_default();
    let mut cur_zip_size = existing
        .as_ref()
        .map(|r| r.get::<i64, _>("zip_size"))
        .unwrap_or(0);
    let mut cur_format = existing
        .as_ref()
        .map(|r| r.get::<String, _>("archive_format"))
        .unwrap_or_else(|| "auto".to_string());
    let cur_grader = existing
        .as_ref()
        .map(|r| r.get::<String, _>("grader"))
        .unwrap_or_else(|| "standard".to_string());
    let mut cur_io_method = existing
        .as_ref()
        .map(|r| r.get::<String, _>("io_method"))
        .unwrap_or_else(|| "standard".to_string());
    let mut cur_io_input = existing
        .as_ref()
        .map(|r| r.get::<String, _>("io_input_file"))
        .unwrap_or_default();
    let mut cur_io_output = existing
        .as_ref()
        .map(|r| r.get::<String, _>("io_output_file"))
        .unwrap_or_default();
    let mut cur_checker = existing
        .as_ref()
        .map(|r| r.get::<String, _>("checker"))
        .unwrap_or_else(|| "standard".to_string());
    let cur_checker_args = existing
        .as_ref()
        .map(|r| r.get::<String, _>("checker_args"))
        .unwrap_or_default();
    let mut cur_custom_checker = existing
        .as_ref()
        .map(|r| r.get::<String, _>("custom_checker_file"))
        .unwrap_or_default();
    let cur_output_limit = existing
        .as_ref()
        .and_then(|r| r.get::<Option<i64>, _>("output_limit_length"));
    let mut cur_archive_files = existing
        .as_ref()
        .map(|r| r.get::<Vec<String>, _>("archive_files"))
        .unwrap_or_default();

    let dest_dir = match problem_dir_for(&prob.code) {
        Ok(d) => d,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };
    if let Err(e) = fs::create_dir_all(&dest_dir) {
        return AppError::with_diagnostics(
            StatusCode::INTERNAL_SERVER_ERROR,
            "problem",
            "Failed preparing problem testdata storage directory.",
            format!("fs::create_dir_all({}) failed: {}", dest_dir.display(), e),
            ErrorDiagnostics {
                step: Some("prepare_problem_dir".into()),
                stderr: Some(e.to_string()),
                hint: Some("Check volume permissions on TYYOJ_PROBLEMS_DIR (/var/problems).".into()),
                ..Default::default()
            },
        )
        .into_response();
    }

    let mut parsed_testcases: Option<Vec<ProblemTestcaseRow>> = None;

    if let Some(bytes) = zip_bytes {
        let size_i64 = bytes.len() as i64;
        let clean_name = std::path::Path::new(&zip_filename)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}-data.zip", prob.code));

        let (files, _) = match safe_extract_zip(&prob.code, &bytes, &clean_name) {
            Ok(v) => v,
            Err(msg) => {
                return AppError::with_diagnostics(
                    StatusCode::BAD_REQUEST,
                    "problem",
                    msg.clone(),
                    format!("safe_extract_zip({}) failed: {}", clean_name, msg),
                    ErrorDiagnostics {
                        step: Some("extract_problem_zip".into()),
                        hint: Some("Ensure ZIP contains valid testcase pairs without path traversal or corrupted entries.".into()),
                        ..Default::default()
                    },
                )
                .into_response();
            }
        };

        let parsed = parse_archive_structure(&dest_dir, &files, &requested_format);
        cur_zip_filename = clean_name;
        cur_zip_size = size_i64;
        cur_format = parsed.detected_format.clone();
        cur_archive_files = parsed.archive_files.clone();

        if auto_populate {
            if let Some(ref m) = parsed.suggested_io_method {
                cur_io_method = m.clone();
                if m == "file" {
                    cur_io_input = parsed.suggested_io_input_file.clone().unwrap_or_default();
                    cur_io_output = parsed.suggested_io_output_file.clone().unwrap_or_default();
                } else {
                    cur_io_input = String::new();
                    cur_io_output = String::new();
                }
            }
            if custom_checker.is_none() {
                if let Some(ref cc) = parsed.suggested_custom_checker_file {
                    cur_custom_checker = cc.clone();
                }
                if let Some(ref c) = parsed.suggested_checker {
                    cur_checker = c.clone();
                }
            }
            parsed_testcases = Some(parsed.testcases);
        }
    }

    if let Some((raw_chk_name, chk_bytes)) = custom_checker {
        let base_chk = std::path::Path::new(&raw_chk_name)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "check.cpp".to_string());
        if let Err(msg) = validate_io_filename(&base_chk) {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
        if fs::write(dest_dir.join(&base_chk), &chk_bytes).is_err() {
            return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed writing custom checker");
        }
        cur_custom_checker = base_chk.clone();
        if !cur_archive_files.contains(&base_chk) {
            cur_archive_files.push(base_chk);
            cur_archive_files.sort();
        }
        if cur_checker != "themis" {
            cur_checker = "bridged".to_string();
        }
    }

    // Load testcases if we did not overwrite them
    let rows_for_yaml = if let Some(ref tcs) = parsed_testcases {
        tcs.clone()
    } else {
        let existing_tcs = sqlx::query(
            r#"
            SELECT id, order_index, case_type, input_file, output_file, points, is_pretest, batch_number
            FROM problem_testcases
            WHERE problem_id = $1
            ORDER BY order_index ASC, id ASC
            "#,
        )
        .bind(prob.id as i64)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        existing_tcs
            .into_iter()
            .map(|r| ProblemTestcaseRow {
                id: r.get("id"),
                order_index: r.get("order_index"),
                case_type: r.get("case_type"),
                input_file: r.get("input_file"),
                output_file: r.get("output_file"),
                points: r.get("points"),
                is_pretest: r.get("is_pretest"),
                batch_number: r.get("batch_number"),
            })
            .collect()
    };

    let (normalized_tcs, yaml) = match normalize_and_synthesize_yaml(
        SynthesizeManifestConfig {
            zip_filename: &cur_zip_filename,
            grader: &cur_grader,
            io_method: &cur_io_method,
            io_input_file: &cur_io_input,
            io_output_file: &cur_io_output,
            checker: &cur_checker,
            checker_args: &cur_checker_args,
            custom_checker_file: &cur_custom_checker,
            output_limit_length: cur_output_limit,
            short_circuit: prob.short_circuit,
            partial_points: prob.partial_points,
        },
        rows_for_yaml,
    ) {
        Ok(v) => v,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    if let Err(e) = fs::write(dest_dir.join("init.yml"), &yaml) {
        return AppError::with_diagnostics(
            StatusCode::INTERNAL_SERVER_ERROR,
            "problem",
            "Failed writing problem manifest (init.yml).",
            format!("fs::write({}/init.yml) failed: {}", dest_dir.display(), e),
            ErrorDiagnostics {
                step: Some("write_init_yml".into()),
                stderr: Some(e.to_string()),
                hint: Some("Verify disk space and permissions on TYYOJ_PROBLEMS_DIR.".into()),
                ..Default::default()
            },
        )
        .into_response();
    }

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if parsed_testcases.is_some() {
        if let Err(e) = sqlx::query("DELETE FROM problem_testcases WHERE problem_id = $1")
            .bind(prob.id as i64)
            .execute(&mut *tx)
            .await
        {
            return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
        }

        for tc in &normalized_tcs {
            if let Err(e) = sqlx::query(
                r#"
                INSERT INTO problem_testcases (problem_id, order_index, case_type, input_file, output_file, points, is_pretest, batch_number)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                "#,
            )
            .bind(prob.id as i64)
            .bind(tc.order_index)
            .bind(&tc.case_type)
            .bind(&tc.input_file)
            .bind(&tc.output_file)
            .bind(tc.points)
            .bind(tc.is_pretest)
            .bind(tc.batch_number)
            .execute(&mut *tx)
            .await
            {
                return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
        }
    }

    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO problem_data (
            problem_id, zip_filename, zip_size, archive_format, grader, io_method,
            io_input_file, io_output_file, checker, checker_args, custom_checker_file,
            output_limit_length, archive_files, generated_yaml, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW())
        ON CONFLICT (problem_id) DO UPDATE SET
            zip_filename = EXCLUDED.zip_filename,
            zip_size = EXCLUDED.zip_size,
            archive_format = EXCLUDED.archive_format,
            grader = EXCLUDED.grader,
            io_method = EXCLUDED.io_method,
            io_input_file = EXCLUDED.io_input_file,
            io_output_file = EXCLUDED.io_output_file,
            checker = EXCLUDED.checker,
            checker_args = EXCLUDED.checker_args,
            custom_checker_file = EXCLUDED.custom_checker_file,
            output_limit_length = EXCLUDED.output_limit_length,
            archive_files = EXCLUDED.archive_files,
            generated_yaml = EXCLUDED.generated_yaml,
            updated_at = NOW()
        "#,
    )
    .bind(prob.id as i64)
    .bind(&cur_zip_filename)
    .bind(cur_zip_size)
    .bind(&cur_format)
    .bind(&cur_grader)
    .bind(&cur_io_method)
    .bind(&cur_io_input)
    .bind(&cur_io_output)
    .bind(&cur_checker)
    .bind(&cur_checker_args)
    .bind(&cur_custom_checker)
    .bind(cur_output_limit)
    .bind(&cur_archive_files)
    .bind(&yaml)
    .execute(&mut *tx)
    .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = tx.commit().await {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
        dispatcher.notify_problem_updated(&prob.code);
    }
    crate::utils::redis_cache::invalidate_problem_cache(&prob.code).await;

    match load_problem_data_response(pool, prob).await {
        Ok(json) => Json(json).into_response(),
        Err(resp) => *resp,
    }
}

pub async fn save_problem_data(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<SaveProblemDataPayload>,
) -> impl IntoResponse {
    let mut prob = match require_data_editor(&pool, &user, &code).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    let validated_tc_vis = match payload.testcase_visibility.as_deref() {
        Some(v) => match super::problem_meta::validate_testcase_vis(v) {
            Ok(cleaned) => Some(cleaned),
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
            }
        },
        None => None,
    };
    if let Some(sc) = payload.short_circuit {
        prob.short_circuit = sc;
    }
    if let Some(pp) = payload.partial_points {
        prob.partial_points = pp;
    }
    if let Some(ref tv) = validated_tc_vis {
        prob.testcase_visibility = tv.clone();
    }

    let existing = sqlx::query(
        r#"
        SELECT zip_filename, zip_size, archive_format, grader, io_method,
               io_input_file, io_output_file, checker, checker_args,
               custom_checker_file, output_limit_length, archive_files
        FROM problem_data
        WHERE problem_id = $1
        "#,
    )
    .bind(prob.id as i64)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    let clear_zip = payload.clear_zip.unwrap_or(false);

    let zip_filename = if clear_zip {
        String::new()
    } else {
        existing
            .as_ref()
            .map(|r| r.get::<String, _>("zip_filename"))
            .unwrap_or_default()
    };
    let zip_size = if clear_zip {
        0
    } else {
        existing
            .as_ref()
            .map(|r| r.get::<i64, _>("zip_size"))
            .unwrap_or(0)
    };
    let archive_format = if clear_zip {
        "auto".to_string()
    } else {
        existing
            .as_ref()
            .map(|r| r.get::<String, _>("archive_format"))
            .unwrap_or_else(|| "auto".to_string())
    };
    let archive_files: Vec<String> = if clear_zip {
        Vec::new()
    } else {
        existing
            .as_ref()
            .map(|r| r.get::<Vec<String>, _>("archive_files"))
            .unwrap_or_default()
    };

    let grader_raw = payload.grader.unwrap_or_else(|| {
        existing
            .as_ref()
            .map(|r| r.get::<String, _>("grader"))
            .unwrap_or_else(|| "standard".to_string())
    });
    let grader = match validate_grader(&grader_raw) {
        Ok(v) => v,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    let io_method_raw = payload.io_method.unwrap_or_else(|| {
        existing
            .as_ref()
            .map(|r| r.get::<String, _>("io_method"))
            .unwrap_or_else(|| "standard".to_string())
    });
    let io_method = match validate_io_method(&io_method_raw) {
        Ok(v) => v,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    let io_input_raw = payload.io_input_file.unwrap_or_else(|| {
        existing
            .as_ref()
            .map(|r| r.get::<String, _>("io_input_file"))
            .unwrap_or_default()
    });
    let io_input_file = match validate_io_filename(&io_input_raw) {
        Ok(v) => v,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    let io_output_raw = payload.io_output_file.unwrap_or_else(|| {
        existing
            .as_ref()
            .map(|r| r.get::<String, _>("io_output_file"))
            .unwrap_or_default()
    });
    let io_output_file = match validate_io_filename(&io_output_raw) {
        Ok(v) => v,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    if io_method == "file" && (io_input_file.is_empty() || io_output_file.is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Input and output filenames are required for File I/O." })),
        )
            .into_response();
    }

    let checker_raw = payload.checker.unwrap_or_else(|| {
        existing
            .as_ref()
            .map(|r| r.get::<String, _>("checker"))
            .unwrap_or_else(|| "standard".to_string())
    });
    let checker = match validate_checker(&checker_raw) {
        Ok(v) => v,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    let checker_args = payload.checker_args.unwrap_or_else(|| {
        existing
            .as_ref()
            .map(|r| r.get::<String, _>("checker_args"))
            .unwrap_or_default()
    });

    let custom_checker_raw = payload.custom_checker_file.unwrap_or_else(|| {
        if clear_zip {
            String::new()
        } else {
            existing
                .as_ref()
                .map(|r| r.get::<String, _>("custom_checker_file"))
                .unwrap_or_default()
        }
    });
    let custom_checker_file = if custom_checker_raw.trim().is_empty() {
        String::new()
    } else {
        match sanitize_zip_entry_path(custom_checker_raw.trim()) {
            Ok(v) => v,
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
            }
        }
    };

    let output_limit_length = match payload.output_limit_length {
        Some(Some(val)) => {
            if val <= 0 || val > DEFAULT_OUTPUT_LIMIT_MAX_BYTES {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "Output limit length must be between 1 and 536870912 bytes." })),
                )
                    .into_response();
            }
            Some(val)
        }
        Some(None) => None,
        None => existing
            .as_ref()
            .and_then(|r| r.get::<Option<i64>, _>("output_limit_length")),
    };

    let raw_tcs = if let Some(tcs) = payload.testcases {
        tcs
    } else if clear_zip {
        Vec::new()
    } else {
        let existing_tcs = sqlx::query(
            r#"
            SELECT id, order_index, case_type, input_file, output_file, points, is_pretest, batch_number
            FROM problem_testcases
            WHERE problem_id = $1
            ORDER BY order_index ASC, id ASC
            "#,
        )
        .bind(prob.id as i64)
        .fetch_all(&pool)
        .await
        .unwrap_or_default();
        existing_tcs
            .into_iter()
            .map(|r| ProblemTestcaseRow {
                id: r.get("id"),
                order_index: r.get("order_index"),
                case_type: r.get("case_type"),
                input_file: r.get("input_file"),
                output_file: r.get("output_file"),
                points: r.get("points"),
                is_pretest: r.get("is_pretest"),
                batch_number: r.get("batch_number"),
            })
            .collect()
    };

    let (normalized_tcs, yaml) = match normalize_and_synthesize_yaml(
        SynthesizeManifestConfig {
            zip_filename: &zip_filename,
            grader: &grader,
            io_method: &io_method,
            io_input_file: &io_input_file,
            io_output_file: &io_output_file,
            checker: &checker,
            checker_args: &checker_args,
            custom_checker_file: &custom_checker_file,
            output_limit_length,
            short_circuit: prob.short_circuit,
            partial_points: prob.partial_points,
        },
        raw_tcs,
    ) {
        Ok(v) => v,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    let dest_dir: PathBuf = match problem_dir_for(&prob.code) {
        Ok(d) => d,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };

    if clear_zip && dest_dir.exists() {
        let _ = fs::remove_dir_all(&dest_dir);
    }
    if let Err(e) = fs::create_dir_all(&dest_dir) {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) = fs::write(dest_dir.join("init.yml"), &yaml) {
        return AppError::with_diagnostics(
            StatusCode::INTERNAL_SERVER_ERROR,
            "problem",
            "Failed writing problem manifest (init.yml).",
            format!("fs::write({}/init.yml) failed: {}", dest_dir.display(), e),
            ErrorDiagnostics {
                step: Some("write_init_yml".into()),
                stderr: Some(e.to_string()),
                hint: Some("Verify disk space and permissions on TYYOJ_PROBLEMS_DIR.".into()),
                ..Default::default()
            },
        )
        .into_response();
    }

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if (payload.short_circuit.is_some()
        || payload.partial_points.is_some()
        || validated_tc_vis.is_some())
        && let Err(e) = sqlx::query(
            r#"
            UPDATE problems
            SET short_circuit = $2,
                partial_points = $3,
                testcase_visibility = $4
            WHERE id = $1
            "#,
        )
        .bind(prob.id)
        .bind(prob.short_circuit)
        .bind(prob.partial_points)
        .bind(&prob.testcase_visibility)
        .execute(&mut *tx)
        .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = sqlx::query("DELETE FROM problem_testcases WHERE problem_id = $1")
        .bind(prob.id as i64)
        .execute(&mut *tx)
        .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    for tc in &normalized_tcs {
        if let Err(e) = sqlx::query(
            r#"
            INSERT INTO problem_testcases (problem_id, order_index, case_type, input_file, output_file, points, is_pretest, batch_number)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(prob.id as i64)
        .bind(tc.order_index)
        .bind(&tc.case_type)
        .bind(&tc.input_file)
        .bind(&tc.output_file)
        .bind(tc.points)
        .bind(tc.is_pretest)
        .bind(tc.batch_number)
        .execute(&mut *tx)
        .await
        {
            return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }

    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO problem_data (
            problem_id, zip_filename, zip_size, archive_format, grader, io_method,
            io_input_file, io_output_file, checker, checker_args, custom_checker_file,
            output_limit_length, archive_files, generated_yaml, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW())
        ON CONFLICT (problem_id) DO UPDATE SET
            zip_filename = EXCLUDED.zip_filename,
            zip_size = EXCLUDED.zip_size,
            archive_format = EXCLUDED.archive_format,
            grader = EXCLUDED.grader,
            io_method = EXCLUDED.io_method,
            io_input_file = EXCLUDED.io_input_file,
            io_output_file = EXCLUDED.io_output_file,
            checker = EXCLUDED.checker,
            checker_args = EXCLUDED.checker_args,
            custom_checker_file = EXCLUDED.custom_checker_file,
            output_limit_length = EXCLUDED.output_limit_length,
            archive_files = EXCLUDED.archive_files,
            generated_yaml = EXCLUDED.generated_yaml,
            updated_at = NOW()
        "#,
    )
    .bind(prob.id as i64)
    .bind(&zip_filename)
    .bind(zip_size)
    .bind(&archive_format)
    .bind(&grader)
    .bind(&io_method)
    .bind(&io_input_file)
    .bind(&io_output_file)
    .bind(&checker)
    .bind(&checker_args)
    .bind(&custom_checker_file)
    .bind(output_limit_length)
    .bind(&archive_files)
    .bind(&yaml)
    .execute(&mut *tx)
    .await
    {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = tx.commit().await {
        return sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
        dispatcher.notify_problem_updated(&prob.code);
    }
    crate::utils::redis_cache::invalidate_problem_cache(&prob.code).await;

    match load_problem_data_response(&pool, &prob).await {
        Ok(json) => Json(json).into_response(),
        Err(resp) => *resp,
    }
}
