//! Strictly owner-scoped Cloud Code Storage endpoints (`/api/v2/ide/cloud`)
//! enabling authenticated Live IDE users to organize, pin, search, and sync
//! source files and custom testcases across devices.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};

use crate::error::{AppJson, json_error_msg, sanitized_error};
use crate::permissions::AuthUser;
use crate::utils::sanitize::reject_script_injection;

#[derive(Debug)]
pub enum CloudApiError {
    Client(StatusCode, &'static str),
    Internal,
}

impl IntoResponse for CloudApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Client(status, msg) => json_error_msg(status, msg),
            Self::Internal => sanitized_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Cloud storage operation failed",
            )
            .into_response(),
        }
    }
}

fn bad_req_err(msg: &'static str) -> CloudApiError {
    CloudApiError::Client(StatusCode::BAD_REQUEST, msg)
}

fn db_err(err: impl std::fmt::Display) -> CloudApiError {
    tracing::error!(internal_detail = %err, "IDE cloud storage failure");
    CloudApiError::Internal
}

const MAX_FILES_REGULAR: i64 = 100;
const MAX_FILE_BYTES_REGULAR: usize = 256 * 1024;
const MAX_TOTAL_BYTES_REGULAR: i64 = 5 * 1024 * 1024;
const MAX_TESTCASES_PER_FILE: usize = 20;

/// Single testcase entry persisted inside `ide_cloud_files.testcases_json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdeCloudTestcase {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default, alias = "input")]
    pub stdin: String,
    #[serde(default)]
    pub expected: String,
}

/// Per-user storage quota summary returned alongside cloud file listings and mutations.
#[derive(Debug, Clone, Serialize)]
pub struct IdeCloudQuota {
    pub used_files: i64,
    pub max_files: Option<i64>,
    pub used_bytes: i64,
    pub max_bytes: Option<i64>,
    pub max_file_bytes: Option<i32>,
    pub is_unlimited: bool,
}

/// Lightweight metadata DTO returned by `GET /api/v2/ide/cloud`.
#[derive(Debug, Serialize)]
pub struct IdeCloudFileSummary {
    pub id: i64,
    pub folder: String,
    pub filename: String,
    pub language: String,
    pub is_pinned: bool,
    pub size_bytes: i32,
    pub testcases_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// Complete cloud file DTO including raw `source_code` and `testcases`.
#[derive(Debug, Serialize)]
pub struct IdeCloudFileDto {
    pub id: i64,
    pub folder: String,
    pub filename: String,
    pub language: String,
    pub source_code: String,
    pub testcases: Vec<IdeCloudTestcase>,
    pub is_pinned: bool,
    pub size_bytes: i32,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CloudListQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateCloudFileRequest {
    #[serde(default)]
    pub folder: String,
    pub filename: String,
    pub language: String,
    #[serde(default)]
    pub source_code: String,
    #[serde(default)]
    pub testcases: Vec<IdeCloudTestcase>,
    #[serde(default)]
    pub is_pinned: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateCloudFileRequest {
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub source_code: Option<String>,
    #[serde(default)]
    pub testcases: Option<Vec<IdeCloudTestcase>>,
    #[serde(default)]
    pub is_pinned: Option<bool>,
}

fn sanitize_filename(raw: &str) -> Result<String, CloudApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 120 {
        return Err(bad_req_err(
            "Filename must be between 1 and 120 characters.",
        ));
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(bad_req_err(
            "Filename contains invalid path or control characters.",
        ));
    }
    if reject_script_injection(trimmed).is_err() {
        return Err(bad_req_err("Filename contains disallowed markup."));
    }
    Ok(trimmed.to_string())
}

fn sanitize_folder(raw: &str) -> Result<String, CloudApiError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().count() > 80 {
        return Err(bad_req_err("Folder path must be at most 80 characters."));
    }
    if trimmed.contains("..") || trimmed.contains('\\') || trimmed.chars().any(|c| c.is_control()) {
        return Err(bad_req_err("Folder path contains invalid characters."));
    }
    let parts: Vec<&str> = trimmed
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.iter().any(|p| *p == "." || *p == "..") {
        return Err(bad_req_err("Folder path cannot contain relative segments."));
    }
    let normalized = parts.join("/");
    if normalized.chars().count() > 80 {
        return Err(bad_req_err("Folder path must be at most 80 characters."));
    }
    if reject_script_injection(&normalized).is_err() {
        return Err(bad_req_err("Folder name contains disallowed markup."));
    }
    Ok(normalized)
}

fn normalize_language(raw: &str) -> Result<String, CloudApiError> {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "CPP_THEMIS" => Ok("cpp_themis".to_string()),
        "CPP14" | "CPP20" | "C11" | "C" | "PY3" | "JAVA" | "PAS" | "PP" => Ok(upper),
        _ => Err(bad_req_err("Unsupported programming language identifier.")),
    }
}

fn normalize_testcases(
    raw: Vec<IdeCloudTestcase>,
) -> Result<(Vec<IdeCloudTestcase>, Value), CloudApiError> {
    if raw.len() > MAX_TESTCASES_PER_FILE {
        return Err(bad_req_err(
            "At most 20 testcases may be stored per cloud file.",
        ));
    }
    let mut cleaned = Vec::with_capacity(raw.len());
    for (idx, tc) in raw.into_iter().enumerate() {
        let name_trimmed = tc.name.trim();
        let name = if name_trimmed.is_empty() {
            format!("Test {}", idx + 1)
        } else {
            let sliced: String = name_trimmed.chars().take(60).collect();
            if reject_script_injection(&sliced).is_err() {
                return Err(bad_req_err("Testcase name contains disallowed markup."));
            }
            sliced
        };
        let id = tc
            .id
            .map(|v| v.trim().chars().take(64).collect::<String>())
            .filter(|v| !v.is_empty());
        cleaned.push(IdeCloudTestcase {
            id,
            name,
            stdin: tc.stdin,
            expected: tc.expected,
        });
    }
    let json_val = serde_json::to_value(&cleaned).map_err(db_err)?;
    Ok((cleaned, json_val))
}

fn compute_payload_size_bytes(source_code: &str, testcases_json: &Value) -> i32 {
    let tc_bytes = serde_json::to_vec(testcases_json)
        .map(|v| v.len())
        .unwrap_or(2);
    let total = source_code.len().saturating_add(tc_bytes);
    total.min(i32::MAX as usize) as i32
}

async fn fetch_user_quota(
    pool: &PgPool,
    user_id: i64,
    is_owner: bool,
) -> Result<IdeCloudQuota, CloudApiError> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS file_count, COALESCE(SUM(size_bytes), 0)::bigint AS total_bytes FROM ide_cloud_files WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(db_err)?;

    let used_files: i64 = row.get("file_count");
    let used_bytes: i64 = row.get("total_bytes");

    Ok(IdeCloudQuota {
        used_files,
        max_files: if is_owner {
            None
        } else {
            Some(MAX_FILES_REGULAR)
        },
        used_bytes,
        max_bytes: if is_owner {
            None
        } else {
            Some(MAX_TOTAL_BYTES_REGULAR)
        },
        max_file_bytes: if is_owner {
            None
        } else {
            Some(MAX_FILE_BYTES_REGULAR as i32)
        },
        is_unlimited: is_owner,
    })
}

fn enforce_regular_user_quota(
    is_owner: bool,
    quota: &IdeCloudQuota,
    creating_new: bool,
    old_file_bytes: i64,
    new_source_bytes: usize,
    new_file_bytes: i64,
) -> Result<(), CloudApiError> {
    if is_owner {
        return Ok(());
    }
    if creating_new && quota.used_files >= MAX_FILES_REGULAR {
        return Err(CloudApiError::Client(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Cloud file limit reached (maximum 100 files per account).",
        ));
    }
    if new_source_bytes > MAX_FILE_BYTES_REGULAR || new_file_bytes > MAX_FILE_BYTES_REGULAR as i64 {
        return Err(CloudApiError::Client(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Cloud file exceeds the 256 KB per-file storage limit.",
        ));
    }
    let projected_total = quota
        .used_bytes
        .saturating_sub(old_file_bytes)
        .saturating_add(new_file_bytes);
    if projected_total > MAX_TOTAL_BYTES_REGULAR {
        return Err(CloudApiError::Client(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Cloud storage quota exceeded (maximum 5 MB total per account).",
        ));
    }
    Ok(())
}

fn dto_from_row(row: &sqlx::postgres::PgRow) -> IdeCloudFileDto {
    let raw_tc: Value = row.get("testcases_json");
    let testcases: Vec<IdeCloudTestcase> = serde_json::from_value(raw_tc).unwrap_or_default();
    let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
    let updated_at: chrono::DateTime<chrono::Utc> = row.get("updated_at");
    IdeCloudFileDto {
        id: row.get("id"),
        folder: row.get("folder"),
        filename: row.get("filename"),
        language: row.get("language"),
        source_code: row.get("source_code"),
        testcases,
        is_pinned: row.get("is_pinned"),
        size_bytes: row.get("size_bytes"),
        created_at: created_at.to_rfc3339(),
        updated_at: updated_at.to_rfc3339(),
    }
}

/// Lists authenticated user's Cloud Code Storage files with search/folder/language filters and quota summary.
pub async fn list_cloud_files(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
    Query(query): Query<CloudListQuery>,
) -> Result<impl IntoResponse, CloudApiError> {
    let uid = auth_user.id as i64;
    let q_trimmed = query.q.as_deref().unwrap_or("").trim().to_string();
    let like_pattern = if q_trimmed.is_empty() {
        String::new()
    } else {
        let escaped = crate::api::v2_routes::escape_like_pattern(&q_trimmed);
        ["%", escaped.as_str(), "%"].concat()
    };

    let folder_filter: Option<String> = match query.folder {
        Some(raw) => Some(sanitize_folder(&raw)?),
        None => None,
    };

    let lang_filter: String = match query
        .language
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(lang) => normalize_language(lang)?,
        None => String::new(),
    };

    let rows = sqlx::query(
        r#"
        SELECT id, folder, filename, language, is_pinned, size_bytes,
               jsonb_array_length(testcases_json)::bigint AS testcases_count,
               created_at, updated_at
        FROM ide_cloud_files
        WHERE user_id = $1
          AND ($2::text = '' OR filename ILIKE $2 ESCAPE '\' OR folder ILIKE $2 ESCAPE '\')
          AND ($3::text IS NULL OR folder = $3)
          AND ($4::text = '' OR language = $4)
        ORDER BY is_pinned DESC, updated_at DESC, id DESC
        "#,
    )
    .bind(uid)
    .bind(&like_pattern)
    .bind(folder_filter.as_deref())
    .bind(&lang_filter)
    .fetch_all(&pool)
    .await
    .map_err(db_err)?;

    let files: Vec<IdeCloudFileSummary> = rows
        .into_iter()
        .map(|row| {
            let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
            let updated_at: chrono::DateTime<chrono::Utc> = row.get("updated_at");
            IdeCloudFileSummary {
                id: row.get("id"),
                folder: row.get("folder"),
                filename: row.get("filename"),
                language: row.get("language"),
                is_pinned: row.get("is_pinned"),
                size_bytes: row.get("size_bytes"),
                testcases_count: row.get("testcases_count"),
                created_at: created_at.to_rfc3339(),
                updated_at: updated_at.to_rfc3339(),
            }
        })
        .collect();

    let folders: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT folder FROM ide_cloud_files WHERE user_id = $1 AND folder <> '' ORDER BY folder ASC",
    )
    .bind(uid)
    .fetch_all(&pool)
    .await
    .map_err(db_err)?;

    let quota = fetch_user_quota(&pool, uid, auth_user.is_owner()).await?;

    Ok(Json(json!({
        "files": files,
        "folders": folders,
        "quota": quota,
    })))
}

/// Fetches a single Cloud Code Storage file belonging strictly to the authenticated caller.
pub async fn get_cloud_file(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
    Path(file_id): Path<i64>,
) -> Result<impl IntoResponse, CloudApiError> {
    let uid = auth_user.id as i64;
    let row = sqlx::query(
        r#"
        SELECT id, folder, filename, language, source_code, testcases_json,
               is_pinned, size_bytes, created_at, updated_at
        FROM ide_cloud_files
        WHERE id = $1 AND user_id = $2
        "#,
    )
    .bind(file_id)
    .bind(uid)
    .fetch_optional(&pool)
    .await
    .map_err(db_err)?
    .ok_or(CloudApiError::Client(
        StatusCode::NOT_FOUND,
        "Cloud file not found.",
    ))?;

    Ok(Json(dto_from_row(&row)))
}

/// Creates a new Cloud Code Storage file for the authenticated caller, preserving source syntax verbatim.
pub async fn create_cloud_file(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
    AppJson(req): AppJson<CreateCloudFileRequest>,
) -> Result<impl IntoResponse, CloudApiError> {
    let uid = auth_user.id as i64;
    let filename = sanitize_filename(&req.filename)?;
    let folder = sanitize_folder(&req.folder)?;
    let language = normalize_language(&req.language)?;
    let (_testcases, testcases_json) = normalize_testcases(req.testcases)?;
    let size_bytes = compute_payload_size_bytes(&req.source_code, &testcases_json);

    let quota_before = fetch_user_quota(&pool, uid, auth_user.is_owner()).await?;
    enforce_regular_user_quota(
        auth_user.is_owner(),
        &quota_before,
        true,
        0,
        req.source_code.len(),
        i64::from(size_bytes),
    )?;

    let row = sqlx::query(
        r#"
        INSERT INTO ide_cloud_files (
            user_id, folder, filename, language, source_code, testcases_json, is_pinned, size_bytes
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING id, folder, filename, language, source_code, testcases_json,
                  is_pinned, size_bytes, created_at, updated_at
        "#,
    )
    .bind(uid)
    .bind(&folder)
    .bind(&filename)
    .bind(&language)
    .bind(&req.source_code)
    .bind(&testcases_json)
    .bind(req.is_pinned)
    .bind(size_bytes)
    .fetch_one(&pool)
    .await
    .map_err(db_err)?;

    let quota_after = fetch_user_quota(&pool, uid, auth_user.is_owner()).await?;
    let dto = dto_from_row(&row);
    let mut payload = serde_json::to_value(&dto).map_err(db_err)?;
    if let Value::Object(ref mut map) = payload {
        map.insert(
            "quota".to_string(),
            serde_json::to_value(&quota_after).unwrap_or(Value::Null),
        );
    }

    Ok((StatusCode::CREATED, Json(payload)))
}

/// Updates an existing Cloud Code Storage file owned by the authenticated caller.
pub async fn update_cloud_file(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
    Path(file_id): Path<i64>,
    AppJson(req): AppJson<UpdateCloudFileRequest>,
) -> Result<impl IntoResponse, CloudApiError> {
    let uid = auth_user.id as i64;
    let existing = sqlx::query(
        r#"
        SELECT folder, filename, language, source_code, testcases_json, is_pinned, size_bytes
        FROM ide_cloud_files
        WHERE id = $1 AND user_id = $2
        "#,
    )
    .bind(file_id)
    .bind(uid)
    .fetch_optional(&pool)
    .await
    .map_err(db_err)?
    .ok_or(CloudApiError::Client(
        StatusCode::NOT_FOUND,
        "Cloud file not found.",
    ))?;

    let old_size: i32 = existing.get("size_bytes");
    let next_folder = match req.folder {
        Some(f) => sanitize_folder(&f)?,
        None => existing.get("folder"),
    };
    let next_filename = match req.filename {
        Some(name) => sanitize_filename(&name)?,
        None => existing.get("filename"),
    };
    let next_language = match req.language {
        Some(lang) => normalize_language(&lang)?,
        None => existing.get("language"),
    };
    let next_source: String = req
        .source_code
        .unwrap_or_else(|| existing.get("source_code"));
    let next_testcases_json: Value = match req.testcases {
        Some(list) => normalize_testcases(list)?.1,
        None => existing.get("testcases_json"),
    };
    let next_pinned: bool = req.is_pinned.unwrap_or_else(|| existing.get("is_pinned"));
    let new_size = compute_payload_size_bytes(&next_source, &next_testcases_json);

    let quota_before = fetch_user_quota(&pool, uid, auth_user.is_owner()).await?;
    enforce_regular_user_quota(
        auth_user.is_owner(),
        &quota_before,
        false,
        i64::from(old_size),
        next_source.len(),
        i64::from(new_size),
    )?;

    let row = sqlx::query(
        r#"
        UPDATE ide_cloud_files
        SET folder = $3,
            filename = $4,
            language = $5,
            source_code = $6,
            testcases_json = $7,
            is_pinned = $8,
            size_bytes = $9,
            updated_at = NOW()
        WHERE id = $1 AND user_id = $2
        RETURNING id, folder, filename, language, source_code, testcases_json,
                  is_pinned, size_bytes, created_at, updated_at
        "#,
    )
    .bind(file_id)
    .bind(uid)
    .bind(&next_folder)
    .bind(&next_filename)
    .bind(&next_language)
    .bind(&next_source)
    .bind(&next_testcases_json)
    .bind(next_pinned)
    .bind(new_size)
    .fetch_one(&pool)
    .await
    .map_err(db_err)?;

    let quota_after = fetch_user_quota(&pool, uid, auth_user.is_owner()).await?;
    let dto = dto_from_row(&row);
    let mut payload = serde_json::to_value(&dto).map_err(db_err)?;
    if let Value::Object(ref mut map) = payload {
        map.insert(
            "quota".to_string(),
            serde_json::to_value(&quota_after).unwrap_or(Value::Null),
        );
    }

    Ok(Json(payload))
}

/// Deletes a Cloud Code Storage file belonging strictly to the authenticated caller.
pub async fn delete_cloud_file(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
    Path(file_id): Path<i64>,
) -> Result<impl IntoResponse, CloudApiError> {
    let uid = auth_user.id as i64;
    let deleted_id: Option<i64> = sqlx::query_scalar(
        "DELETE FROM ide_cloud_files WHERE id = $1 AND user_id = $2 RETURNING id",
    )
    .bind(file_id)
    .bind(uid)
    .fetch_optional(&pool)
    .await
    .map_err(db_err)?;

    if deleted_id.is_none() {
        return Err(CloudApiError::Client(
            StatusCode::NOT_FOUND,
            "Cloud file not found.",
        ));
    }

    let quota = fetch_user_quota(&pool, uid, auth_user.is_owner()).await?;
    Ok(Json(json!({
        "deleted": true,
        "quota": quota,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_filenames_and_folders_safely() {
        assert_eq!(sanitize_filename("main.cpp").unwrap(), "main.cpp");
        assert!(sanitize_filename("../etc/passwd").is_err());
        assert!(sanitize_filename("dir/file.cpp").is_err());
        assert!(sanitize_filename("<script>alert(1)</script>").is_err());
        assert!(sanitize_filename("   ").is_err());

        assert_eq!(sanitize_folder("  /DP/Trees/ ").unwrap(), "DP/Trees");
        assert_eq!(sanitize_folder("").unwrap(), "");
        assert!(sanitize_folder("../secret").is_err());
        assert!(sanitize_folder("<img src=x onerror=alert(1)>").is_err());
    }

    #[test]
    fn preserves_programming_syntax_in_testcases_and_language_check() {
        assert_eq!(normalize_language("py3").unwrap(), "PY3");
        assert!(normalize_language("UNKNOWN").is_err());

        let (cleaned, val) = normalize_testcases(vec![IdeCloudTestcase {
            id: Some("t1".into()),
            name: String::new(),
            stdin: "<iostream> & a < b && c > d".into(),
            expected: "a < b\n".into(),
        }])
        .unwrap();
        assert_eq!(cleaned.len(), 1);
        assert_eq!(cleaned[0].name, "Test 1");
        assert_eq!(cleaned[0].stdin, "<iostream> & a < b && c > d");
        assert!(val.is_array());
    }
}
