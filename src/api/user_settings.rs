//! User profile preferences, editor/math/script customization, password change,
//! API bearer token management, and TOTP 2FA enrollment (`/api/v2/settings/*`).

use crate::auth::{
    generate_api_token, generate_totp_secret, hash_password, validate_password, verify_password,
    verify_totp_code_with_step,
};
use crate::error::{bad_req, deserialize_double_option, err_resp};
use crate::permissions::AuthUser;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use rand::RngCore;
use serde::Deserialize;
use sqlx::{PgPool, Row};
use tyyoj_shared::safety::sha256_hex;

const MAX_CUSTOM_SCRIPT_BYTES: usize = 32_768;
const MAX_ABOUT_BYTES: usize = 16_384;

/// Allowed code-editor color themes exposed on `/settings`.
pub const VALID_ACE_THEMES: &[&str] = &[
    "github-light",
    "one-dark",
    "dracula",
    "monokai",
    "solarized-light",
    "solarized-dark",
];

/// Validates a canonical IANA timezone string using `/usr/share/zoneinfo` when
/// installed, with canonical zone fallback for minimal builds.
pub fn is_valid_iana_timezone(tz: &str) -> bool {
    let clean = tz.trim();
    if clean.is_empty()
        || clean.len() > 64
        || clean.starts_with('/')
        || clean.ends_with('/')
        || clean.contains("..")
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '-'))
    {
        return false;
    }

    let zone_dir = std::path::Path::new("/usr/share/zoneinfo");
    if zone_dir.is_dir() {
        let candidate = zone_dir.join(clean);
        if let (Ok(base_canon), Ok(target_canon)) =
            (zone_dir.canonicalize(), candidate.canonicalize())
        {
            return target_canon.starts_with(&base_canon) && target_canon.is_file();
        }
        return false;
    }

    matches!(
        clean,
        "UTC"
            | "Etc/UTC"
            | "Asia/Ho_Chi_Minh"
            | "Asia/Bangkok"
            | "Asia/Tokyo"
            | "Asia/Seoul"
            | "Asia/Singapore"
            | "Asia/Shanghai"
            | "Asia/Hong_Kong"
            | "Asia/Taipei"
            | "Asia/Kolkata"
            | "Europe/London"
            | "Europe/Paris"
            | "Europe/Berlin"
            | "America/New_York"
            | "America/Chicago"
            | "America/Denver"
            | "America/Los_Angeles"
            | "Australia/Sydney"
            | "Pacific/Auckland"
    )
}

/// Normalizes default programming language identifiers to canonical keys.
pub fn normalize_default_programming_language(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CPP_THEMIS" | "CPP-THEMIS" | "C++_THEMIS" | "THEMIS" => Some("cpp_themis"),
        "CPP14" | "C++14" | "CPP" | "C++" => Some("CPP14"),
        "CPP17" | "C++17" => Some("CPP17"),
        "CPP20" | "C++20" => Some("CPP20"),
        "C11" | "C" => Some("C11"),
        "PAS" | "PASCAL" | "FPC" => Some("PAS"),
        "PP" => Some("PP"),
        "PY3" | "PYTHON3" | "PYTHON" | "PY" => Some("PY3"),
        "JAVA" => Some("JAVA"),
        "JAVA21" => Some("JAVA21"),
        _ => None,
    }
}

fn sanitize_single_line_field(
    raw: &str,
    field_name: &str,
    max_chars: usize,
) -> Result<String, Box<Response>> {
    let trimmed = raw.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(Box::new(bad_req(&format!(
            "{} cannot contain control characters or newlines.",
            field_name
        ))));
    }
    if trimmed.chars().count() > max_chars {
        return Err(Box::new(bad_req(&format!(
            "{} must not exceed {} characters.",
            field_name, max_chars
        ))));
    }
    crate::utils::sanitize::reject_script_injection(trimmed)
        .map_err(|e| Box::new(axum::response::IntoResponse::into_response(e)))?;
    let cleaned = crate::utils::sanitize::sanitize_plain_title(trimmed)
        .trim()
        .to_string();
    Ok(cleaned)
}

#[derive(Debug, Default, Deserialize)]
pub struct UserSettingsPayload {
    #[serde(default, alias = "bio")]
    pub about: Option<String>,
    #[serde(default, alias = "ui_language")]
    pub language: Option<String>,
    #[serde(default, alias = "display_name")]
    pub display_name_override: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub school: Option<String>,
    pub website_url: Option<String>,
    pub site_theme: Option<String>,
    pub ace_theme: Option<String>,
    pub math_engine: Option<String>,
    pub timezone: Option<String>,
    pub default_language: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub current_organization_id: Option<Option<i64>>,
    pub custom_script: Option<String>,
    pub custom_script_enabled: Option<bool>,
    pub holiday_effects_enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub priority_contest_id: Option<Option<i32>>,
}

#[derive(Debug, Clone)]
pub struct OwnerSettingsData {
    pub first_name: String,
    pub last_name: String,
    pub display_name_override: String,
    pub rating: i32,
    pub school: String,
    pub website_url: String,
    pub language: String,
    pub site_theme: String,
    pub ace_theme: String,
    pub math_engine: String,
    pub timezone: String,
    pub default_language: String,
    pub about: String,
    pub custom_script: String,
    pub custom_script_enabled: bool,
    pub holiday_effects_enabled: bool,
    pub priority_contest_id: Option<i32>,
    pub avatar_url: String,
    pub background_url: String,
    pub background_opacity: i16,
    pub background_blur: i16,
    pub current_organization_id: Option<i64>,
}

impl Default for OwnerSettingsData {
    fn default() -> Self {
        Self {
            first_name: String::new(),
            last_name: String::new(),
            display_name_override: String::new(),
            rating: 0,
            school: String::new(),
            website_url: String::new(),
            language: "vi".into(),
            site_theme: "system".into(),
            ace_theme: "github-light".into(),
            math_engine: "katex".into(),
            timezone: "Asia/Ho_Chi_Minh".into(),
            default_language: "CPP14".into(),
            about: String::new(),
            custom_script: String::new(),
            custom_script_enabled: false,
            holiday_effects_enabled: true,
            priority_contest_id: None,
            avatar_url: String::new(),
            background_url: String::new(),
            background_opacity: 78,
            background_blur: 6,
            current_organization_id: None,
        }
    }
}

pub async fn ensure_profile_row(pool: &PgPool, user_id: i32) {
    let default_engine = crate::branding::default_math_engine(pool).await;
    let _ = sqlx::query(
        r#"
        INSERT INTO profiles (user_id, math_engine)
        VALUES ($1, $2)
        ON CONFLICT (user_id) DO NOTHING
        "#,
    )
    .bind(user_id)
    .bind(default_engine)
    .execute(pool)
    .await;
}

pub async fn fetch_owner_settings_data(pool: &PgPool, user_id: i32) -> OwnerSettingsData {
    ensure_profile_row(pool, user_id).await;
    let row = sqlx::query(
        r#"
        SELECT COALESCE(u.first_name, '') AS first_name,
               COALESCE(u.last_name, '') AS last_name,
               COALESCE(p.display_name_override, '') AS display_name_override,
               COALESCE(p.rating, 0) AS rating,
               COALESCE(p.school, '') AS school,
               COALESCE(p.website_url, '') AS website_url,
               p.language, p.site_theme, p.ace_theme, p.math_engine, p.timezone,
               p.default_language, p.about, p.custom_script, p.custom_script_enabled,
               p.holiday_effects_enabled, p.priority_contest_id,
               COALESCE(p.avatar_url, '') AS avatar_url,
               COALESCE(p.background_url, '') AS background_url,
               p.background_opacity,
               p.background_blur,
               p.current_organization_id
        FROM profiles p
        JOIN users u ON u.id = p.user_id
        WHERE p.user_id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    match row {
        Some(r) => OwnerSettingsData {
            first_name: r.get::<String, _>("first_name"),
            last_name: r.get::<String, _>("last_name"),
            display_name_override: r.get::<String, _>("display_name_override"),
            rating: r.get::<i32, _>("rating"),
            school: r.get::<String, _>("school"),
            website_url: r.get::<String, _>("website_url"),
            language: r.get::<String, _>("language"),
            site_theme: r.get::<String, _>("site_theme"),
            ace_theme: r.get::<String, _>("ace_theme"),
            math_engine: r.get::<String, _>("math_engine"),
            timezone: r.get::<String, _>("timezone"),
            default_language: r.get::<String, _>("default_language"),
            about: r.get::<String, _>("about"),
            custom_script: r.get::<String, _>("custom_script"),
            custom_script_enabled: r.get::<bool, _>("custom_script_enabled"),
            holiday_effects_enabled: r.get::<bool, _>("holiday_effects_enabled"),
            priority_contest_id: r.get::<Option<i32>, _>("priority_contest_id"),
            avatar_url: r.get::<String, _>("avatar_url"),
            background_url: r.get::<String, _>("background_url"),
            background_opacity: r.get::<i16, _>("background_opacity"),
            background_blur: r.get::<i16, _>("background_blur"),
            current_organization_id: r.get::<Option<i64>, _>("current_organization_id"),
        },
        None => OwnerSettingsData::default(),
    }
}

pub async fn apply_user_settings_update(
    pool: &PgPool,
    user_id: i32,
    payload: &UserSettingsPayload,
) -> Result<(), Box<Response>> {
    let mut language: Option<String> = None;
    if let Some(ref lang) = payload.language {
        let l = lang.trim().to_lowercase();
        if l != "vi" && l != "en" {
            return Err(Box::new(bad_req("Invalid language. Allowed: vi, en.")));
        }
        language = Some(l);
    }

    let mut site_theme: Option<String> = None;
    if let Some(ref theme) = payload.site_theme {
        let t = theme.trim().to_lowercase();
        if t != "light" && t != "dark" && t != "system" {
            return Err(Box::new(bad_req(
                "Invalid theme value. Allowed: light, dark, system.",
            )));
        }
        site_theme = Some(t);
    }

    let mut ace_theme: Option<String> = None;
    if let Some(ref editor_theme) = payload.ace_theme {
        let et = editor_theme.trim().to_lowercase();
        if !VALID_ACE_THEMES.contains(&et.as_str()) {
            return Err(Box::new(bad_req("Invalid editor theme selected.")));
        }
        ace_theme = Some(et);
    }

    let mut math_engine: Option<String> = None;
    if let Some(ref engine) = payload.math_engine {
        let Some(norm) = crate::branding::normalize_user_math_engine(engine) else {
            return Err(Box::new(bad_req(
                "Invalid math engine. Allowed: katex, mathjax, mathoid, svg.",
            )));
        };
        math_engine = Some(norm.to_string());
    }

    let mut first_name: Option<String> = None;
    if let Some(ref raw) = payload.first_name {
        first_name = Some(sanitize_single_line_field(raw, "first_name", 150)?);
    }

    let mut last_name: Option<String> = None;
    if let Some(ref raw) = payload.last_name {
        last_name = Some(sanitize_single_line_field(raw, "last_name", 150)?);
    }

    let mut display_name_override: Option<String> = None;
    if let Some(ref raw) = payload.display_name_override {
        display_name_override = Some(sanitize_single_line_field(raw, "display_name", 150)?);
    }

    let mut school: Option<String> = None;
    if let Some(ref raw) = payload.school {
        school = Some(sanitize_single_line_field(raw, "school", 160)?);
    }

    let mut website_url: Option<String> = None;
    if let Some(ref raw) = payload.website_url {
        let trimmed = raw.trim();
        if trimmed.len() > 512 {
            return Err(Box::new(bad_req(
                "Website URL must not exceed 512 characters.",
            )));
        }
        if trimmed.is_empty() {
            website_url = Some(String::new());
        } else {
            let (clean, _) = tyyoj_shared::safety::validate_safe_http_url_syntax(trimmed, None)
                .map_err(|msg| Box::new(bad_req(msg)))?;
            website_url = Some(clean);
        }
    }

    let mut timezone: Option<String> = None;
    if let Some(ref tz) = payload.timezone {
        let clean = tz.trim().to_string();
        if !is_valid_iana_timezone(&clean) {
            return Err(Box::new(bad_req("Invalid IANA timezone identifier.")));
        }
        timezone = Some(clean);
    }

    let mut default_language: Option<String> = None;
    if let Some(ref def_lang) = payload.default_language {
        let Some(dl) = normalize_default_programming_language(def_lang) else {
            return Err(Box::new(bad_req(
                "Invalid default language. Allowed: CPP14, cpp_themis, CPP17, CPP20, C11, PAS, PP, PY3, JAVA, JAVA21.",
            )));
        };
        default_language = Some(dl.to_string());
    }

    if let Some(ref about) = payload.about {
        if about.len() > MAX_ABOUT_BYTES {
            return Err(Box::new(bad_req("About bio cannot exceed 16,384 bytes.")));
        }
        crate::utils::sanitize::reject_script_injection(about)
            .map_err(|e| Box::new(axum::response::IntoResponse::into_response(e)))?;
    }
    let clean_about = payload
        .about
        .as_deref()
        .map(crate::utils::sanitize::sanitize_rich_text);

    if let Some(ref script) = payload.custom_script {
        if script.len() > MAX_CUSTOM_SCRIPT_BYTES {
            return Err(Box::new(bad_req(
                "Custom script cannot exceed 32,768 bytes.",
            )));
        }
        if script.to_ascii_lowercase().contains("</script") {
            return Err(Box::new(bad_req(
                "Custom script cannot contain closing </script tags.",
            )));
        }
    }

    // Validate primary organization membership strictly before updating
    let update_org = payload.current_organization_id.is_some();
    let new_org_id: Option<i64> = match payload.current_organization_id {
        Some(Some(org_id)) => {
            let is_mem = sqlx::query_scalar::<_, i64>(
                r#"
                SELECT (
                    (SELECT COUNT(*) FROM organization_members WHERE organization_id = $1::int AND user_id = $2) +
                    (SELECT COUNT(*) FROM organization_admins WHERE organization_id = $1 AND user_id = $2::bigint)
                )
                "#,
            )
            .bind(org_id)
            .bind(user_id)
            .fetch_one(pool)
            .await
            .unwrap_or(0);
            if is_mem == 0 {
                return Err(Box::new(err_resp(
                    StatusCode::FORBIDDEN,
                    "User is not an active member of the selected organization",
                )));
            }
            Some(org_id)
        }
        Some(None) => None,
        None => None,
    };

    ensure_profile_row(pool, user_id).await;

    if let Some(Some(pcid)) = payload.priority_contest_id {
        let valid = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM contests WHERE id = $1 AND deleted_at IS NULL AND end_time > NOW())",
        )
        .bind(pcid)
        .fetch_one(pool)
        .await
        .unwrap_or(false);
        if !valid {
            return Err(Box::new(bad_req(
                "Selected priority contest was not found or has already ended.",
            )));
        }
    }

    if first_name.is_some() || last_name.is_some() {
        let ures = sqlx::query(
            r#"
            UPDATE users
            SET first_name = COALESCE($2, first_name),
                last_name = COALESCE($3, last_name)
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .bind(first_name)
        .bind(last_name)
        .execute(pool)
        .await;
        if let Err(e) = ures {
            return Err(Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, e)));
        }
    }

    let res = sqlx::query(
        r#"
        UPDATE profiles
        SET language = COALESCE($2, language),
            site_theme = COALESCE($3, site_theme),
            ace_theme = COALESCE($4, ace_theme),
            math_engine = COALESCE($5, math_engine),
            timezone = COALESCE($6, timezone),
            default_language = COALESCE($7, default_language),
            about = COALESCE($8, about),
            custom_script = COALESCE($9, custom_script),
            custom_script_enabled = COALESCE($10, custom_script_enabled),
            current_organization_id = CASE WHEN $11 THEN $12 ELSE current_organization_id END,
            display_name_override = COALESCE($13, display_name_override),
            school = COALESCE($14, school),
            website_url = COALESCE($15, website_url),
            holiday_effects_enabled = COALESCE($16, holiday_effects_enabled),
            priority_contest_id = CASE WHEN $17 THEN $18 ELSE priority_contest_id END
        WHERE user_id = $1
        "#,
    )
    .bind(user_id)
    .bind(language)
    .bind(site_theme)
    .bind(ace_theme)
    .bind(math_engine)
    .bind(timezone)
    .bind(default_language)
    .bind(clean_about.as_deref())
    .bind(payload.custom_script.as_deref())
    .bind(payload.custom_script_enabled)
    .bind(update_org)
    .bind(new_org_id)
    .bind(display_name_override)
    .bind(school)
    .bind(website_url)
    .bind(payload.holiday_effects_enabled)
    .bind(payload.priority_contest_id.is_some())
    .bind(payload.priority_contest_id.flatten())
    .execute(pool)
    .await;

    if let Err(e) = res {
        return Err(Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, e)));
    }

    Ok(())
}

async fn build_full_settings_response(pool: &PgPool, user: &AuthUser) -> Response {
    let settings = fetch_owner_settings_data(pool, user.id).await;

    let member_orgs = sqlx::query(
        r#"
        SELECT DISTINCT o.id, o.slug, o.name, o.short_name
        FROM organizations o
        WHERE EXISTS (
            SELECT 1 FROM organization_members om WHERE om.organization_id = o.id AND om.user_id = $1
        ) OR EXISTS (
            SELECT 1 FROM organization_admins oa WHERE oa.organization_id = o.id AND oa.user_id = $2
        )
        ORDER BY o.name ASC
        "#,
    )
    .bind(user.id)
    .bind(user.id as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|o| {
        serde_json::json!({
            "id": o.get::<i32, _>("id"),
            "slug": o.get::<String, _>("slug"),
            "name": o.get::<String, _>("name"),
            "short_name": o.get::<String, _>("short_name"),
        })
    })
    .collect::<Vec<_>>();

    let tfa_row = sqlx::query(
        "SELECT enabled, totp_secret IS NOT NULL AS has_secret, backup_codes FROM user_2fa WHERE user_id = $1",
    )
    .bind(user.id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let (totp_enabled, totp_pending, scratch_codes_count) = match tfa_row {
        Some(r) => {
            let enabled = r.get::<bool, _>("enabled");
            let has_secret = r.get::<bool, _>("has_secret");
            let raw_codes = r
                .get::<Option<String>, _>("backup_codes")
                .unwrap_or_default();
            let count = serde_json::from_str::<Vec<String>>(&raw_codes)
                .map(|v| v.len())
                .unwrap_or(0);
            (enabled, has_secret && !enabled, count)
        }
        None => (false, false, 0),
    };

    let webauthn_rows = sqlx::query(
        "SELECT id, credential_id, label, created_at FROM user_webauthn_credentials WHERE user_id = $1 ORDER BY id DESC",
    )
    .bind(user.id)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        serde_json::json!({
            "id": r.get::<i64, _>("id"),
            "credential_id": r.get::<String, _>("credential_id"),
            "label": r.get::<String, _>("label"),
            "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
        })
    })
    .collect::<Vec<_>>();

    let token_rows = sqlx::query(
        "SELECT id, name, token, created_at FROM user_tokens WHERE user_id = $1 ORDER BY id DESC LIMIT 50",
    )
    .bind(user.id)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        let tok = r.get::<String, _>("token");
        let preview = if tok.len() > 14 {
            format!("{}...{}", &tok[..10], &tok[tok.len() - 4..])
        } else {
            "tyyoj_****".to_string()
        };
        serde_json::json!({
            "id": r.get::<i32, _>("id"),
            "name": r.get::<String, _>("name"),
            "token_preview": preview,
            "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
        })
    })
    .collect::<Vec<_>>();

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "username": user.username,
            "email": user.email,
            "first_name": settings.first_name,
            "last_name": settings.last_name,
            "display_name": settings.display_name_override,
            "display_name_override": settings.display_name_override,
            "school": settings.school,
            "website_url": settings.website_url,
            "language": settings.language,
            "ui_language": settings.language,
            "site_theme": settings.site_theme,
            "ace_theme": settings.ace_theme,
            "math_engine": settings.math_engine,
            "timezone": settings.timezone,
            "default_language": settings.default_language,
            "about": settings.about,
            "bio": settings.about,
            "avatar_url": settings.avatar_url,
            "background_url": settings.background_url,
            "background_opacity": settings.background_opacity,
            "background_blur": settings.background_blur,
            "custom_script": settings.custom_script,
            "custom_script_enabled": settings.custom_script_enabled,
            "holiday_effects_enabled": settings.holiday_effects_enabled,
            "priority_contest_id": settings.priority_contest_id,
            "current_organization_id": settings.current_organization_id,
            "member_organizations": member_orgs,
            "security": {
                "totp_enabled": totp_enabled,
                "totp_pending": totp_pending,
                "scratch_codes_count": scratch_codes_count,
                "webauthn_credentials": webauthn_rows,
                "api_tokens": token_rows,
            }
        }
    }))
    .into_response()
}

pub async fn get_user_settings(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    build_full_settings_response(&pool, &user).await
}

pub async fn update_user_settings(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<UserSettingsPayload>,
) -> impl IntoResponse {
    if let Err(resp) = apply_user_settings_update(&pool, user.id, &payload).await {
        return *resp;
    }
    build_full_settings_response(&pool, &user).await
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordPayload {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_user_password(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<ChangePasswordPayload>,
) -> impl IntoResponse {
    let stored_hash: String =
        match sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
        {
            Ok(h) => h,
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        };

    if !verify_password(&payload.current_password, &stored_hash) {
        return bad_req("Current password is incorrect.");
    }

    if let Err(msg) = validate_password(&payload.new_password, &user.username, &user.email).await {
        return bad_req(msg);
    }

    let new_hash = match hash_password(&payload.new_password) {
        Ok(h) => h,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if let Err(e) = sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&new_hash)
        .bind(user.id)
        .execute(&pool)
        .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    super::admin_users::revoke_all_user_sessions(&pool, user.id).await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Password updated successfully."
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct CreateUserTokenPayload {
    pub name: String,
}

pub async fn create_user_api_token(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<CreateUserTokenPayload>,
) -> impl IntoResponse {
    let clean_name = payload.name.trim();
    if clean_name.is_empty() || clean_name.len() > 100 {
        return bad_req("Token label must be between 1 and 100 characters.");
    }

    let new_token = generate_api_token();
    let row = sqlx::query(
        r#"
        INSERT INTO user_tokens (user_id, token, name)
        VALUES ($1, $2, $3)
        RETURNING id, created_at
        "#,
    )
    .bind(user.id)
    .bind(&new_token)
    .bind(clean_name)
    .fetch_one(&pool)
    .await;

    match row {
        Ok(r) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "id": r.get::<i32, _>("id"),
                    "name": clean_name,
                    "token": new_token,
                    "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                }
            })),
        )
            .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn revoke_user_api_token(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(token_id): Path<i32>,
) -> impl IntoResponse {
    if token_id <= 0 {
        return bad_req("Invalid token ID.");
    }

    let res: Result<Option<String>, sqlx::Error> = sqlx::query_scalar(
        "DELETE FROM user_tokens WHERE id = $1 AND user_id = $2 RETURNING token",
    )
    .bind(token_id)
    .bind(user.id)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(revoked_token)) => {
            crate::utils::redis_cache::revoke_token(&revoked_token, 86400 * 30).await;
            Json(serde_json::json!({
                "status": "success",
                "message": "API token revoked."
            }))
            .into_response()
        }
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "Token not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

fn generate_scratch_code_pair() -> (String, String) {
    let mut raw = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut raw);
    let h = hex::encode(raw).to_uppercase();
    let code = format!("{}-{}", &h[..4], &h[4..8]);
    let digest = sha256_hex(code.as_bytes());
    (code, digest)
}

pub async fn totp_setup(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let already_enabled: bool =
        sqlx::query_scalar("SELECT enabled FROM user_2fa WHERE user_id = $1")
            .bind(user.id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten()
            .unwrap_or(false);

    if already_enabled {
        return bad_req("Two-factor authentication is already enabled.");
    }

    let (secret, otpauth_url) = generate_totp_secret(&user.username);
    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO user_2fa (user_id, totp_secret, enabled)
        VALUES ($1, $2, FALSE)
        ON CONFLICT (user_id) DO UPDATE SET totp_secret = EXCLUDED.totp_secret, enabled = FALSE
        "#,
    )
    .bind(user.id)
    .bind(&secret)
    .execute(&pool)
    .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "secret": secret,
            "otpauth_url": otpauth_url,
        }
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct TotpCodePayload {
    pub code: Option<String>,
    pub password: Option<String>,
}

pub async fn totp_enable(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<TotpCodePayload>,
) -> impl IntoResponse {
    let code = payload.code.as_deref().unwrap_or("").trim();
    if code.is_empty() {
        return bad_req("Verification code is required.");
    }

    let (secret, last_step): (String, i64) = match sqlx::query(
        "SELECT totp_secret, COALESCE(last_totp_step, -1) AS last_totp_step FROM user_2fa WHERE user_id = $1",
    )
    .bind(user.id)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(row)) => match row.get::<Option<String>, _>("totp_secret") {
            Some(s) => (s, row.get::<i64, _>("last_totp_step")),
            None => return bad_req("Initialize TOTP setup before enabling."),
        },
        Ok(None) => return bad_req("Initialize TOTP setup before enabling."),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let Some(step) = verify_totp_code_with_step(&secret, code) else {
        return bad_req("Invalid 6-digit authentication code.");
    };
    let step_i64 = step as i64;
    if step_i64 <= last_step {
        return bad_req(
            "This authentication code has already been used. Wait for the next 30-second window.",
        );
    }

    let mut plain_codes = Vec::with_capacity(8);
    let mut hashed_codes = Vec::with_capacity(8);
    for _ in 0..8 {
        let (c, h) = generate_scratch_code_pair();
        plain_codes.push(c);
        hashed_codes.push(h);
    }
    let stored_codes = serde_json::to_string(&hashed_codes).unwrap_or_else(|_| "[]".into());

    match sqlx::query(
        "UPDATE user_2fa SET enabled = TRUE, backup_codes = $2, last_totp_step = $3 WHERE user_id = $1 AND COALESCE(last_totp_step, -1) < $3",
    )
    .bind(user.id)
    .bind(&stored_codes)
    .bind(step_i64)
    .execute(&pool)
    .await
    {
        Ok(r) if r.rows_affected() > 0 => {}
        Ok(_) => {
            return bad_req("This authentication code has already been used. Wait for the next 30-second window.");
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "totp_enabled": true,
            "scratch_codes": plain_codes,
        }
    }))
    .into_response()
}

pub async fn totp_disable(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<TotpCodePayload>,
) -> impl IntoResponse {
    let mut verified = false;
    if let Some(ref pwd) = payload.password
        && let Ok(hash) =
            sqlx::query_scalar::<_, String>("SELECT password_hash FROM users WHERE id = $1")
                .bind(user.id)
                .fetch_one(&pool)
                .await
        && verify_password(pwd, &hash)
    {
        verified = true;
    }

    let mut used_totp_step: Option<i64> = None;
    if !verified
        && let Some(ref code) = payload.code
            && let Ok(Some(row)) = sqlx::query(
                "SELECT enabled, totp_secret, COALESCE(last_totp_step, -1) AS last_totp_step FROM user_2fa WHERE user_id = $1",
            )
            .bind(user.id)
            .fetch_optional(&pool)
            .await
                && row.get::<bool, _>("enabled")
                && let Some(secret) = row.get::<Option<String>, _>("totp_secret") {
                    let last_step: i64 = row.get("last_totp_step");
                    if let Some(step) = verify_totp_code_with_step(&secret, code.trim()) {
                        let step_i64 = step as i64;
                        if step_i64 > last_step {
                            verified = true;
                            used_totp_step = Some(step_i64);
                        }
                    }
                }

    if !verified {
        return bad_req(
            "Provide your current password or a valid 6-digit TOTP code to disable 2FA.",
        );
    }

    if let Err(e) = sqlx::query(
        "UPDATE user_2fa SET enabled = FALSE, totp_secret = NULL, backup_codes = NULL, last_totp_step = COALESCE($2, last_totp_step) WHERE user_id = $1",
    )
    .bind(user.id)
    .bind(used_totp_step)
    .execute(&pool)
    .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "status": "success",
        "data": { "totp_enabled": false }
    }))
    .into_response()
}

pub async fn regenerate_scratch_codes(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let mut plain_codes = Vec::with_capacity(8);
    let mut hashed_codes = Vec::with_capacity(8);
    for _ in 0..8 {
        let (c, h) = generate_scratch_code_pair();
        plain_codes.push(c);
        hashed_codes.push(h);
    }
    let stored_codes = serde_json::to_string(&hashed_codes).unwrap_or_else(|_| "[]".into());

    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO user_2fa (user_id, enabled, backup_codes)
        VALUES ($1, FALSE, $2)
        ON CONFLICT (user_id) DO UPDATE SET backup_codes = EXCLUDED.backup_codes
        "#,
    )
    .bind(user.id)
    .bind(&stored_codes)
    .execute(&pool)
    .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    Json(serde_json::json!({
        "status": "success",
        "data": { "scratch_codes": plain_codes }
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct RegisterWebAuthnPayload {
    pub label: String,
    pub credential_id: String,
    pub public_key: Option<String>,
    #[serde(default)]
    pub sign_count: Option<i64>,
}

pub async fn register_webauthn_key(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<RegisterWebAuthnPayload>,
) -> impl IntoResponse {
    let label = payload.label.trim();
    let cred_id = payload.credential_id.trim();
    if label.is_empty() || label.len() > 100 {
        return bad_req("Security key label must be between 1 and 100 characters.");
    }
    if cred_id.is_empty() || cred_id.len() > 255 {
        return bad_req("Credential identifier must be between 1 and 255 characters.");
    }
    let pub_key = payload.public_key.as_deref().unwrap_or("");
    if pub_key.len() > 4096 {
        return bad_req("Public key payload is too large.");
    }
    let incoming_sc = payload.sign_count.unwrap_or(0);
    if incoming_sc < 0 {
        return bad_req("Authenticator signature counter cannot be negative.");
    }

    if let Ok(Some(prev_sc)) = sqlx::query_scalar::<_, i64>(
        "SELECT sign_count FROM user_webauthn_credentials WHERE user_id = $1 AND credential_id = $2",
    )
    .bind(user.id)
    .bind(cred_id)
    .fetch_optional(&pool)
    .await
        && (prev_sc > 0 || incoming_sc > 0) && incoming_sc <= prev_sc {
            return bad_req("WebAuthn signature counter must increase monotonically (possible cloned authenticator).");
        }

    let row = sqlx::query(
        r#"
        INSERT INTO user_webauthn_credentials (user_id, credential_id, label, public_key, sign_count)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (user_id, credential_id) DO UPDATE SET
            label = EXCLUDED.label,
            sign_count = EXCLUDED.sign_count
        RETURNING id, credential_id, label, sign_count, created_at
        "#,
    )
    .bind(user.id)
    .bind(cred_id)
    .bind(label)
    .bind(pub_key)
    .bind(incoming_sc)
    .fetch_one(&pool)
    .await;

    match row {
        Ok(r) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "id": r.get::<i64, _>("id"),
                    "credential_id": r.get::<String, _>("credential_id"),
                    "label": r.get::<String, _>("label"),
                    "sign_count": r.get::<i64, _>("sign_count"),
                    "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                }
            })),
        )
            .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn delete_webauthn_key(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key_id): Path<i64>,
) -> impl IntoResponse {
    if key_id <= 0 {
        return bad_req("Invalid credential ID.");
    }

    let res = sqlx::query("DELETE FROM user_webauthn_credentials WHERE id = $1 AND user_id = $2")
        .bind(key_id)
        .bind(user.id)
        .execute(&pool)
        .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => Json(serde_json::json!({
            "status": "success",
            "message": "WebAuthn security key removed."
        }))
        .into_response(),
        Ok(_) => err_resp(StatusCode::NOT_FOUND, "Security key not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}
