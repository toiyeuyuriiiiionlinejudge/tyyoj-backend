//! Site branding, `.env.production` defaults sync, SEO configuration,
//! feature flags, and custom logo/favicon/OpenGraph asset management.

use crate::api::admin_routes::{SiteConfig, get_site_config_in_memory, set_site_config_in_memory};
use crate::audit::{AuditLogInput, record_admin_audit_best_effort};
use crate::permissions::AuthUser;
use axum::{
    Json,
    body::Body,
    extract::{Multipart, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use image::{ImageFormat, imageops::FilterType};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, RwLock};

const DEFAULT_SITE_NAME: &str = "Toi Yêu Yuri Online Judge";
const DEFAULT_SITE_SHORT_NAME: &str = "TYYOJ";
const DEFAULT_TAGLINE: &str = "Algorithmic Problem Solving & Competitive Programming Platform";
const DEFAULT_DESCRIPTION: &str = "Toi Yêu Yuri Online Judge (TYYOJ) — High-performance algorithmic problem solving, real-time informatics contests, and isolated multi-language judge.";
const DEFAULT_KEYWORDS: &str =
    "online judge,competitive programming,algorithms,informatics olympiad,code judge,tyyoj";
const DEFAULT_THEME_COLOR: &str = "#ec4899";
const DEFAULT_NAVBAR_SUBTITLE: &str = "Online Judge";
const DEFAULT_FOOTER_TEXT: &str = "© 2026 Toi Yêu Yuri Online Judge (TYYOJ)";
const DEFAULT_GITHUB_URL: &str = "https://github.com/toiyeuyuriiiiionlinejudge";
const BRANDING_CACHE_KEY: &str = "tyyoj:site_branding:v1";

static BRANDING_CACHE: LazyLock<RwLock<Option<SiteBrandingConfig>>> =
    LazyLock::new(|| RwLock::new(None));

/// Active platform feature toggles exposed publicly to the UI shell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteFeatureFlags {
    pub registration: bool,
    pub pvp: bool,
    pub chat: bool,
    pub checkin: bool,
    pub live_ide: bool,
    pub public_media: bool,
    pub docs: bool,
    pub leaderboard: bool,
    pub blog: bool,
}

impl Default for SiteFeatureFlags {
    fn default() -> Self {
        Self {
            registration: true,
            pvp: true,
            chat: true,
            checkin: true,
            live_ide: true,
            public_media: true,
            docs: true,
            leaderboard: true,
            blog: true,
        }
    }
}

/// Complete site branding, SEO metadata, and feature configuration DTO.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteBrandingConfig {
    pub site_name: String,
    pub site_short_name: String,
    pub navbar_title: String,
    pub navbar_subtitle: String,
    pub tagline: String,
    pub description: String,
    pub keywords: String,
    pub logo_url: String,
    pub favicon_url: String,
    pub favicon_32_url: String,
    pub apple_touch_icon_url: String,
    pub icon_192_url: String,
    pub icon_512_url: String,
    pub og_image_url: String,
    pub theme_color: String,
    pub default_locale: String,
    pub default_theme: String,
    pub default_math_engine: String,
    pub server_math_engine: String,
    pub footer_text: String,
    pub contact_email: String,
    pub github_url: String,
    pub discord_url: String,
    pub public_base_url: String,
    pub env_locked_branding: bool,
    pub seo_allow_indexing: bool,
    pub seo_google_verification: String,
    pub seo_bing_verification: String,
    pub seo_twitter_handle: String,
    pub seo_sitemap_cache_secs: u64,
    pub features: SiteFeatureFlags,
}

impl Default for SiteBrandingConfig {
    fn default() -> Self {
        Self {
            site_name: DEFAULT_SITE_NAME.to_string(),
            site_short_name: DEFAULT_SITE_SHORT_NAME.to_string(),
            navbar_title: DEFAULT_SITE_SHORT_NAME.to_string(),
            navbar_subtitle: DEFAULT_NAVBAR_SUBTITLE.to_string(),
            tagline: DEFAULT_TAGLINE.to_string(),
            description: DEFAULT_DESCRIPTION.to_string(),
            keywords: DEFAULT_KEYWORDS.to_string(),
            logo_url: "/logo.webp".to_string(),
            favicon_url: "/favicon.ico".to_string(),
            favicon_32_url: "/favicon-32.png".to_string(),
            apple_touch_icon_url: "/apple-touch-icon.png".to_string(),
            icon_192_url: "/icon-192.png".to_string(),
            icon_512_url: "/icon-512.png".to_string(),
            og_image_url: "/og-image.png".to_string(),
            theme_color: DEFAULT_THEME_COLOR.to_string(),
            default_locale: "vi".to_string(),
            default_theme: "system".to_string(),
            default_math_engine: env_non_empty("TYYOJ_DEFAULT_MATH_ENGINE")
                .and_then(|v| normalize_user_math_engine(&v).map(str::to_string))
                .unwrap_or_else(|| "katex".to_string()),
            server_math_engine: env_non_empty("TYYOJ_MEDIA_MATH_ENGINE")
                .and_then(|v| normalize_server_math_engine(&v).map(str::to_string))
                .unwrap_or_else(|| "mathjax".to_string()),
            footer_text: DEFAULT_FOOTER_TEXT.to_string(),
            contact_email: String::new(),
            github_url: DEFAULT_GITHUB_URL.to_string(),
            discord_url: String::new(),
            public_base_url: resolve_env_public_base_url(),
            env_locked_branding: is_branding_locked_by_env(),
            seo_allow_indexing: parse_bool_str(
                &env_or_default("TYYOJ_SEO_ALLOW_INDEXING", "true"),
                true,
            ),
            seo_google_verification: env_or_default("TYYOJ_SEO_GOOGLE_VERIFICATION", ""),
            seo_bing_verification: env_or_default("TYYOJ_SEO_BING_VERIFICATION", ""),
            seo_twitter_handle: env_or_default("TYYOJ_SEO_TWITTER_HANDLE", ""),
            seo_sitemap_cache_secs: env_or_default("TYYOJ_SEO_SITEMAP_CACHE_SECS", "300")
                .parse::<u64>()
                .unwrap_or(300)
                .clamp(30, 86400),
            features: SiteFeatureFlags::default(),
        }
    }
}

/// Payload accepted by `PUT /api/v2/admin/branding`.
#[derive(Debug, Default, Deserialize)]
pub struct BrandingUpdatePayload {
    pub site_name: Option<String>,
    pub site_short_name: Option<String>,
    pub navbar_title: Option<String>,
    pub navbar_subtitle: Option<String>,
    pub tagline: Option<String>,
    pub description: Option<String>,
    pub keywords: Option<String>,
    pub logo_url: Option<String>,
    pub favicon_url: Option<String>,
    pub og_image_url: Option<String>,
    pub theme_color: Option<String>,
    pub default_locale: Option<String>,
    pub default_theme: Option<String>,
    pub default_math_engine: Option<String>,
    pub server_math_engine: Option<String>,
    pub footer_text: Option<String>,
    pub contact_email: Option<String>,
    pub github_url: Option<String>,
    pub discord_url: Option<String>,
    pub public_base_url: Option<String>,
    pub seo_allow_indexing: Option<bool>,
    pub seo_google_verification: Option<String>,
    pub seo_bing_verification: Option<String>,
    pub seo_twitter_handle: Option<String>,
    pub seo_sitemap_cache_secs: Option<u64>,
    pub features: Option<PartialFeatureFlags>,
}

/// Optional per-feature flag overrides from admin panel.
#[derive(Debug, Default, Deserialize)]
pub struct PartialFeatureFlags {
    pub registration: Option<bool>,
    pub pvp: Option<bool>,
    pub chat: Option<bool>,
    pub checkin: Option<bool>,
    pub live_ide: Option<bool>,
    pub public_media: Option<bool>,
    pub docs: Option<bool>,
    pub leaderboard: Option<bool>,
    pub blog: Option<bool>,
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_or_default(key: &str, default_val: &str) -> String {
    env_non_empty(key).unwrap_or_else(|| default_val.to_string())
}

fn resolve_navbar_title_value(raw_title: Option<&str>, site_short_name: &str) -> String {
    if let Some(title) = raw_title
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return title.chars().take(64).collect();
    }
    let fallback = site_short_name.trim();
    if fallback.is_empty() {
        DEFAULT_SITE_SHORT_NAME.to_string()
    } else {
        fallback.chars().take(64).collect()
    }
}

fn resolve_env_navbar_subtitle() -> String {
    match std::env::var("TYYOJ_NAVBAR_SUBTITLE") {
        Ok(val) => sanitize_text_field(&val, 64).unwrap_or_default(),
        Err(_) => DEFAULT_NAVBAR_SUBTITLE.to_string(),
    }
}

fn branding_config_from_env() -> SiteBrandingConfig {
    let site_short_name = env_or_default("TYYOJ_SITE_SHORT_NAME", DEFAULT_SITE_SHORT_NAME);
    let raw_nav_title = std::env::var("TYYOJ_NAVBAR_TITLE").ok();
    let default_locale = env_non_empty("TYYOJ_DEFAULT_LOCALE")
        .map(|l| if l.eq_ignore_ascii_case("en") { "en" } else { "vi" }.to_string())
        .unwrap_or_else(|| "vi".to_string());
    let default_theme = env_non_empty("TYYOJ_DEFAULT_THEME")
        .map(|t| {
            let lower = t.to_ascii_lowercase();
            if matches!(lower.as_str(), "light" | "dark" | "system") {
                lower
            } else {
                "system".to_string()
            }
        })
        .unwrap_or_else(|| "system".to_string());
    let mut cfg = SiteBrandingConfig {
        site_name: env_or_default("TYYOJ_SITE_NAME", DEFAULT_SITE_NAME),
        site_short_name: site_short_name.clone(),
        navbar_title: resolve_navbar_title_value(raw_nav_title.as_deref(), &site_short_name),
        navbar_subtitle: resolve_env_navbar_subtitle(),
        tagline: env_or_default("TYYOJ_SITE_TAGLINE", DEFAULT_TAGLINE),
        description: env_or_default("TYYOJ_SITE_DESCRIPTION", DEFAULT_DESCRIPTION),
        keywords: env_or_default("TYYOJ_SITE_KEYWORDS", DEFAULT_KEYWORDS),
        logo_url: env_or_default("TYYOJ_SITE_LOGO_URL", "/logo.webp"),
        favicon_url: env_or_default("TYYOJ_SITE_FAVICON_URL", "/favicon.ico"),
        og_image_url: env_or_default("TYYOJ_SITE_OG_IMAGE_URL", "/og-image.png"),
        default_locale,
        default_theme,
        footer_text: env_or_default("TYYOJ_FOOTER_TEXT", DEFAULT_FOOTER_TEXT),
        contact_email: env_or_default("TYYOJ_CONTACT_EMAIL", ""),
        github_url: env_or_default("TYYOJ_GITHUB_URL", DEFAULT_GITHUB_URL),
        discord_url: env_or_default("TYYOJ_DISCORD_URL", ""),
        ..SiteBrandingConfig::default()
    };
    if let Some(c) = env_non_empty("TYYOJ_SITE_THEME_COLOR").and_then(|c| validate_theme_color(&c).ok()) {
        cfg.theme_color = c;
    }
    cfg
}

pub fn parse_bool_str(raw: &str, default_val: bool) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return default_val;
    }
    !matches!(trimmed.as_str(), "false" | "0" | "no" | "off")
}

/// Returns `true` when `.env.production` locks branding (`TYYOJ_ENV_LOCK_BRANDING=true`).
pub fn is_branding_locked_by_env() -> bool {
    env_non_empty("TYYOJ_ENV_LOCK_BRANDING")
        .map(|v| parse_bool_str(&v, false))
        .unwrap_or(false)
}

/// Validates and normalizes user-selectable math renderer preference.
pub fn normalize_user_math_engine(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "katex" => Some("katex"),
        "mathjax" => Some("mathjax"),
        "mathoid" => Some("mathoid"),
        "svg" => Some("svg"),
        _ => None,
    }
}

/// Validates and normalizes server-side SVG engine (`tyyoj-media`).
pub fn normalize_server_math_engine(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mathjax" => Some("mathjax"),
        "katex" => Some("katex"),
        "auto" => Some("auto"),
        _ => None,
    }
}

/// Returns the active platform default `math_engine` for newly created profiles.
pub async fn default_math_engine(pool: &PgPool) -> String {
    get_site_branding(pool).await.default_math_engine
}

/// Resolves the canonical public origin from environment variables cleanly.
pub fn resolve_env_public_base_url() -> String {
    if let Some(explicit) = env_non_empty("TYYOJ_PUBLIC_BASE_URL") {
        return explicit.trim_end_matches('/').to_string();
    }
    if let Some(domain) = env_non_empty("TYYOJ_PUBLIC_DOMAIN") {
        let domain = domain.trim_end_matches('/');
        if domain.starts_with("http://") || domain.starts_with("https://") {
            return domain.to_string();
        }
        let lower = domain.to_ascii_lowercase();
        let default_scheme = if lower.starts_with("localhost")
            || lower.starts_with("127.0.0.1")
            || lower.starts_with("[::1]")
        {
            "http"
        } else {
            "https"
        };
        let scheme = env_non_empty("TYYOJ_PUBLIC_SCHEME")
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| s == "http" || s == "https")
            .unwrap_or_else(|| default_scheme.to_string());
        return format!("{scheme}://{domain}");
    }
    if let Some(legacy) = env_non_empty("BASE_URL").or_else(|| env_non_empty("TYYOJ_PUBLIC_URL")) {
        return legacy.trim_end_matches('/').to_string();
    }
    let port = env_or_default("TYYOJ_HTTP_PORT", "7729");
    format!("http://localhost:{port}")
}

/// Resolves the persistent directory storing custom uploaded branding assets.
pub fn branding_storage_dir() -> PathBuf {
    let media_root = crate::api::media::media_storage_dir();
    media_root.join("branding")
}

/// Resolves the frontend `dist/` directory used for SSR HTML template injection.
pub fn frontend_dist_dir() -> PathBuf {
    env_non_empty("TYYOJ_FRONTEND_DIST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/srv/tyyoj/frontend/dist"))
}

/// Clears in-memory, sitemap, and Redis branding/SSR caches synchronously.
pub async fn invalidate_branding_cache_async() {
    if let Ok(mut guard) = BRANDING_CACHE.write() {
        *guard = None;
    }
    crate::seo::invalidate_sitemap_cache();
    crate::utils::redis_cache::cache_del(BRANDING_CACHE_KEY).await;
    crate::utils::redis_cache::invalidate_ssr_cache().await;
}

/// Invalidates in-memory and Redis branding caches so updates reflect immediately.
pub fn invalidate_branding_cache() {
    if let Ok(mut guard) = BRANDING_CACHE.write() {
        *guard = None;
    }
    crate::seo::invalidate_sitemap_cache();
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(async {
            crate::utils::redis_cache::cache_del(BRANDING_CACHE_KEY).await;
            crate::utils::redis_cache::invalidate_ssr_cache().await;
        });
    }
}

fn validate_theme_color(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() == 7
        && trimmed.starts_with('#')
        && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        Ok(trimmed.to_ascii_lowercase())
    } else {
        Err("Theme color must be a valid 6-digit hex color like #ec4899".to_string())
    }
}

fn sanitize_text_field(raw: &str, max_len: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    crate::utils::sanitize::reject_script_injection(trimmed).map_err(|e| e.message.to_string())?;
    let clipped: String = trimmed.chars().take(max_len).collect();
    Ok(clipped)
}

fn validate_optional_asset_ref(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    crate::utils::sanitize::reject_script_injection(trimmed).map_err(|e| e.message.to_string())?;
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        return Ok(trimmed.to_string());
    }
    tyyoj_shared::safety::validate_http_base_url(trimmed)
        .map_err(|m| m.replace("Media Base URL", label))
}

async fn upsert_misc(pool: &PgPool, key: &str, val: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO misc_config (key, value, updated_at)
        VALUES ($1, $2, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        "#,
    )
    .bind(key)
    .bind(val)
    .execute(pool)
    .await?;
    Ok(())
}

async fn insert_misc_if_missing_or_empty(
    pool: &PgPool,
    key: &str,
    val: &str,
) -> Result<(), sqlx::Error> {
    let existing: Option<String> =
        sqlx::query_scalar("SELECT value FROM misc_config WHERE key = $1")
            .bind(key)
            .fetch_optional(pool)
            .await?;
    match existing {
        None => upsert_misc(pool, key, val).await,
        Some(cur) if cur.trim().is_empty() && !val.trim().is_empty() => {
            upsert_misc(pool, key, val).await
        }
        _ => Ok(()),
    }
}

async fn insert_misc_if_missing(
    pool: &PgPool,
    key: &str,
    val: &str,
) -> Result<(), sqlx::Error> {
    let existing: Option<String> =
        sqlx::query_scalar("SELECT value FROM misc_config WHERE key = $1")
            .bind(key)
            .fetch_optional(pool)
            .await?;
    if existing.is_none() {
        upsert_misc(pool, key, val).await?;
    }
    Ok(())
}

fn collect_env_branding_pairs() -> Vec<(&'static str, String)> {
    let site_name = env_or_default("TYYOJ_SITE_NAME", DEFAULT_SITE_NAME);
    let site_short_name = env_or_default("TYYOJ_SITE_SHORT_NAME", DEFAULT_SITE_SHORT_NAME);
    let raw_nav_title = std::env::var("TYYOJ_NAVBAR_TITLE").ok();
    let navbar_title = resolve_navbar_title_value(raw_nav_title.as_deref(), &site_short_name);
    let navbar_subtitle = resolve_env_navbar_subtitle();
    let tagline = env_or_default("TYYOJ_SITE_TAGLINE", DEFAULT_TAGLINE);
    let description = env_or_default("TYYOJ_SITE_DESCRIPTION", DEFAULT_DESCRIPTION);
    let keywords = env_or_default("TYYOJ_SITE_KEYWORDS", DEFAULT_KEYWORDS);
    let logo_url = env_or_default("TYYOJ_SITE_LOGO_URL", "/logo.webp");
    let favicon_url = env_or_default("TYYOJ_SITE_FAVICON_URL", "/favicon.ico");
    let og_image_url = env_or_default("TYYOJ_SITE_OG_IMAGE_URL", "/og-image.png");
    let theme_color = env_non_empty("TYYOJ_SITE_THEME_COLOR")
        .and_then(|c| validate_theme_color(&c).ok())
        .unwrap_or_else(|| DEFAULT_THEME_COLOR.to_string());
    let default_locale = env_non_empty("TYYOJ_DEFAULT_LOCALE")
        .map(|l| if l.eq_ignore_ascii_case("en") { "en" } else { "vi" }.to_string())
        .unwrap_or_else(|| "vi".to_string());
    let default_theme = env_non_empty("TYYOJ_DEFAULT_THEME")
        .map(|t| {
            let lower = t.to_ascii_lowercase();
            if matches!(lower.as_str(), "light" | "dark" | "system") {
                lower
            } else {
                "system".to_string()
            }
        })
        .unwrap_or_else(|| "system".to_string());
    let default_math_engine = env_non_empty("TYYOJ_DEFAULT_MATH_ENGINE")
        .and_then(|m| normalize_user_math_engine(&m).map(str::to_string))
        .unwrap_or_else(|| "katex".to_string());
    let server_math_engine = env_non_empty("TYYOJ_MEDIA_MATH_ENGINE")
        .and_then(|m| normalize_server_math_engine(&m).map(str::to_string))
        .unwrap_or_else(|| "mathjax".to_string());
    let footer_text = env_or_default("TYYOJ_FOOTER_TEXT", DEFAULT_FOOTER_TEXT);
    let contact_email = env_or_default("TYYOJ_CONTACT_EMAIL", "");
    let github_url = env_or_default("TYYOJ_GITHUB_URL", DEFAULT_GITHUB_URL);
    let discord_url = env_or_default("TYYOJ_DISCORD_URL", "");
    let seo_allow = if parse_bool_str(&env_or_default("TYYOJ_SEO_ALLOW_INDEXING", "true"), true) {
        "true"
    } else {
        "false"
    }
    .to_string();
    let google_ver = env_or_default("TYYOJ_SEO_GOOGLE_VERIFICATION", "");
    let bing_ver = env_or_default("TYYOJ_SEO_BING_VERIFICATION", "");
    let twitter = env_or_default("TYYOJ_SEO_TWITTER_HANDLE", "");
    let sitemap_cache = env_or_default("TYYOJ_SEO_SITEMAP_CACHE_SECS", "300");

    vec![
        ("site_name", site_name),
        ("site_short_name", site_short_name),
        ("navbar_title", navbar_title),
        ("navbar_subtitle", navbar_subtitle),
        ("site_tagline", tagline),
        ("site_description", description),
        ("site_keywords", keywords),
        ("site_logo_url", logo_url),
        ("site_favicon_url", favicon_url),
        ("site_og_image_url", og_image_url),
        ("site_theme_color", theme_color),
        ("default_locale", default_locale),
        ("default_theme", default_theme),
        ("default_math_engine", default_math_engine),
        ("server_math_engine", server_math_engine),
        ("footer_text", footer_text),
        ("contact_email", contact_email),
        ("github_url", github_url),
        ("discord_url", discord_url),
        ("base_url", resolve_env_public_base_url()),
        ("seo_allow_indexing", seo_allow),
        ("seo_google_verification", google_ver),
        ("seo_bing_verification", bing_ver),
        ("seo_twitter_handle", twitter),
        ("seo_sitemap_cache_secs", sitemap_cache),
    ]
}

fn collect_env_feature_and_limit_pairs() -> Vec<(&'static str, String)> {
    let mut pairs = Vec::new();
    let bool_env = |env_name: &str, db_key: &'static str, def: bool| -> (&'static str, String) {
        let v = parse_bool_str(&env_or_default(env_name, if def { "true" } else { "false" }), def);
        (db_key, if v { "true" } else { "false" }.to_string())
    };
    pairs.push(bool_env("TYYOJ_FEATURE_REGISTRATION", "allow_registration", true));
    pairs.push(bool_env("TYYOJ_FEATURE_PVP", "pvp_enabled", true));
    pairs.push(bool_env("TYYOJ_FEATURE_CHAT", "chat_enabled", true));
    pairs.push(bool_env("TYYOJ_FEATURE_CHECKIN", "checkin_enabled", true));
    pairs.push(bool_env("TYYOJ_FEATURE_LIVE_IDE", "feature_live_ide", true));
    pairs.push(bool_env("TYYOJ_FEATURE_PUBLIC_MEDIA", "feature_public_media", true));
    pairs.push(bool_env("TYYOJ_FEATURE_DOCS", "feature_docs", true));
    pairs.push(bool_env("TYYOJ_FEATURE_LEADERBOARD", "feature_leaderboard", true));
    pairs.push(bool_env("TYYOJ_FEATURE_BLOG", "feature_blog", true));

    if let Some(mb) = env_non_empty("TYYOJ_MEDIA_VERIFIED_QUOTA_MB").and_then(|v| v.parse::<u64>().ok()) {
        pairs.push(("verified_storage_quota_bytes", (mb.clamp(1, 10240) * 1024 * 1024).to_string()));
    }
    if let Some(mb) = env_non_empty("TYYOJ_MEDIA_MAX_UPLOAD_MB").and_then(|v| v.parse::<u64>().ok()) {
        pairs.push(("media_max_upload_mb", mb.clamp(1, 250).to_string()));
    }
    for (env_k, db_k) in [
        ("TYYOJ_CHAT_MAX_MESSAGE_LEN", "chat_max_message_len"),
        ("TYYOJ_CHAT_RATE_LIMIT_COUNT", "chat_rate_limit_count"),
        ("TYYOJ_CHAT_RATE_LIMIT_WINDOW_SECS", "chat_rate_limit_window_secs"),
        ("TYYOJ_PVP_STAKE_POINTS", "pvp_1v1_stake_points"),
        ("TYYOJ_PVP_DRAW_PENALTY_POINTS", "pvp_1v1_draw_penalty_points"),
        ("TYYOJ_PVP_DURATION_SECS", "pvp_1v1_duration_secs"),
        ("TYYOJ_PVP_DISCONNECT_GRACE_SECS", "pvp_disconnect_grace_secs"),
        ("TYYOJ_PVP_WRONG_SUB_PENALTY_SECS", "pvp_wrong_sub_penalty_secs"),
        ("TYYOJ_PVP_READY_CHECK_SECS", "pvp_ready_check_secs"),
        ("TYYOJ_PVP_READY_PENALTY_BASE_SECS", "pvp_ready_penalty_base_secs"),
        ("TYYOJ_PVP_READY_PENALTY_MAX_SECS", "pvp_ready_penalty_max_secs"),
    ] {
        if let Some(val) = env_non_empty(env_k) {
            pairs.push((db_k, val));
        }
    }
    if let Some(raw_rewards) = env_non_empty("TYYOJ_CHECKIN_REWARDS_7D") {
        let nums: Vec<i64> = raw_rewards
            .split(',')
            .filter_map(|s| s.trim().parse::<i64>().ok())
            .filter(|&n| n >= 0)
            .take(7)
            .collect();
        if nums.len() == 7
            && let Ok(json_str) = serde_json::to_string(&nums)
        {
            pairs.push(("daily_checkin_rewards", json_str));
        }
    }
    pairs
}

/// Synchronizes `.env.production` defaults into `misc_config` at startup and
/// populates `SITE_CONFIG` + `BRANDING_CACHE`.
///
/// When `TYYOJ_ENV_LOCK_BRANDING=true`, branding/SEO keys in `misc_config` are
/// overwritten unconditionally from `.env.production` on every startup.
pub async fn sync_env_config_defaults(pool: &PgPool) {
    // Keep math_engine CHECK constraint aligned on live upgrades from older releases.
    if let Err(e) = sqlx::query(
        r#"
        DO $$
        BEGIN
            ALTER TABLE profiles DROP CONSTRAINT IF EXISTS chk_profiles_math_engine;
            ALTER TABLE profiles ADD CONSTRAINT chk_profiles_math_engine
                CHECK (math_engine IN ('katex', 'mathjax', 'mathoid', 'svg'));
        END $$;
        "#,
    )
    .execute(pool)
    .await
    {
        tracing::warn!(error = %e, "Failed ensuring profiles.math_engine check constraint");
    }

    let locked = is_branding_locked_by_env();
    let branding_pairs = collect_env_branding_pairs();

    for (k, v) in &branding_pairs {
        let res = if locked {
            upsert_misc(pool, k, v).await
        } else if *k == "navbar_subtitle" {
            // Preserve explicit empty string ("") when admin disables navbar Line 2.
            insert_misc_if_missing(pool, k, v).await
        } else {
            insert_misc_if_missing_or_empty(pool, k, v).await
        };
        if let Err(e) = res {
            tracing::warn!(key = %k, error = %e, "Failed syncing branding env config");
        }
    }

    let defaults_seeded: bool = sqlx::query_scalar::<_, Option<String>>(
        "SELECT value FROM misc_config WHERE key = 'env_defaults_seeded'",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .flatten()
    .as_deref()
    == Some("true");

    let force_sync = env_non_empty("TYYOJ_ENV_FORCE_SYNC")
        .map(|v| parse_bool_str(&v, false))
        .unwrap_or(false);

    if !defaults_seeded || force_sync {
        for (k, v) in collect_env_feature_and_limit_pairs() {
            if let Err(e) = upsert_misc(pool, k, &v).await {
                tracing::warn!(key = %k, error = %e, "Failed syncing feature/limit env default");
            }
        }
        let _ = upsert_misc(pool, "env_defaults_seeded", "true").await;
    }

    // Refresh in-memory SiteConfig & branding cache
    let loaded = load_site_branding_from_db(pool).await;
    sync_legacy_site_config(&loaded);
    if let Ok(mut guard) = BRANDING_CACHE.write() {
        *guard = Some(loaded);
    }
}

fn sync_legacy_site_config(branding: &SiteBrandingConfig) {
    let mut cfg: SiteConfig = get_site_config_in_memory();
    cfg.site_name = branding.site_name.clone();
    cfg.site_code = branding.site_short_name.clone();
    cfg.registration_open = branding.features.registration;
    cfg.theme_default = branding.default_theme.clone();
    cfg.base_url = Some(branding.public_base_url.clone());
    set_site_config_in_memory(cfg);
}

async fn load_site_branding_from_db(pool: &PgPool) -> SiteBrandingConfig {
    let rows = sqlx::query("SELECT key, value FROM misc_config")
        .fetch_all(pool)
        .await
        .unwrap_or_default();

    let mut map: HashMap<String, String> = HashMap::with_capacity(rows.len());
    for row in rows {
        let k: String = row.get("key");
        let v: String = row.get("value");
        map.insert(k, v);
    }

    apply_branding_map(branding_config_from_env(), &map, is_branding_locked_by_env())
}

fn apply_branding_map(
    mut cfg: SiteBrandingConfig,
    map: &HashMap<String, String>,
    locked: bool,
) -> SiteBrandingConfig {
    let get_non_empty = |k: &str| -> Option<String> {
        map.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };
    let get_raw = |k: &str| -> Option<String> { map.get(k).map(|s| s.trim().to_string()) };
    let get_bool = |k: &str, default_val: bool| -> bool {
        map.get(k)
            .map(|v| parse_bool_str(v, default_val))
            .unwrap_or(default_val)
    };

    if !locked {
        if let Some(v) = get_non_empty("site_name") {
            cfg.site_name = v;
        }
        if let Some(v) = get_non_empty("site_short_name") {
            cfg.site_short_name = v;
        }
        let db_nav_title = get_non_empty("navbar_title");
        let has_explicit_db_nav_title = map.contains_key("navbar_title");
        cfg.navbar_title = resolve_navbar_title_value(
            db_nav_title.as_deref().or_else(|| {
                (!has_explicit_db_nav_title
                    && !cfg.navbar_title.is_empty()
                    && cfg.navbar_title != DEFAULT_SITE_SHORT_NAME)
                    .then_some(cfg.navbar_title.as_str())
            }),
            &cfg.site_short_name,
        );
        if let Some(v) = get_raw("navbar_subtitle") {
            cfg.navbar_subtitle = v.chars().take(64).collect();
        }
        if let Some(v) = get_non_empty("site_tagline") {
            cfg.tagline = v;
        }
        if let Some(v) = get_non_empty("site_description") {
            cfg.description = v;
        }
        if let Some(v) = get_raw("site_keywords") {
            cfg.keywords = v;
        }
        if let Some(v) = get_non_empty("site_logo_url") {
            cfg.logo_url = v;
        }
        if let Some(v) = get_non_empty("site_favicon_url") {
            cfg.favicon_url = v;
        }
        if let Some(v) = get_non_empty("site_favicon_32_url") {
            cfg.favicon_32_url = v;
        }
        if let Some(v) = get_non_empty("site_apple_touch_icon_url") {
            cfg.apple_touch_icon_url = v;
        }
        if let Some(v) = get_non_empty("site_icon_192_url") {
            cfg.icon_192_url = v;
        }
        if let Some(v) = get_non_empty("site_icon_512_url") {
            cfg.icon_512_url = v;
        }
        if let Some(v) = get_non_empty("site_og_image_url") {
            cfg.og_image_url = v;
        }
        if let Some(v) = get_non_empty("site_theme_color")
            && let Ok(c) = validate_theme_color(&v)
        {
            cfg.theme_color = c;
        }
        if let Some(v) = get_non_empty("default_locale") {
            cfg.default_locale = if v.eq_ignore_ascii_case("en") { "en" } else { "vi" }.to_string();
        }
        if let Some(v) = get_non_empty("default_theme") {
            let lower = v.to_ascii_lowercase();
            if matches!(lower.as_str(), "light" | "dark" | "system") {
                cfg.default_theme = lower;
            }
        }
        if let Some(v) = get_non_empty("default_math_engine")
            && let Some(norm) = normalize_user_math_engine(&v)
        {
            cfg.default_math_engine = norm.to_string();
        }
        if let Some(v) = get_non_empty("server_math_engine")
            && let Some(norm) = normalize_server_math_engine(&v)
        {
            cfg.server_math_engine = norm.to_string();
        }
        if let Some(v) = get_raw("footer_text") {
            cfg.footer_text = v;
        }
        if let Some(v) = get_raw("contact_email") {
            cfg.contact_email = v;
        }
        if let Some(v) = get_raw("github_url") {
            cfg.github_url = v;
        }
        if let Some(v) = get_raw("discord_url") {
            cfg.discord_url = v;
        }
        if let Some(v) = get_non_empty("base_url") {
            cfg.public_base_url = v.trim_end_matches('/').to_string();
        }
        cfg.seo_allow_indexing = get_bool("seo_allow_indexing", cfg.seo_allow_indexing);
        if let Some(v) = get_raw("seo_google_verification") {
            cfg.seo_google_verification = v;
        }
        if let Some(v) = get_raw("seo_bing_verification") {
            cfg.seo_bing_verification = v;
        }
        if let Some(v) = get_raw("seo_twitter_handle") {
            cfg.seo_twitter_handle = v;
        }
        if let Some(v) = get_non_empty("seo_sitemap_cache_secs")
            && let Ok(secs) = v.parse::<u64>()
        {
            cfg.seo_sitemap_cache_secs = secs.clamp(30, 86400);
        }
    }

    cfg.features = SiteFeatureFlags {
        registration: get_bool("allow_registration", true),
        pvp: get_bool("pvp_enabled", true),
        chat: get_bool("chat_enabled", true),
        checkin: get_bool("checkin_enabled", true),
        live_ide: get_bool("feature_live_ide", true),
        public_media: get_bool("feature_public_media", true),
        docs: get_bool("feature_docs", true),
        leaderboard: get_bool("feature_leaderboard", true),
        blog: get_bool("feature_blog", true),
    };

    cfg
}

/// Returns active [`SiteBrandingConfig`] from memory/DB cache.
pub async fn get_site_branding(pool: &PgPool) -> SiteBrandingConfig {
    if let Ok(guard) = BRANDING_CACHE.read()
        && let Some(ref cached) = *guard
    {
        return cached.clone();
    }
    let loaded = load_site_branding_from_db(pool).await;
    sync_legacy_site_config(&loaded);
    if let Ok(mut guard) = BRANDING_CACHE.write() {
        *guard = Some(loaded.clone());
    }
    loaded
}

/// `GET /api/v2/site/config` (public): exposes whole-site branding, SEO settings, and feature flags.
pub async fn get_public_site_config(State(pool): State<PgPool>) -> impl IntoResponse {
    let cfg = get_site_branding(&pool).await;
    (
        [
            (header::CACHE_CONTROL, "no-store, no-cache, max-age=0, must-revalidate"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(serde_json::json!({
            "status": "success",
            "data": cfg,
        })),
    )
}

fn has_branding_admin_permission(user: &AuthUser) -> bool {
    user.is_owner() || user.admin_tier == "super_admin" || user.is_superuser
}

/// `PUT /api/v2/admin/branding`: updates platform branding, SEO, and feature toggles cleanly.
pub async fn update_admin_branding(
    staff: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<BrandingUpdatePayload>,
) -> impl IntoResponse {
    if !has_branding_admin_permission(&staff) {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Owner or super_admin tier required to update branding",
        )
        .into_response();
    }

    if is_branding_locked_by_env() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error_code": "BRANDING_LOCKED_BY_ENV",
                "error": "Branding and SEO settings are locked by TYYOJ_ENV_LOCK_BRANDING=true in .env.production"
            })),
        )
            .into_response();
    }

    let before_snap = serde_json::to_value(get_site_branding(&pool).await).ok();

    let mut updates: Vec<(&str, String)> = Vec::new();
    if let Some(ref v) = payload.site_name {
        match sanitize_text_field(v, 120) {
            Ok(clean) if !clean.is_empty() => updates.push(("site_name", clean)),
            Ok(_) => {
                return crate::error::AppError::bad_request("branding", "site_name cannot be empty", "Tên trang không được để trống")
                    .into_response();
            }
            Err(e) => {
                return crate::error::AppError::bad_request("branding", &e, &e).into_response();
            }
        }
    }
    if let Some(ref v) = payload.site_short_name {
        match sanitize_text_field(v, 32) {
            Ok(clean) if !clean.is_empty() => updates.push(("site_short_name", clean)),
            Ok(_) => {
                return crate::error::AppError::bad_request("branding", "site_short_name cannot be empty", "Tên viết tắt không được để trống")
                    .into_response();
            }
            Err(e) => {
                return crate::error::AppError::bad_request("branding", &e, &e).into_response();
            }
        }
    }
    for (opt, db_k, max_len) in [
        (&payload.navbar_title, "navbar_title", 64),
        (&payload.navbar_subtitle, "navbar_subtitle", 64),
        (&payload.tagline, "site_tagline", 160),
        (&payload.description, "site_description", 320),
        (&payload.keywords, "site_keywords", 320),
        (&payload.footer_text, "footer_text", 200),
        (&payload.contact_email, "contact_email", 160),
        (&payload.seo_google_verification, "seo_google_verification", 128),
        (&payload.seo_bing_verification, "seo_bing_verification", 128),
        (&payload.seo_twitter_handle, "seo_twitter_handle", 64),
    ] {
        if let Some(v) = opt {
            match sanitize_text_field(v, max_len) {
                Ok(clean) => updates.push((db_k, clean)),
                Err(e) => {
                    return crate::error::AppError::bad_request("branding", &e, &e).into_response();
                }
            }
        }
    }
    for (opt, db_k, label) in [
        (&payload.logo_url, "site_logo_url", "Logo URL"),
        (&payload.favicon_url, "site_favicon_url", "Favicon URL"),
        (&payload.og_image_url, "site_og_image_url", "OG Image URL"),
        (&payload.github_url, "github_url", "GitHub URL"),
        (&payload.discord_url, "discord_url", "Discord URL"),
    ] {
        if let Some(v) = opt {
            match validate_optional_asset_ref(v, label) {
                Ok(clean) => updates.push((db_k, clean)),
                Err(e) => {
                    return crate::error::AppError::bad_request("branding", &e, &e).into_response();
                }
            }
        }
    }
    if let Some(ref c) = payload.theme_color {
        match validate_theme_color(c) {
            Ok(clean) => updates.push(("site_theme_color", clean)),
            Err(e) => {
                return crate::error::AppError::bad_request("branding", &e, &e).into_response();
            }
        }
    }
    if let Some(ref loc) = payload.default_locale {
        let lower = loc.trim().to_ascii_lowercase();
        if lower != "vi" && lower != "en" {
            return crate::error::AppError::bad_request("branding", "default_locale must be vi or en", "Ngôn ngữ mặc định phải là vi hoặc en")
                .into_response();
        }
        updates.push(("default_locale", lower));
    }
    if let Some(ref th) = payload.default_theme {
        let lower = th.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "light" | "dark" | "system") {
            return crate::error::AppError::bad_request("branding", "default_theme must be light, dark, or system", "Giao diện mặc định không hợp lệ")
                .into_response();
        }
        updates.push(("default_theme", lower));
    }
    if let Some(ref me) = payload.default_math_engine {
        let Some(norm) = normalize_user_math_engine(me) else {
            return crate::error::AppError::bad_request(
                "branding",
                "default_math_engine must be katex, mathjax, mathoid, or svg",
                "Bộ kết xuất công thức mặc định phải là katex, mathjax, mathoid hoặc svg",
            )
            .into_response();
        };
        updates.push(("default_math_engine", norm.to_string()));
    }
    if let Some(ref sme) = payload.server_math_engine {
        let Some(norm) = normalize_server_math_engine(sme) else {
            return crate::error::AppError::bad_request(
                "branding",
                "server_math_engine must be mathjax, katex, or auto",
                "Bộ kết xuất phía máy chủ phải là mathjax, katex hoặc auto",
            )
            .into_response();
        };
        updates.push(("server_math_engine", norm.to_string()));
    }
    if let Some(ref base) = payload.public_base_url {
        let trimmed = base.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            updates.push(("base_url", String::new()));
        } else {
            if let Err(e) = crate::utils::sanitize::reject_script_injection(trimmed) {
                return crate::error::AppError::bad_request("branding", e.message, e.message)
                    .into_response();
            }
            match tyyoj_shared::safety::validate_http_base_url(trimmed) {
                Ok(clean) => updates.push(("base_url", clean)),
                Err(e) => {
                    return crate::error::AppError::bad_request("branding", e, e).into_response();
                }
            }
        }
    }
    if let Some(allow_idx) = payload.seo_allow_indexing {
        updates.push((
            "seo_allow_indexing",
            if allow_idx { "true" } else { "false" }.to_string(),
        ));
    }
    if let Some(secs) = payload.seo_sitemap_cache_secs {
        updates.push(("seo_sitemap_cache_secs", secs.clamp(30, 86400).to_string()));
    }
    if let Some(ref f) = payload.features {
        for (opt, key) in [
            (f.registration, "allow_registration"),
            (f.pvp, "pvp_enabled"),
            (f.chat, "chat_enabled"),
            (f.checkin, "checkin_enabled"),
            (f.live_ide, "feature_live_ide"),
            (f.public_media, "feature_public_media"),
            (f.docs, "feature_docs"),
            (f.leaderboard, "feature_leaderboard"),
            (f.blog, "feature_blog"),
        ] {
            if let Some(val) = opt {
                updates.push((key, if val { "true" } else { "false" }.to_string()));
            }
        }
    }

    for (k, v) in updates {
        if let Err(e) = upsert_misc(&pool, k, &v).await {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    }

    invalidate_branding_cache_async().await;
    let fresh = load_site_branding_from_db(&pool).await;
    sync_legacy_site_config(&fresh);
    if let Ok(mut guard) = BRANDING_CACHE.write() {
        *guard = Some(fresh.clone());
    }
    let after_snap = serde_json::to_value(&fresh).ok();

    record_admin_audit_best_effort(
        &pool,
        AuditLogInput::for_actor(
            &staff,
            Some(&headers),
            "update",
            "site_branding",
            "global",
            &fresh.site_name,
            "Updated whole-site branding and SEO configuration",
        )
        .with_snapshots(before_snap, after_snap, true),
    )
    .await;

    (
        [
            (header::CACHE_CONTROL, "no-store, no-cache, max-age=0, must-revalidate"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(serde_json::json!({
            "status": "success",
            "data": fresh,
        })),
    )
        .into_response()
}

/// Encodes PNG-in-ICO container containing `16x16` and `32x32` icon entries.
pub fn encode_multi_size_ico(png_16: &[u8], png_32: &[u8]) -> Vec<u8> {
    let entries: [(u8, u8, &[u8]); 2] = [(16, 16, png_16), (32, 32, png_32)];
    let header_size = 6 + 16 * entries.len();
    let mut out = Vec::with_capacity(header_size + png_16.len() + png_32.len());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // ICO type
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());

    let mut offset = header_size as u32;
    for (w, h, data) in entries {
        out.push(w);
        out.push(h);
        out.push(0); // color count
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bpp
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, _, data) in entries {
        out.extend_from_slice(data);
    }
    out
}

fn encode_png_bytes(img: &image::DynamicImage) -> Result<Vec<u8>, String> {
    let mut buf = std::io::Cursor::new(Vec::new());
    img.write_to(&mut buf, ImageFormat::Png)
        .map_err(|e| format!("Failed encoding PNG: {e}"))?;
    Ok(buf.into_inner())
}

fn encode_lossless_webp(img: &image::DynamicImage) -> Result<Vec<u8>, String> {
    let rgba = img.to_rgba8();
    let encoder = webp::Encoder::from_rgba(rgba.as_raw(), rgba.width(), rgba.height());
    let mem = encoder.encode_lossless();
    Ok(mem.to_vec())
}

async fn write_atomic(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("Failed creating branding dir: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, bytes)
        .await
        .map_err(|e| format!("Failed writing branding asset: {e}"))?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|e| format!("Failed committing branding asset: {e}"))?;
    Ok(())
}

/// `POST /api/v2/admin/branding/upload`: processes uploaded `logo`, `favicon`, or `og_image`
/// raster image into optimized self-hosted WebP/PNG/ICO derivatives under persistent storage.
pub async fn upload_branding_asset(
    staff: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    if !has_branding_admin_permission(&staff) {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Owner or super_admin tier required to upload branding assets",
        )
        .into_response();
    }

    if is_branding_locked_by_env() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error_code": "BRANDING_LOCKED_BY_ENV",
                "error": "Branding assets are locked by TYYOJ_ENV_LOCK_BRANDING=true in .env.production"
            })),
        )
            .into_response();
    }

    let mut slot: Option<String> = None;
    let mut raw_bytes: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        if name == "slot" {
            if let Ok(txt) = field.text().await {
                slot = Some(txt.trim().to_ascii_lowercase());
            }
        } else if name == "file"
            && let Ok(bytes) = field.bytes().await
        {
            if bytes.len() > 10 * 1024 * 1024 {
                return crate::error::AppError::bad_request(
                    "branding",
                    "Image exceeds 10 MiB limit",
                    "Ảnh tải lên vượt quá giới hạn 10 MiB",
                )
                .into_response();
            }
            raw_bytes = Some(bytes.to_vec());
        }
    }

    let slot = match slot.as_deref() {
        Some(s @ ("logo" | "favicon" | "og_image")) => s.to_string(),
        _ => {
            return crate::error::AppError::bad_request(
                "branding",
                "slot must be logo, favicon, or og_image",
                "Loại ảnh phải là logo, favicon hoặc og_image",
            )
            .into_response();
        }
    };

    let bytes = match raw_bytes {
        Some(b) if !b.is_empty() => b,
        _ => {
            return crate::error::AppError::bad_request(
                "branding",
                "Missing uploaded file",
                "Thiếu tệp ảnh tải lên",
            )
            .into_response();
        }
    };

    // Magic-byte format verification before decoding
    let Ok(detected_fmt) = image::guess_format(&bytes) else {
        return crate::error::AppError::bad_request(
            "branding",
            "Unsupported or invalid image format (allowed: PNG, JPEG, WebP, GIF)",
            "Định dạng ảnh không hợp lệ (hỗ trợ PNG, JPEG, WebP, GIF)",
        )
        .into_response();
    };
    if !matches!(
        detected_fmt,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP | ImageFormat::Gif
    ) {
        return crate::error::AppError::bad_request(
            "branding",
            "Unsupported image format (allowed: PNG, JPEG, WebP, GIF)",
            "Định dạng ảnh không được hỗ trợ",
        )
        .into_response();
    }

    let decoded = match image::load_from_memory(&bytes) {
        Ok(img) => img,
        Err(e) => {
            return crate::error::AppError::bad_request(
                "branding",
                format!("Failed decoding image: {e}"),
                "Không thể giải mã tệp ảnh",
            )
            .into_response();
        }
    };
    if decoded.width() == 0 || decoded.height() == 0 || decoded.width() > 8192 || decoded.height() > 8192 {
        return crate::error::AppError::bad_request(
            "branding",
            "Invalid image dimensions",
            "Kích thước ảnh không hợp lệ",
        )
        .into_response();
    }

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let version_hash = hex::encode(hasher.finalize());
    let ver = &version_hash[..12];
    let dir = branding_storage_dir();
    let before_snap = serde_json::to_value(get_site_branding(&pool).await).ok();

    match slot.as_str() {
        "logo" => {
            let scaled = if decoded.height() > 512 {
                let new_w = ((decoded.width() as u64 * 512) / decoded.height() as u64).max(1) as u32;
                decoded.resize_exact(new_w, 512, FilterType::Lanczos3)
            } else {
                decoded
            };
            let webp_bytes = match encode_lossless_webp(&scaled) {
                Ok(v) => v,
                Err(e) => return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            };
            let png_bytes = match encode_png_bytes(&scaled) {
                Ok(v) => v,
                Err(e) => return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            };
            if let Err(e) = write_atomic(&dir.join("logo.webp"), &webp_bytes).await {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
            }
            if let Err(e) = write_atomic(&dir.join("logo.png"), &png_bytes).await {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
            }
            let _ = upsert_misc(&pool, "site_logo_url", &format!("/branding/logo.webp?v={ver}")).await;
        }
        "favicon" => {
            let (w, h) = (decoded.width(), decoded.height());
            let side = w.min(h);
            let square = decoded.crop_imm((w - side) / 2, (h - side) / 2, side, side);
            let i16 = square.resize_exact(16, 16, FilterType::Lanczos3);
            let i32 = square.resize_exact(32, 32, FilterType::Lanczos3);
            let i180 = square.resize_exact(180, 180, FilterType::Lanczos3);
            let i192 = square.resize_exact(192, 192, FilterType::Lanczos3);
            let i512 = square.resize_exact(512, 512, FilterType::Lanczos3);

            let (p16, p32, p180, p192, p512) = match (
                encode_png_bytes(&i16),
                encode_png_bytes(&i32),
                encode_png_bytes(&i180),
                encode_png_bytes(&i192),
                encode_png_bytes(&i512),
            ) {
                (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => (a, b, c, d, e),
                _ => {
                    return crate::error::sanitized_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed generating favicon set",
                    )
                    .into_response();
                }
            };
            let ico_bytes = encode_multi_size_ico(&p16, &p32);

            for (fname, data) in [
                ("favicon.ico", ico_bytes.as_slice()),
                ("favicon-32.png", p32.as_slice()),
                ("apple-touch-icon.png", p180.as_slice()),
                ("icon-192.png", p192.as_slice()),
                ("icon-512.png", p512.as_slice()),
            ] {
                if let Err(e) = write_atomic(&dir.join(fname), data).await {
                    return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                        .into_response();
                }
            }
            let _ = upsert_misc(&pool, "site_favicon_url", &format!("/branding/favicon.ico?v={ver}")).await;
            let _ = upsert_misc(&pool, "site_favicon_32_url", &format!("/branding/favicon-32.png?v={ver}")).await;
            let _ = upsert_misc(&pool, "site_apple_touch_icon_url", &format!("/branding/apple-touch-icon.png?v={ver}")).await;
            let _ = upsert_misc(&pool, "site_icon_192_url", &format!("/branding/icon-192.png?v={ver}")).await;
            let _ = upsert_misc(&pool, "site_icon_512_url", &format!("/branding/icon-512.png?v={ver}")).await;
        }
        "og_image" => {
            // Cover-crop cleanly to 1200:630 aspect ratio before scaling
            let (w, h) = (decoded.width() as f64, decoded.height() as f64);
            let target_ratio = 1200.0 / 630.0;
            let src_ratio = w / h;
            let cropped = if src_ratio > target_ratio {
                let crop_w = (h * target_ratio).round().max(1.0) as u32;
                let x_off = ((decoded.width() - crop_w) / 2).min(decoded.width());
                decoded.crop_imm(x_off, 0, crop_w, decoded.height())
            } else {
                let crop_h = (w / target_ratio).round().max(1.0) as u32;
                let y_off = ((decoded.height() - crop_h) / 2).min(decoded.height());
                decoded.crop_imm(0, y_off, decoded.width(), crop_h)
            };
            let banner = cropped.resize_exact(1200, 630, FilterType::Lanczos3);
            let png_bytes = match encode_png_bytes(&banner) {
                Ok(v) => v,
                Err(e) => return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            };
            let webp_bytes = match encode_lossless_webp(&banner) {
                Ok(v) => v,
                Err(e) => return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            };
            if let Err(e) = write_atomic(&dir.join("og-image.png"), &png_bytes).await {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
            }
            if let Err(e) = write_atomic(&dir.join("og-image.webp"), &webp_bytes).await {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
            }
            let _ = upsert_misc(&pool, "site_og_image_url", &format!("/branding/og-image.png?v={ver}")).await;
        }
        _ => {}
    }

    invalidate_branding_cache_async().await;
    let fresh = load_site_branding_from_db(&pool).await;
    sync_legacy_site_config(&fresh);
    if let Ok(mut guard) = BRANDING_CACHE.write() {
        *guard = Some(fresh.clone());
    }
    let after_snap = serde_json::to_value(&fresh).ok();

    record_admin_audit_best_effort(
        &pool,
        AuditLogInput::for_actor(
            &staff,
            Some(&headers),
            "upload",
            "site_branding_asset",
            &slot,
            &fresh.site_name,
            format!("Uploaded custom branding asset for slot '{}'", slot),
        )
        .with_snapshots(before_snap, after_snap, true),
    )
    .await;

    (
        [
            (header::CACHE_CONTROL, "no-store, no-cache, max-age=0, must-revalidate"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(serde_json::json!({
            "status": "success",
            "data": fresh,
        })),
    )
        .into_response()
}

/// `GET /branding/{file}`: serves processed branding assets from persistent storage or bundled fallbacks.
pub async fn serve_branding_asset(Path(file): Path<String>) -> Response {
    let (disk_name, content_type) = match file.as_str() {
        "logo.webp" => ("logo.webp", "image/webp"),
        "logo.png" => ("logo.png", "image/png"),
        "favicon.ico" => ("favicon.ico", "image/x-icon"),
        "favicon-32.png" => ("favicon-32.png", "image/png"),
        "apple-touch-icon.png" => ("apple-touch-icon.png", "image/png"),
        "icon-192.png" => ("icon-192.png", "image/png"),
        "icon-512.png" => ("icon-512.png", "image/png"),
        "og-image.png" => ("og-image.png", "image/png"),
        "og-image.webp" => ("og-image.webp", "image/webp"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };

    let custom_path = branding_storage_dir().join(disk_name);
    let data = match tokio::fs::read(&custom_path).await {
        Ok(b) => Some(b),
        Err(_) => {
            let fallback_a = PathBuf::from("/app/assets").join(disk_name);
            let fallback_b = frontend_dist_dir().join(disk_name);
            match tokio::fs::read(&fallback_a).await {
                Ok(b) => Some(b),
                Err(_) => tokio::fs::read(&fallback_b).await.ok(),
            }
        }
    };

    let Some(bytes) = data else {
        return StatusCode::NOT_FOUND.into_response();
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "public, max-age=604800")
        .header("X-Content-Type-Options", HeaderValue::from_static("nosniff"))
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// `GET /favicon.ico`: serves the active uploaded favicon or bundled default `favicon.ico`.
pub async fn serve_favicon_ico() -> Response {
    serve_branding_asset(Path("favicon.ico".to_string())).await
}

/// `GET /site.webmanifest`: dynamically generated PWA manifest using live branding settings.
pub async fn serve_site_manifest(State(pool): State<PgPool>) -> Response {
    let cfg = get_site_branding(&pool).await;
    let body = serde_json::json!({
        "name": cfg.site_name,
        "short_name": cfg.site_short_name,
        "description": cfg.description,
        "start_url": "/",
        "display": "standalone",
        "background_color": "#070b14",
        "theme_color": cfg.theme_color,
        "icons": [
            {
                "src": cfg.icon_192_url,
                "sizes": "192x192",
                "type": "image/png"
            },
            {
                "src": cfg.icon_512_url,
                "sizes": "512x512",
                "type": "image/png"
            }
        ]
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/manifest+json; charset=utf-8")
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_domain_scheme_and_public_base_url() {
        let _ = resolve_env_public_base_url();
        assert!(validate_theme_color("#ec4899").is_ok());
        assert!(validate_theme_color("red").is_err());
        assert!(validate_theme_color("#123").is_err());
    }

    #[test]
    fn encodes_valid_multi_size_ico_container() {
        let dummy16 = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4];
        let dummy32 = vec![0x89, b'P', b'N', b'G', 5, 6, 7, 8, 9];
        let ico = encode_multi_size_ico(&dummy16, &dummy32);
        // Header (6) + 2 dir entries (32) = 38 + 8 + 9 = 55 bytes
        assert_eq!(ico.len(), 55);
        assert_eq!(&ico[0..6], &[0, 0, 1, 0, 2, 0]);
        assert_eq!(ico[6], 16);
        assert_eq!(ico[22], 32);
    }

    #[test]
    fn validates_branding_asset_urls_safely() {
        assert_eq!(
            validate_optional_asset_ref("/branding/logo.webp?v=abc", "Logo").unwrap(),
            "/branding/logo.webp?v=abc"
        );
        assert!(validate_optional_asset_ref("javascript:alert(1)", "Logo").is_err());
        assert!(validate_optional_asset_ref("//evil.example/x.png", "Logo").is_err());
    }

    #[test]
    fn validates_math_engine_options() {
        assert_eq!(normalize_user_math_engine("KaTeX"), Some("katex"));
        assert_eq!(normalize_user_math_engine("mathjax"), Some("mathjax"));
        assert_eq!(normalize_user_math_engine("mathoid"), Some("mathoid"));
        assert_eq!(normalize_user_math_engine("svg"), Some("svg"));
        assert!(normalize_user_math_engine("script").is_none());

        assert_eq!(normalize_server_math_engine("MathJax"), Some("mathjax"));
        assert_eq!(normalize_server_math_engine("katex"), Some("katex"));
        assert_eq!(normalize_server_math_engine("auto"), Some("auto"));
        assert!(normalize_server_math_engine("svg").is_none());
    }

    #[test]
    fn resolves_two_line_navbar_branding_and_empty_subtitle_handling() {
        // Default fallback uses site_short_name + "Online Judge" when navbar keys are absent.
        let mut map = HashMap::new();
        map.insert("site_short_name".to_string(), "YuriOJ".to_string());
        let defaulted = apply_branding_map(SiteBrandingConfig::default(), &map, false);
        assert_eq!(defaulted.navbar_title, "YuriOJ");
        assert_eq!(defaulted.navbar_subtitle, "Online Judge");

        // Preserves exact casing and treats explicit "" subtitle as intentionally hidden (NOT "Online Judge").
        let mut custom = HashMap::new();
        custom.insert("site_short_name".to_string(), "TYYOJ".to_string());
        custom.insert("navbar_title".to_string(), "Toi Yêu Yuriiiii".to_string());
        custom.insert("navbar_subtitle".to_string(), String::new());
        let hidden_line2 = apply_branding_map(SiteBrandingConfig::default(), &custom, false);
        assert_eq!(hidden_line2.navbar_title, "Toi Yêu Yuriiiii");
        assert_eq!(hidden_line2.navbar_subtitle, "");

        // When locked by env, DB overrides for navbar branding are ignored.
        let base = SiteBrandingConfig {
            navbar_title: "LockedBrand".to_string(),
            navbar_subtitle: "EnvJudge".to_string(),
            ..SiteBrandingConfig::default()
        };
        let locked_cfg = apply_branding_map(base, &custom, true);
        assert_eq!(locked_cfg.navbar_title, "LockedBrand");
        assert_eq!(locked_cfg.navbar_subtitle, "EnvJudge");
    }

    #[test]
    fn preserves_saved_navbar_title_over_env_default_when_unlocked() {
        let env_base = SiteBrandingConfig {
            site_short_name: "TYYOJ".to_string(),
            navbar_title: "TYYOJ".to_string(),
            navbar_subtitle: "Online Judge".to_string(),
            ..SiteBrandingConfig::default()
        };
        let mut db_map = HashMap::new();
        db_map.insert("site_short_name".to_string(), "TYYOJ".to_string());
        db_map.insert("navbar_title".to_string(), "Toi Yêu Yuriiiii".to_string());
        db_map.insert("navbar_subtitle".to_string(), String::new());

        let resolved = apply_branding_map(env_base, &db_map, false);
        assert_eq!(resolved.navbar_title, "Toi Yêu Yuriiiii");
        assert_eq!(resolved.navbar_subtitle, "");
    }

    #[test]
    fn cleared_navbar_title_in_db_falls_back_to_short_name_not_env() {
        let env_base = SiteBrandingConfig {
            site_short_name: "TYYOJ".to_string(),
            navbar_title: "CustomEnv".to_string(),
            navbar_subtitle: "Online Judge".to_string(),
            ..SiteBrandingConfig::default()
        };
        let mut db_map = HashMap::new();
        db_map.insert("site_short_name".to_string(), "tyyoj".to_string());
        db_map.insert("navbar_title".to_string(), String::new());

        let resolved = apply_branding_map(env_base, &db_map, false);
        assert_eq!(resolved.navbar_title, "tyyoj");
    }
}
