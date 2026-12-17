//! Server-side HTML meta/JSON-LD injection, dynamic `/robots.txt`,
//! and XML `/sitemap.xml` generation for SEO and social previews.

use crate::branding::{self, SiteBrandingConfig};
use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::json;
use sqlx::{PgPool, Row};
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

const DEFAULT_HTML_SHELL: &str = r#"<!doctype html>
<html lang="vi">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Toi Yêu Yuri Online Judge</title>
    <script src="/theme-init.js"></script>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
"#;

type CachedHtmlTemplate = (Option<SystemTime>, String);

type CachedManifest = (Option<SystemTime>, std::collections::HashMap<String, Vec<String>>);

static INDEX_HTML_CACHE: LazyLock<RwLock<Option<CachedHtmlTemplate>>> =
    LazyLock::new(|| RwLock::new(None));

static VITE_MANIFEST_CACHE: LazyLock<RwLock<Option<CachedManifest>>> =
    LazyLock::new(|| RwLock::new(None));

static SITEMAP_CACHE: LazyLock<RwLock<Option<(Instant, String, String)>>> =
    LazyLock::new(|| RwLock::new(None));

const SSR_DATA_MAX_BYTES: usize = 65_536;

#[derive(Debug, Clone)]
struct RouteSeo {
    status: StatusCode,
    title: String,
    description: String,
    canonical_path: String,
    og_type: &'static str,
    og_image: Option<String>,
    noindex: bool,
    json_ld: Option<serde_json::Value>,
    noscript_heading: String,
}

fn load_index_html_template() -> String {
    let index_path = branding::frontend_dist_dir().join("index.html");
    let mtime = std::fs::metadata(&index_path)
        .and_then(|m| m.modified())
        .ok();

    if let Ok(guard) = INDEX_HTML_CACHE.read()
        && let Some((cached_mtime, ref html)) = *guard
        && cached_mtime.is_some()
        && cached_mtime == mtime
    {
        return html.clone();
    }

    let loaded = std::fs::read_to_string(&index_path).unwrap_or_else(|_| DEFAULT_HTML_SHELL.to_string());
    if mtime.is_some()
        && let Ok(mut guard) = INDEX_HTML_CACHE.write()
    {
        *guard = Some((mtime, loaded.clone()));
    }
    loaded
}

fn parse_vite_manifest_preloads(raw: &str) -> std::collections::HashMap<String, Vec<String>> {
    let mut map = std::collections::HashMap::new();
    let Ok(parsed) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(raw) else {
        return map;
    };
    for (entry, val) in &parsed {
        if let Some(file) = val.get("file").and_then(|v| v.as_str()) {
            let mut assets = Vec::with_capacity(4);
            assets.push(format!("/{}", file.trim_start_matches('/')));
            if let Some(imports) = val.get("imports").and_then(|v| v.as_array()) {
                for imp in imports {
                    if let Some(imp_key) = imp.as_str()
                        && imp_key != "index.html"
                        && let Some(imp_file) = parsed
                            .get(imp_key)
                            .and_then(|iv| iv.get("file"))
                            .and_then(|fv| fv.as_str())
                    {
                        let path = format!("/{}", imp_file.trim_start_matches('/'));
                        if !assets.contains(&path) {
                            assets.push(path);
                        }
                    }
                }
            }
            map.insert(entry.clone(), assets);
        }
    }
    map
}

fn load_route_preloads(route_key: &str, lang: &str) -> Vec<String> {
    let manifest_path = branding::frontend_dist_dir()
        .join(".vite")
        .join("manifest.json");
    let mtime = std::fs::metadata(&manifest_path)
        .and_then(|m| m.modified())
        .ok();

    let manifest_map = if let Ok(guard) = VITE_MANIFEST_CACHE.read()
        && let Some((cached_mtime, ref cached_map)) = *guard
        && cached_mtime.is_some()
        && cached_mtime == mtime
    {
        cached_map.clone()
    } else if let Ok(raw) = std::fs::read_to_string(&manifest_path) {
        let parsed = parse_vite_manifest_preloads(&raw);
        if mtime.is_some()
            && let Ok(mut guard) = VITE_MANIFEST_CACHE.write()
        {
            *guard = Some((mtime, parsed.clone()));
        }
        parsed
    } else {
        std::collections::HashMap::new()
    };

    let mut out = Vec::new();
    let view_entry = match route_key {
        "/" => Some("src/views/HomeView.tsx"),
        "/problems" => Some("src/views/ProblemsView.tsx"),
        "/contests" => Some("src/views/ContestsView.tsx"),
        "/ranking" => Some("src/views/UsersView.tsx"),
        "/blog" => Some("src/views/BlogView.tsx"),
        "/pvp" => Some("src/views/PvpHubView.tsx"),
        _ => None,
    };
    if let Some(entry) = view_entry
        && let Some(files) = manifest_map.get(entry)
    {
        for f in files {
            if f.ends_with(".js") && !out.contains(f) {
                out.push(f.clone());
            }
        }
    }
    let locale_entry = if lang == "en" {
        "src/context/locales/en.ts"
    } else {
        "src/context/locales/vi.ts"
    };
    if let Some(files) = manifest_map.get(locale_entry) {
        for f in files {
            if f.ends_with(".js") && !out.contains(f) {
                out.push(f.clone());
            }
        }
    }

    let mut font_keys = vec![
        "node_modules/@fontsource/be-vietnam-pro/files/be-vietnam-pro-latin-400-normal.woff2",
        "node_modules/@fontsource/playfair-display/files/playfair-display-latin-500-normal.woff2",
    ];
    if lang == "vi" {
        font_keys.push(
            "node_modules/@fontsource/be-vietnam-pro/files/be-vietnam-pro-vietnamese-400-normal.woff2",
        );
        font_keys.push(
            "node_modules/@fontsource/playfair-display/files/playfair-display-vietnamese-500-normal.woff2",
        );
    }
    for fk in font_keys {
        if let Some(files) = manifest_map.get(fk) {
            for f in files {
                if f.ends_with(".woff2") && !out.contains(f) {
                    out.push(f.clone());
                }
            }
        }
    }
    out
}

pub(crate) fn normalize_ssr_data_route(raw_path: &str) -> Option<&'static str> {
    let clean = raw_path.split('?').next().unwrap_or("/");
    let trimmed = if clean == "/index.html" {
        "/"
    } else if clean.len() > 1 {
        clean.trim_end_matches('/')
    } else {
        "/"
    };
    match trimmed {
        "/" => Some("/"),
        "/problems" => Some("/problems"),
        "/contests" => Some("/contests"),
        "/ranking" | "/rankings" | "/leaderboard" | "/users" => Some("/ranking"),
        "/blog" => Some("/blog"),
        "/pvp" => Some("/pvp"),
        _ => None,
    }
}

async fn fetch_ssr_initial_payload(
    pool: &PgPool,
    route: &str,
    lang: &str,
) -> Option<serde_json::Value> {
    let cache_key = format!(
        "{}{}:{}:{}",
        crate::utils::redis_cache::SSR_DATA_CACHE_PREFIX,
        crate::api::shortnames::revision(pool).await,
        route,
        lang
    );
    if let Some(hit) =
        crate::utils::redis_cache::cache_get_json::<serde_json::Value>(&cache_key).await
    {
        return Some(hit);
    }

    let data = match route {
        "/" => {
            let cq = crate::api::contests::PublicContestsQuery {
                lang,
                category: "all",
                limit: 3,
                offset: 0,
                search_raw: None,
                tag_filter: None,
                format_filter: None,
            };
            let (probs_res, contests_res, blogs_res, health_res) = tokio::join!(
                crate::api::v2_routes::fetch_public_problems_cached(pool, lang, 1, 4),
                crate::api::contests::fetch_public_contests_cached(pool, &cq),
                crate::api::blog::fetch_public_blog_list_cached(pool, lang, true, 3),
                crate::api::v2_routes::fetch_public_health_summary(pool),
            );
            json!({
                "problems": probs_res.and_then(|v| v.get("data").cloned()).unwrap_or_else(|| json!([])),
                "contests": contests_res.and_then(|v| v.get("data").cloned()).unwrap_or_else(|| json!([])),
                "blogs": blogs_res.and_then(|v| v.get("data").cloned()).unwrap_or_else(|| json!([])),
                "online_judges": health_res.get("online_judges").cloned().unwrap_or_else(|| json!(0)),
            })
        }
        "/problems" => {
            let probs = crate::api::v2_routes::fetch_public_problems_cached(pool, lang, 1, 30).await?;
            json!({ "problems_res": probs })
        }
        "/contests" => {
            let cq = crate::api::contests::PublicContestsQuery {
                lang,
                category: "all",
                limit: 50,
                offset: 0,
                search_raw: None,
                tag_filter: None,
                format_filter: None,
            };
            let contests = crate::api::contests::fetch_public_contests_cached(pool, &cq).await?;
            json!({
                "contests": contests.get("data").cloned().unwrap_or_else(|| json!([]))
            })
        }
        "/ranking" => {
            let rankings = crate::api::v2_routes::fetch_public_rankings_cached(
                pool,
                "overall",
                crate::api::v2_routes::UserSortOrder::PointsDesc,
                1,
                25,
                None,
            )
            .await?;
            json!({ "rankings_res": rankings })
        }
        "/blog" => {
            let (meta, blog_res) = tokio::join!(
                crate::api::blog::fetch_public_blog_meta_cached(pool),
                crate::api::blog::fetch_public_blog_list_cached(pool, lang, false, 10),
            );
            json!({
                "meta": meta.get("data").cloned().unwrap_or(serde_json::Value::Null),
                "blog_res": blog_res.unwrap_or(serde_json::Value::Null),
            })
        }
        "/pvp" => {
            let settings = crate::api::pvp::load_pvp_settings(pool).await;
            let queue_size: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM pvp_queue_entries WHERE mode = '1v1'")
                    .fetch_one(pool)
                    .await
                    .unwrap_or(0);
            json!({
                "settings": settings,
                "queue_size": queue_size,
            })
        }
        _ => return None,
    };

    let envelope = json!({
        "route": route,
        "lang": lang,
        "ts": Utc::now().timestamp_millis(),
        "data": data,
    });
    let serialized = json_for_script(&envelope);
    if serialized.len() > SSR_DATA_MAX_BYTES {
        return None;
    }
    crate::utils::redis_cache::cache_set_json_jittered(&cache_key, &envelope, 20, 5).await;
    Some(envelope)
}

/// Clears cached sitemap XML (used when branding or public content changes).
pub fn invalidate_sitemap_cache() {
    if let Ok(mut guard) = SITEMAP_CACHE.write() {
        *guard = None;
    }
}

pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn escape_xml(raw: &str) -> String {
    escape_html(raw)
}

pub fn json_for_script(val: &serde_json::Value) -> String {
    let raw = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    raw.replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

pub fn absolute_url(base: &str, path_or_url: &str) -> String {
    let trimmed = path_or_url.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    let clean_base = base.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return format!("{clean_base}/");
    }
    if trimmed.starts_with('/') {
        format!("{clean_base}{trimmed}")
    } else {
        format!("{clean_base}/{trimmed}")
    }
}

pub fn strip_markdown(input: &str, max_chars: usize) -> String {
    let mut in_fence = false;
    let mut clean_lines: Vec<String> = Vec::new();

    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let no_prefix = trimmed
            .trim_start_matches('#')
            .trim_start_matches('>')
            .trim_start_matches(['-', '*', '+'])
            .trim();
        if !no_prefix.is_empty() {
            clean_lines.push(no_prefix.to_string());
        }
    }

    let joined = clean_lines.join(" ");
    let mut text = String::with_capacity(joined.len());
    let chars: Vec<char> = joined.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        // Strip Markdown images ![alt](url) -> alt, links [label](url) -> label
        if chars[i] == '!' && i + 1 < chars.len() && chars[i + 1] == '[' {
            i += 1;
            continue;
        }
        if chars[i] == '['
            && let Some(close_bracket) = chars[i + 1..].iter().position(|&c| c == ']')
        {
            let label_end = i + 1 + close_bracket;
            if label_end + 1 < chars.len()
                && chars[label_end + 1] == '('
                && let Some(close_paren) = chars[label_end + 2..].iter().position(|&c| c == ')')
            {
                for &c in &chars[i + 1..label_end] {
                    text.push(c);
                }
                i = label_end + 2 + close_paren + 1;
                continue;
            }
        }
        // Strip simple inline HTML tags
        if chars[i] == '<'
            && let Some(close_tag) = chars[i + 1..].iter().position(|&c| c == '>')
            && close_tag < 64
        {
            i = i + 1 + close_tag + 1;
            text.push(' ');
            continue;
        }
        match chars[i] {
            '`' | '*' | '_' | '$' | '~' => {}
            c if c.is_whitespace() => text.push(' '),
            c => text.push(c),
        }
        i += 1;
    }

    let normalized: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if max_chars == 0 || normalized.chars().count() <= max_chars {
        return normalized;
    }

    let mut truncated = String::new();
    let target = max_chars.saturating_sub(1);
    for (idx, ch) in normalized.chars().enumerate() {
        if idx >= target {
            break;
        }
        truncated.push(ch);
    }
    if let Some(last_space) = truncated.rfind(' ')
        && last_space > truncated.len() / 2
    {
        truncated.truncate(last_space);
    }
    truncated.trim_end_matches(|c: char| !c.is_alphanumeric()).to_string() + "…"
}

fn non_empty_or<'a>(primary: &'a str, fallback: &'a str) -> &'a str {
    let trimmed = primary.trim();
    if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    }
}

fn breadcrumb_json(base: &str, items: &[(&str, &str)]) -> serde_json::Value {
    let elements: Vec<serde_json::Value> = items
        .iter()
        .enumerate()
        .map(|(idx, (name, path))| {
            json!({
                "@type": "ListItem",
                "position": idx + 1,
                "name": name,
                "item": absolute_url(base, path),
            })
        })
        .collect();
    json!({
        "@type": "BreadcrumbList",
        "itemListElement": elements,
    })
}

fn request_looks_authenticated(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::AUTHORIZATION) {
        return true;
    }
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|c| c.contains("tyyoj_token=") || c.contains("tyyoj_session="))
        .unwrap_or(false)
}

async fn resolve_route_seo(
    pool: &PgPool,
    cfg: &SiteBrandingConfig,
    raw_path: &str,
    authenticated: bool,
) -> RouteSeo {
    let path = {
        let p = raw_path.split('?').next().unwrap_or("/");
        if p == "/index.html" {
            "/"
        } else if p.len() > 1 {
            p.trim_end_matches('/')
        } else {
            "/"
        }
    };
    let short = &cfg.site_short_name;
    let base = &cfg.public_base_url;
    let logo_abs = absolute_url(base, &cfg.logo_url);

    // Explicitly noindex utility/private application pages
    if path == "/admin"
        || path.starts_with("/admin/")
        || path == "/login"
        || path == "/register"
        || path == "/settings"
        || path == "/chat"
        || path.starts_with("/chat/")
        || path == "/media"
        || path.starts_with("/pvp/match/")
        || path.starts_with("/submission/")
        || path.ends_with("/edit")
        || path == "/posts/new"
        || path == "/contests/create"
        || path == "/liveide"
        || (path.contains("/submission/") && !path.starts_with("/api"))
    {
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("{} — {}", cfg.site_name, cfg.tagline),
            description: cfg.description.clone(),
            canonical_path: path.to_string(),
            og_type: "website",
            og_image: None,
            noindex: true,
            json_ld: None,
            noscript_heading: cfg.site_name.clone(),
        };
    }

    if path == "/" {
        let graph = json!({
            "@context": "https://schema.org",
            "@graph": [
                {
                    "@type": "WebSite",
                    "name": cfg.site_name,
                    "alternateName": cfg.site_short_name,
                    "url": absolute_url(base, "/"),
                    "description": cfg.description,
                    "potentialAction": {
                        "@type": "SearchAction",
                        "target": format!("{}/problems?q={{search_term_string}}", base.trim_end_matches('/')),
                        "query-input": "required name=search_term_string"
                    }
                },
                {
                    "@type": "Organization",
                    "name": cfg.site_name,
                    "url": absolute_url(base, "/"),
                    "logo": logo_abs,
                }
            ]
        });
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("{} — {}", cfg.site_name, cfg.tagline),
            description: cfg.description.clone(),
            canonical_path: "/".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(graph),
            noscript_heading: cfg.site_name.clone(),
        };
    }

    if path == "/problems" {
        let desc = format!(
            "Browse algorithmic problems, filter by difficulty, tags, and testcases on {}.",
            cfg.site_name
        );
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Problems — {short}"),
            description: desc.clone(),
            canonical_path: "/problems".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "CollectionPage",
                        "name": format!("Problems — {short}"),
                        "url": absolute_url(base, "/problems"),
                        "description": desc,
                    },
                    breadcrumb_json(base, &[("Home", "/"), ("Problems", "/problems")])
                ]
            })),
            noscript_heading: format!("Problems — {short}"),
        };
    }

    if let Some(code_raw) = path.strip_prefix("/problem/")
        && !code_raw.contains('/')
        && !code_raw.is_empty()
    {
        let row = sqlx::query(
            r#"
            SELECT code, name, description,
                   (is_public = TRUE AND is_organization_private = FALSE AND (publish_date IS NULL OR publish_date <= NOW())) AS publicly_visible
            FROM problems
            WHERE LOWER(code) = LOWER($1)
            LIMIT 1
            "#,
        )
        .bind(code_raw)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if let Some(r) = row {
            let publicly_visible: bool = r.try_get("publicly_visible").unwrap_or(false);
            if !publicly_visible {
                return RouteSeo {
                    status: if authenticated { StatusCode::OK } else { StatusCode::NOT_FOUND },
                    title: format!("Problem — {short}"),
                    description: cfg.description.clone(),
                    canonical_path: path.to_string(),
                    og_type: "website",
                    og_image: None,
                    noindex: true,
                    json_ld: None,
                    noscript_heading: short.to_string(),
                };
            }
            let code: String = r.try_get("code").unwrap_or_else(|_| code_raw.to_string());
            let name: String = r.try_get("name").unwrap_or_else(|_| code.clone());
            let raw_desc: String = r.try_get("description").unwrap_or_default();
            let stripped = strip_markdown(&raw_desc, 155);
            let desc = if stripped.is_empty() {
                format!("Solve problem {name} ({code}) on {short} with online judging and testcases.")
            } else {
                stripped
            };
            let canonical = format!("/problem/{code}");
            return RouteSeo {
                status: StatusCode::OK,
                title: format!("{name} ({code}) — {short}"),
                description: desc.clone(),
                canonical_path: canonical.clone(),
                og_type: "article",
                og_image: None,
                noindex: false,
                json_ld: Some(json!({
                    "@context": "https://schema.org",
                    "@graph": [
                        {
                            "@type": "LearningResource",
                            "name": format!("{name} ({code})"),
                            "description": desc,
                            "url": absolute_url(base, &canonical),
                            "isAccessibleForFree": true,
                            "provider": {
                                "@type": "Organization",
                                "name": cfg.site_name,
                            }
                        },
                        breadcrumb_json(base, &[("Home", "/"), ("Problems", "/problems"), (&name, &canonical)])
                    ]
                })),
                noscript_heading: format!("{name} ({code})"),
            };
        }
        return RouteSeo {
            status: StatusCode::NOT_FOUND,
            title: format!("Problem Not Found — {short}"),
            description: cfg.description.clone(),
            canonical_path: path.to_string(),
            og_type: "website",
            og_image: None,
            noindex: true,
            json_ld: None,
            noscript_heading: format!("Problem Not Found — {short}"),
        };
    }

    if path == "/contests" {
        let desc = format!(
            "Join live and archived competitive programming contests on {}.",
            cfg.site_name
        );
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Contests — {short}"),
            description: desc.clone(),
            canonical_path: "/contests".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "CollectionPage",
                        "name": format!("Contests — {short}"),
                        "url": absolute_url(base, "/contests"),
                        "description": desc,
                    },
                    breadcrumb_json(base, &[("Home", "/"), ("Contests", "/contests")])
                ]
            })),
            noscript_heading: format!("Contests — {short}"),
        };
    }

    if let Some(key_raw) = path.strip_prefix("/contest/")
        && !key_raw.contains('/')
        && !key_raw.is_empty()
    {
        let row = sqlx::query(
            r#"
            SELECT key, name, description, summary, start_time, end_time, og_image,
                   (is_visible = TRUE AND is_private_users = FALSE AND is_organization_private = FALSE) AS publicly_visible
            FROM contests
            WHERE LOWER(key) = LOWER($1) AND deleted_at IS NULL
            LIMIT 1
            "#,
        )
        .bind(key_raw)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if let Some(r) = row {
            let publicly_visible: bool = r.try_get("publicly_visible").unwrap_or(false);
            if !publicly_visible {
                return RouteSeo {
                    status: if authenticated { StatusCode::OK } else { StatusCode::NOT_FOUND },
                    title: format!("Contest — {short}"),
                    description: cfg.description.clone(),
                    canonical_path: path.to_string(),
                    og_type: "website",
                    og_image: None,
                    noindex: true,
                    json_ld: None,
                    noscript_heading: short.to_string(),
                };
            }
            let key: String = r.try_get("key").unwrap_or_else(|_| key_raw.to_string());
            let name: String = r.try_get("name").unwrap_or_else(|_| key.clone());
            let summary: String = r.try_get("summary").unwrap_or_default();
            let raw_desc: String = r.try_get("description").unwrap_or_default();
            let start_time: Option<DateTime<Utc>> = r.try_get("start_time").ok();
            let end_time: Option<DateTime<Utc>> = r.try_get("end_time").ok();
            let og_img: Option<String> = r
                .try_get::<Option<String>, _>("og_image")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty());
            let text_src = non_empty_or(&summary, &raw_desc);
            let stripped = strip_markdown(text_src, 155);
            let desc = if stripped.is_empty() {
                format!("Compete in {name} programming contest on {short}.")
            } else {
                stripped
            };
            let canonical = format!("/contest/{key}");
            return RouteSeo {
                status: StatusCode::OK,
                title: format!("{name} — {short}"),
                description: desc.clone(),
                canonical_path: canonical.clone(),
                og_type: "website",
                og_image: og_img,
                noindex: false,
                json_ld: Some(json!({
                    "@context": "https://schema.org",
                    "@graph": [
                        {
                            "@type": "Event",
                            "name": name,
                            "description": desc,
                            "url": absolute_url(base, &canonical),
                            "eventAttendanceMode": "https://schema.org/OnlineEventAttendanceMode",
                            "startDate": start_time.map(|t| t.to_rfc3339()),
                            "endDate": end_time.map(|t| t.to_rfc3339()),
                            "organizer": {
                                "@type": "Organization",
                                "name": cfg.site_name,
                                "url": absolute_url(base, "/"),
                            }
                        },
                        breadcrumb_json(base, &[("Home", "/"), ("Contests", "/contests"), (&name, &canonical)])
                    ]
                })),
                noscript_heading: name,
            };
        }
        return RouteSeo {
            status: StatusCode::NOT_FOUND,
            title: format!("Contest Not Found — {short}"),
            description: cfg.description.clone(),
            canonical_path: path.to_string(),
            og_type: "website",
            og_image: None,
            noindex: true,
            json_ld: None,
            noscript_heading: format!("Contest Not Found — {short}"),
        };
    }

    if path == "/blog" {
        let desc = format!(
            "Announcements, editorials, and competitive programming articles from {}.",
            cfg.site_name
        );
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Blog — {short}"),
            description: desc.clone(),
            canonical_path: "/blog".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "Blog",
                        "name": format!("Blog — {short}"),
                        "url": absolute_url(base, "/blog"),
                        "description": desc,
                    },
                    breadcrumb_json(base, &[("Home", "/"), ("Blog", "/blog")])
                ]
            })),
            noscript_heading: format!("Blog — {short}"),
        };
    }

    if let Some(slug_raw) = path.strip_prefix("/blog/")
        && !slug_raw.contains('/')
        && !slug_raw.is_empty()
    {
        let row = sqlx::query(
            r#"
            SELECT b.slug, b.title, b.summary, b.content, b.og_image, b.publish_after, b.updated_at,
                   COALESCE(u.username, '') AS author_name,
                   (b.is_public = TRUE AND b.publish_after <= NOW()) AS publicly_visible
            FROM blogs b
            LEFT JOIN users u ON b.user_id = u.id
            WHERE LOWER(b.slug) = LOWER($1) AND b.deleted_at IS NULL
            LIMIT 1
            "#,
        )
        .bind(slug_raw)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if let Some(r) = row {
            let publicly_visible: bool = r.try_get("publicly_visible").unwrap_or(false);
            if !publicly_visible {
                return RouteSeo {
                    status: if authenticated { StatusCode::OK } else { StatusCode::NOT_FOUND },
                    title: format!("Blog — {short}"),
                    description: cfg.description.clone(),
                    canonical_path: path.to_string(),
                    og_type: "article",
                    og_image: None,
                    noindex: true,
                    json_ld: None,
                    noscript_heading: short.to_string(),
                };
            }
            let slug: String = r.try_get("slug").unwrap_or_else(|_| slug_raw.to_string());
            let title: String = r.try_get("title").unwrap_or_else(|_| slug.clone());
            let summary: String = r.try_get("summary").unwrap_or_default();
            let content: String = r.try_get("content").unwrap_or_default();
            let author_name: String = r.try_get("author_name").unwrap_or_default();
            let published: Option<NaiveDateTime> = r.try_get("publish_after").ok();
            let updated: Option<NaiveDateTime> = r.try_get("updated_at").ok();
            let og_img: Option<String> = r
                .try_get::<Option<String>, _>("og_image")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty());
            let stripped = strip_markdown(non_empty_or(&summary, &content), 155);
            let desc = if stripped.is_empty() {
                format!("{title} — published on {short}.")
            } else {
                stripped
            };
            let canonical = format!("/blog/{slug}");
            let img_abs = absolute_url(
                base,
                og_img.as_deref().unwrap_or(cfg.og_image_url.as_str()),
            );
            return RouteSeo {
                status: StatusCode::OK,
                title: format!("{title} — {short}"),
                description: desc.clone(),
                canonical_path: canonical.clone(),
                og_type: "article",
                og_image: og_img,
                noindex: false,
                json_ld: Some(json!({
                    "@context": "https://schema.org",
                    "@graph": [
                        {
                            "@type": "BlogPosting",
                            "headline": title,
                            "description": desc,
                            "image": img_abs,
                            "url": absolute_url(base, &canonical),
                            "datePublished": published.map(|t| t.and_utc().to_rfc3339()),
                            "dateModified": updated.or(published).map(|t| t.and_utc().to_rfc3339()),
                            "author": {
                                "@type": "Person",
                                "name": if author_name.is_empty() { cfg.site_short_name.clone() } else { author_name },
                            },
                            "publisher": {
                                "@type": "Organization",
                                "name": cfg.site_name,
                                "logo": { "@type": "ImageObject", "url": logo_abs }
                            }
                        },
                        breadcrumb_json(base, &[("Home", "/"), ("Blog", "/blog"), (&title, &canonical)])
                    ]
                })),
                noscript_heading: title,
            };
        }
        return RouteSeo {
            status: StatusCode::NOT_FOUND,
            title: format!("Article Not Found — {short}"),
            description: cfg.description.clone(),
            canonical_path: path.to_string(),
            og_type: "website",
            og_image: None,
            noindex: true,
            json_ld: None,
            noscript_heading: format!("Article Not Found — {short}"),
        };
    }

    if matches!(path, "/ranking" | "/rankings" | "/leaderboard" | "/users") {
        let desc = format!(
            "Global competitive programming ratings, solved counts, and leaderboard on {}.",
            cfg.site_name
        );
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Leaderboard — {short}"),
            description: desc.clone(),
            canonical_path: "/ranking".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "CollectionPage",
                        "name": format!("Leaderboard — {short}"),
                        "url": absolute_url(base, "/ranking"),
                        "description": desc,
                    },
                    breadcrumb_json(base, &[("Home", "/"), ("Leaderboard", "/ranking")])
                ]
            })),
            noscript_heading: format!("Leaderboard — {short}"),
        };
    }

    if let Some(uname_raw) = path.strip_prefix("/user/")
        && !uname_raw.contains('/')
        && !uname_raw.is_empty()
    {
        let row = sqlx::query(
            r#"
            SELECT u.username, COALESCE(p.display_name_override, '') AS display_name,
                   COALESCE(p.about, '') AS about, COALESCE(p.points, 0) AS points,
                   COALESCE(p.rating, 0) AS rating,
                   (u.is_active = TRUE AND u.is_banned = FALSE AND COALESCE(p.is_unlisted, FALSE) = FALSE) AS publicly_visible
            FROM users u
            LEFT JOIN profiles p ON p.user_id = u.id
            WHERE LOWER(u.username) = LOWER($1)
            LIMIT 1
            "#,
        )
        .bind(uname_raw)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if let Some(r) = row {
            let publicly_visible: bool = r.try_get("publicly_visible").unwrap_or(false);
            if !publicly_visible {
                return RouteSeo {
                    status: if authenticated { StatusCode::OK } else { StatusCode::NOT_FOUND },
                    title: format!("Profile — {short}"),
                    description: cfg.description.clone(),
                    canonical_path: path.to_string(),
                    og_type: "profile",
                    og_image: None,
                    noindex: true,
                    json_ld: None,
                    noscript_heading: short.to_string(),
                };
            }
            let username: String = r.try_get("username").unwrap_or_else(|_| uname_raw.to_string());
            let display_name: String = r.try_get("display_name").unwrap_or_default();
            let about: String = r.try_get("about").unwrap_or_default();
            let rating: i32 = r.try_get("rating").unwrap_or(0);
            let label = if display_name.trim().is_empty() {
                username.clone()
            } else {
                format!("{} ({})", display_name.trim(), username)
            };
            let about_clean = strip_markdown(&about, 140);
            let desc = if about_clean.is_empty() {
                format!("{label} competitive programming profile and rating ({rating}) on {short}.")
            } else {
                about_clean
            };
            let canonical = format!("/user/{username}");
            return RouteSeo {
                status: StatusCode::OK,
                title: format!("{username} — {short}"),
                description: desc.clone(),
                canonical_path: canonical.clone(),
                og_type: "profile",
                og_image: None,
                noindex: false,
                json_ld: Some(json!({
                    "@context": "https://schema.org",
                    "@type": "ProfilePage",
                    "url": absolute_url(base, &canonical),
                    "mainEntity": {
                        "@type": "Person",
                        "name": label,
                        "alternateName": username,
                    }
                })),
                noscript_heading: username,
            };
        }
        return RouteSeo {
            status: StatusCode::NOT_FOUND,
            title: format!("User Not Found — {short}"),
            description: cfg.description.clone(),
            canonical_path: path.to_string(),
            og_type: "profile",
            og_image: None,
            noindex: true,
            json_ld: None,
            noscript_heading: format!("User Not Found — {short}"),
        };
    }

    if path == "/organizations" {
        let desc = format!(
            "Schools, teams, and programming communities hosted on {}.",
            cfg.site_name
        );
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Organizations — {short}"),
            description: desc.clone(),
            canonical_path: "/organizations".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "CollectionPage",
                        "name": format!("Organizations — {short}"),
                        "url": absolute_url(base, "/organizations"),
                        "description": desc,
                    },
                    breadcrumb_json(base, &[("Home", "/"), ("Organizations", "/organizations")])
                ]
            })),
            noscript_heading: format!("Organizations — {short}"),
        };
    }

    if let Some(slug_raw) = path
        .strip_prefix("/organization/")
        .or_else(|| path.strip_prefix("/organizations/"))
        && !slug_raw.contains('/')
        && !slug_raw.is_empty()
    {
        let row = sqlx::query(
            r#"
            SELECT slug, name, about, (is_unlisted = FALSE) AS publicly_visible
            FROM organizations
            WHERE LOWER(slug) = LOWER($1)
            LIMIT 1
            "#,
        )
        .bind(slug_raw)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if let Some(r) = row {
            let publicly_visible: bool = r.try_get("publicly_visible").unwrap_or(false);
            if !publicly_visible {
                return RouteSeo {
                    status: if authenticated { StatusCode::OK } else { StatusCode::NOT_FOUND },
                    title: format!("Organization — {short}"),
                    description: cfg.description.clone(),
                    canonical_path: path.to_string(),
                    og_type: "website",
                    og_image: None,
                    noindex: true,
                    json_ld: None,
                    noscript_heading: short.to_string(),
                };
            }
            let slug: String = r.try_get("slug").unwrap_or_else(|_| slug_raw.to_string());
            let name: String = r.try_get("name").unwrap_or_else(|_| slug.clone());
            let about: String = r.try_get("about").unwrap_or_default();
            let cleaned = strip_markdown(&about, 155);
            let desc = if cleaned.is_empty() {
                format!("{name} organization, members, and contests on {short}.")
            } else {
                cleaned
            };
            let canonical = format!("/organization/{slug}");
            return RouteSeo {
                status: StatusCode::OK,
                title: format!("{name} — {short}"),
                description: desc.clone(),
                canonical_path: canonical.clone(),
                og_type: "website",
                og_image: None,
                noindex: false,
                json_ld: Some(json!({
                    "@context": "https://schema.org",
                    "@graph": [
                        {
                            "@type": "Organization",
                            "name": name,
                            "description": desc,
                            "url": absolute_url(base, &canonical),
                        },
                        breadcrumb_json(base, &[("Home", "/"), ("Organizations", "/organizations"), (&name, &canonical)])
                    ]
                })),
                noscript_heading: name,
            };
        }
        return RouteSeo {
            status: StatusCode::NOT_FOUND,
            title: format!("Organization Not Found — {short}"),
            description: cfg.description.clone(),
            canonical_path: path.to_string(),
            og_type: "website",
            og_image: None,
            noindex: true,
            json_ld: None,
            noscript_heading: format!("Organization Not Found — {short}"),
        };
    }

    if path == "/pvp" {
        let desc = format!(
            "Real-time 1v1 algorithmic coding duels, matchmaking, and seasonal PvP ratings on {}.",
            cfg.site_name
        );
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("PvP Arena — {short}"),
            description: desc.clone(),
            canonical_path: "/pvp".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "WebPage",
                        "name": format!("PvP Arena — {short}"),
                        "url": absolute_url(base, "/pvp"),
                        "description": desc,
                    },
                    breadcrumb_json(base, &[("Home", "/"), ("PvP Arena", "/pvp")])
                ]
            })),
            noscript_heading: format!("PvP Arena — {short}"),
        };
    }

    if path == "/about" {
        let desc = format!(
            "About {}, platform architecture, supported programming languages, and judging environment.",
            cfg.site_name
        );
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("About — {short}"),
            description: desc.clone(),
            canonical_path: "/about".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({
                "@context": "https://schema.org",
                "@type": "AboutPage",
                "name": format!("About — {short}"),
                "url": absolute_url(base, "/about"),
                "description": desc,
            })),
            noscript_heading: format!("About {short}"),
        };
    }

    if path == "/faq" {
        let desc = format!(
            "Frequently asked questions about submissions, verdicts, contests, and scoring on {}.",
            cfg.site_name
        );
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("FAQ — {short}"),
            description: desc.clone(),
            canonical_path: "/faq".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({
                "@context": "https://schema.org",
                "@type": "FAQPage",
                "name": format!("FAQ — {short}"),
                "url": absolute_url(base, "/faq"),
                "description": desc,
            })),
            noscript_heading: format!("FAQ — {short}"),
        };
    }

    if path == "/terms" {
        let desc = format!("Terms of use and fair-play rules for {}.", cfg.site_name);
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Terms — {short}"),
            description: desc,
            canonical_path: "/terms".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: None,
            noscript_heading: format!("Terms — {short}"),
        };
    }

    if path == "/submissions" {
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Submissions — {short}"),
            description: format!("Recent code submissions and judge verdicts on {}.", cfg.site_name),
            canonical_path: "/submissions".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: None,
            noscript_heading: format!("Submissions — {short}"),
        };
    }

    if path == "/status" {
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Judge Status — {short}"),
            description: format!("Live judge worker availability and queue health on {}.", cfg.site_name),
            canonical_path: "/status".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: None,
            noscript_heading: format!("Judge Status — {short}"),
        };
    }

    // Contest problem URL (/contest/:key/problem/:code)
    if let Some(rest) = path.strip_prefix("/contest/")
        && let Some((_key, prob_code)) = rest.split_once("/problem/")
        && !prob_code.is_empty()
    {
        return RouteSeo {
            status: StatusCode::OK,
            title: format!("Problem {prob_code} — {short}"),
            description: cfg.description.clone(),
            canonical_path: path.to_string(),
            og_type: "website",
            og_image: None,
            noindex: true,
            json_ld: None,
            noscript_heading: format!("Problem {prob_code}"),
        };
    }

    RouteSeo {
        status: StatusCode::NOT_FOUND,
        title: format!("Not Found — {short}"),
        description: cfg.description.clone(),
        canonical_path: path.to_string(),
        og_type: "website",
        og_image: None,
        noindex: true,
        json_ld: None,
        noscript_heading: format!("Not Found — {short}"),
    }
}

fn strip_tag_block(html: &str, open_tag: &str, close_tag: &str) -> String {
    let mut current = html.to_string();
    loop {
        let lower = current.to_ascii_lowercase();
        let Some(start) = lower.find(&open_tag.to_ascii_lowercase()) else {
            break;
        };
        let after_start = &lower[start..];
        let Some(rel_end) = after_start.find(&close_tag.to_ascii_lowercase()) else {
            break;
        };
        let end = start + rel_end + close_tag.len();
        current.replace_range(start..end, "");
    }
    current
}

fn strip_self_closing_tags(html: &str, tag_prefix: &str, needle: &str) -> String {
    let mut current = html.to_string();
    let lower_prefix = tag_prefix.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut search_from = 0usize;

    while search_from < current.len() {
        let lower = current.to_ascii_lowercase();
        let Some(rel_start) = lower[search_from..].find(&lower_prefix) else {
            break;
        };
        let start = search_from + rel_start;
        let Some(rel_end) = lower[start..].find('>') else {
            break;
        };
        let end = start + rel_end + 1;
        if lower[start..end].contains(&lower_needle) {
            current.replace_range(start..end, "");
            search_from = start;
        } else {
            search_from = end;
        }
    }
    current
}

fn set_html_lang_attr(html: &str, lang: &str) -> String {
    let lower = html.to_ascii_lowercase();
    if let Some(start) = lower.find("<html")
        && let Some(rel_end) = lower[start..].find('>')
    {
        let end = start + rel_end + 1;
        let replacement = format!(r#"<html lang="{}">"#, escape_html(lang));
        let mut out = String::with_capacity(html.len() + 16);
        out.push_str(&html[..start]);
        out.push_str(&replacement);
        out.push_str(&html[end..]);
        return out;
    }
    html.to_string()
}

fn render_document_with_seo_and_hydration(
    template: &str,
    cfg: &SiteBrandingConfig,
    seo: &RouteSeo,
    ssr_data: Option<&serde_json::Value>,
    modulepreloads: &[String],
) -> String {
    let lang = if cfg.default_locale.eq_ignore_ascii_case("en") {
        "en"
    } else {
        "vi"
    };

    let mut html = set_html_lang_attr(template, lang);
    // Remove static head tags replaced by dynamic SSR injection so there are no duplicate SEO tags.
    html = strip_tag_block(&html, "<title", "</title>");
    html = strip_self_closing_tags(&html, "<meta", r#"name="description""#);
    html = strip_self_closing_tags(&html, "<meta", r#"name="keywords""#);
    html = strip_self_closing_tags(&html, "<meta", r#"name="robots""#);
    html = strip_self_closing_tags(&html, "<meta", r#"name="theme-color""#);
    html = strip_self_closing_tags(&html, "<link", r#"rel="icon""#);
    html = strip_self_closing_tags(&html, "<link", r#"rel="apple-touch-icon""#);
    html = strip_self_closing_tags(&html, "<link", r#"rel="canonical""#);
    html = strip_self_closing_tags(&html, "<link", r#"rel="manifest""#);

    let base = &cfg.public_base_url;
    let canonical_abs = absolute_url(base, &seo.canonical_path);
    let og_image_abs = absolute_url(
        base,
        seo.og_image.as_deref().unwrap_or(cfg.og_image_url.as_str()),
    );
    let robots_content = if !cfg.seo_allow_indexing || seo.noindex {
        "noindex, nofollow"
    } else {
        "index, follow, max-image-preview:large, max-snippet:-1"
    };

    let mut head_inject = String::with_capacity(2048);
    head_inject.push_str(&format!("\n    <title>{}</title>\n", escape_html(&seo.title)));
    head_inject.push_str(&format!(
        "    <meta name=\"description\" content=\"{}\" />\n",
        escape_html(&seo.description)
    ));
    if !cfg.keywords.trim().is_empty() {
        head_inject.push_str(&format!(
            "    <meta name=\"keywords\" content=\"{}\" />\n",
            escape_html(&cfg.keywords)
        ));
    }
    head_inject.push_str(&format!(
        "    <meta name=\"robots\" content=\"{robots_content}\" />\n"
    ));
    head_inject.push_str(&format!(
        "    <meta name=\"theme-color\" content=\"{}\" />\n",
        escape_html(&cfg.theme_color)
    ));
    head_inject.push_str(&format!(
        "    <link rel=\"canonical\" href=\"{}\" />\n",
        escape_html(&canonical_abs)
    ));
    head_inject.push_str(&format!(
        "    <link rel=\"alternate\" hreflang=\"vi\" href=\"{}\" />\n",
        escape_html(&canonical_abs)
    ));
    head_inject.push_str(&format!(
        "    <link rel=\"alternate\" hreflang=\"en\" href=\"{}\" />\n",
        escape_html(&canonical_abs)
    ));
    head_inject.push_str(&format!(
        "    <link rel=\"alternate\" hreflang=\"x-default\" href=\"{}\" />\n",
        escape_html(&canonical_abs)
    ));
    head_inject.push_str("    <link rel=\"manifest\" href=\"/site.webmanifest\" />\n");
    head_inject.push_str(&format!(
        "    <link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"{}\" />\n",
        escape_html(&cfg.favicon_32_url)
    ));
    head_inject.push_str(&format!(
        "    <link rel=\"icon\" href=\"{}\" />\n",
        escape_html(&cfg.favicon_url)
    ));
    head_inject.push_str(&format!(
        "    <link rel=\"apple-touch-icon\" sizes=\"180x180\" href=\"{}\" />\n",
        escape_html(&cfg.apple_touch_icon_url)
    ));

    // OpenGraph & Twitter Cards
    head_inject.push_str(&format!(
        "    <meta property=\"og:type\" content=\"{}\" />\n",
        seo.og_type
    ));
    head_inject.push_str(&format!(
        "    <meta property=\"og:site_name\" content=\"{}\" />\n",
        escape_html(&cfg.site_name)
    ));
    head_inject.push_str(&format!(
        "    <meta property=\"og:title\" content=\"{}\" />\n",
        escape_html(&seo.title)
    ));
    head_inject.push_str(&format!(
        "    <meta property=\"og:description\" content=\"{}\" />\n",
        escape_html(&seo.description)
    ));
    head_inject.push_str(&format!(
        "    <meta property=\"og:url\" content=\"{}\" />\n",
        escape_html(&canonical_abs)
    ));
    head_inject.push_str(&format!(
        "    <meta property=\"og:image\" content=\"{}\" />\n",
        escape_html(&og_image_abs)
    ));
    head_inject.push_str("    <meta property=\"og:image:width\" content=\"1200\" />\n");
    head_inject.push_str("    <meta property=\"og:image:height\" content=\"630\" />\n");
    head_inject.push_str("    <meta name=\"twitter:card\" content=\"summary_large_image\" />\n");
    head_inject.push_str(&format!(
        "    <meta name=\"twitter:title\" content=\"{}\" />\n",
        escape_html(&seo.title)
    ));
    head_inject.push_str(&format!(
        "    <meta name=\"twitter:description\" content=\"{}\" />\n",
        escape_html(&seo.description)
    ));
    head_inject.push_str(&format!(
        "    <meta name=\"twitter:image\" content=\"{}\" />\n",
        escape_html(&og_image_abs)
    ));
    if !cfg.seo_twitter_handle.trim().is_empty() {
        head_inject.push_str(&format!(
            "    <meta name=\"twitter:site\" content=\"{}\" />\n",
            escape_html(cfg.seo_twitter_handle.trim())
        ));
    }
    if !cfg.seo_google_verification.trim().is_empty() {
        head_inject.push_str(&format!(
            "    <meta name=\"google-site-verification\" content=\"{}\" />\n",
            escape_html(cfg.seo_google_verification.trim())
        ));
    }
    if !cfg.seo_bing_verification.trim().is_empty() {
        head_inject.push_str(&format!(
            "    <meta name=\"msvalidate.01\" content=\"{}\" />\n",
            escape_html(cfg.seo_bing_verification.trim())
        ));
    }

    if let Some(ref ld) = seo.json_ld {
        head_inject.push_str("    <script type=\"application/ld+json\">");
        head_inject.push_str(&json_for_script(ld));
        head_inject.push_str("</script>\n");
    }

    let cfg_val = serde_json::to_value(cfg).unwrap_or_else(|_| json!({}));
    head_inject.push_str("    <script id=\"tyyoj-site-config\" type=\"application/json\">");
    head_inject.push_str(&json_for_script(&cfg_val));
    head_inject.push_str("</script>\n");

    if let Some(payload) = ssr_data {
        let serialized = json_for_script(payload);
        if serialized.len() <= SSR_DATA_MAX_BYTES {
            head_inject.push_str("    <script id=\"tyyoj-ssr-data\" type=\"application/json\">");
            head_inject.push_str(&serialized);
            head_inject.push_str("</script>\n");
        }
    }

    for href in modulepreloads {
        if href.ends_with(".woff2") {
            head_inject.push_str(&format!(
                "    <link rel=\"preload\" as=\"font\" type=\"font/woff2\" crossorigin href=\"{}\" />\n",
                escape_html(href)
            ));
        } else {
            head_inject.push_str(&format!(
                "    <link rel=\"modulepreload\" href=\"{}\" />\n",
                escape_html(href)
            ));
        }
    }
    head_inject.push_str("  ");

    if let Some(head_close) = html.to_ascii_lowercase().find("</head>") {
        html.insert_str(head_close, &head_inject);
    } else {
        html = format!("{head_inject}{html}");
    }

    let noscript = format!(
        "\n    <noscript><main><h1>{}</h1><p>{}</p></main></noscript>",
        escape_html(&seo.noscript_heading),
        escape_html(&seo.description)
    );
    if let Some(body_close) = html.to_ascii_lowercase().rfind("</body>") {
        html.insert_str(body_close, &noscript);
    }

    html
}

/// `GET /robots.txt`: reflects `TYYOJ_SEO_ALLOW_INDEXING` and dynamic sitemap URL.
pub async fn serve_robots_txt(State(pool): State<PgPool>) -> Response {
    let cfg = branding::get_site_branding(&pool).await;
    let body = if cfg.seo_allow_indexing {
        let sitemap_url = absolute_url(&cfg.public_base_url, "/sitemap.xml");
        format!(
            "User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\nDisallow: /chat\nDisallow: /media\nDisallow: /settings\nDisallow: /pvp/match/\nDisallow: /submission/\nSitemap: {sitemap_url}\n"
        )
    } else {
        "User-agent: *\nDisallow: /\n".to_string()
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn push_sitemap_url(xml: &mut String, loc: &str, lastmod: Option<&str>, changefreq: &str, priority: &str) {
    xml.push_str("  <url>\n");
    xml.push_str(&format!("    <loc>{}</loc>\n", escape_xml(loc)));
    if let Some(lm) = lastmod
        && !lm.is_empty()
    {
        xml.push_str(&format!("    <lastmod>{}</lastmod>\n", escape_xml(lm)));
    }
    xml.push_str(&format!("    <changefreq>{changefreq}</changefreq>\n"));
    xml.push_str(&format!("    <priority>{priority}</priority>\n"));
    xml.push_str("  </url>\n");
}

async fn build_sitemap_xml(pool: &PgPool, cfg: &SiteBrandingConfig) -> String {
    let base = &cfg.public_base_url;
    let mut xml = String::with_capacity(8192);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");

    let static_pages = [
        ("/", "daily", "1.0"),
        ("/problems", "daily", "0.9"),
        ("/contests", "daily", "0.9"),
        ("/ranking", "daily", "0.8"),
        ("/blog", "daily", "0.8"),
        ("/organizations", "weekly", "0.7"),
        ("/pvp", "daily", "0.7"),
        ("/about", "monthly", "0.5"),
        ("/faq", "monthly", "0.5"),
        ("/terms", "monthly", "0.4"),
    ];
    for (p, freq, prio) in static_pages {
        push_sitemap_url(&mut xml, &absolute_url(base, p), None, freq, prio);
    }

    if let Ok(rows) = sqlx::query(
        r#"
        SELECT code, COALESCE(publish_date, created_at) AS ts
        FROM problems
        WHERE is_public = TRUE AND is_organization_private = FALSE
          AND (publish_date IS NULL OR publish_date <= NOW())
        ORDER BY id DESC
        LIMIT 5000
        "#,
    )
    .fetch_all(pool)
    .await
    {
        for r in rows {
            if let Ok(code) = r.try_get::<String, _>("code") {
                let ts = r
                    .try_get::<DateTime<Utc>, _>("ts")
                    .ok()
                    .map(|t| t.to_rfc3339());
                push_sitemap_url(
                    &mut xml,
                    &absolute_url(base, &format!("/problem/{code}")),
                    ts.as_deref(),
                    "weekly",
                    "0.8",
                );
            }
        }
    }

    if let Ok(rows) = sqlx::query(
        r#"
        SELECT key, updated_at
        FROM contests
        WHERE is_visible = TRUE AND is_private_users = FALSE AND is_organization_private = FALSE
          AND deleted_at IS NULL
        ORDER BY start_time DESC
        LIMIT 1000
        "#,
    )
    .fetch_all(pool)
    .await
    {
        for r in rows {
            if let Ok(key) = r.try_get::<String, _>("key") {
                let ts = r
                    .try_get::<DateTime<Utc>, _>("updated_at")
                    .ok()
                    .map(|t| t.to_rfc3339());
                push_sitemap_url(
                    &mut xml,
                    &absolute_url(base, &format!("/contest/{key}")),
                    ts.as_deref(),
                    "weekly",
                    "0.8",
                );
            }
        }
    }

    if let Ok(rows) = sqlx::query(
        r#"
        SELECT slug, GREATEST(publish_after, updated_at) AS ts
        FROM blogs
        WHERE is_public = TRUE AND deleted_at IS NULL AND publish_after <= NOW()
        ORDER BY publish_after DESC
        LIMIT 1000
        "#,
    )
    .fetch_all(pool)
    .await
    {
        for r in rows {
            if let Ok(slug) = r.try_get::<String, _>("slug") {
                let ts = r
                    .try_get::<NaiveDateTime, _>("ts")
                    .ok()
                    .map(|t| t.and_utc().to_rfc3339());
                push_sitemap_url(
                    &mut xml,
                    &absolute_url(base, &format!("/blog/{slug}")),
                    ts.as_deref(),
                    "monthly",
                    "0.7",
                );
            }
        }
    }

    if let Ok(rows) = sqlx::query(
        r#"
        SELECT slug, created_at
        FROM organizations
        WHERE is_unlisted = FALSE
        ORDER BY id DESC
        LIMIT 500
        "#,
    )
    .fetch_all(pool)
    .await
    {
        for r in rows {
            if let Ok(slug) = r.try_get::<String, _>("slug") {
                let ts = r
                    .try_get::<NaiveDateTime, _>("created_at")
                    .ok()
                    .map(|t| t.and_utc().to_rfc3339());
                push_sitemap_url(
                    &mut xml,
                    &absolute_url(base, &format!("/organization/{slug}")),
                    ts.as_deref(),
                    "monthly",
                    "0.6",
                );
            }
        }
    }

    if let Ok(rows) = sqlx::query(
        r#"
        SELECT u.username, u.date_joined
        FROM users u
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE u.is_active = TRUE AND u.is_banned = FALSE AND COALESCE(p.is_unlisted, FALSE) = FALSE
        ORDER BY COALESCE(p.rating, 0) DESC, u.id ASC
        LIMIT 2000
        "#,
    )
    .fetch_all(pool)
    .await
    {
        for r in rows {
            if let Ok(username) = r.try_get::<String, _>("username") {
                let ts = r
                    .try_get::<NaiveDateTime, _>("date_joined")
                    .ok()
                    .map(|t| t.and_utc().to_rfc3339());
                push_sitemap_url(
                    &mut xml,
                    &absolute_url(base, &format!("/user/{username}")),
                    ts.as_deref(),
                    "weekly",
                    "0.5",
                );
            }
        }
    }

    xml.push_str("</urlset>\n");
    xml
}

/// `GET /sitemap.xml`: returns cached XML sitemap of static routes and public entities.
pub async fn serve_sitemap_xml(State(pool): State<PgPool>) -> Response {
    let cfg = branding::get_site_branding(&pool).await;
    if !cfg.seo_allow_indexing {
        let empty = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"></urlset>\n";
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
            .header(header::CACHE_CONTROL, "public, max-age=300")
            .body(Body::from(empty))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let ttl = Duration::from_secs(cfg.seo_sitemap_cache_secs.clamp(30, 86400));
    if let Ok(guard) = SITEMAP_CACHE.read()
        && let Some((ts, ref cached_base, ref cached_xml)) = *guard
        && cached_base == &cfg.public_base_url
        && ts.elapsed() < ttl
    {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
            .header(
                header::CACHE_CONTROL,
                format!("public, max-age={}", cfg.seo_sitemap_cache_secs),
            )
            .body(Body::from(cached_xml.clone()))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let xml = build_sitemap_xml(&pool, &cfg).await;
    if let Ok(mut guard) = SITEMAP_CACHE.write() {
        *guard = Some((Instant::now(), cfg.public_base_url.clone(), xml.clone()));
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .header(
            header::CACHE_CONTROL,
            format!("public, max-age={}", cfg.seo_sitemap_cache_secs),
        )
        .body(Body::from(xml))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
fn render_document_with_seo(
    template: &str,
    cfg: &SiteBrandingConfig,
    seo: &RouteSeo,
) -> String {
    render_document_with_seo_and_hydration(template, cfg, seo, None, &[])
}

/// Renders HTML shell with route-specific SEO `<head>`, JSON-LD, inline branding JSON,
/// and compact SSR initial catalog hydration for anonymous requests.
pub async fn render_ssr_html(State(pool): State<PgPool>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();

    if path == "/api" || path.starts_with("/api/") {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "API route not found")
            .into_response();
    }

    if *req.method() != Method::GET && *req.method() != Method::HEAD {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Route not found")
            .into_response();
    }

    let cfg = branding::get_site_branding(&pool).await;
    let authenticated = request_looks_authenticated(req.headers());
    let ssr_route = if !authenticated {
        normalize_ssr_data_route(&path)
    } else {
        None
    };
    let lang = if cfg.default_locale.eq_ignore_ascii_case("en") {
        "en"
    } else {
        "vi"
    };

    let (seo, ssr_data) = tokio::join!(
        resolve_route_seo(&pool, &cfg, &path, authenticated),
        async {
            if let Some(route) = ssr_route {
                fetch_ssr_initial_payload(&pool, route, lang).await
            } else {
                None
            }
        }
    );

    let preloads = ssr_route
        .map(|route| load_route_preloads(route, lang))
        .unwrap_or_default();
    let template = load_index_html_template();
    let html = render_document_with_seo_and_hydration(
        &template,
        &cfg,
        &seo,
        ssr_data.as_ref().filter(|_| seo.status == StatusCode::OK),
        &preloads,
    );

    Response::builder()
        .status(seo.status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache, must-revalidate")
        .body(Body::from(html))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_and_script_json_against_xss() {
        let escaped = escape_html(r#"<script>"alert"&'</script>"#);
        assert_eq!(escaped, "&lt;script&gt;&quot;alert&quot;&amp;&#39;&lt;/script&gt;");

        let payload = json!({"name": "</script><img src=x onerror=1><!--hi"});
        let serialized = json_for_script(&payload);
        assert!(!serialized.contains("</script>"));
        assert!(!serialized.contains("<!--"));
    }

    #[test]
    fn strips_markdown_cleanly_within_limit() {
        let md = "# Hello World\n\nSolve **[this task](https://example.com)** using `O(N log N)` time.\n```cpp\nint main() {}\n```\n";
        let plain = strip_markdown(md, 155);
        assert!(!plain.contains("**"));
        assert!(!plain.contains("https://"));
        assert!(!plain.contains("main()"));
        assert!(plain.contains("Hello World"));
        assert!(plain.contains("this task"));
    }

    #[test]
    fn injects_head_tags_replacing_static_title_and_setting_lang() {
        let cfg = SiteBrandingConfig {
            public_base_url: "https://oj.example.com".to_string(),
            default_locale: "en".to_string(),
            ..Default::default()
        };
        let seo = RouteSeo {
            status: StatusCode::OK,
            title: "Two Sum (TWOSUM) — TYYOJ".to_string(),
            description: "Compute pair indices".to_string(),
            canonical_path: "/problem/TWOSUM".to_string(),
            og_type: "article",
            og_image: None,
            noindex: false,
            json_ld: Some(json!({"@context": "https://schema.org", "@type": "LearningResource"})),
            noscript_heading: "Two Sum".to_string(),
        };
        let rendered = render_document_with_seo(DEFAULT_HTML_SHELL, &cfg, &seo);
        assert!(rendered.contains(r#"<html lang="en">"#));
        assert!(rendered.contains("<title>Two Sum (TWOSUM) — TYYOJ</title>"));
        assert_eq!(rendered.matches("<title>").count(), 1);
        assert!(rendered.contains(r#"href="https://oj.example.com/problem/TWOSUM""#));
        assert!(rendered.contains(r#"id="tyyoj-site-config" type="application/json""#));
        assert!(rendered.contains(r#"application/ld+json"#));
    }

    #[test]
    fn embeds_escaped_ssr_data_within_size_cap_and_modulepreloads() {
        let cfg = SiteBrandingConfig::default();
        let seo = RouteSeo {
            status: StatusCode::OK,
            title: "Blog — TYYOJ".to_string(),
            description: "Articles".to_string(),
            canonical_path: "/blog".to_string(),
            og_type: "website",
            og_image: None,
            noindex: false,
            json_ld: None,
            noscript_heading: "Blog".to_string(),
        };
        let payload = json!({
            "route": "/blog",
            "lang": "vi",
            "ts": 1234,
            "data": { "evil": "</script><img src=x>" }
        });
        let preloads = vec!["/assets/BlogView-abc.js".to_string()];
        let html = render_document_with_seo_and_hydration(
            DEFAULT_HTML_SHELL,
            &cfg,
            &seo,
            Some(&payload),
            &preloads,
        );
        assert!(html.contains(r#"id="tyyoj-ssr-data" type="application/json""#));
        assert!(!html.contains("</script><img"));
        assert!(html.contains(r#"rel="modulepreload" href="/assets/BlogView-abc.js""#));

        let huge = json!({
            "route": "/blog",
            "data": "x".repeat(SSR_DATA_MAX_BYTES + 500)
        });
        let omitted = render_document_with_seo_and_hydration(
            DEFAULT_HTML_SHELL,
            &cfg,
            &seo,
            Some(&huge),
            &[],
        );
        assert!(!omitted.contains(r#"id="tyyoj-ssr-data""#));
    }

    #[test]
    fn parses_vite_manifest_imports_for_preloads() {
        let raw = r#"{
            "src/views/BlogView.tsx": {
                "file": "assets/BlogView-123.js",
                "imports": ["_shared.js"]
            },
            "_shared.js": {
                "file": "assets/shared-456.js"
            }
        }"#;
        let map = parse_vite_manifest_preloads(raw);
        assert_eq!(
            map.get("src/views/BlogView.tsx").unwrap(),
            &vec![
                "/assets/BlogView-123.js".to_string(),
                "/assets/shared-456.js".to_string(),
            ]
        );
        assert_eq!(normalize_ssr_data_route("/rankings"), Some("/ranking"));
        assert_eq!(normalize_ssr_data_route("/unknown"), None);
    }
}
