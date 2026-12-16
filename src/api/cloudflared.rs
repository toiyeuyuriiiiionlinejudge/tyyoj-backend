//! Owner-only Cloudflare Tunnel (`cloudflared`) configuration, encrypted secret
//! persistence, `config.yml` synthesis, and Podman container lifecycle control.

use super::podman_socket::{
    CloudflaredRunSpec, fetch_container_logs, inspect_container, provision_and_start_cloudflared,
    stop_and_remove_container,
};
use super::podman_util::{
    CloudflaredNetworkTarget, podman_bin, resolve_cloudflared_mount_source,
    resolve_cloudflared_network_target_async,
};
use crate::error::{AppError, AppJson, ErrorDiagnostics, redact_secrets};
use crate::permissions::RequireOwner;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::fs;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Container image pinned for automated `cloudflared` provisioning via Podman.
pub const CLOUDFLARED_IMAGE: &str = "docker.io/cloudflare/cloudflared:latest";
/// Fixed Podman container name managed by TYYOJ by default.
pub const CLOUDFLARED_CONTAINER: &str = "tyyoj-cloudflared";
/// Default origin URL pointing to the containerized Nginx reverse proxy on Port 7729.
pub const DEFAULT_ORIGIN_SERVICE: &str = "http://tyyoj-nginx:7729";

fn resolved_cloudflared_image() -> String {
    std::env::var("CLOUDFLARED_IMAGE")
        .or_else(|_| std::env::var("TYYOJ_CLOUDFLARED_IMAGE"))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| CLOUDFLARED_IMAGE.to_string())
}

const MAX_RULES: usize = 64;
const MAX_TOKEN_LEN: usize = 4096;
const MAX_CREDS_LEN: usize = 16_384;

/// Resolves the managed Podman container name (`TYYOJ_CLOUDFLARED_CONTAINER` or `"tyyoj-cloudflared"`).
pub fn cloudflared_container_name() -> String {
    std::env::var("TYYOJ_CLOUDFLARED_CONTAINER")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| {
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        })
        .unwrap_or_else(|| CLOUDFLARED_CONTAINER.to_string())
}

/// Resolves the host directory holding persisted `config.yml` and `credentials.json`.
pub fn cloudflared_storage_dir() -> PathBuf {
    if let Ok(raw) = std::env::var("TYYOJ_CLOUDFLARED_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from("/var/cloudflared")
}

/// Returns `true` when `val` is empty or matches an unconfigured placeholder/default secret.
fn is_placeholder_secret(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty()
        || trimmed.contains("CHANGE_ME")
        || trimmed.contains("REPLACE_WITH")
        || matches!(
            trimmed,
            "tyyoj-dev-cloudflared-master-key-change-in-prod"
                | "tyyoj-default-key"
                | "judge-secret-key-tyyoj"
        )
}

/// Resolves the first non-empty, non-placeholder encryption secret across the supported env chain.
fn resolve_cloudflared_secret() -> Option<String> {
    for key in [
        "TYYOJ_CLOUDFLARED_ENCRYPTION_KEY",
        "CLOUDFLARED_ENCRYPTION_KEY",
        "TYYOJ_SESSION_SECRET",
        "TYYOJ_SECRET_KEY",
        "TYYOJ_BRIDGE_AUTH_KEY",
    ] {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if !is_placeholder_secret(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Derives independent symmetric encryption and authentication keys from `raw_secret`,
/// failing closed in `production` when no valid secret is supplied.
fn derive_keys_from_secret(
    is_prod: bool,
    raw_secret: Option<&str>,
) -> Result<([u8; 32], [u8; 32]), &'static str> {
    let secret = match raw_secret
        .map(str::trim)
        .filter(|s| !is_placeholder_secret(s))
    {
        Some(s) => s,
        None if is_prod => return Err("Cloudflared encryption secret missing in production"),
        None => "tyyoj-dev-cloudflared-master-key-change-in-prod",
    };

    let mut enc_hasher = Sha256::new();
    enc_hasher.update(b"tyyoj:cloudflared:enc:v1:");
    enc_hasher.update(secret.as_bytes());
    let enc_key: [u8; 32] = enc_hasher.finalize().into();

    let mut mac_hasher = Sha256::new();
    mac_hasher.update(b"tyyoj:cloudflared:mac:v1:");
    mac_hasher.update(secret.as_bytes());
    let mac_key: [u8; 32] = mac_hasher.finalize().into();

    Ok((enc_key, mac_key))
}

/// Derives independent symmetric encryption and authentication keys from the app secret.
fn derive_keys() -> Result<([u8; 32], [u8; 32]), &'static str> {
    let is_prod = crate::api::v2_routes::current_tyyoj_env() == "production";
    let secret = resolve_cloudflared_secret();
    derive_keys_from_secret(is_prod, secret.as_deref())
}

/// Encrypts and authenticates sensitive tunnel tokens/credentials at rest (`v1:<base64>`).
pub fn encrypt_secret(plaintext: &str) -> Result<String, &'static str> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let (enc_key, mac_key) = derive_keys()?;
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);

    let pt_bytes = plaintext.as_bytes();
    let mut ct = Vec::with_capacity(pt_bytes.len());
    for (block_idx, chunk) in pt_bytes.chunks(32).enumerate() {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&enc_key)
            .map_err(|_| "Key initialization failed")?;
        mac.update(&nonce);
        mac.update(&(block_idx as u32).to_be_bytes());
        let stream = mac.finalize().into_bytes();
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ stream[i]);
        }
    }

    let mut auth =
        <HmacSha256 as Mac>::new_from_slice(&mac_key).map_err(|_| "MAC initialization failed")?;
    auth.update(b"v1|");
    auth.update(&nonce);
    auth.update(&ct);
    let tag = auth.finalize().into_bytes();

    let mut packed = Vec::with_capacity(16 + 32 + ct.len());
    packed.extend_from_slice(&nonce);
    packed.extend_from_slice(&tag);
    packed.extend_from_slice(&ct);
    Ok(format!("v1:{}", B64.encode(packed)))
}

/// Verifies integrity and decrypts a stored secret encrypted via [`encrypt_secret`].
pub fn decrypt_secret(encoded: &str) -> Result<String, &'static str> {
    if encoded.is_empty() {
        return Ok(String::new());
    }
    let payload_b64 = encoded
        .strip_prefix("v1:")
        .ok_or("Unsupported secret envelope version.")?;
    let packed = B64
        .decode(payload_b64)
        .map_err(|_| "Malformed encrypted secret payload.")?;
    if packed.len() < 48 {
        return Err("Truncated encrypted secret payload.");
    }
    let (nonce, rest) = packed.split_at(16);
    let (tag, ct) = rest.split_at(32);

    let (enc_key, mac_key) = derive_keys()?;
    let mut auth =
        <HmacSha256 as Mac>::new_from_slice(&mac_key).map_err(|_| "MAC initialization failed")?;
    auth.update(b"v1|");
    auth.update(nonce);
    auth.update(ct);
    let expected_tag = auth.finalize().into_bytes();
    if tag.ct_eq(&expected_tag[..]).unwrap_u8() != 1 {
        return Err("Encrypted secret authentication tag mismatch.");
    }

    let mut pt = Vec::with_capacity(ct.len());
    for (block_idx, chunk) in ct.chunks(32).enumerate() {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&enc_key)
            .map_err(|_| "Key initialization failed")?;
        mac.update(nonce);
        mac.update(&(block_idx as u32).to_be_bytes());
        let stream = mac.finalize().into_bytes();
        for (i, &b) in chunk.iter().enumerate() {
            pt.push(b ^ stream[i]);
        }
    }

    String::from_utf8(pt).map_err(|_| "Decrypted secret is not valid UTF-8.")
}

/// Single ordered Cloudflare Tunnel ingress entry mapping host/path to a backend origin service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngressRuleDto {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub path: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_tls_verify: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_host_header: Option<String>,
}

/// Live Podman runtime telemetry and upstream origin reachability for `tyyoj-cloudflared`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloudflaredRuntimeStatus {
    pub container_exists: bool,
    pub running: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub container_id: String,
    pub uptime: String,
    pub health: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nginx_container: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution_mode: Option<String>,
    #[serde(default)]
    pub origin_url: String,
    #[serde(default)]
    pub origin_reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_logs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Full redacted view of singleton `cloudflared_config` row + YAML preview + live status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflaredConfigDto {
    pub enabled: bool,
    pub auth_mode: String,
    pub has_token: bool,
    pub has_credentials: bool,
    pub tunnel_id: String,
    pub protocol: String,
    pub edge_ip_version: String,
    pub ha_connections: i16,
    pub loglevel: String,
    pub transport_loglevel: String,
    pub metrics_enabled: bool,
    pub metrics_port: i32,
    pub no_autoupdate: bool,
    pub grace_period_seconds: i32,
    pub retries: i32,
    pub warp_routing_enabled: bool,
    pub connect_timeout_seconds: i32,
    pub tls_timeout_seconds: i32,
    pub tcp_keepalive_seconds: i32,
    pub keepalive_connections: i32,
    pub keepalive_timeout_seconds: i32,
    pub no_tls_verify: bool,
    pub origin_server_name: String,
    pub http_host_header: String,
    pub disable_chunked_encoding: bool,
    pub proxy_address: String,
    pub ingress_rules: Vec<IngressRuleDto>,
    pub updated_at: DateTime<Utc>,
    pub config_yml_preview: String,
    pub runtime: CloudflaredRuntimeStatus,
}

/// Owner request body for `PUT /api/v2/admin/cloudflared`.
#[derive(Debug, Deserialize)]
pub struct UpdateCloudflaredPayload {
    pub enabled: Option<bool>,
    pub auth_mode: Option<String>,
    pub tunnel_token: Option<String>,
    pub credentials_json: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
    #[serde(default)]
    pub clear_credentials: bool,
    pub tunnel_id: Option<String>,
    pub protocol: Option<String>,
    pub edge_ip_version: Option<String>,
    pub ha_connections: Option<i16>,
    pub loglevel: Option<String>,
    pub transport_loglevel: Option<String>,
    pub metrics_enabled: Option<bool>,
    pub metrics_port: Option<i32>,
    pub no_autoupdate: Option<bool>,
    pub grace_period_seconds: Option<i32>,
    pub retries: Option<i32>,
    pub warp_routing_enabled: Option<bool>,
    pub connect_timeout_seconds: Option<i32>,
    pub tls_timeout_seconds: Option<i32>,
    pub tcp_keepalive_seconds: Option<i32>,
    pub keepalive_connections: Option<i32>,
    pub keepalive_timeout_seconds: Option<i32>,
    pub no_tls_verify: Option<bool>,
    pub origin_server_name: Option<String>,
    pub http_host_header: Option<String>,
    pub disable_chunked_encoding: Option<bool>,
    pub proxy_address: Option<String>,
    pub ingress_rules: Option<Vec<IngressRuleDto>>,
}

#[derive(Debug, Clone)]
struct StoredCloudflared {
    enabled: bool,
    auth_mode: String,
    tunnel_token_encrypted: String,
    credentials_json_encrypted: String,
    tunnel_id: String,
    protocol: String,
    edge_ip_version: String,
    ha_connections: i16,
    loglevel: String,
    transport_loglevel: String,
    metrics_enabled: bool,
    metrics_port: i32,
    no_autoupdate: bool,
    grace_period_seconds: i32,
    retries: i32,
    warp_routing_enabled: bool,
    connect_timeout_seconds: i32,
    tls_timeout_seconds: i32,
    tcp_keepalive_seconds: i32,
    keepalive_connections: i32,
    keepalive_timeout_seconds: i32,
    no_tls_verify: bool,
    origin_server_name: String,
    http_host_header: String,
    disable_chunked_encoding: bool,
    proxy_address: String,
    ingress_rules: Vec<IngressRuleDto>,
    updated_at: DateTime<Utc>,
}

fn contains_shell_or_ctrl(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '`' | '$' | '&' | ';' | '|' | '>' | '<' | '"' | '\'' | '\\' | '{' | '}'
            )
    })
}

fn validate_hostname_opt(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 253 || contains_shell_or_ctrl(trimmed) || trimmed.contains("..") {
        return Err("Invalid hostname or server name value.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*' | '_'))
    {
        return Err(
            "Hostnames may only contain ASCII letters, digits, dots, hyphens, underscores, and wildcards.",
        );
    }
    Ok(trimmed.to_string())
}

fn validate_path_opt(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 255
        || contains_shell_or_ctrl(trimmed)
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err("Ingress path contains unsupported characters or traversal sequences.");
    }
    Ok(trimmed.to_string())
}

fn validate_service_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || contains_shell_or_ctrl(trimmed)
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err("Invalid ingress service target URL.");
    }
    if matches!(
        trimmed,
        "http_status:404" | "http_status:503" | "hello_world"
    ) {
        return Ok(trimmed.to_string());
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("tcp://")
        || trimmed.starts_with("ssh://")
        || trimmed.starts_with("unix:/")
    {
        return Ok(trimmed.to_string());
    }
    Err(
        "Service target must begin with http://, https://, tcp://, ssh://, unix:/, or be a valid catch-all rule.",
    )
}

fn validate_tunnel_id(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("Invalid Tunnel ID format.");
    }
    Ok(trimmed.to_string())
}

fn validate_ingress_rules(
    raw_rules: Vec<IngressRuleDto>,
) -> Result<Vec<IngressRuleDto>, &'static str> {
    if raw_rules.is_empty() {
        return Ok(vec![
            IngressRuleDto {
                hostname: String::new(),
                path: String::new(),
                service: DEFAULT_ORIGIN_SERVICE.to_string(),
                no_tls_verify: None,
                origin_server_name: None,
                http_host_header: None,
            },
            IngressRuleDto {
                hostname: String::new(),
                path: String::new(),
                service: "http_status:404".to_string(),
                no_tls_verify: None,
                origin_server_name: None,
                http_host_header: None,
            },
        ]);
    }
    if raw_rules.len() > MAX_RULES {
        return Err("Too many ingress rules (maximum 64).");
    }

    let mut clean = Vec::with_capacity(raw_rules.len() + 1);
    for rule in raw_rules {
        let hostname = validate_hostname_opt(&rule.hostname)?;
        let path = validate_path_opt(&rule.path)?;
        let service = validate_service_url(&rule.service)?;
        let origin_server_name = match rule.origin_server_name.as_deref() {
            Some(v) => {
                let s = validate_hostname_opt(v)?;
                if s.is_empty() { None } else { Some(s) }
            }
            None => None,
        };
        let http_host_header = match rule.http_host_header.as_deref() {
            Some(v) => {
                let s = validate_hostname_opt(v)?;
                if s.is_empty() { None } else { Some(s) }
            }
            None => None,
        };
        clean.push(IngressRuleDto {
            hostname,
            path,
            service,
            no_tls_verify: rule.no_tls_verify,
            origin_server_name,
            http_host_header,
        });
    }

    let has_catch_all = clean.last().is_some_and(|r| {
        r.hostname.is_empty()
            && r.path.is_empty()
            && (r.service == "http_status:404"
                || r.service == "http_status:503"
                || r.service == DEFAULT_ORIGIN_SERVICE)
    });
    if !has_catch_all {
        clean.push(IngressRuleDto {
            hostname: String::new(),
            path: String::new(),
            service: "http_status:404".to_string(),
            no_tls_verify: None,
            origin_server_name: None,
            http_host_header: None,
        });
    }

    Ok(clean)
}

/// Validates and merges incoming updates onto the persisted singleton config.
fn validate_and_merge(
    existing: &StoredCloudflared,
    payload: UpdateCloudflaredPayload,
) -> Result<(StoredCloudflared, Option<String>, Option<String>), &'static str> {
    let mut next = existing.clone();

    if let Some(enabled) = payload.enabled {
        next.enabled = enabled;
    }
    if let Some(ref mode) = payload.auth_mode {
        let m = mode.trim().to_ascii_lowercase();
        if m != "token" && m != "credentials" {
            return Err("Invalid auth_mode. Allowed values: token, credentials.");
        }
        next.auth_mode = m;
    }

    let mut plain_token_override: Option<String> = None;
    if payload.clear_token {
        next.tunnel_token_encrypted.clear();
        plain_token_override = Some(String::new());
    } else if let Some(ref raw_tok) = payload.tunnel_token {
        let tok = raw_tok.trim();
        if !tok.is_empty() {
            if tok.len() > MAX_TOKEN_LEN
                || !tok.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '=' | '+' | '/')
                })
            {
                return Err(
                    "Tunnel token contains unsupported characters or exceeds length limits.",
                );
            }
            next.tunnel_token_encrypted = encrypt_secret(tok)?;
            plain_token_override = Some(tok.to_string());
        }
    }

    let mut plain_creds_override: Option<String> = None;
    if payload.clear_credentials {
        next.credentials_json_encrypted.clear();
        plain_creds_override = Some(String::new());
    } else if let Some(ref raw_creds) = payload.credentials_json {
        let c = raw_creds.trim();
        if !c.is_empty() {
            if c.len() > MAX_CREDS_LEN {
                return Err("Credentials JSON payload exceeds 16 KiB limit.");
            }
            let parsed: serde_json::Value = serde_json::from_str(c)
                .map_err(|_| "Credentials payload must be a valid JSON object.")?;
            if !parsed.is_object() {
                return Err("Credentials payload must be a JSON object.");
            }
            next.credentials_json_encrypted = encrypt_secret(c)?;
            plain_creds_override = Some(c.to_string());
        }
    }

    if let Some(ref tid) = payload.tunnel_id {
        next.tunnel_id = validate_tunnel_id(tid)?;
    }
    if let Some(ref proto) = payload.protocol {
        let p = proto.trim().to_ascii_lowercase();
        if !matches!(p.as_str(), "auto" | "quic" | "http2") {
            return Err("Invalid protocol. Allowed values: auto, quic, http2.");
        }
        next.protocol = p;
    }
    if let Some(ref edge) = payload.edge_ip_version {
        let e = edge.trim().to_ascii_lowercase();
        if !matches!(e.as_str(), "auto" | "4" | "6") {
            return Err("Invalid edge_ip_version. Allowed values: auto, 4, 6.");
        }
        next.edge_ip_version = e;
    }
    if let Some(ha) = payload.ha_connections {
        if !(1..=8).contains(&ha) {
            return Err("ha_connections must be between 1 and 8.");
        }
        next.ha_connections = ha;
    }
    if let Some(ref ll) = payload.loglevel {
        let v = ll.trim().to_ascii_lowercase();
        if !matches!(v.as_str(), "debug" | "info" | "warn" | "error" | "fatal") {
            return Err("Invalid loglevel. Allowed values: debug, info, warn, error, fatal.");
        }
        next.loglevel = v;
    }
    if let Some(ref tll) = payload.transport_loglevel {
        let v = tll.trim().to_ascii_lowercase();
        if !matches!(v.as_str(), "debug" | "info" | "warn" | "error" | "fatal") {
            return Err(
                "Invalid transport_loglevel. Allowed values: debug, info, warn, error, fatal.",
            );
        }
        next.transport_loglevel = v;
    }
    if let Some(me) = payload.metrics_enabled {
        next.metrics_enabled = me;
    }
    if let Some(mp) = payload.metrics_port {
        if !(1024..=65535).contains(&mp) {
            return Err("metrics_port must be between 1024 and 65535.");
        }
        next.metrics_port = mp;
    }
    if let Some(na) = payload.no_autoupdate {
        next.no_autoupdate = na;
    }
    if let Some(gp) = payload.grace_period_seconds {
        if !(1..=300).contains(&gp) {
            return Err("grace_period_seconds must be between 1 and 300.");
        }
        next.grace_period_seconds = gp;
    }
    if let Some(rt) = payload.retries {
        if !(0..=100).contains(&rt) {
            return Err("retries must be between 0 and 100.");
        }
        next.retries = rt;
    }
    if let Some(wr) = payload.warp_routing_enabled {
        next.warp_routing_enabled = wr;
    }
    if let Some(ct) = payload.connect_timeout_seconds {
        if !(1..=300).contains(&ct) {
            return Err("connect_timeout_seconds must be between 1 and 300.");
        }
        next.connect_timeout_seconds = ct;
    }
    if let Some(tt) = payload.tls_timeout_seconds {
        if !(1..=120).contains(&tt) {
            return Err("tls_timeout_seconds must be between 1 and 120.");
        }
        next.tls_timeout_seconds = tt;
    }
    if let Some(tk) = payload.tcp_keepalive_seconds {
        if !(1..=600).contains(&tk) {
            return Err("tcp_keepalive_seconds must be between 1 and 600.");
        }
        next.tcp_keepalive_seconds = tk;
    }
    if let Some(kc) = payload.keepalive_connections {
        if !(1..=10_000).contains(&kc) {
            return Err("keepalive_connections must be between 1 and 10000.");
        }
        next.keepalive_connections = kc;
    }
    if let Some(kt) = payload.keepalive_timeout_seconds {
        if !(1..=600).contains(&kt) {
            return Err("keepalive_timeout_seconds must be between 1 and 600.");
        }
        next.keepalive_timeout_seconds = kt;
    }
    if let Some(ntv) = payload.no_tls_verify {
        next.no_tls_verify = ntv;
    }
    if let Some(ref osn) = payload.origin_server_name {
        next.origin_server_name = validate_hostname_opt(osn)?;
    }
    if let Some(ref hhh) = payload.http_host_header {
        next.http_host_header = validate_hostname_opt(hhh)?;
    }
    if let Some(dce) = payload.disable_chunked_encoding {
        next.disable_chunked_encoding = dce;
    }
    if let Some(ref pa) = payload.proxy_address {
        let trimmed = pa.trim();
        if trimmed.parse::<IpAddr>().is_err() {
            return Err("proxy_address must be a valid IPv4 or IPv6 address.");
        }
        next.proxy_address = trimmed.to_string();
    }
    if let Some(rules) = payload.ingress_rules {
        next.ingress_rules = validate_ingress_rules(rules)?;
    }

    if next.enabled {
        if next.auth_mode == "token" && next.tunnel_token_encrypted.is_empty() {
            return Err("A Cloudflare Tunnel token is required before enabling token mode.");
        }
        if next.auth_mode == "credentials" && next.credentials_json_encrypted.is_empty() {
            return Err("Tunnel credentials JSON is required before enabling credentials mode.");
        }
    }

    Ok((next, plain_token_override, plain_creds_override))
}

/// Renders a canonical YAML `config.yml` matching `cloudflared` ingress & `originRequest` schema.
fn render_config_yml(cfg: &StoredCloudflared, redact_secrets: bool) -> String {
    let mut lines = Vec::new();
    lines.push("# Auto-generated by Toi Yêu Yuri Online Judge (TYYOJ)".to_string());
    if cfg.auth_mode == "credentials" {
        if !cfg.tunnel_id.is_empty() {
            lines.push(format!("tunnel: {}", cfg.tunnel_id));
        }
        lines.push("credentials-file: /etc/cloudflared/credentials.json".to_string());
    } else if !cfg.tunnel_id.is_empty() {
        lines.push(format!("# tunnel-id: {}", cfg.tunnel_id));
    }
    if redact_secrets && cfg.auth_mode == "token" {
        lines.push(format!(
            "# auth-mode: token ({})",
            if cfg.tunnel_token_encrypted.is_empty() {
                "not configured"
            } else {
                "TUNNEL_TOKEN encrypted at rest"
            }
        ));
    }

    lines.push(format!("protocol: {}", cfg.protocol));
    lines.push(format!("edge-ip-version: {}", cfg.edge_ip_version));
    lines.push(format!("ha-connections: {}", cfg.ha_connections));
    lines.push(format!("loglevel: {}", cfg.loglevel));
    lines.push(format!("transport-loglevel: {}", cfg.transport_loglevel));
    lines.push(format!("no-autoupdate: {}", cfg.no_autoupdate));
    lines.push(format!("grace-period: {}s", cfg.grace_period_seconds));
    lines.push(format!("retries: {}", cfg.retries));
    if cfg.metrics_enabled {
        lines.push(format!("metrics: 0.0.0.0:{}", cfg.metrics_port));
    }
    if cfg.warp_routing_enabled {
        lines.push("warp-routing:".to_string());
        lines.push("  enabled: true".to_string());
    }

    lines.push("originRequest:".to_string());
    lines.push(format!(
        "  connectTimeout: {}s",
        cfg.connect_timeout_seconds
    ));
    lines.push(format!("  tlsTimeout: {}s", cfg.tls_timeout_seconds));
    lines.push(format!("  tcpKeepAlive: {}s", cfg.tcp_keepalive_seconds));
    lines.push(format!(
        "  keepAliveConnections: {}",
        cfg.keepalive_connections
    ));
    lines.push(format!(
        "  keepAliveTimeout: {}s",
        cfg.keepalive_timeout_seconds
    ));
    lines.push(format!("  noTLSVerify: {}", cfg.no_tls_verify));
    lines.push(format!(
        "  disableChunkedEncoding: {}",
        cfg.disable_chunked_encoding
    ));
    if !cfg.origin_server_name.is_empty() {
        lines.push(format!("  originServerName: {}", cfg.origin_server_name));
    }
    if !cfg.http_host_header.is_empty() {
        lines.push(format!("  httpHostHeader: {}", cfg.http_host_header));
    }

    lines.push("ingress:".to_string());
    for rule in &cfg.ingress_rules {
        let mut first_key = true;
        if !rule.hostname.is_empty() {
            lines.push(format!("  - hostname: \"{}\"", rule.hostname));
            first_key = false;
        }
        if !rule.path.is_empty() {
            let prefix = if first_key { "  - " } else { "    " };
            lines.push(format!("{}path: \"{}\"", prefix, rule.path));
            first_key = false;
        }
        let svc_prefix = if first_key { "  - " } else { "    " };
        lines.push(format!("{}service: {}", svc_prefix, rule.service));
        if rule.no_tls_verify.is_some()
            || rule.origin_server_name.is_some()
            || rule.http_host_header.is_some()
        {
            lines.push("    originRequest:".to_string());
            if let Some(ntv) = rule.no_tls_verify {
                lines.push(format!("      noTLSVerify: {}", ntv));
            }
            if let Some(ref osn) = rule.origin_server_name {
                lines.push(format!("      originServerName: {}", osn));
            }
            if let Some(ref hhh) = rule.http_host_header {
                lines.push(format!("      httpHostHeader: {}", hhh));
            }
        }
    }

    lines.join("\n") + "\n"
}

fn ensure_dir_private(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create dir failed: {}", e))?;
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod dir failed: {}", e))?;
    }
    Ok(())
}

fn write_private_file(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content).map_err(|e| format!("write {} failed: {}", path.display(), e))?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {} failed: {}", path.display(), e))?;
    }
    Ok(())
}

/// Builds the HTTP health check URL for the tunnel's primary HTTP ingress rule.
pub fn build_origin_health_url(ingress_rules: &[IngressRuleDto]) -> String {
    let raw = ingress_rules
        .iter()
        .find(|r| r.service.to_ascii_lowercase().contains("://tyyoj-nginx"))
        .or_else(|| {
            ingress_rules
                .iter()
                .find(|r| r.service.starts_with("http://") || r.service.starts_with("https://"))
        })
        .map(|r| r.service.as_str())
        .unwrap_or(DEFAULT_ORIGIN_SERVICE);

    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.ends_with("/api/health") || trimmed.ends_with("/health") {
        trimmed.to_string()
    } else {
        format!("{}/api/health", trimmed)
    }
}

fn is_safe_internal_probe_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == "tyyoj-nginx"
        || lower == "localhost"
        || lower == "127.0.0.1"
        || lower.starts_with("tyyoj-")
}

struct ContainerInspectSnapshot {
    runtime: CloudflaredRuntimeStatus,
    target: CloudflaredNetworkTarget,
    extra_hosts: Vec<String>,
}

async fn inspect_container_snapshot(origin_url: &str) -> ContainerInspectSnapshot {
    let bin = podman_bin();
    let cname = cloudflared_container_name();
    let target = resolve_cloudflared_network_target_async().await;

    match inspect_container(&bin, &cname).await {
        Ok(Some(insp)) => {
            let primary_net = insp
                .networks
                .first()
                .cloned()
                .unwrap_or_else(|| target.network.clone());
            let recent_logs = fetch_container_logs(&bin, &cname, 15)
                .await
                .unwrap_or_default();
            let err_str = redact_secrets(&insp.state_error);

            ContainerInspectSnapshot {
                runtime: CloudflaredRuntimeStatus {
                    container_exists: true,
                    running: insp.running,
                    status: insp.status,
                    container_id: insp.id,
                    uptime: insp.started_at,
                    health: insp.health,
                    network: Some(primary_net),
                    networks: insp.networks,
                    nginx_container: target.nginx_container.clone(),
                    resolution_mode: Some(target.resolution_mode.clone()),
                    origin_url: origin_url.to_string(),
                    origin_reachable: false,
                    origin_status: None,
                    recent_logs,
                    last_error: if err_str.trim().is_empty() {
                        None
                    } else {
                        Some(err_str)
                    },
                },
                target,
                extra_hosts: insp.extra_hosts,
            }
        }
        Ok(None) => ContainerInspectSnapshot {
            runtime: CloudflaredRuntimeStatus {
                container_exists: false,
                running: false,
                status: "missing".to_string(),
                container_id: String::new(),
                uptime: String::new(),
                health: "none".to_string(),
                network: Some(target.network.clone()),
                networks: Vec::new(),
                nginx_container: target.nginx_container.clone(),
                resolution_mode: Some(target.resolution_mode.clone()),
                origin_url: origin_url.to_string(),
                origin_reachable: false,
                origin_status: None,
                recent_logs: Vec::new(),
                last_error: None,
            },
            target,
            extra_hosts: Vec::new(),
        },
        Err(op_err) => ContainerInspectSnapshot {
            runtime: CloudflaredRuntimeStatus {
                container_exists: false,
                running: false,
                status: "error".to_string(),
                container_id: String::new(),
                uptime: String::new(),
                health: "none".to_string(),
                network: Some(target.network.clone()),
                networks: Vec::new(),
                nginx_container: target.nginx_container.clone(),
                resolution_mode: Some(target.resolution_mode.clone()),
                origin_url: origin_url.to_string(),
                origin_reachable: false,
                origin_status: None,
                recent_logs: Vec::new(),
                last_error: Some(redact_secrets(&op_err.admin_detail)),
            },
            target,
            extra_hosts: Vec::new(),
        },
    }
}

async fn query_runtime_with_origin(cfg: &StoredCloudflared) -> CloudflaredRuntimeStatus {
    let origin_url = build_origin_health_url(&cfg.ingress_rules);
    let mut snapshot = inspect_container_snapshot(&origin_url).await;

    let rt = &mut snapshot.runtime;
    let target = &snapshot.target;

    if rt.container_exists
        && target.resolution_mode == "nginx_container_dns"
        && !rt.networks.contains(&target.network)
    {
        rt.origin_reachable = false;
        rt.origin_status = Some(format!(
            "Network mismatch: cloudflared attached to [{}] while '{}' uses [{}]; save or restart Tunnel to reattach.",
            rt.networks.join(", "),
            target.nginx_container.as_deref().unwrap_or("tyyoj-nginx"),
            target.network
        ));
        return snapshot.runtime;
    }

    if rt.container_exists
        && target.add_host.is_some()
        && !snapshot
            .extra_hosts
            .iter()
            .any(|h| h.starts_with("tyyoj-nginx:"))
    {
        rt.origin_reachable = false;
        rt.origin_status = Some(
            "Container is missing '--add-host=tyyoj-nginx:host-gateway'; save or restart Tunnel to apply."
                .to_string(),
        );
        return snapshot.runtime;
    }

    let parsed = match reqwest::Url::parse(&origin_url) {
        Ok(u) => u,
        Err(_) => {
            rt.origin_reachable = false;
            rt.origin_status = Some("Invalid origin URL".to_string());
            return snapshot.runtime;
        }
    };
    let host = parsed.host_str().unwrap_or("").to_string();
    let port = parsed.port_or_known_default().unwrap_or(7729);
    let scheme = parsed.scheme().to_string();
    let path = if parsed.path().is_empty() {
        "/api/health".to_string()
    } else {
        parsed.path().to_string()
    };

    if !is_safe_internal_probe_host(&host) {
        rt.origin_reachable = false;
        rt.origin_status = Some(format!(
            "Custom origin '{}' configured (auto-probe restricted to internal hosts)",
            host
        ));
        return snapshot.runtime;
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .danger_accept_invalid_certs(cfg.no_tls_verify)
        .build()
        .ok();

    if let Some(ref c) = client
        && let Ok(resp) = c.get(&origin_url).send().await
        && resp.status().is_success()
    {
        rt.origin_reachable = true;
        rt.origin_status = Some(format!(
            "HTTP {} via direct/Podman DNS on network '{}' ({})",
            resp.status().as_u16(),
            rt.network.as_deref().unwrap_or(&target.network),
            origin_url
        ));
        return snapshot.runtime;
    }

    if target.resolution_mode == "nginx_container_dns"
        && host.eq_ignore_ascii_case("tyyoj-nginx")
        && let Some(ref nc) = target.nginx_container
    {
        let nc_clone = nc.clone();
        let probe_url = format!("{}://tyyoj-nginx:{}{}", scheme, port, path);
        let probe_res = tokio::task::spawn_blocking(move || {
            let bin = podman_bin();
            Command::new(&bin)
                .args([
                    "exec",
                    &nc_clone,
                    "sh",
                    "-c",
                    "u=\"$1\"; if command -v wget >/dev/null 2>&1; then wget -qO- -T 2 \"$u\" >/dev/null; elif command -v curl >/dev/null 2>&1; then curl -fsS --max-time 2 \"$u\" >/dev/null; else python3 -c \"import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=2).read()\" \"$u\" >/dev/null; fi",
                    "_",
                    &probe_url,
                ])
                .output()
        })
        .await;

        match probe_res {
            Ok(Ok(o)) if o.status.success() => {
                rt.origin_reachable = true;
                rt.origin_status = Some(format!(
                    "HTTP 200 via Podman network '{}' (nginx '{}')",
                    target.network, nc
                ));
            }
            Ok(Ok(o)) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                rt.origin_reachable = false;
                rt.origin_status = Some(if err.is_empty() {
                    format!(
                        "Origin {} unreachable from network '{}' (nginx '{}')",
                        origin_url, target.network, nc
                    )
                } else {
                    format!(
                        "Origin {} unreachable on network '{}': {}",
                        origin_url, target.network, err
                    )
                });
            }
            _ => {
                rt.origin_reachable = false;
                rt.origin_status = Some(format!(
                    "Could not probe {} inside Podman network '{}'",
                    origin_url, target.network
                ));
            }
        }
        return snapshot.runtime;
    }

    if target.add_host.is_some() && host.eq_ignore_ascii_case("tyyoj-nginx") {
        let local_probe = format!("{}://127.0.0.1:{}{}", scheme, port, path);
        if let Some(ref c) = client {
            match c.get(&local_probe).send().await {
                Ok(resp) if resp.status().is_success() => {
                    rt.origin_reachable = true;
                    rt.origin_status = Some(format!(
                        "HTTP {} via host-gateway on network '{}' (127.0.0.1:{})",
                        resp.status().as_u16(),
                        target.network,
                        port
                    ));
                    return snapshot.runtime;
                }
                Ok(resp) => {
                    rt.origin_reachable = false;
                    rt.origin_status = Some(format!(
                        "Origin {} returned HTTP {} via host-gateway (127.0.0.1:{})",
                        origin_url,
                        resp.status().as_u16(),
                        port
                    ));
                    return snapshot.runtime;
                }
                Err(_) => {}
            }
        }
    }

    rt.origin_reachable = false;
    rt.origin_status = Some(format!(
        "Origin {} unreachable on network '{}'",
        origin_url,
        rt.network.as_deref().unwrap_or(&target.network)
    ));
    snapshot.runtime
}

async fn apply_podman_lifecycle(
    cfg: &StoredCloudflared,
    plain_token: &str,
    plain_creds: &str,
) -> Result<CloudflaredRuntimeStatus, Box<AppError>> {
    let dir = cloudflared_storage_dir();
    if let Err(e) = ensure_dir_private(&dir) {
        return Err(Box::new(AppError::with_diagnostics(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cloudflared",
            "Failed preparing Cloudflared storage directory.",
            format!("ensure_dir_private({}) failed: {}", dir.display(), e),
            ErrorDiagnostics {
                step: Some("prepare_cloudflared_dir".to_string()),
                stderr: Some(e),
                hint: Some(
                    "Verify container volume mount & permissions on TYYOJ_CLOUDFLARED_DIR."
                        .to_string(),
                ),
                ..Default::default()
            },
        )));
    }

    let config_path = dir.join("config.yml");
    let creds_path = dir.join("credentials.json");

    if let Err(e) = write_private_file(&config_path, &render_config_yml(cfg, false)) {
        return Err(Box::new(AppError::with_diagnostics(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cloudflared",
            "Failed writing Cloudflared config.yml.",
            format!(
                "write_private_file({}) failed: {}",
                config_path.display(),
                e
            ),
            ErrorDiagnostics {
                step: Some("write_config_yml".to_string()),
                stderr: Some(e),
                hint: Some("Check write permissions on tyyoj_cloudflared_data volume.".to_string()),
                ..Default::default()
            },
        )));
    }
    if cfg.auth_mode == "credentials" && !plain_creds.is_empty() {
        if let Err(e) = write_private_file(&creds_path, plain_creds) {
            return Err(Box::new(AppError::with_diagnostics(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cloudflared",
                "Failed writing Cloudflared credentials.json.",
                format!("write_private_file({}) failed: {}", creds_path.display(), e),
                ErrorDiagnostics {
                    step: Some("write_credentials_json".to_string()),
                    stderr: Some(e),
                    hint: Some(
                        "Check write permissions on tyyoj_cloudflared_data volume.".to_string(),
                    ),
                    ..Default::default()
                },
            )));
        }
    } else if creds_path.exists() {
        let _ = fs::remove_file(&creds_path);
    }

    let bin = podman_bin();
    let cname = cloudflared_container_name();

    if !cfg.enabled {
        stop_and_remove_container(&bin, &cname)
            .await
            .map_err(|e| Box::new(e.into_app_error("cloudflared")))?;
        return Ok(
            inspect_container_snapshot(&build_origin_health_url(&cfg.ingress_rules))
                .await
                .runtime,
        );
    }

    if cfg.auth_mode == "token" && plain_token.trim().is_empty() {
        return Err(Box::new(AppError::with_diagnostics(
            StatusCode::BAD_REQUEST,
            "cloudflared",
            "A valid Cloudflare Tunnel token is required before starting Cloudflared.",
            "Cannot provision tyyoj-cloudflared: auth_mode='token' but decrypted TUNNEL_TOKEN is empty.",
            ErrorDiagnostics {
                step: Some("validate_tunnel_token".to_string()),
                exit_code: Some(1),
                hint: Some("Paste a valid Cloudflare Zero Trust TUNNEL_TOKEN in Admin -> Cloudflared before starting.".to_string()),
                ..Default::default()
            },
        )));
    }
    if cfg.auth_mode == "credentials" && plain_creds.trim().is_empty() {
        return Err(Box::new(AppError::with_diagnostics(
            StatusCode::BAD_REQUEST,
            "cloudflared",
            "Tunnel credentials.json is required before starting credentials mode.",
            "Cannot provision tyyoj-cloudflared: auth_mode='credentials' but decrypted credentials_json is empty.",
            ErrorDiagnostics {
                step: Some("validate_tunnel_credentials".to_string()),
                exit_code: Some(1),
                hint: Some(
                    "Paste valid credentials JSON in Admin -> Cloudflared before starting."
                        .to_string(),
                ),
                ..Default::default()
            },
        )));
    }

    let target = resolve_cloudflared_network_target_async().await;
    let bin_for_mount = bin.clone();
    let dir_for_mount = dir.clone();
    let mount_source = tokio::task::spawn_blocking(move || {
        resolve_cloudflared_mount_source(&bin_for_mount, &dir_for_mount)
    })
    .await
    .unwrap_or_else(|_| dir.display().to_string());
    let volume_bind = format!("{}:/etc/cloudflared:ro", mount_source);

    let mut env_vars = Vec::new();
    if cfg.auth_mode == "token" {
        env_vars.push(format!("TUNNEL_TOKEN={}", plain_token));
    }

    let mut cmd_args: Vec<String> = vec!["tunnel".into()];
    if cfg.no_autoupdate {
        cmd_args.push("--no-autoupdate".into());
    }
    cmd_args.push("--loglevel".into());
    cmd_args.push(cfg.loglevel.clone());
    cmd_args.push("--transport-loglevel".into());
    cmd_args.push(cfg.transport_loglevel.clone());
    cmd_args.push("--protocol".into());
    cmd_args.push(cfg.protocol.clone());
    cmd_args.push("--edge-ip-version".into());
    cmd_args.push(cfg.edge_ip_version.clone());
    cmd_args.push("--ha-connections".into());
    cmd_args.push(cfg.ha_connections.to_string());
    cmd_args.push("--grace-period".into());
    cmd_args.push(format!("{}s", cfg.grace_period_seconds));
    cmd_args.push("--retries".into());
    cmd_args.push(cfg.retries.to_string());
    if cfg.metrics_enabled {
        cmd_args.push("--metrics".into());
        cmd_args.push(format!("0.0.0.0:{}", cfg.metrics_port));
    }
    if cfg.auth_mode == "credentials" {
        cmd_args.push("--config".into());
        cmd_args.push("/etc/cloudflared/config.yml".into());
    }
    cmd_args.push("run".into());

    let spec = CloudflaredRunSpec {
        container_name: cname,
        image: resolved_cloudflared_image(),
        network: target.network,
        add_host: target.add_host,
        volume_bind,
        metrics_enabled: cfg.metrics_enabled,
        metrics_port: cfg.metrics_port.clamp(1024, 65535) as u16,
        env_vars,
        cmd_args,
    };

    provision_and_start_cloudflared(&bin, spec)
        .await
        .map_err(|e| Box::new(e.into_app_error("cloudflared")))?;

    Ok(query_runtime_with_origin(cfg).await)
}

async fn load_stored_config(pool: &PgPool) -> Result<StoredCloudflared, sqlx::Error> {
    let _ =
        sqlx::query("INSERT INTO cloudflared_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
            .execute(pool)
            .await;

    let row = sqlx::query(
        r#"
        SELECT enabled, auth_mode, tunnel_token_encrypted, credentials_json_encrypted,
               tunnel_id, protocol, edge_ip_version, ha_connections, loglevel,
               transport_loglevel, metrics_enabled, metrics_port, no_autoupdate,
               grace_period_seconds, retries, warp_routing_enabled,
               connect_timeout_seconds, tls_timeout_seconds, tcp_keepalive_seconds,
               keepalive_connections, keepalive_timeout_seconds, no_tls_verify,
               origin_server_name, http_host_header, disable_chunked_encoding,
               proxy_address, ingress_rules, updated_at
        FROM cloudflared_config
        WHERE id = 1
        "#,
    )
    .fetch_one(pool)
    .await?;

    let rules_val: serde_json::Value = row.get("ingress_rules");
    let ingress_rules: Vec<IngressRuleDto> = serde_json::from_value(rules_val).unwrap_or_default();

    Ok(StoredCloudflared {
        enabled: row.get("enabled"),
        auth_mode: row.get("auth_mode"),
        tunnel_token_encrypted: row.get("tunnel_token_encrypted"),
        credentials_json_encrypted: row.get("credentials_json_encrypted"),
        tunnel_id: row.get("tunnel_id"),
        protocol: row.get("protocol"),
        edge_ip_version: row.get("edge_ip_version"),
        ha_connections: row.get("ha_connections"),
        loglevel: row.get("loglevel"),
        transport_loglevel: row.get("transport_loglevel"),
        metrics_enabled: row.get("metrics_enabled"),
        metrics_port: row.get("metrics_port"),
        no_autoupdate: row.get("no_autoupdate"),
        grace_period_seconds: row.get("grace_period_seconds"),
        retries: row.get("retries"),
        warp_routing_enabled: row.get("warp_routing_enabled"),
        connect_timeout_seconds: row.get("connect_timeout_seconds"),
        tls_timeout_seconds: row.get("tls_timeout_seconds"),
        tcp_keepalive_seconds: row.get("tcp_keepalive_seconds"),
        keepalive_connections: row.get("keepalive_connections"),
        keepalive_timeout_seconds: row.get("keepalive_timeout_seconds"),
        no_tls_verify: row.get("no_tls_verify"),
        origin_server_name: row.get("origin_server_name"),
        http_host_header: row.get("http_host_header"),
        disable_chunked_encoding: row.get("disable_chunked_encoding"),
        proxy_address: row.get("proxy_address"),
        ingress_rules,
        updated_at: row.get("updated_at"),
    })
}

fn to_dto(cfg: &StoredCloudflared, runtime: CloudflaredRuntimeStatus) -> CloudflaredConfigDto {
    CloudflaredConfigDto {
        enabled: cfg.enabled,
        auth_mode: cfg.auth_mode.clone(),
        has_token: !cfg.tunnel_token_encrypted.is_empty(),
        has_credentials: !cfg.credentials_json_encrypted.is_empty(),
        tunnel_id: cfg.tunnel_id.clone(),
        protocol: cfg.protocol.clone(),
        edge_ip_version: cfg.edge_ip_version.clone(),
        ha_connections: cfg.ha_connections,
        loglevel: cfg.loglevel.clone(),
        transport_loglevel: cfg.transport_loglevel.clone(),
        metrics_enabled: cfg.metrics_enabled,
        metrics_port: cfg.metrics_port,
        no_autoupdate: cfg.no_autoupdate,
        grace_period_seconds: cfg.grace_period_seconds,
        retries: cfg.retries,
        warp_routing_enabled: cfg.warp_routing_enabled,
        connect_timeout_seconds: cfg.connect_timeout_seconds,
        tls_timeout_seconds: cfg.tls_timeout_seconds,
        tcp_keepalive_seconds: cfg.tcp_keepalive_seconds,
        keepalive_connections: cfg.keepalive_connections,
        keepalive_timeout_seconds: cfg.keepalive_timeout_seconds,
        no_tls_verify: cfg.no_tls_verify,
        origin_server_name: cfg.origin_server_name.clone(),
        http_host_header: cfg.http_host_header.clone(),
        disable_chunked_encoding: cfg.disable_chunked_encoding,
        proxy_address: cfg.proxy_address.clone(),
        ingress_rules: cfg.ingress_rules.clone(),
        updated_at: cfg.updated_at,
        config_yml_preview: render_config_yml(cfg, true),
        runtime,
    }
}

fn cloudflared_audit_snapshot(cfg: &StoredCloudflared) -> serde_json::Value {
    serde_json::json!({
        "enabled": cfg.enabled,
        "auth_mode": cfg.auth_mode,
        "has_token": !cfg.tunnel_token_encrypted.is_empty(),
        "tunnel_token": if cfg.tunnel_token_encrypted.is_empty() { "" } else { "[REDACTED]" },
        "has_credentials": !cfg.credentials_json_encrypted.is_empty(),
        "credentials_json": if cfg.credentials_json_encrypted.is_empty() { "" } else { "[REDACTED]" },
        "tunnel_id": cfg.tunnel_id,
        "protocol": cfg.protocol,
        "edge_ip_version": cfg.edge_ip_version,
        "ha_connections": cfg.ha_connections,
        "loglevel": cfg.loglevel,
        "transport_loglevel": cfg.transport_loglevel,
        "metrics_enabled": cfg.metrics_enabled,
        "metrics_port": cfg.metrics_port,
        "no_autoupdate": cfg.no_autoupdate,
        "grace_period_seconds": cfg.grace_period_seconds,
        "retries": cfg.retries,
        "warp_routing_enabled": cfg.warp_routing_enabled,
        "connect_timeout_seconds": cfg.connect_timeout_seconds,
        "tls_timeout_seconds": cfg.tls_timeout_seconds,
        "tcp_keepalive_seconds": cfg.tcp_keepalive_seconds,
        "keepalive_connections": cfg.keepalive_connections,
        "keepalive_timeout_seconds": cfg.keepalive_timeout_seconds,
        "no_tls_verify": cfg.no_tls_verify,
        "origin_server_name": cfg.origin_server_name,
        "http_host_header": cfg.http_host_header,
        "disable_chunked_encoding": cfg.disable_chunked_encoding,
        "proxy_address": cfg.proxy_address,
        "ingress_rules": cfg.ingress_rules,
    })
}

/// `GET /api/v2/admin/cloudflared`: Returns owner-only Cloudflare Tunnel config (secrets masked) & Podman runtime state.
pub async fn get_cloudflared_config(
    RequireOwner(_owner): RequireOwner,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let cfg = match load_stored_config(&pool).await {
        Ok(c) => c,
        Err(e) => {
            return AppError::internal(
                "cloudflared",
                format!("Failed loading cloudflared_config: {}", e),
                Some("load_cloudflared_config"),
                Some("Verify cloudflared_config migration and PostgreSQL connectivity."),
            )
            .into_response();
        }
    };
    let runtime = query_runtime_with_origin(&cfg).await;
    Json(serde_json::json!({
        "status": "success",
        "data": to_dto(&cfg, runtime)
    }))
    .into_response()
}

/// `PUT /api/v2/admin/cloudflared`: Validates, encrypts secrets, persists config, writes YAML, and reconciles `tyyoj-cloudflared`.
pub async fn update_cloudflared_config(
    RequireOwner(owner): RequireOwner,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    AppJson(payload): AppJson<UpdateCloudflaredPayload>,
) -> impl IntoResponse {
    let existing = match load_stored_config(&pool).await {
        Ok(c) => c,
        Err(e) => {
            return AppError::internal(
                "cloudflared",
                format!("Failed loading cloudflared_config: {}", e),
                Some("load_cloudflared_config"),
                None,
            )
            .into_response();
        }
    };

    let before_snap = cloudflared_audit_snapshot(&existing);
    let (mut next, tok_override, creds_override) = match validate_and_merge(&existing, payload) {
        Ok(v) => v,
        Err(msg) => {
            return AppError::bad_request("cloudflared", msg, msg).into_response();
        }
    };

    let plain_token = match tok_override {
        Some(v) => v,
        None => match decrypt_secret(&next.tunnel_token_encrypted) {
            Ok(v) => v,
            Err(e) => {
                return AppError::internal(
                    "cloudflared",
                    format!("Failed decrypting tunnel token: {}", e),
                    Some("decrypt_tunnel_token"),
                    Some("Verify TYYOJ_CLOUDFLARED_ENCRYPTION_KEY matches the key used to save the token."),
                )
                .into_response();
            }
        },
    };
    let plain_creds = match creds_override {
        Some(v) => v,
        None => match decrypt_secret(&next.credentials_json_encrypted) {
            Ok(v) => v,
            Err(e) => {
                return AppError::internal(
                    "cloudflared",
                    format!("Failed decrypting tunnel credentials: {}", e),
                    Some("decrypt_tunnel_credentials"),
                    Some("Verify TYYOJ_CLOUDFLARED_ENCRYPTION_KEY matches the key used to save credentials."),
                )
                .into_response();
            }
        },
    };

    let rules_json =
        serde_json::to_value(&next.ingress_rules).unwrap_or_else(|_| serde_json::json!([]));
    let save_res = sqlx::query(
        r#"
        UPDATE cloudflared_config
        SET enabled = $1,
            auth_mode = $2,
            tunnel_token_encrypted = $3,
            credentials_json_encrypted = $4,
            tunnel_id = $5,
            protocol = $6,
            edge_ip_version = $7,
            ha_connections = $8,
            loglevel = $9,
            transport_loglevel = $10,
            metrics_enabled = $11,
            metrics_port = $12,
            no_autoupdate = $13,
            grace_period_seconds = $14,
            retries = $15,
            warp_routing_enabled = $16,
            connect_timeout_seconds = $17,
            tls_timeout_seconds = $18,
            tcp_keepalive_seconds = $19,
            keepalive_connections = $20,
            keepalive_timeout_seconds = $21,
            no_tls_verify = $22,
            origin_server_name = $23,
            http_host_header = $24,
            disable_chunked_encoding = $25,
            proxy_address = $26,
            ingress_rules = $27,
            updated_at = NOW()
        WHERE id = 1
        RETURNING updated_at
        "#,
    )
    .bind(next.enabled)
    .bind(&next.auth_mode)
    .bind(&next.tunnel_token_encrypted)
    .bind(&next.credentials_json_encrypted)
    .bind(&next.tunnel_id)
    .bind(&next.protocol)
    .bind(&next.edge_ip_version)
    .bind(next.ha_connections)
    .bind(&next.loglevel)
    .bind(&next.transport_loglevel)
    .bind(next.metrics_enabled)
    .bind(next.metrics_port)
    .bind(next.no_autoupdate)
    .bind(next.grace_period_seconds)
    .bind(next.retries)
    .bind(next.warp_routing_enabled)
    .bind(next.connect_timeout_seconds)
    .bind(next.tls_timeout_seconds)
    .bind(next.tcp_keepalive_seconds)
    .bind(next.keepalive_connections)
    .bind(next.keepalive_timeout_seconds)
    .bind(next.no_tls_verify)
    .bind(&next.origin_server_name)
    .bind(&next.http_host_header)
    .bind(next.disable_chunked_encoding)
    .bind(&next.proxy_address)
    .bind(&rules_json)
    .fetch_one(&pool)
    .await;

    match save_res {
        Ok(row) => {
            next.updated_at = row.get("updated_at");
        }
        Err(e) => {
            return AppError::internal(
                "cloudflared",
                format!("Failed saving cloudflared_config row: {}", e),
                Some("save_cloudflared_config"),
                None,
            )
            .into_response();
        }
    }

    let runtime = match apply_podman_lifecycle(&next, &plain_token, &plain_creds).await {
        Ok(rt) => rt,
        Err(app_err) => return app_err.into_response(),
    };

    let after_snap = cloudflared_audit_snapshot(&next);
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &owner,
            Some(&headers),
            "update",
            "cloudflared",
            "tunnel",
            "Cloudflare Tunnel Configuration",
            if next.enabled {
                "Updated Cloudflare Tunnel configuration (enabled)"
            } else {
                "Updated Cloudflare Tunnel configuration (disabled)"
            },
        )
        .with_snapshots(Some(before_snap), Some(after_snap), false),
    )
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": if next.enabled {
            "Cloudflare Tunnel configuration saved and container reconciled."
        } else {
            "Cloudflare Tunnel disabled and container stopped."
        },
        "data": to_dto(&next, runtime)
    }))
    .into_response()
}

/// `POST /api/v2/admin/cloudflared/restart`: Restarts or reprovisions `tyyoj-cloudflared` when enabled.
pub async fn restart_cloudflared(
    RequireOwner(_owner): RequireOwner,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let cfg = match load_stored_config(&pool).await {
        Ok(c) => c,
        Err(e) => {
            return AppError::internal(
                "cloudflared",
                format!("Failed loading cloudflared_config: {}", e),
                Some("load_cloudflared_config"),
                None,
            )
            .into_response();
        }
    };
    if !cfg.enabled {
        return AppError::with_diagnostics(
            StatusCode::BAD_REQUEST,
            "cloudflared",
            "Enable Cloudflare Tunnel before restarting the container.",
            "Cloudflare Tunnel is disabled in cloudflared_config (enabled=false).",
            ErrorDiagnostics {
                step: Some("check_tunnel_enabled".to_string()),
                hint: Some(
                    "Turn on Cloudflared in Admin -> Cloudflared and save before restarting."
                        .to_string(),
                ),
                ..Default::default()
            },
        )
        .into_response();
    }

    let plain_token = match decrypt_secret(&cfg.tunnel_token_encrypted) {
        Ok(v) => v,
        Err(e) => {
            return AppError::internal(
                "cloudflared",
                format!("Failed decrypting tunnel token: {}", e),
                Some("decrypt_tunnel_token"),
                Some("Re-enter TUNNEL_TOKEN or verify TYYOJ_CLOUDFLARED_ENCRYPTION_KEY."),
            )
            .into_response();
        }
    };
    let plain_creds = match decrypt_secret(&cfg.credentials_json_encrypted) {
        Ok(v) => v,
        Err(e) => {
            return AppError::internal(
                "cloudflared",
                format!("Failed decrypting tunnel credentials: {}", e),
                Some("decrypt_tunnel_credentials"),
                Some("Re-enter credentials JSON or verify TYYOJ_CLOUDFLARED_ENCRYPTION_KEY."),
            )
            .into_response();
        }
    };

    match apply_podman_lifecycle(&cfg, &plain_token, &plain_creds).await {
        Ok(rt) => Json(serde_json::json!({
            "status": "success",
            "runtime": rt
        }))
        .into_response(),
        Err(app_err) => app_err.into_response(),
    }
}

/// `GET /api/v2/admin/cloudflared/logs`: Returns sanitized tail-100 container logs for `tyyoj-cloudflared`.
pub async fn get_cloudflared_logs(
    RequireOwner(_owner): RequireOwner,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let cfg = match load_stored_config(&pool).await {
        Ok(c) => c,
        Err(e) => {
            return AppError::internal(
                "cloudflared",
                format!("Failed loading cloudflared_config: {}", e),
                Some("load_cloudflared_config"),
                None,
            )
            .into_response();
        }
    };
    let secret_tok = match decrypt_secret(&cfg.tunnel_token_encrypted) {
        Ok(v) => v,
        Err(e) => {
            return AppError::internal(
                "cloudflared",
                format!("Failed decrypting tunnel token: {}", e),
                Some("decrypt_tunnel_token"),
                None,
            )
            .into_response();
        }
    };

    let bin = podman_bin();
    let cname = cloudflared_container_name();
    match fetch_container_logs(&bin, &cname, 100).await {
        Ok(lines) => {
            let logs_vec: Vec<String> = lines
                .into_iter()
                .map(|line| {
                    let s = if !secret_tok.is_empty() {
                        line.replace(&secret_tok, "[REDACTED]")
                    } else {
                        line
                    };
                    redact_secrets(&s)
                })
                .collect();
            Json(serde_json::json!({
                "status": "success",
                "logs": logs_vec
            }))
            .into_response()
        }
        Err(op_err) => op_err.into_app_error("cloudflared").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stored() -> StoredCloudflared {
        StoredCloudflared {
            enabled: false,
            auth_mode: "token".into(),
            tunnel_token_encrypted: String::new(),
            credentials_json_encrypted: String::new(),
            tunnel_id: String::new(),
            protocol: "auto".into(),
            edge_ip_version: "auto".into(),
            ha_connections: 4,
            loglevel: "info".into(),
            transport_loglevel: "warn".into(),
            metrics_enabled: true,
            metrics_port: 2000,
            no_autoupdate: true,
            grace_period_seconds: 30,
            retries: 5,
            warp_routing_enabled: false,
            connect_timeout_seconds: 30,
            tls_timeout_seconds: 10,
            tcp_keepalive_seconds: 30,
            keepalive_connections: 100,
            keepalive_timeout_seconds: 90,
            no_tls_verify: false,
            origin_server_name: String::new(),
            http_host_header: String::new(),
            disable_chunked_encoding: false,
            proxy_address: "127.0.0.1".into(),
            ingress_rules: vec![IngressRuleDto {
                hostname: String::new(),
                path: String::new(),
                service: DEFAULT_ORIGIN_SERVICE.into(),
                no_tls_verify: None,
                origin_server_name: None,
                http_host_header: None,
            }],
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn secret_encryption_roundtrip_and_tamper_detection() {
        let token = "eyJhIjoiMTIzNDU2IiwidCI6ImFiY2RlZiIsInMiOiJ0b3BzZWNyZXQifQ==";
        let enc = encrypt_secret(token).unwrap();
        assert!(enc.starts_with("v1:"));
        assert_ne!(enc, token);
        assert_eq!(decrypt_secret(&enc).unwrap(), token);

        let mut bytes = enc.as_bytes().to_vec();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(decrypt_secret(&tampered).is_err());
    }

    #[test]
    fn ingress_validation_blocks_injection_and_appends_catchall() {
        let base = sample_stored();
        let bad_payload = UpdateCloudflaredPayload {
            enabled: Some(false),
            auth_mode: None,
            tunnel_token: None,
            credentials_json: None,
            clear_token: false,
            clear_credentials: false,
            tunnel_id: None,
            protocol: Some("quic".into()),
            edge_ip_version: None,
            ha_connections: Some(4),
            loglevel: None,
            transport_loglevel: None,
            metrics_enabled: None,
            metrics_port: None,
            no_autoupdate: None,
            grace_period_seconds: None,
            retries: None,
            warp_routing_enabled: None,
            connect_timeout_seconds: None,
            tls_timeout_seconds: None,
            tcp_keepalive_seconds: None,
            keepalive_connections: None,
            keepalive_timeout_seconds: None,
            no_tls_verify: None,
            origin_server_name: None,
            http_host_header: None,
            disable_chunked_encoding: None,
            proxy_address: None,
            ingress_rules: Some(vec![IngressRuleDto {
                hostname: "oj.example.com; rm -rf /".into(),
                path: String::new(),
                service: DEFAULT_ORIGIN_SERVICE.into(),
                no_tls_verify: None,
                origin_server_name: None,
                http_host_header: None,
            }]),
        };
        assert!(validate_and_merge(&base, bad_payload).is_err());

        let valid_rules = validate_ingress_rules(vec![IngressRuleDto {
            hostname: "oj.example.com".into(),
            path: String::new(),
            service: "http://tyyoj-nginx:7729".into(),
            no_tls_verify: Some(false),
            origin_server_name: None,
            http_host_header: None,
        }])
        .unwrap();
        assert_eq!(valid_rules.len(), 2);
        assert_eq!(valid_rules[1].service, "http_status:404");

        let yaml = render_config_yml(&base, true);
        assert!(yaml.contains("protocol: auto"));
        assert!(yaml.contains("http://tyyoj-nginx:7729"));
    }

    #[test]
    fn derive_keys_requires_non_placeholder_secret_in_production() {
        assert_eq!(
            derive_keys_from_secret(true, None),
            Err("Cloudflared encryption secret missing in production")
        );
        assert_eq!(
            derive_keys_from_secret(true, Some("CHANGE_ME_secret")),
            Err("Cloudflared encryption secret missing in production")
        );
        assert_eq!(
            derive_keys_from_secret(
                true,
                Some("tyyoj-dev-cloudflared-master-key-change-in-prod")
            ),
            Err("Cloudflared encryption secret missing in production")
        );
        assert!(derive_keys_from_secret(true, Some("real-prod-32-byte-secret-value-1234")).is_ok());
        assert!(derive_keys_from_secret(false, None).is_ok());
    }

    #[test]
    fn origin_health_url_and_host_guard_behave_safely() {
        let rules = vec![
            IngressRuleDto {
                hostname: "oj.example.com".into(),
                path: "".into(),
                service: "http://tyyoj-nginx:7729".into(),
                no_tls_verify: None,
                origin_server_name: None,
                http_host_header: None,
            },
            IngressRuleDto {
                hostname: "".into(),
                path: "".into(),
                service: "http_status:404".into(),
                no_tls_verify: None,
                origin_server_name: None,
                http_host_header: None,
            },
        ];
        assert_eq!(
            build_origin_health_url(&rules),
            "http://tyyoj-nginx:7729/api/health"
        );
        assert_eq!(
            build_origin_health_url(&[]),
            "http://tyyoj-nginx:7729/api/health"
        );
        assert!(is_safe_internal_probe_host("tyyoj-nginx"));
        assert!(is_safe_internal_probe_host("127.0.0.1"));
        assert!(!is_safe_internal_probe_host("evil.example.com"));
    }
}
