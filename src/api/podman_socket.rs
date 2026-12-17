//! Direct Podman Unix-socket HTTP/1.1 API client (Docker/Libpod compatible)
//! with clean CLI fallback and structured failure diagnostics (`PodmanOpError`).

use crate::error::{ErrorDiagnostics, redact_secrets};
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const MAX_SOCKET_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const SOCKET_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKET_OP_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKET_PULL_TIMEOUT: Duration = Duration::from_secs(120);

/// Checks whether a Podman network name matches `[a-zA-Z0-9][a-zA-Z0-9_.-]*`.
pub fn is_valid_podman_network_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn strip_matching_quotes(raw: &str) -> &str {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].trim()
    } else {
        t
    }
}

fn extract_compose_fallback(template: &str) -> Option<&str> {
    let inner = template.strip_prefix("${")?.strip_suffix('}')?;
    let sep_idx = inner.find(":-").map(|i| (i, 2)).or_else(|| inner.find('-').map(|i| (i, 1)));
    let (idx, len) = sep_idx?;
    let fallback = strip_matching_quotes(&inner[idx + len..]);
    if fallback.is_empty() || fallback.contains("${") || fallback.contains('}') {
        return None;
    }
    Some(fallback)
}

/// Sanitizes an optional environment value, resolving unexpanded `${VAR:-fallback}` literals.
pub fn sanitize_env_value(key: &str, raw: Option<&str>, default_val: &str) -> String {
    let Some(raw_str) = raw else {
        return default_val.to_string();
    };
    let cleaned = strip_matching_quotes(raw_str);
    if cleaned.is_empty() {
        return default_val.to_string();
    }
    if cleaned.contains("${") || cleaned.contains('}') {
        let resolved = extract_compose_fallback(cleaned)
            .unwrap_or(default_val)
            .to_string();
        tracing::warn!(
            env_key = %key,
            raw_value = %cleaned,
            resolved = %resolved,
            "Unexpanded compose template in environment variable; using safe fallback"
        );
        return resolved;
    }
    cleaned.to_string()
}

/// Reads an environment variable and strips quotes/unexpanded `${...}` compose syntax safely.
pub fn resolve_sanitized_env(key: &str, default_val: &str) -> String {
    let raw = std::env::var(key).ok();
    sanitize_env_value(key, raw.as_deref(), default_val)
}

/// Sanitizes and validates a Podman network name against `[a-zA-Z0-9][a-zA-Z0-9_.-]*`.
pub fn resolve_sanitized_network_name(
    key: &str,
    raw: Option<&str>,
    default_val: &str,
) -> String {
    let candidate = sanitize_env_value(key, raw, default_val);
    if is_valid_podman_network_name(&candidate) {
        candidate
    } else {
        tracing::warn!(
            env_key = %key,
            candidate = %candidate,
            fallback = %default_val,
            "Invalid Podman network name detected; using safe default"
        );
        default_val.to_string()
    }
}

/// Structured diagnostic error captured at an exact Podman lifecycle step.
#[derive(Debug, Clone)]
pub struct PodmanOpError {
    pub status: StatusCode,
    pub step: String,
    pub exit_code: Option<i64>,
    pub stderr: String,
    pub stdout: String,
    pub admin_detail: String,
    pub user_summary: String,
    pub hint: String,
}

pub type PodmanOpResult<T> = Result<T, Box<PodmanOpError>>;

impl PodmanOpError {
    pub fn into_app_error(self, subsystem: &str) -> crate::error::AppError {
        crate::error::AppError::with_diagnostics(
            self.status,
            subsystem,
            self.user_summary,
            self.admin_detail,
            ErrorDiagnostics {
                step: Some(self.step),
                exit_code: self.exit_code,
                stderr: if self.stderr.trim().is_empty() {
                    None
                } else {
                    Some(redact_secrets(&self.stderr))
                },
                stdout: if self.stdout.trim().is_empty() {
                    None
                } else {
                    Some(redact_secrets(&self.stdout))
                },
                hint: if self.hint.trim().is_empty() {
                    None
                } else {
                    Some(self.hint)
                },
                ..Default::default()
            },
        )
    }
}

/// Container provisioning parameters sent to Podman socket API or CLI fallback.
#[derive(Debug, Clone)]
pub struct CloudflaredRunSpec {
    pub container_name: String,
    pub image: String,
    pub network: String,
    pub add_host: Option<String>,
    pub volume_bind: String,
    pub metrics_enabled: bool,
    pub metrics_port: u16,
    pub env_vars: Vec<String>,
    pub cmd_args: Vec<String>,
}

/// Container status inspection snapshot returned cleanly from either socket or CLI.
#[derive(Debug, Clone, Default)]
pub struct InspectedContainer {
    pub id: String,
    pub status: String,
    pub running: bool,
    pub restart_count: i64,
    pub started_at: String,
    pub finished_at: String,
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
    pub health: String,
    pub state_error: String,
    pub networks: Vec<String>,
    pub extra_hosts: Vec<String>,
}

/// Resolves the configured Podman Unix socket path if socket mode should be used.
pub fn resolve_podman_socket_path() -> Option<PathBuf> {
    if std::env::var("TYYOJ_PODMAN_FORCE_CLI")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
    {
        return None;
    }

    // Respect explicit custom Podman CLI overrides (e.g., mock scripts in unit/e2e tests)
    if let Ok(bin) = std::env::var("TYYOJ_PODMAN_BIN") {
        let trimmed = bin.trim();
        if !trimmed.is_empty() && trimmed != "podman" && trimmed != "podman-remote" {
            return None;
        }
    }

    let in_container = Path::new("/run/.containerenv").exists();

    for key in [
        "PODMAN_SOCKET_PATH",
        "CONTAINER_HOST",
        "TYYOJ_PODMAN_SOCK",
        "PODMAN_SOCK",
    ] {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = trimmed.strip_prefix("unix://").unwrap_or(trimmed);
            if !normalized.is_empty() && normalized.starts_with('/') {
                let candidate = PathBuf::from(normalized);
                if in_container || candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }

    let std_sock = PathBuf::from("/run/podman/podman.sock");
    if std_sock.exists() {
        return Some(std_sock);
    }

    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let user_sock = PathBuf::from(trimmed).join("podman/podman.sock");
            if user_sock.exists() {
                return Some(user_sock);
            }
        }
    }

    if in_container { Some(std_sock) } else { None }
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

/// Decodes HTTP `Transfer-Encoding: chunked` framing safely.
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let rel_crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "Malformed HTTP chunk header".to_string())?;
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("Invalid HTTP chunk size '{}'", hex_part))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            out.extend_from_slice(&raw[pos..]);
            break;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

/// Decodes Docker/Podman compat 8-byte multiplexed log frames (`[type,0,0,0,len_be,data...]`)
/// with clean fallback to plain UTF-8 text when headers are absent.
pub fn decode_docker_log_stream(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let looks_multiplexed =
        raw.len() >= 8 && matches!(raw[0], 1..=3) && raw[1] == 0 && raw[2] == 0 && raw[3] == 0;
    if !looks_multiplexed {
        return String::from_utf8_lossy(raw).to_string();
    }

    let mut out = String::new();
    let mut pos = 0;
    while pos + 8 <= raw.len() {
        let stream_type = raw[pos];
        if !matches!(stream_type, 0..=3) || raw[pos + 1..pos + 4] != [0, 0, 0] {
            out.push_str(&String::from_utf8_lossy(&raw[pos..]));
            break;
        }
        let len =
            u32::from_be_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        pos += 8;
        if pos + len > raw.len() {
            out.push_str(&String::from_utf8_lossy(&raw[pos..]));
            break;
        }
        out.push_str(&String::from_utf8_lossy(&raw[pos..pos + len]));
        pos += len;
    }
    out
}

struct SocketHttpResponse {
    status: u16,
    body: Vec<u8>,
}

async fn socket_http_request(
    sock_path: &Path,
    method: &str,
    path: &str,
    json_body: Option<&Value>,
    step: &str,
    timeout: Duration,
) -> PodmanOpResult<SocketHttpResponse> {
    let sock_display = sock_path.display().to_string();
    let mut stream = tokio::time::timeout(SOCKET_CONNECT_TIMEOUT, UnixStream::connect(sock_path))
        .await
        .map_err(|_| Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "connect_podman_socket".to_string(),
            exit_code: None,
            stderr: format!("Timed out connecting to Podman Unix socket {}", sock_display),
            stdout: String::new(),
            admin_detail: format!("Timed out connecting to Podman Unix socket {}", sock_display),
            user_summary: "Could not reach container runtime daemon.".to_string(),
            hint: "Ensure podman.socket is running (`systemctl --user enable --now podman.socket`) and mounted `:rw` into tyyoj-backend.".to_string(),
        }))?
        .map_err(|e| {
            let hint = match e.kind() {
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                    "Enable rootless podman.socket on the host (`systemctl --user enable --now podman.socket`) and verify PODMAN_SOCK is mounted at /run/podman/podman.sock."
                }
                std::io::ErrorKind::PermissionDenied => {
                    "Verify permissions/UID mapping on the mounted Podman socket (/run/podman/podman.sock)."
                }
                _ => "Verify Podman Unix socket health and mount configuration.",
            };
            PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "connect_podman_socket".to_string(),
                exit_code: e.raw_os_error().map(i64::from),
                stderr: format!("{} ({})", e, sock_display),
                stdout: String::new(),
                admin_detail: format!("Podman Unix socket error at {}: {}", sock_display, e),
                user_summary: "Could not connect to container runtime socket.".to_string(),
                hint: hint.to_string(),
            }
        })?;

    let body_bytes = json_body
        .map(|v| serde_json::to_vec(v).unwrap_or_default())
        .unwrap_or_default();

    let mut req_head = format!(
        "{} {} HTTP/1.1\r\nHost: d\r\nConnection: close\r\nAccept: application/json\r\n",
        method, path
    );
    if json_body.is_some() {
        req_head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req_head.push_str("\r\n");

    let write_res = tokio::time::timeout(timeout, async {
        stream.write_all(req_head.as_bytes()).await?;
        if !body_bytes.is_empty() {
            stream.write_all(&body_bytes).await?;
        }
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await;

    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: step.to_string(),
                exit_code: e.raw_os_error().map(i64::from),
                stderr: e.to_string(),
                stdout: String::new(),
                admin_detail: format!("Failed writing HTTP request ({} {}): {}", method, path, e),
                user_summary: "Container runtime socket communication failed.".to_string(),
                hint: "Check Podman daemon logs (`journalctl --user -u podman`).".to_string(),
            }));
        }
        Err(_) => {
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: step.to_string(),
                exit_code: None,
                stderr: "Timed out sending request over Podman Unix socket".to_string(),
                stdout: String::new(),
                admin_detail: format!("Write timeout on {} {}", method, path),
                user_summary: "Container runtime request timed out.".to_string(),
                hint: "Check host load and Podman socket responsiveness.".to_string(),
            }));
        }
    }

    let mut raw = Vec::new();
    let read_res = tokio::time::timeout(timeout, async {
        let mut buf = [0u8; 8192];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_SOCKET_RESPONSE_BYTES {
                let take = MAX_SOCKET_RESPONSE_BYTES - raw.len();
                raw.extend_from_slice(&buf[..take]);
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: step.to_string(),
                exit_code: e.raw_os_error().map(i64::from),
                stderr: e.to_string(),
                stdout: String::new(),
                admin_detail: format!(
                    "Failed reading Podman response ({} {}): {}",
                    method, path, e
                ),
                user_summary: "Failed reading response from container runtime.".to_string(),
                hint: "Check Podman socket health.".to_string(),
            }));
        }
        Err(_) => {
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: step.to_string(),
                exit_code: None,
                stderr: "Timed out reading response from Podman Unix socket".to_string(),
                stdout: String::new(),
                admin_detail: format!("Read timeout on {} {}", method, path),
                user_summary: "Container runtime operation timed out.".to_string(),
                hint:
                    "If pulling an image for the first time, check network/registry connectivity."
                        .to_string(),
            }));
        }
    }

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: step.to_string(),
                exit_code: None,
                stderr: String::from_utf8_lossy(&raw).chars().take(400).collect(),
                stdout: String::new(),
                admin_detail: format!(
                    "Malformed Podman HTTP reply via socket on {} {}",
                    method, path
                ),
                user_summary: "Received invalid response from container runtime.".to_string(),
                hint: "Verify Podman service version and socket endpoint.".to_string(),
            })
        })?;

    let head_str = String::from_utf8_lossy(&raw[..split_pos]);
    let status_line = head_str.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    let is_chunked = head_str.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let raw_body = &raw[split_pos + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body).unwrap_or_else(|_| raw_body.to_vec())
    } else {
        raw_body.to_vec()
    };

    Ok(SocketHttpResponse { status, body })
}

fn extract_podman_error_message(body: &[u8]) -> String {
    if let Ok(val) = serde_json::from_slice::<Value>(body)
        && let Some(msg) = val
            .get("message")
            .or_else(|| val.get("cause"))
            .or_else(|| val.get("error"))
            .and_then(|v| v.as_str())
    {
        return redact_secrets(msg);
    }
    redact_secrets(String::from_utf8_lossy(body).trim())
}

fn parse_inspected_json(val: &Value) -> InspectedContainer {
    let id = val
        .get("Id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let state = val.get("State").unwrap_or(&Value::Null);
    let status = state
        .get("Status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let running = state
        .get("Running")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let restart_count = val
        .get("RestartCount")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let started_at = state
        .get("StartedAt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let finished_at = state
        .get("FinishedAt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let exit_code = state.get("ExitCode").and_then(|v| v.as_i64());
    let oom_killed = state
        .get("OOMKilled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let health = state
        .get("Health")
        .and_then(|h| h.get("Status"))
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();
    let state_error = state
        .get("Error")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let networks: Vec<String> = val
        .get("NetworkSettings")
        .and_then(|ns| ns.get("Networks"))
        .and_then(|m| m.as_object())
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default();
    let extra_hosts: Vec<String> = val
        .get("HostConfig")
        .and_then(|hc| hc.get("ExtraHosts"))
        .and_then(|arr| arr.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    InspectedContainer {
        id,
        status,
        running,
        restart_count,
        started_at,
        finished_at,
        exit_code,
        oom_killed,
        health,
        state_error,
        networks,
        extra_hosts,
    }
}

/// Checks Podman socket reachability (`GET /_ping`). Returns `Ok(())` on CLI mode if no socket configured.
pub async fn verify_podman_runtime_available(cli_bin: &str) -> PodmanOpResult<Option<PathBuf>> {
    if let Some(sock) = resolve_podman_socket_path() {
        let resp = socket_http_request(
            &sock,
            "GET",
            "/_ping",
            None,
            "connect_podman_socket",
            SOCKET_CONNECT_TIMEOUT,
        )
        .await?;
        if resp.status >= 400 {
            let err_txt = extract_podman_error_message(&resp.body);
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "ping_podman_socket".to_string(),
                exit_code: Some(i64::from(resp.status)),
                stderr: err_txt.clone(),
                stdout: String::new(),
                admin_detail: format!("Podman /_ping returned HTTP {}: {}", resp.status, err_txt),
                user_summary: "Container runtime socket check failed.".to_string(),
                hint: "Restart user podman.socket (`systemctl --user restart podman.socket`)."
                    .to_string(),
            }));
        }
        return Ok(Some(sock));
    }

    let bin = cli_bin.to_string();
    let check = tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .args(["info", "--format", "{{.Host.Hostname}}"])
            .output()
    })
    .await
    .map_err(|e| {
        Box::new(PodmanOpError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            step: "verify_podman_cli".to_string(),
            exit_code: None,
            stderr: e.to_string(),
            stdout: String::new(),
            admin_detail: format!("Blocking CLI task panicked: {}", e),
            user_summary: "Container runtime check failed.".to_string(),
            hint: "Check container runtime availability.".to_string(),
        })
    })?;

    match check {
        Ok(o) if o.status.success() => Ok(None),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
            Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "verify_podman_cli".to_string(),
                exit_code: o.status.code().map(i64::from),
                stderr: stderr.clone(),
                stdout: String::from_utf8_lossy(&o.stdout).trim().to_string(),
                admin_detail: format!("Podman CLI unavailable: {}", stderr),
                user_summary: "Container runtime CLI unavailable.".to_string(),
                hint: "Ensure podman / podman.socket is enabled on host.".to_string(),
            }))
        }
        Err(e) => Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "verify_podman_cli".to_string(),
            exit_code: e.raw_os_error().map(i64::from),
            stderr: e.to_string(),
            stdout: String::new(),
            admin_detail: format!("Podman CLI failed to execute: {}", e),
            user_summary: "Container runtime binary missing.".to_string(),
            hint: "Install podman-remote or mount /run/podman/podman.sock.".to_string(),
        })),
    }
}

/// Inspects a container cleanly via Unix socket API (with CLI fallback).
pub async fn inspect_container(
    cli_bin: &str,
    cname: &str,
) -> PodmanOpResult<Option<InspectedContainer>> {
    if let Some(sock) = resolve_podman_socket_path() {
        let path = format!("/containers/{}/json", percent_encode_component(cname));
        let resp = socket_http_request(
            &sock,
            "GET",
            &path,
            None,
            "inspect_container",
            SOCKET_OP_TIMEOUT,
        )
        .await?;
        if resp.status == 404 {
            return Ok(None);
        }
        if resp.status >= 400 {
            let msg = extract_podman_error_message(&resp.body);
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "inspect_container".to_string(),
                exit_code: Some(i64::from(resp.status)),
                stderr: msg.clone(),
                stdout: String::new(),
                admin_detail: format!("GET {} returned HTTP {}: {}", path, resp.status, msg),
                user_summary: "Failed querying container state.".to_string(),
                hint: "Check Podman socket health.".to_string(),
            }));
        }
        let val: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "inspect_container".to_string(),
                exit_code: None,
                stderr: e.to_string(),
                stdout: String::new(),
                admin_detail: format!("Failed decoding container inspect JSON: {}", e),
                user_summary: "Received invalid container metadata.".to_string(),
                hint: "Verify Podman API compatibility.".to_string(),
            })
        })?;
        return Ok(Some(parse_inspected_json(&val)));
    }

    let bin = cli_bin.to_string();
    let cname_owned = cname.to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .args([
                "inspect",
                &cname_owned,
                "--format",
                "{{.Id}}|{{.State.Status}}|{{.State.Running}}|{{.RestartCount}}|{{.State.StartedAt}}|{{.State.ExitCode}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.State.Error}}|{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}|{{range .HostConfig.ExtraHosts}}{{.}} {{end}}|{{.State.OOMKilled}}|{{.State.FinishedAt}}",
            ])
            .output()
    })
    .await
    .map_err(|e| Box::new(PodmanOpError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        step: "inspect_container".to_string(),
        exit_code: None,
        stderr: e.to_string(),
        stdout: String::new(),
        admin_detail: format!("Inspect task panicked: {}", e),
        user_summary: "Failed checking container status.".to_string(),
        hint: "Retry request.".to_string(),
    }))?;

    match out {
        Ok(o) if o.status.success() => {
            let line = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let parts: Vec<&str> = line.splitn(12, '|').collect();
            let id = parts.first().copied().unwrap_or("").to_string();
            let status = parts.get(1).copied().unwrap_or("unknown").to_string();
            let running = parts.get(2).copied().unwrap_or("false") == "true";
            let restart_count = parts
                .get(3)
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0);
            let started_at = parts.get(4).copied().unwrap_or("").to_string();
            let exit_code = parts.get(5).and_then(|s| s.trim().parse::<i64>().ok());
            let health = parts.get(6).copied().unwrap_or("none").to_string();
            let state_error = parts.get(7).copied().unwrap_or("").trim().to_string();
            let networks = parts
                .get(8)
                .copied()
                .unwrap_or("")
                .split_whitespace()
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            let extra_hosts = parts
                .get(9)
                .copied()
                .unwrap_or("")
                .split_whitespace()
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            let oom_killed = parts
                .get(10)
                .copied()
                .unwrap_or("false")
                .trim()
                .eq_ignore_ascii_case("true");
            let finished_at = parts.get(11).copied().unwrap_or("").trim().to_string();
            Ok(Some(InspectedContainer {
                id,
                status,
                running,
                restart_count,
                started_at,
                finished_at,
                exit_code,
                oom_killed,
                health,
                state_error,
                networks,
                extra_hosts,
            }))
        }
        _ => Ok(None),
    }
}

/// Container summary entry returned by Podman container listing.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PodmanContainerSummary {
    pub name: String,
    pub state: String,
    pub status: String,
    pub image: String,
    #[serde(skip_serializing)]
    pub labels: std::collections::BTreeMap<String, String>,
}

/// Returns true if the Podman container entry belongs to a TYYOJ judge runtime.
pub fn is_judge_container_summary(c: &PodmanContainerSummary) -> bool {
    let lname = c.name.to_ascii_lowercase();
    let limage = c.image.to_ascii_lowercase();
    lname.starts_with("tyyoj-judge")
        || limage.contains("tyyoj-judge")
        || c.labels
            .get("com.docker.compose.service")
            .is_some_and(|s| s.to_ascii_lowercase().contains("judge"))
        || c.labels
            .get("tyyoj.role")
            .is_some_and(|s| s.eq_ignore_ascii_case("judge"))
}

/// Returns true if the Podman container entry belongs to a managed Live Code IDE Runner.
pub fn is_ide_runner_container_summary(c: &PodmanContainerSummary) -> bool {
    let lname = c.name.to_ascii_lowercase();
    let limage = c.image.to_ascii_lowercase();
    lname.starts_with("tyyoj-ide-runner")
        || limage.contains("tyyoj-ide-runner")
        || c.labels
            .get("com.docker.compose.service")
            .is_some_and(|s| s.to_ascii_lowercase().contains("ide-runner"))
        || c.labels
            .get("tyyoj.role")
            .is_some_and(|s| s.eq_ignore_ascii_case("ide-runner"))
}

/// Lists container names cleanly via socket or CLI.
pub async fn list_running_container_names(cli_bin: &str) -> Vec<String> {
    if let Some(sock) = resolve_podman_socket_path()
        && let Ok(resp) = socket_http_request(
            &sock,
            "GET",
            "/containers/json",
            None,
            "list_containers",
            SOCKET_OP_TIMEOUT,
        )
        .await
        && resp.status < 400
        && let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&resp.body)
    {
        let mut names = Vec::new();
        for item in items {
            if let Some(arr) = item.get("Names").and_then(|v| v.as_array()) {
                for n in arr {
                    if let Some(s) = n.as_str() {
                        names.push(s.trim_start_matches('/').to_string());
                    }
                }
            }
        }
        return names;
    }

    let bin = cli_bin.to_string();
    tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .args(["ps", "--format", "{{.Names}}"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default()
}

fn extract_json_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|val| val.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn parse_container_summary_item(item: &Value) -> Option<PodmanContainerSummary> {
    let raw_name = item
        .get("Names")
        .and_then(|v| {
            if let Some(arr) = v.as_array() {
                arr.first().and_then(|n| n.as_str())
            } else {
                v.as_str()
            }
        })
        .unwrap_or("")
        .trim()
        .trim_start_matches('/');
    if raw_name.is_empty() {
        return None;
    }

    let state = match item.get("State") {
        Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
        Some(Value::Object(map)) => map
            .get("Status")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown")
            .trim()
            .to_ascii_lowercase(),
        _ => "unknown".to_string(),
    };
    let status = extract_json_str(item, "Status");
    let image = extract_json_str(item, "Image");

    let mut labels = std::collections::BTreeMap::new();
    if let Some(obj) = item.get("Labels").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(vs) = v.as_str() {
                labels.insert(k.clone(), vs.to_string());
            }
        }
    }

    Some(PodmanContainerSummary {
        name: raw_name.to_string(),
        state,
        status,
        image,
        labels,
    })
}

/// Lists all Podman containers (running + stopped/exited) via Unix socket or CLI fallback.
pub async fn list_all_containers(cli_bin: &str) -> PodmanOpResult<Vec<PodmanContainerSummary>> {
    if let Some(sock) = resolve_podman_socket_path() {
        let resp = socket_http_request(
            &sock,
            "GET",
            "/containers/json?all=true",
            None,
            "list_all_containers",
            SOCKET_OP_TIMEOUT,
        )
        .await?;
        if resp.status < 400 {
            let items: Vec<Value> = serde_json::from_slice(&resp.body).map_err(|e| {
                Box::new(PodmanOpError {
                    status: StatusCode::BAD_GATEWAY,
                    step: "list_all_containers".to_string(),
                    exit_code: Some(i64::from(resp.status)),
                    stderr: e.to_string(),
                    stdout: String::new(),
                    admin_detail: format!(
                        "Malformed JSON in Podman /containers/json?all=true response: {}",
                        e
                    ),
                    user_summary: "Phản hồi danh sách container Podman không hợp lệ.".to_string(),
                    hint: "Check Podman socket health.".to_string(),
                })
            })?;
            let mut list: Vec<PodmanContainerSummary> = items
                .iter()
                .filter_map(parse_container_summary_item)
                .collect();
            list.sort_by(|a, b| a.name.cmp(&b.name));
            return Ok(list);
        }
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "list_all_containers".to_string(),
            exit_code: Some(i64::from(resp.status)),
            stderr: extract_podman_error_message(&resp.body),
            stdout: String::new(),
            admin_detail: format!(
                "Podman /containers/json?all=true returned HTTP {}",
                resp.status
            ),
            user_summary: "Không thể liệt kê container Podman.".to_string(),
            hint: "Check Podman socket permissions.".to_string(),
        }));
    }

    let bin = cli_bin.to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .args(["ps", "-a", "--format", "json"])
            .output()
    })
    .await
    .map_err(|e| {
        Box::new(PodmanOpError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            step: "list_all_containers".to_string(),
            exit_code: None,
            stderr: e.to_string(),
            stdout: String::new(),
            admin_detail: format!("Failed joining podman ps blocking task: {}", e),
            user_summary: "Lỗi thực thi lệnh kiểm tra container Podman.".to_string(),
            hint: "Retry request.".to_string(),
        })
    })?
    .map_err(|e| {
        Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "list_all_containers".to_string(),
            exit_code: None,
            stderr: e.to_string(),
            stdout: String::new(),
            admin_detail: format!("Failed launching podman ps -a: {}", e),
            user_summary: "Không tìm thấy Podman CLI.".to_string(),
            hint: "Install Podman or configure PODMAN_SOCKET_PATH.".to_string(),
        })
    })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "list_all_containers".to_string(),
            exit_code: out.status.code().map(i64::from),
            stderr: stderr.clone(),
            stdout: String::new(),
            admin_detail: format!("podman ps -a failed: {}", stderr),
            user_summary: "Không thể liệt kê container Podman.".to_string(),
            hint: "Check rootless Podman runtime status.".to_string(),
        }));
    }

    let items: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap_or_default();
    let mut list: Vec<PodmanContainerSummary> = items
        .iter()
        .filter_map(parse_container_summary_item)
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(list)
}

/// Fetches the `TYYOJ_JUDGE_NAME` environment variable configured on an existing container, if readable.
pub async fn inspect_container_judge_env(cli_bin: &str, cname: &str) -> Option<String> {
    let raw_env: Vec<String> = if let Some(sock) = resolve_podman_socket_path() {
        let path = format!("/containers/{}/json", percent_encode_component(cname));
        let resp = socket_http_request(&sock, "GET", &path, None, "inspect_env", SOCKET_OP_TIMEOUT)
            .await
            .ok()?;
        if resp.status >= 400 {
            return None;
        }
        let body: Value = serde_json::from_slice(&resp.body).ok()?;
        body.get("Config")
            .and_then(|c| c.get("Env"))
            .and_then(|e| e.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        let bin = cli_bin.to_string();
        let name_owned = cname.to_string();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(&bin)
                .args([
                    "inspect",
                    &name_owned,
                    "--format",
                    "{{range .Config.Env}}{{println .}}{{end}}",
                ])
                .output()
        })
        .await
        .ok()?
        .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect()
    };

    for entry in raw_env {
        if let Some(val) = entry.strip_prefix("TYYOJ_JUDGE_NAME=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Fetches tail container logs via Unix socket API (multiplexed frame aware) or CLI fallback.
pub async fn fetch_container_logs(
    cli_bin: &str,
    cname: &str,
    tail: usize,
) -> PodmanOpResult<Vec<String>> {
    let text = if let Some(sock) = resolve_podman_socket_path() {
        let path = format!(
            "/containers/{}/logs?stdout=true&stderr=true&tail={}",
            percent_encode_component(cname),
            tail
        );
        let resp = socket_http_request(
            &sock,
            "GET",
            &path,
            None,
            "fetch_container_logs",
            SOCKET_OP_TIMEOUT,
        )
        .await?;
        if resp.status == 404 {
            return Ok(Vec::new());
        }
        if resp.status >= 400 {
            let msg = extract_podman_error_message(&resp.body);
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "fetch_container_logs".to_string(),
                exit_code: Some(i64::from(resp.status)),
                stderr: msg.clone(),
                stdout: String::new(),
                admin_detail: format!("GET {} returned HTTP {}: {}", path, resp.status, msg),
                user_summary: "Failed retrieving container logs.".to_string(),
                hint: "Check container status and Podman socket permissions.".to_string(),
            }));
        }
        decode_docker_log_stream(&resp.body)
    } else {
        let bin = cli_bin.to_string();
        let cname_owned = cname.to_string();
        let tail_str = tail.to_string();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(&bin)
                .args(["logs", "--tail", &tail_str, &cname_owned])
                .output()
        })
        .await
        .map_err(|e| {
            Box::new(PodmanOpError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                step: "fetch_container_logs".to_string(),
                exit_code: None,
                stderr: e.to_string(),
                stdout: String::new(),
                admin_detail: format!("Log task panicked: {}", e),
                user_summary: "Failed reading container logs.".to_string(),
                hint: "Retry request.".to_string(),
            })
        })?;
        match out {
            Ok(o) => {
                let mut combined = String::from_utf8_lossy(&o.stdout).to_string();
                let err_txt = String::from_utf8_lossy(&o.stderr);
                if !err_txt.is_empty() {
                    if !combined.is_empty() && !combined.ends_with('\n') {
                        combined.push('\n');
                    }
                    combined.push_str(&err_txt);
                }
                combined
            }
            Err(_) => String::new(),
        }
    };

    Ok(redact_secrets(&text)
        .lines()
        .take(tail)
        .map(|l| l.to_string())
        .collect())
}

async fn ensure_image_present(sock: &Path, image: &str) -> PodmanOpResult<()> {
    let check_path = format!("/images/{}/json", percent_encode_component(image));
    let check = socket_http_request(
        sock,
        "GET",
        &check_path,
        None,
        "verify_image",
        SOCKET_OP_TIMEOUT,
    )
    .await?;
    if check.status == 200 {
        return Ok(());
    }
    if check.status != 404 {
        let err = extract_podman_error_message(&check.body);
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "verify_image".to_string(),
            exit_code: Some(i64::from(check.status)),
            stderr: err.clone(),
            stdout: String::new(),
            admin_detail: format!(
                "Image inspect {} returned HTTP {}: {}",
                image, check.status, err
            ),
            user_summary: "Failed inspecting Cloudflared container image.".to_string(),
            hint: "Verify Podman image store and socket health.".to_string(),
        }));
    }

    let (repo, tag) = image.rsplit_once(':').unwrap_or((image, "latest"));
    let pull_path = format!(
        "/images/create?fromImage={}&tag={}",
        percent_encode_component(repo),
        percent_encode_component(tag)
    );
    let pull = socket_http_request(
        sock,
        "POST",
        &pull_path,
        None,
        "pull_image",
        SOCKET_PULL_TIMEOUT,
    )
    .await?;
    let body_txt = redact_secrets(&String::from_utf8_lossy(&pull.body));
    let has_pull_error = body_txt.lines().any(|line| {
        serde_json::from_str::<Value>(line)
            .ok()
            .is_some_and(|v| v.get("error").is_some() || v.get("errorDetail").is_some())
    });
    if pull.status >= 400 || has_pull_error {
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "pull_image".to_string(),
            exit_code: Some(i64::from(pull.status)),
            stderr: body_txt.clone(),
            stdout: String::new(),
            admin_detail: format!(
                "Failed pulling {}: HTTP {} {}",
                image, pull.status, body_txt
            ),
            user_summary: "Failed pulling Cloudflared container image.".to_string(),
            hint: format!(
                "Pre-pull `{}` on the host with `podman pull {}`.",
                image, image
            ),
        }));
    }
    Ok(())
}

async fn verify_network_exists(sock: &Path, network: &str) -> PodmanOpResult<()> {
    let net_path = format!("/networks/{}", percent_encode_component(network));
    let resp = socket_http_request(
        sock,
        "GET",
        &net_path,
        None,
        "verify_network",
        SOCKET_OP_TIMEOUT,
    )
    .await?;
    if resp.status == 200 {
        return Ok(());
    }
    if resp.status == 404 {
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "verify_network".to_string(),
            exit_code: Some(404),
            stderr: format!("Podman network '{}' not found", network),
            stdout: String::new(),
            admin_detail: format!(
                "Target Podman network '{}' does not exist on host socket",
                network
            ),
            user_summary: "Target container network was not found.".to_string(),
            hint: format!(
                "Ensure CLOUDFLARED_NETWORK points to Nginx's active network or create '{}'.",
                network
            ),
        }));
    }
    let msg = extract_podman_error_message(&resp.body);
    Err(Box::new(PodmanOpError {
        status: StatusCode::BAD_GATEWAY,
        step: "verify_network".to_string(),
        exit_code: Some(i64::from(resp.status)),
        stderr: msg.clone(),
        stdout: String::new(),
        admin_detail: format!(
            "Failed verifying network '{}': HTTP {} {}",
            network, resp.status, msg
        ),
        user_summary: "Failed verifying target container network.".to_string(),
        hint: "Check Podman network configuration.".to_string(),
    }))
}

async fn remove_existing_socket_container(sock: &Path, cname: &str) -> PodmanOpResult<()> {
    let enc = percent_encode_component(cname);
    let stop_path = format!("/containers/{}/stop?t=3", enc);
    let _ = socket_http_request(
        sock,
        "POST",
        &stop_path,
        None,
        "stop_container",
        SOCKET_OP_TIMEOUT,
    )
    .await;
    let rm_path = format!("/containers/{}?force=true", enc);
    let rm = socket_http_request(
        sock,
        "DELETE",
        &rm_path,
        None,
        "remove_container",
        SOCKET_OP_TIMEOUT,
    )
    .await?;
    if rm.status >= 400 && rm.status != 404 {
        let err = extract_podman_error_message(&rm.body);
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "remove_container".to_string(),
            exit_code: Some(i64::from(rm.status)),
            stderr: err.clone(),
            stdout: String::new(),
            admin_detail: format!(
                "Failed removing old container {}: HTTP {} {}",
                cname, rm.status, err
            ),
            user_summary: "Failed cleaning up previous Cloudflared container.".to_string(),
            hint: format!(
                "Remove stale container manually with `podman rm -f {}`.",
                cname
            ),
        }));
    }
    Ok(())
}

/// Shared lifecycle operation (`start` or `restart`) over Podman socket or CLI.
async fn existing_container_lifecycle_op(
    cli_bin: &str,
    cname: &str,
    action: &str,
    step: &str,
) -> PodmanOpResult<()> {
    if let Some(sock) = verify_podman_runtime_available(cli_bin).await? {
        let suffix = match action {
            "restart" => "/restart?t=3",
            "stop" => "/stop?t=5",
            _ => "/start",
        };
        let path = format!("/containers/{}{}", percent_encode_component(cname), suffix);
        let resp = socket_http_request(&sock, "POST", &path, None, step, SOCKET_OP_TIMEOUT).await?;
        if action == "stop" && resp.status == 304 {
            return Ok(());
        }
        if resp.status == 404 {
            let msg = extract_podman_error_message(&resp.body);
            return Err(Box::new(PodmanOpError {
                status: StatusCode::NOT_FOUND,
                step: step.to_string(),
                exit_code: Some(404),
                stderr: if msg.is_empty() {
                    format!("Container '{}' not found", cname)
                } else {
                    msg.clone()
                },
                stdout: String::new(),
                admin_detail: format!("POST {} returned HTTP 404: {}", path, msg),
                user_summary: format!("Container '{}' was not found.", cname),
                hint: "Verify container_name matches an existing Podman container.".to_string(),
            }));
        }
        if resp.status >= 400 {
            let msg = extract_podman_error_message(&resp.body);
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: step.to_string(),
                exit_code: Some(i64::from(resp.status)),
                stderr: msg.clone(),
                stdout: String::new(),
                admin_detail: format!("POST {} returned HTTP {}: {}", path, resp.status, msg),
                user_summary: format!("Failed to {} container '{}'.", action, cname),
                hint: "Inspect Podman logs and container permissions.".to_string(),
            }));
        }
        return Ok(());
    }

    let bin = cli_bin.to_string();
    let cname_owned = cname.to_string();
    let action_owned = action.to_string();
    let out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(&bin);
        if action_owned == "restart" {
            cmd.args(["restart", "-t", "3", &cname_owned]);
        } else if action_owned == "stop" {
            cmd.args(["stop", "--ignore", "-t", "5", &cname_owned]);
        } else {
            cmd.args(["start", &cname_owned]);
        }
        cmd.output()
    })
    .await
    .map_err(|e| {
        Box::new(PodmanOpError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            step: step.to_string(),
            exit_code: None,
            stderr: e.to_string(),
            stdout: String::new(),
            admin_detail: format!("Podman CLI task panicked: {}", e),
            user_summary: "Container lifecycle task failed.".to_string(),
            hint: "Retry request.".to_string(),
        })
    })?;

    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let low = stderr.to_ascii_lowercase();
            let is_missing =
                low.contains("no such container") || low.contains("no container with name");
            Err(Box::new(PodmanOpError {
                status: if is_missing {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::BAD_GATEWAY
                },
                step: step.to_string(),
                exit_code: o.status.code().map(i64::from),
                stderr: redact_secrets(&stderr),
                stdout: String::from_utf8_lossy(&o.stdout).trim().to_string(),
                admin_detail: format!(
                    "Podman {} {} failed: {}",
                    action,
                    cname,
                    redact_secrets(&stderr)
                ),
                user_summary: if is_missing {
                    format!("Container '{}' was not found.", cname)
                } else {
                    format!("Failed to {} container '{}'.", action, cname)
                },
                hint: "Verify container_name and Podman runtime status.".to_string(),
            }))
        }
        Err(e) => Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: step.to_string(),
            exit_code: e.raw_os_error().map(i64::from),
            stderr: e.to_string(),
            stdout: String::new(),
            admin_detail: format!("Failed executing Podman CLI: {}", e),
            user_summary: "Container runtime binary missing.".to_string(),
            hint: "Ensure podman is installed or podman.sock is mounted.".to_string(),
        })),
    }
}

/// Starts an existing stopped/exited/created container via Podman socket API or CLI fallback.
pub async fn start_existing_container(cli_bin: &str, cname: &str) -> PodmanOpResult<()> {
    existing_container_lifecycle_op(cli_bin, cname, "start", "start_container").await
}

/// Restarts an existing container via Podman socket API or CLI fallback.
pub async fn restart_existing_container(cli_bin: &str, cname: &str) -> PodmanOpResult<()> {
    existing_container_lifecycle_op(cli_bin, cname, "restart", "restart_container").await
}

/// Stops an existing container cleanly via Podman socket API or CLI fallback.
pub async fn stop_existing_container(cli_bin: &str, cname: &str) -> PodmanOpResult<()> {
    existing_container_lifecycle_op(cli_bin, cname, "stop", "stop_container").await
}

/// Stops and removes `cname` via Unix socket (with CLI fallback).
pub async fn stop_and_remove_container(cli_bin: &str, cname: &str) -> PodmanOpResult<()> {
    if let Some(sock) = verify_podman_runtime_available(cli_bin).await? {
        return remove_existing_socket_container(&sock, cname).await;
    }
    let bin = cli_bin.to_string();
    let cname_owned = cname.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        Command::new(&bin).args(["rm", "-f", &cname_owned]).output()
    })
    .await;
    Ok(())
}

/// Parameters for provisioning a 1-to-1 managed Podman worker container (Judge or IDE Runner).
#[derive(Debug, Clone)]
pub struct ManagedContainerSpec {
    pub container_name: String,
    pub role: String,
    pub entity_id: i32,
    pub entity_name: String,
    pub image: String,
    pub network: String,
    pub network_internal: bool,
    pub env_vars: Vec<String>,
    pub binds: Vec<String>,
    pub memory_limit_mb: i32,
    pub cpu_limit: f64,
    pub pids_limit: i32,
    pub cap_drop: Vec<String>,
    pub cap_add: Vec<String>,
    pub security_opt: Vec<String>,
    pub read_only_rootfs: bool,
    pub tmpfs_mounts: Vec<(String, String)>,
}

/// Returns raw inspected container JSON (`GET /containers/{id}/json`), if present.
pub async fn inspect_container_raw_json(cli_bin: &str, cname: &str) -> Option<Value> {
    if let Some(sock) = resolve_podman_socket_path() {
        let path = format!("/containers/{}/json", percent_encode_component(cname));
        let resp =
            socket_http_request(&sock, "GET", &path, None, "inspect_raw", SOCKET_OP_TIMEOUT)
                .await
                .ok()?;
        if resp.status >= 400 {
            return None;
        }
        return serde_json::from_slice::<Value>(&resp.body).ok();
    }
    let bin = cli_bin.to_string();
    let cname_owned = cname.to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .args(["inspect", &cname_owned])
            .output()
    })
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: Value = serde_json::from_slice(&out.stdout).ok()?;
    if let Some(arr) = val.as_array() {
        arr.first().cloned()
    } else {
        Some(val)
    }
}

/// Extracts an environment variable value from an existing container's `.Config.Env`.
pub async fn inspect_container_env_value(
    cli_bin: &str,
    cname: &str,
    key: &str,
) -> Option<String> {
    let raw = inspect_container_raw_json(cli_bin, cname).await?;
    let prefix = format!("{key}=");
    let arr = raw.get("Config")?.get("Env")?.as_array()?;
    for item in arr {
        if let Some(entry) = item.as_str()
            && let Some(val) = entry.strip_prefix(&prefix)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Inspects a local image's immutable ID/digest so upgrades detect rebuilt or pulled `:latest` tags.
pub async fn inspect_local_image_id(cli_bin: &str, image: &str) -> Option<String> {
    if let Some(sock) = resolve_podman_socket_path() {
        let path = format!("/images/{}/json", percent_encode_component(image));
        let resp =
            socket_http_request(&sock, "GET", &path, None, "inspect_image", SOCKET_OP_TIMEOUT)
                .await
                .ok()?;
        if resp.status == 200 {
            let val: Value = serde_json::from_slice(&resp.body).ok()?;
            if let Some(id) = val.get("Id").and_then(|v| v.as_str()) {
                return Some(id.to_string());
            }
        }
        return None;
    }
    let bin = cli_bin.to_string();
    let img_owned = image.to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .args(["image", "inspect", "--format", "{{.Id}}", &img_owned])
            .output()
    })
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Inspects the running backend container via socket/CLI to discover host volume for `/var/problems`.
pub async fn resolve_backend_problems_volume(cli_bin: &str) -> String {
    if let Ok(raw) = std::env::var("TYYOJ_PROBLEMS_VOLUME") {
        let sanitized = sanitize_env_value("TYYOJ_PROBLEMS_VOLUME", Some(&raw), "");
        if !sanitized.is_empty() {
            return sanitized;
        }
    }
    if Path::new("/run/.containerenv").exists() {
        let mut candidates = Vec::new();
        if let Ok(h) = std::env::var("HOSTNAME") {
            let t = h.trim();
            if !t.is_empty() {
                candidates.push(t.to_string());
            }
        }
        for preset in ["tyyoj-backend-prod", "tyyoj-backend", "tyyoj-backend-test"] {
            if !candidates.iter().any(|c| c == preset) {
                candidates.push(preset.to_string());
            }
        }
        for cname in candidates {
            if let Some(raw) = inspect_container_raw_json(cli_bin, &cname).await
                && let Some(mounts) = raw.get("Mounts").and_then(|m| m.as_array())
            {
                for m in mounts {
                    let dest = m
                        .get("Destination")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim_end_matches('/');
                    if dest == "/var/problems" {
                        if let Some(name) = m.get("Name").and_then(|v| v.as_str())
                            && !name.trim().is_empty()
                        {
                            return name.trim().to_string();
                        }
                        if let Some(src) = m.get("Source").and_then(|v| v.as_str())
                            && !src.trim().is_empty()
                        {
                            return src.trim().to_string();
                        }
                    }
                }
            }
        }
    }
    "tyyoj_problems_data".to_string()
}

/// Inspects the running backend container via socket/CLI to discover primary bridge network.
pub async fn resolve_backend_network(cli_bin: &str) -> String {
    let default_net = if let Ok(env_val) = std::env::var("TYYOJ_ENV")
        && env_val.trim().eq_ignore_ascii_case("test")
    {
        "tyyoj-net-test"
    } else {
        "tyyoj-net-prod"
    };
    if let Ok(explicit) = std::env::var("TYYOJ_PROD_NETWORK")
        && !explicit.trim().is_empty()
    {
        return resolve_sanitized_network_name("TYYOJ_PROD_NETWORK", Some(&explicit), default_net);
    }
    if Path::new("/run/.containerenv").exists() {
        for preset in ["tyyoj-net-prod", "tyyoj-net", "tyyoj-net-test"] {
            if let Some(raw) = inspect_container_raw_json(cli_bin, "tyyoj-backend-prod").await
                && let Some(nets) = raw
                    .get("NetworkSettings")
                    .and_then(|n| n.get("Networks"))
                    .and_then(|m| m.as_object())
                && nets.contains_key(preset)
            {
                return preset.to_string();
            }
        }
    }
    default_net.to_string()
}

async fn ensure_socket_network(sock: &Path, network: &str, internal: bool) -> PodmanOpResult<()> {
    if !is_valid_podman_network_name(network) {
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_REQUEST,
            step: "validate_network".to_string(),
            exit_code: None,
            stderr: format!("Invalid Podman network name: {network}"),
            stdout: String::new(),
            admin_detail: format!("Refusing to create invalid Podman network '{network}'"),
            user_summary: format!("Invalid Podman network name '{network}'."),
            hint: "Set TYYOJ_IDE_NETWORK / TYYOJ_PROD_NETWORK to a concrete [a-zA-Z0-9][a-zA-Z0-9_.-]* name.".to_string(),
        }));
    }
    let check_path = format!("/networks/{}", percent_encode_component(network));
    let check = socket_http_request(
        sock,
        "GET",
        &check_path,
        None,
        "verify_network",
        SOCKET_OP_TIMEOUT,
    )
    .await?;
    if check.status == 200 {
        return Ok(());
    }
    if check.status != 404 {
        let msg = extract_podman_error_message(&check.body);
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "verify_network".to_string(),
            exit_code: Some(i64::from(check.status)),
            stderr: msg.clone(),
            stdout: String::new(),
            admin_detail: format!("GET {} failed: HTTP {} {}", check_path, check.status, msg),
            user_summary: format!("Failed verifying Podman network '{}'.", network),
            hint: "Verify Podman daemon permissions and networks.".to_string(),
        }));
    }
    let body = json!({
        "Name": network,
        "Driver": "bridge",
        "Internal": internal,
    });
    let created = socket_http_request(
        sock,
        "POST",
        "/networks/create",
        Some(&body),
        "create_network",
        SOCKET_OP_TIMEOUT,
    )
    .await?;
    if created.status >= 400 && created.status != 409 {
        let msg = extract_podman_error_message(&created.body);
        return Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "create_network".to_string(),
            exit_code: Some(i64::from(created.status)),
            stderr: msg.clone(),
            stdout: String::new(),
            admin_detail: format!("POST /networks/create returned HTTP {}: {}", created.status, msg),
            user_summary: format!("Failed creating Podman network '{}'.", network),
            hint: "Create the Podman network manually or check socket permissions.".to_string(),
        }));
    }
    Ok(())
}

/// Provisions a 1-to-1 managed Podman worker container with explicit resource limits and labels.
///
/// Requires the image to exist locally (no implicit remote registry pull during creation) and sets
/// `RestartPolicy: no` so crash circuit-breaking remains under backend watchdog control.
pub async fn provision_managed_container(
    cli_bin: &str,
    spec: &ManagedContainerSpec,
    start_immediately: bool,
) -> PodmanOpResult<()> {
    let maybe_sock = verify_podman_runtime_available(cli_bin).await?;

    if let Some(sock) = maybe_sock {
        // Require local image without pulling remote tags silently.
        let check_path = format!("/images/{}/json", percent_encode_component(&spec.image));
        let img_check = socket_http_request(
            &sock,
            "GET",
            &check_path,
            None,
            "verify_image",
            SOCKET_OP_TIMEOUT,
        )
        .await?;
        if img_check.status != 200 {
            let msg = extract_podman_error_message(&img_check.body);
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "verify_image".to_string(),
                exit_code: Some(i64::from(img_check.status)),
                stderr: msg,
                stdout: String::new(),
                admin_detail: format!("Required local image '{}' is not present in Podman store", spec.image),
                user_summary: format!("Local container image '{}' was not found.", spec.image),
                hint: format!("Pull or build '{}' and retry.", spec.image),
            }));
        }

        ensure_socket_network(&sock, &spec.network, spec.network_internal).await?;
        remove_existing_socket_container(&sock, &spec.container_name).await?;

        let mem_bytes = i64::from(spec.memory_limit_mb.clamp(128, 131072)) * 1024 * 1024;
        let nano_cpus = (spec.cpu_limit.clamp(0.25, 64.0) * 1_000_000_000.0).round() as i64;
        let pids = i64::from(spec.pids_limit.clamp(32, 8192));

        let mut labels = serde_json::Map::new();
        labels.insert("tyyoj.managed".into(), json!("true"));
        labels.insert("tyyoj.role".into(), json!(spec.role));
        labels.insert("tyyoj.entity_id".into(), json!(spec.entity_id.to_string()));
        labels.insert("tyyoj.entity_name".into(), json!(spec.entity_name));

        let mut tmpfs = serde_json::Map::new();
        for (path, opts) in &spec.tmpfs_mounts {
            tmpfs.insert(path.clone(), json!(opts));
        }

        let mut endpoints_config = serde_json::Map::new();
        endpoints_config.insert(spec.network.clone(), json!({}));

        let create_body = json!({
            "Image": spec.image,
            "Env": spec.env_vars,
            "Labels": labels,
            "HostConfig": {
                "RestartPolicy": { "Name": "no" },
                "Memory": mem_bytes,
                "MemorySwap": mem_bytes,
                "NanoCpus": nano_cpus,
                "PidsLimit": pids,
                "ReadonlyRootfs": spec.read_only_rootfs,
                "Tmpfs": tmpfs,
                "CapDrop": spec.cap_drop,
                "CapAdd": spec.cap_add,
                "SecurityOpt": spec.security_opt,
                "Binds": spec.binds,
                "NetworkMode": spec.network,
            },
            "NetworkingConfig": {
                "EndpointsConfig": endpoints_config
            }
        });

        let create_path = format!(
            "/containers/create?name={}",
            percent_encode_component(&spec.container_name)
        );
        let created = socket_http_request(
            &sock,
            "POST",
            &create_path,
            Some(&create_body),
            "create_container",
            SOCKET_OP_TIMEOUT,
        )
        .await?;
        if created.status >= 400 {
            let err = extract_podman_error_message(&created.body);
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "create_container".to_string(),
                exit_code: Some(i64::from(created.status)),
                stderr: err.clone(),
                stdout: String::new(),
                admin_detail: format!("POST {} failed (HTTP {}): {}", create_path, created.status, err),
                user_summary: format!("Failed creating container '{}'.", spec.container_name),
                hint: "Check Podman storage, cgroups v2, and SELinux/AppArmor settings.".to_string(),
            }));
        }

        if start_immediately {
            let start_path = format!(
                "/containers/{}/start",
                percent_encode_component(&spec.container_name)
            );
            let started = socket_http_request(
                &sock,
                "POST",
                &start_path,
                None,
                "start_container",
                SOCKET_OP_TIMEOUT,
            )
            .await?;
            if started.status >= 400 {
                let err = extract_podman_error_message(&started.body);
                return Err(Box::new(PodmanOpError {
                    status: StatusCode::BAD_GATEWAY,
                    step: "start_container".to_string(),
                    exit_code: Some(i64::from(started.status)),
                    stderr: err.clone(),
                    stdout: String::new(),
                    admin_detail: format!("POST {} failed (HTTP {}): {}", start_path, started.status, err),
                    user_summary: format!("Failed starting container '{}'.", spec.container_name),
                    hint: "Inspect container logs and verify resource limits.".to_string(),
                }));
            }
        }
        return Ok(());
    }

    // CLI fallback path when Podman Unix socket is unavailable (e.g. host/mocked tests)
    let bin = cli_bin.to_string();
    let spec_c = spec.clone();
    let out = tokio::task::spawn_blocking(move || {
        let _ = Command::new(&bin)
            .args(["rm", "-f", &spec_c.container_name])
            .output();
        if !Command::new(&bin)
            .args(["network", "exists", &spec_c.network])
            .status()
            .is_ok_and(|s| s.success())
        {
            let mut net_args = vec!["network", "create"];
            if spec_c.network_internal {
                net_args.push("--internal");
            }
            net_args.push(&spec_c.network);
            let _ = Command::new(&bin).args(&net_args).output();
        }
        let subcmd = if start_immediately { "run" } else { "create" };
        let mut args: Vec<String> = vec![
            subcmd.into(),
        ];
        if start_immediately {
            args.push("-d".into());
        }
        args.extend([
            "--name".into(),
            spec_c.container_name.clone(),
            "--pull=never".into(),
            "--restart=no".into(),
            "--memory".into(),
            format!("{}m", spec_c.memory_limit_mb.clamp(128, 131072)),
            "--cpus".into(),
            format!("{:.2}", spec_c.cpu_limit.clamp(0.25, 64.0)),
            "--pids-limit".into(),
            spec_c.pids_limit.clamp(32, 8192).to_string(),
            "--label".into(),
            "tyyoj.managed=true".into(),
            "--label".into(),
            format!("tyyoj.role={}", spec_c.role),
            "--label".into(),
            format!("tyyoj.entity_id={}", spec_c.entity_id),
            "--label".into(),
            format!("tyyoj.entity_name={}", spec_c.entity_name),
            "--network".into(),
            spec_c.network.clone(),
        ]);
        if spec_c.read_only_rootfs {
            args.push("--read-only".into());
        }
        for (path, opts) in &spec_c.tmpfs_mounts {
            args.push("--tmpfs".into());
            args.push(format!("{path}:{opts}"));
        }
        for cap in &spec_c.cap_drop {
            args.push("--cap-drop".into());
            args.push(cap.clone());
        }
        for cap in &spec_c.cap_add {
            args.push("--cap-add".into());
            args.push(cap.clone());
        }
        for opt in &spec_c.security_opt {
            args.push("--security-opt".into());
            args.push(opt.clone());
        }
        for b in &spec_c.binds {
            args.push("-v".into());
            args.push(b.clone());
        }
        for e in &spec_c.env_vars {
            args.push("-e".into());
            args.push(e.clone());
        }
        args.push(spec_c.image.clone());
        Command::new(&bin).args(&args).output()
    })
    .await
    .map_err(|e| Box::new(PodmanOpError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        step: "create_container".to_string(),
        exit_code: None,
        stderr: e.to_string(),
        stdout: String::new(),
        admin_detail: format!("Container CLI task failed: {}", e),
        user_summary: "Container provisioning failed.".to_string(),
        hint: "Retry request.".to_string(),
    }))?;

    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            let stderr = redact_secrets(String::from_utf8_lossy(&o.stderr).trim());
            Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "create_container".to_string(),
                exit_code: o.status.code().map(i64::from),
                stderr: stderr.clone(),
                stdout: String::new(),
                admin_detail: format!("Podman create/run '{}' failed: {}", spec.container_name, stderr),
                user_summary: format!("Failed provisioning container '{}'.", spec.container_name),
                hint: "Check local image availability and Podman runtime logs.".to_string(),
            }))
        }
        Err(e) => Err(Box::new(PodmanOpError {
            status: StatusCode::BAD_GATEWAY,
            step: "create_container".to_string(),
            exit_code: e.raw_os_error().map(i64::from),
            stderr: e.to_string(),
            stdout: String::new(),
            admin_detail: format!("Failed launching Podman CLI: {}", e),
            user_summary: "Container runtime unavailable.".to_string(),
            hint: "Ensure podman is installed or podman.sock is mounted.".to_string(),
        })),
    }
}

/// Reconciles `tyyoj-cloudflared`: verifies runtime socket/image/network, recreates
/// hardened container, starts it, and checks that it stays running (`!exited`).
pub async fn provision_and_start_cloudflared(
    cli_bin: &str,
    spec: CloudflaredRunSpec,
) -> PodmanOpResult<()> {
    let maybe_sock = verify_podman_runtime_available(cli_bin).await?;

    if let Some(sock) = maybe_sock {
        ensure_image_present(&sock, &spec.image).await?;
        verify_network_exists(&sock, &spec.network).await?;
        remove_existing_socket_container(&sock, &spec.container_name).await?;

        let mut exposed_ports = serde_json::Map::new();
        if spec.metrics_enabled {
            let port_proto = [spec.metrics_port.to_string(), "/tcp".to_string()].concat();
            exposed_ports.insert(port_proto, json!({}));
        }
        let mut endpoints_config = serde_json::Map::new();
        endpoints_config.insert(spec.network.clone(), json!({}));

        let extra_hosts: Vec<String> = spec.add_host.iter().cloned().collect();
        let create_body = json!({
            "Image": spec.image,
            "User": "0:0",
            "Cmd": spec.cmd_args,
            "Env": spec.env_vars,
            "ExposedPorts": exposed_ports,
            "HostConfig": {
                "RestartPolicy": { "Name": "unless-stopped" },
                "ReadonlyRootfs": true,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges"],
                "Binds": [spec.volume_bind],
                "ExtraHosts": extra_hosts,
                "NetworkMode": spec.network,
            },
            "NetworkingConfig": {
                "EndpointsConfig": endpoints_config
            }
        });

        let create_path = format!(
            "/containers/create?name={}",
            percent_encode_component(&spec.container_name)
        );
        let created = socket_http_request(
            &sock,
            "POST",
            &create_path,
            Some(&create_body),
            "create_container",
            SOCKET_OP_TIMEOUT,
        )
        .await?;
        if created.status >= 400 {
            let err = extract_podman_error_message(&created.body);
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "create_container".to_string(),
                exit_code: Some(i64::from(created.status)),
                stderr: err.clone(),
                stdout: String::new(),
                admin_detail: format!(
                    "POST {} returned HTTP {}: {}",
                    create_path, created.status, err
                ),
                user_summary: "Failed creating Cloudflared container.".to_string(),
                hint: "Check volume bind mount, network name, and security options.".to_string(),
            }));
        }

        let start_path = format!(
            "/containers/{}/start",
            percent_encode_component(&spec.container_name)
        );
        let started = socket_http_request(
            &sock,
            "POST",
            &start_path,
            None,
            "start_container",
            SOCKET_OP_TIMEOUT,
        )
        .await?;
        if started.status >= 400 {
            let err = extract_podman_error_message(&started.body);
            let tail = fetch_container_logs(cli_bin, &spec.container_name, 30)
                .await
                .unwrap_or_default()
                .join("\n");
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "start_container".to_string(),
                exit_code: Some(i64::from(started.status)),
                stderr: if tail.is_empty() {
                    err.clone()
                } else {
                    format!("{}\n{}", err, tail)
                },
                stdout: String::new(),
                admin_detail: format!(
                    "POST {} failed (HTTP {}): {}",
                    start_path, started.status, err
                ),
                user_summary: "Failed starting Cloudflared container.".to_string(),
                hint: "Inspect container stderr logs and verify TUNNEL_TOKEN / credentials."
                    .to_string(),
            }));
        }
    } else {
        // Host CLI fallback path
        let bin = cli_bin.to_string();
        let spec_clone = spec.clone();
        let cli_out = tokio::task::spawn_blocking(move || {
            let _ = Command::new(&bin)
                .args(["rm", "-f", &spec_clone.container_name])
                .output();
            let mut args: Vec<String> = vec![
                "run".into(),
                "-d".into(),
                "--name".into(),
                spec_clone.container_name.clone(),
                "--restart=unless-stopped".into(),
                "--user".into(),
                "0:0".into(),
                "--cap-drop=ALL".into(),
                "--security-opt=no-new-privileges".into(),
                "--read-only".into(),
                "--network".into(),
                spec_clone.network.clone(),
            ];
            if let Some(ref host_map) = spec_clone.add_host {
                args.push("--add-host".into());
                args.push(host_map.clone());
            }
            args.push("-v".into());
            args.push(spec_clone.volume_bind.clone());
            if spec_clone.metrics_enabled {
                args.push("--expose".into());
                args.push(spec_clone.metrics_port.to_string());
            }
            for env_kv in &spec_clone.env_vars {
                args.push("-e".into());
                args.push(env_kv.clone());
            }
            args.push(spec_clone.image.clone());
            args.extend(spec_clone.cmd_args.clone());
            Command::new(&bin).args(&args).output()
        })
        .await
        .map_err(|e| {
            Box::new(PodmanOpError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                step: "run_podman_cli".to_string(),
                exit_code: None,
                stderr: e.to_string(),
                stdout: String::new(),
                admin_detail: format!("Podman CLI task panicked: {}", e),
                user_summary: "Cloudflared container provisioning panicked.".to_string(),
                hint: "Retry request.".to_string(),
            })
        })?;

        match cli_out {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let stderr = redact_secrets(String::from_utf8_lossy(&o.stderr).trim());
                let stdout = redact_secrets(String::from_utf8_lossy(&o.stdout).trim());
                return Err(Box::new(PodmanOpError {
                    status: StatusCode::BAD_GATEWAY,
                    step: "run_podman_cli".to_string(),
                    exit_code: o.status.code().map(i64::from),
                    stderr: stderr.clone(),
                    stdout,
                    admin_detail: format!(
                        "Podman CLI could not start {}: {}",
                        spec.container_name, stderr
                    ),
                    user_summary: "Failed to start Cloudflared container.".to_string(),
                    hint: "Verify network, volume path, and image availability.".to_string(),
                }));
            }
            Err(e) => {
                return Err(Box::new(PodmanOpError {
                    status: StatusCode::BAD_GATEWAY,
                    step: "run_podman_cli".to_string(),
                    exit_code: e.raw_os_error().map(i64::from),
                    stderr: e.to_string(),
                    stdout: String::new(),
                    admin_detail: format!("Failed invoking Podman CLI: {}", e),
                    user_summary: "Container runtime binary execution failed.".to_string(),
                    hint: "Verify podman-remote or /run/podman/podman.sock mount.".to_string(),
                }));
            }
        }
    }

    // Wait briefly and verify container did not crash or restart-loop immediately (e.g., invalid tunnel token)
    tokio::time::sleep(Duration::from_millis(450)).await;
    if let Some(insp) = inspect_container(cli_bin, &spec.container_name).await? {
        let logs = fetch_container_logs(cli_bin, &spec.container_name, 40)
            .await
            .unwrap_or_default();
        let fatal_log = logs.iter().any(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("provided tunnel token is not valid")
                || low.contains("tunnel run --help")
                || low.contains("failed to load credentials")
                || low.contains("unmarshal")
                || low.contains("no such file or directory")
        });
        if !insp.running || insp.restart_count > 0 || fatal_log {
            let tail = logs.join("\n");
            let combined_err = if insp.state_error.is_empty() {
                tail.clone()
            } else if tail.is_empty() {
                insp.state_error.clone()
            } else {
                format!("{}\n{}", insp.state_error, tail)
            };
            return Err(Box::new(PodmanOpError {
                status: StatusCode::BAD_GATEWAY,
                step: "verify_container_running".to_string(),
                exit_code: insp.exit_code.filter(|&c| c != 0).or(Some(1)),
                stderr: redact_secrets(&combined_err),
                stdout: String::new(),
                admin_detail: format!(
                    "Container '{}' crashed or restart-looped on startup (status={}, restarts={}, exit_code={:?}): {}",
                    spec.container_name,
                    insp.status,
                    insp.restart_count,
                    insp.exit_code,
                    redact_secrets(&combined_err)
                ),
                user_summary: "Cloudflare Tunnel container exited or failed startup validation.".to_string(),
                hint: "Verify your Zero Trust TUNNEL_TOKEN or credentials.json is valid and tunnel ingress points to http://tyyoj-nginx:7729.".to_string(),
            }));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_http_chunked_transfer_cleanly() {
        let payload = b"10\r\n{\"status\":\"ok\"}\n\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(payload).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "{\"status\":\"ok\"}\n");
    }

    #[test]
    fn decodes_multiplexed_docker_log_frames_and_plain_text() {
        let msg = b"INF Tunnel started\n";
        let mut framed = vec![2, 0, 0, 0];
        framed.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        framed.extend_from_slice(msg);
        assert_eq!(decode_docker_log_stream(&framed), "INF Tunnel started\n");
        assert_eq!(decode_docker_log_stream(b"plain line\n"), "plain line\n");
    }

    #[test]
    fn sanitizes_unexpanded_network_and_image_placeholders() {
        assert_eq!(
            resolve_sanitized_network_name(
                "TYYOJ_IDE_NETWORK",
                Some("${TYYOJ_IDE_NETWORK:-tyyoj-ide-net}"),
                "tyyoj-ide-net",
            ),
            "tyyoj-ide-net"
        );
        assert_eq!(
            resolve_sanitized_network_name(
                "TYYOJ_PROD_NETWORK",
                Some("${TYYOJ_PROD_NETWORK:-tyyoj-net-prod}"),
                "tyyoj-net-prod",
            ),
            "tyyoj-net-prod"
        );
        assert_eq!(
            sanitize_env_value(
                "TYYOJ_IDE_RUNNER_IMAGE",
                Some("${TYYOJ_IDE_RUNNER_IMAGE:-localhost/tyyoj-ide-runner:latest}"),
                "localhost/tyyoj-ide-runner:latest",
            ),
            "localhost/tyyoj-ide-runner:latest"
        );
    }

    #[test]
    fn rejects_invalid_network_names_and_preserves_valid_custom_names() {
        for bad in ["bad name!", "", "${UNSET}", "\"${UNSET}\"", "-leading-dash"] {
            assert_eq!(
                resolve_sanitized_network_name("TYYOJ_IDE_NETWORK", Some(bad), "tyyoj-ide-net"),
                "tyyoj-ide-net"
            );
        }
        assert_eq!(
            resolve_sanitized_network_name(
                "TYYOJ_IDE_NETWORK",
                Some("  \"custom-ide-net_1\"  "),
                "tyyoj-ide-net",
            ),
            "custom-ide-net_1"
        );
    }
}
