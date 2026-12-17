//! Shared Podman CLI runtime inspection and container provisioning helpers.

use std::path::Path;
use std::process::Command;

/// Canonical locally qualified image tag required for judge worker containers.
pub const QUALIFIED_JUDGE_IMAGE: &str = "localhost/tyyoj-judge:latest";

/// Result of inspecting Podman runtime metadata and optionally launching a judge container.
#[derive(Debug, Clone)]
pub struct JudgeProvisionOutcome {
    /// Whether the `tyyoj-judge-<name>` container was launched successfully.
    pub container_provisioned: bool,
    /// Target Podman container name (`tyyoj-judge-<name>`).
    pub container_name: String,
    /// Actionable error diagnostic when auto-provisioning failed or was skipped on error.
    pub container_error: Option<String>,
    /// Copy-paste-safe manual `podman run` snippet using qualified `localhost/tyyoj-judge:latest`.
    pub podman_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RuntimeNetworkTarget {
    network_arg: String,
    bridge_host: String,
    bridge_port: String,
}

/// Resolves the Podman CLI binary path (`TYYOJ_PODMAN_BIN` or `"podman"`).
pub fn podman_bin() -> String {
    super::podman_socket::resolve_sanitized_env("TYYOJ_PODMAN_BIN", "podman")
}

/// Returns the deterministic Podman container name for a judge (`tyyoj-judge-<name>`).
pub fn judge_container_name(judge_name: &str) -> String {
    format!("tyyoj-judge-{}", judge_name)
}

/// Resolved Podman network and extra-host configuration for `tyyoj-cloudflared`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflaredNetworkTarget {
    /// Target Podman network name passed to `--network`.
    pub network: String,
    /// Networks attached to the active Nginx container, if one is running in Podman.
    pub nginx_networks: Vec<String>,
    /// Matched Nginx container name (`tyyoj-nginx` or compose-prefixed), if running.
    pub nginx_container: Option<String>,
    /// Optional `--add-host` entry (`"tyyoj-nginx:host-gateway"`) for bridge/host fallback.
    pub add_host: Option<String>,
    /// Strategy descriptor (`nginx_container_dns`, `nginx_container_bridge`, `host_gateway_fallback`, `env_override`).
    pub resolution_mode: String,
}

fn is_valid_podman_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn is_default_bridge_network(net: &str) -> bool {
    matches!(net, "podman" | "bridge")
}

fn is_custom_dns_network(net: &str) -> bool {
    !matches!(net, "podman" | "bridge" | "host" | "none" | "slirp4netns")
}

/// Resolves fallback Podman bridge network when no active `tyyoj-nginx` container network is found.
fn resolve_fallback_podman_network(
    bin: &str,
    env_override: Option<&str>,
    is_test_env: bool,
) -> String {
    if let Some(trimmed) = env_override
        .map(str::trim)
        .filter(|s| is_valid_podman_name(s))
    {
        if !Command::new(bin)
            .args(["network", "exists", trimmed])
            .status()
            .is_ok_and(|s| s.success())
        {
            let _ = Command::new(bin)
                .args(["network", "create", trimmed])
                .status();
        }
        return trimmed.to_string();
    }
    let (candidates, default_net): (&[&str], &str) = if is_test_env {
        (&["tyyoj-net-test", "tyyoj_test_net"], "tyyoj-net-test")
    } else {
        (&["tyyoj-net-prod", "tyyoj-net", "tyyoj_net"], "tyyoj-net")
    };
    for candidate in candidates {
        if Command::new(bin)
            .args(["network", "exists", candidate])
            .status()
            .is_ok_and(|s| s.success())
        {
            return (*candidate).to_string();
        }
    }
    let _ = Command::new(bin)
        .args(["network", "create", default_net])
        .status();
    if Command::new(bin)
        .args(["network", "exists", default_net])
        .status()
        .is_ok_and(|s| s.success())
    {
        default_net.to_string()
    } else {
        "podman".to_string()
    }
}

/// Selects the active Nginx container name (`tyyoj-nginx`, `tyyoj-nginx-prod`, or compose-prefixed).
pub fn select_nginx_container(
    ps_stdout: &str,
    env_override: Option<&str>,
    is_test_env: bool,
) -> Option<String> {
    let names: Vec<&str> = ps_stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    if let Some(ovr) = env_override
        .map(str::trim)
        .filter(|s| is_valid_podman_name(s))
        && let Some(found) = names.iter().find(|n| **n == ovr)
    {
        return Some((*found).to_string());
    }

    let preferred: &[&str] = if is_test_env {
        &["tyyoj-nginx-test"]
    } else {
        &["tyyoj-nginx", "tyyoj-nginx-prod"]
    };
    for target in preferred {
        if let Some(exact) = names.iter().find(|n| **n == *target) {
            return Some((*exact).to_string());
        }
    }

    names
        .iter()
        .find(|n| {
            let lower = n.to_ascii_lowercase();
            let matches_nginx = lower.contains("_tyyoj-nginx")
                || lower.contains("-tyyoj-nginx")
                || lower.ends_with("_nginx_1")
                || lower.ends_with("-nginx-1")
                || lower.ends_with("_nginx-1");
            let env_matches = if is_test_env {
                lower.contains("test") || lower.contains("probe")
            } else {
                !lower.contains("test") && !lower.contains("probe")
            };
            matches_nginx && env_matches
        })
        .map(|s| (*s).to_string())
}

/// Inspects `podman inspect <container> --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'`.
pub fn inspect_container_networks(bin: &str, container_name: &str) -> Vec<String> {
    let Ok(out) = Command::new(bin)
        .args([
            "inspect",
            container_name,
            "--format",
            "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Pure classifier mapping inspected Nginx networks + fallback bridge to a `CloudflaredNetworkTarget`.
pub fn classify_cloudflared_network_from_nginx(
    nginx_container: Option<String>,
    nginx_networks: &[String],
    fallback_bridge: &str,
    env_network_override: Option<&str>,
) -> CloudflaredNetworkTarget {
    if let Some(ovr) = env_network_override
        .map(str::trim)
        .filter(|s| is_valid_podman_name(s))
    {
        let shares_custom_dns = is_custom_dns_network(ovr)
            && nginx_container.is_some()
            && nginx_networks.iter().any(|n| n == ovr);
        return CloudflaredNetworkTarget {
            network: ovr.to_string(),
            nginx_networks: nginx_networks.to_vec(),
            nginx_container,
            add_host: if shares_custom_dns {
                None
            } else {
                Some("tyyoj-nginx:host-gateway".to_string())
            },
            resolution_mode: "env_override".to_string(),
        };
    }

    if let Some(cname) = nginx_container {
        if let Some(custom_net) = nginx_networks.iter().find(|n| is_custom_dns_network(n)) {
            return CloudflaredNetworkTarget {
                network: custom_net.clone(),
                nginx_networks: nginx_networks.to_vec(),
                nginx_container: Some(cname),
                add_host: None,
                resolution_mode: "nginx_container_dns".to_string(),
            };
        }
        if let Some(bridge_net) = nginx_networks.iter().find(|n| is_default_bridge_network(n)) {
            return CloudflaredNetworkTarget {
                network: bridge_net.clone(),
                nginx_networks: nginx_networks.to_vec(),
                nginx_container: Some(cname),
                add_host: Some("tyyoj-nginx:host-gateway".to_string()),
                resolution_mode: "nginx_container_bridge".to_string(),
            };
        }
        return CloudflaredNetworkTarget {
            network: fallback_bridge.to_string(),
            nginx_networks: nginx_networks.to_vec(),
            nginx_container: Some(cname),
            add_host: Some("tyyoj-nginx:host-gateway".to_string()),
            resolution_mode: "host_gateway_fallback".to_string(),
        };
    }

    CloudflaredNetworkTarget {
        network: fallback_bridge.to_string(),
        nginx_networks: Vec::new(),
        nginx_container: None,
        add_host: Some("tyyoj-nginx:host-gateway".to_string()),
        resolution_mode: "host_gateway_fallback".to_string(),
    }
}

/// Async socket-aware resolver for `tyyoj-cloudflared` network attachment.
pub async fn resolve_cloudflared_network_target_async() -> CloudflaredNetworkTarget {
    let bin = podman_bin();
    let is_test_env = std::env::var("TYYOJ_ENV")
        .map(|v| v.trim().eq_ignore_ascii_case("test"))
        .unwrap_or(false);
    let nginx_override = std::env::var("TYYOJ_NGINX_CONTAINER").ok();
    let net_override = std::env::var("CLOUDFLARED_NETWORK")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| {
            super::podman_socket::resolve_sanitized_network_name(
                "CLOUDFLARED_NETWORK",
                Some(&v),
                "tyyoj-net-prod",
            )
        })
        .or_else(|| {
            std::env::var("TYYOJ_CLOUDFLARED_NETWORK")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(|v| {
                    super::podman_socket::resolve_sanitized_network_name(
                        "TYYOJ_CLOUDFLARED_NETWORK",
                        Some(&v),
                        "tyyoj-net-prod",
                    )
                })
        });

    let names = super::podman_socket::list_running_container_names(&bin).await;
    let ps_stdout = names.join("\n");
    let nginx_container =
        select_nginx_container(&ps_stdout, nginx_override.as_deref(), is_test_env);
    let nginx_networks = match nginx_container.as_deref() {
        Some(cname) => match super::podman_socket::inspect_container(&bin, cname).await {
            Ok(Some(insp)) => insp.networks,
            _ => inspect_container_networks(&bin, cname),
        },
        None => Vec::new(),
    };

    let fallback_bridge =
        resolve_fallback_podman_network(&bin, net_override.as_deref(), is_test_env);
    classify_cloudflared_network_from_nginx(
        nginx_container,
        &nginx_networks,
        &fallback_bridge,
        net_override.as_deref(),
    )
}

fn resolve_bridge_port() -> String {
    std::env::var("TYYOJ_BRIDGE_PORT")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or_else(|| "9999".to_string())
}

fn format_podman_error(bin: &str, raw_stderr: &str) -> String {
    let stderr = raw_stderr.trim();
    let lower = stderr.to_ascii_lowercase();
    let host_env = std::env::var("CONTAINER_HOST").unwrap_or_default();

    if lower.contains("unable to connect to podman socket")
        || lower.contains("cannot connect to podman")
        || lower.contains("no such file or directory")
        || lower.contains("connection refused")
        || lower.contains("permission denied")
    {
        let sock_hint = if !host_env.trim().is_empty() {
            format!("CONTAINER_HOST={}", host_env.trim())
        } else {
            "host Podman daemon/socket".to_string()
        };
        let detail = stderr.lines().last().unwrap_or(stderr);
        return format!(
            "Podman socket unavailable ({}): {}. Ensure podman.socket is enabled on the host (systemctl --user enable --now podman.socket or rootful /run/podman/podman.sock) and mounted into tyyoj-backend, or run the manual Podman command below.",
            sock_hint, detail
        );
    }

    if stderr.is_empty() {
        format!("Podman command ({}) failed without error output.", bin)
    } else {
        format!("Podman error ({}): {}", bin, stderr)
    }
}

fn looks_like_connectivity_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unable to connect")
        || lower.contains("cannot connect")
        || lower.contains("no such file or directory")
        || lower.contains("connection refused")
        || lower.contains("permission denied")
}

/// Picks the best candidate image matching `tyyoj-judge` from `podman images --format '{{.Repository}}:{{.Tag}}'`.
pub fn select_judge_image_tag(images_stdout: &str) -> Option<String> {
    let mut latest_match: Option<String> = None;
    let mut fallback: Option<String> = None;
    for line in images_stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.ends_with(":<none>") || trimmed.starts_with("<none>:") {
            continue;
        }
        if trimmed == QUALIFIED_JUDGE_IMAGE {
            return Some(trimmed.to_string());
        }
        if trimmed.ends_with("tyyoj-judge:latest") && latest_match.is_none() {
            latest_match = Some(trimmed.to_string());
            continue;
        }
        let repo = trimmed.rsplit_once(':').map(|(r, _)| r).unwrap_or(trimmed);
        if (repo.ends_with("tyyoj-judge") || repo.contains("tyyoj-judge")) && fallback.is_none() {
            fallback = Some(trimmed.to_string());
        }
    }
    latest_match.or(fallback)
}

/// Ensures `localhost/tyyoj-judge:latest` exists locally, auto-tagging any matching `tyyoj-judge` image.
fn resolve_judge_image(bin: &str) -> Result<String, String> {
    // An isolated stack must never retag the production worker.
    if std::env::var("TYYOJ_ENV").as_deref() == Ok("test")
        && std::env::var("TYYOJ_UID_TEST_WORKER").as_deref() == Ok("1")
    {
        return Ok("localhost/tyyoj-judge:uid-test".into());
    }
    let exists_out = Command::new(bin)
        .args(["image", "exists", QUALIFIED_JUDGE_IMAGE])
        .output()
        .map_err(|e| {
            format!(
                "Podman CLI ('{}') failed to execute: {}. Install podman-remote or run the manual Podman command below.",
                bin, e
            )
        })?;

    if exists_out.status.success() {
        return Ok(QUALIFIED_JUDGE_IMAGE.to_string());
    }

    let exists_stderr = String::from_utf8_lossy(&exists_out.stderr);
    if !exists_stderr.trim().is_empty()
        && (looks_like_connectivity_error(&exists_stderr) || exists_out.status.code() != Some(1))
    {
        return Err(format_podman_error(bin, &exists_stderr));
    }

    let list_out = Command::new(bin)
        .args(["images", "--format", "{{.Repository}}:{{.Tag}}"])
        .output()
        .map_err(|e| format!("Failed listing Podman images ({}): {}", bin, e))?;

    if !list_out.status.success() {
        return Err(format_podman_error(
            bin,
            &String::from_utf8_lossy(&list_out.stderr),
        ));
    }

    let stdout = String::from_utf8_lossy(&list_out.stdout);
    if let Some(candidate) = select_judge_image_tag(&stdout) {
        if candidate != QUALIFIED_JUDGE_IMAGE {
            let tag_out = Command::new(bin)
                .args(["tag", &candidate, QUALIFIED_JUDGE_IMAGE])
                .output()
                .map_err(|e| {
                    format!(
                        "Failed running '{} tag {} {}': {}",
                        bin, candidate, QUALIFIED_JUDGE_IMAGE, e
                    )
                })?;
            if !tag_out.status.success() {
                return Err(format!(
                    "Found '{}' locally but failed to tag as '{}': {}",
                    candidate,
                    QUALIFIED_JUDGE_IMAGE,
                    String::from_utf8_lossy(&tag_out.stderr).trim()
                ));
            }
        }
        return Ok(QUALIFIED_JUDGE_IMAGE.to_string());
    }

    Err(format!(
        "Judge image '{}' was not found locally. Build it from the workspace root with 'podman build -f tyyoj-infra/podman/Containerfile.judge -t {} .' or use the manual Podman command below.",
        QUALIFIED_JUDGE_IMAGE, QUALIFIED_JUDGE_IMAGE
    ))
}

fn backend_container_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(host) = std::env::var("HOSTNAME") {
        let trimmed = host.trim();
        if !trimmed.is_empty()
            && trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            out.push(trimmed.to_string());
        }
    }
    for preset in ["tyyoj-backend-prod", "tyyoj-backend", "tyyoj-backend-test"] {
        if !out.iter().any(|existing| existing == preset) {
            out.push(preset.to_string());
        }
    }
    out
}

/// Shared Podman named-volume selector matching environment-isolated candidates.
fn select_named_volume(
    volumes_stdout: &str,
    preferred_prod: &[&str],
    preferred_dev: &[&str],
    preferred_test: &[&str],
    keyword: &str,
    env_mode: &str,
) -> Option<String> {
    let is_test = env_mode.eq_ignore_ascii_case("test");
    let preferred: &[&str] = if is_test {
        preferred_test
    } else if env_mode.eq_ignore_ascii_case("production") {
        preferred_prod
    } else {
        preferred_dev
    };

    let names: Vec<&str> = volumes_stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    for target in preferred {
        if let Some(exact) = names.iter().find(|n| **n == *target) {
            return Some((*exact).to_string());
        }
    }

    names
        .iter()
        .find(|n| {
            let has_kw = n.contains(keyword);
            if is_test {
                has_kw && n.contains("test")
            } else {
                has_kw && !n.contains("test")
            }
        })
        .map(|s| (*s).to_string())
}

/// Inspects `podman volume ls` output to resolve the active `problems_data` volume.
pub fn select_problems_volume(volumes_stdout: &str, env_mode: &str) -> Option<String> {
    select_named_volume(
        volumes_stdout,
        &[
            "tyyoj_problems_data",
            "problems_data",
            "podman_problems_data",
        ],
        &[
            "problems_data",
            "tyyoj_problems_data",
            "podman_problems_data",
        ],
        &["problems_test_data", "tyyoj_problems_test_data"],
        "problems",
        env_mode,
    )
}

/// Selects the persisted Cloudflared named volume from `podman volume ls` output.
pub fn select_cloudflared_volume(volumes_stdout: &str, env_mode: &str) -> Option<String> {
    select_named_volume(
        volumes_stdout,
        &[
            "tyyoj_cloudflared_data",
            "cloudflared_data",
            "podman_cloudflared_data",
        ],
        &[
            "cloudflared_data",
            "tyyoj_cloudflared_data",
            "podman_cloudflared_data",
        ],
        &["cloudflared_test_data", "tyyoj_cloudflared_test_data"],
        "cloudflared",
        env_mode,
    )
}

/// Inspects the running backend container's mounts to resolve the host volume/bind source for `dest_path`.
pub fn detect_inspected_mount_source(bin: &str, dest_path: &str) -> Option<String> {
    if !Path::new("/run/.containerenv").exists() {
        return None;
    }
    let normalized_dest = dest_path.trim().trim_end_matches('/');
    for cname in backend_container_candidates() {
        let Ok(out) = Command::new(bin)
            .args([
                "inspect",
                &cname,
                "--format",
                "{{range .Mounts}}{{.Destination}}|{{.Type}}|{{.Name}}|{{.Source}}\n{{end}}",
            ])
            .output()
        else {
            continue;
        };
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let mut parts = line.trim().split('|');
                let dest = parts.next().unwrap_or("").trim().trim_end_matches('/');
                if dest != normalized_dest {
                    continue;
                }
                let mount_type = parts.next().unwrap_or("");
                let vol_name = parts.next().unwrap_or("").trim();
                let bind_source = parts.next().unwrap_or("").trim();
                if mount_type == "volume" && !vol_name.is_empty() {
                    return Some(vol_name.to_string());
                }
                if mount_type == "bind" && !bind_source.is_empty() {
                    return Some(bind_source.to_string());
                }
            }
        }
    }
    None
}

fn list_podman_volumes(bin: &str) -> Option<String> {
    let out = Command::new(bin)
        .args(["volume", "ls", "--format", "{{.Name}}"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

fn resolve_existing_problems_volume(bin: &str) -> Option<String> {
    let container_dest = std::env::var("TYYOJ_PROBLEMS_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/var/problems".to_string());
    if let Some(vol) = detect_inspected_mount_source(bin, &container_dest) {
        return Some(vol);
    }
    let env_mode = std::env::var("TYYOJ_ENV").unwrap_or_default();
    if env_mode.eq_ignore_ascii_case("test") && !Path::new("/run/.containerenv").exists() {
        return None;
    }
    list_podman_volumes(bin).and_then(|s| select_problems_volume(&s, &env_mode))
}

fn resolve_snippet_volume(bin: &str) -> String {
    let env_mode = std::env::var("TYYOJ_ENV").unwrap_or_default();
    if !Path::new("/run/.containerenv").exists()
        && let Some(dir) = std::env::var("TYYOJ_PROBLEMS_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| {
                !v.is_empty()
                    && Path::new(v).is_dir()
                    && (env_mode.eq_ignore_ascii_case("test") || !v.starts_with("/tmp/"))
            })
    {
        return dir;
    }
    resolve_existing_problems_volume(bin).unwrap_or_else(|| {
        if env_mode.trim().eq_ignore_ascii_case("production") {
            "tyyoj_problems_data".to_string()
        } else if env_mode.trim().eq_ignore_ascii_case("test") {
            "problems_test_data".to_string()
        } else {
            "problems_data".to_string()
        }
    })
}

/// Resolves the host volume name or directory passed to `podman run -v <src>:/etc/cloudflared:ro`.
pub fn resolve_cloudflared_mount_source(bin: &str, configured_dir: &Path) -> String {
    let dir_str = configured_dir.to_string_lossy();
    if let Some(src) = detect_inspected_mount_source(bin, &dir_str) {
        return src;
    }
    if Path::new("/run/.containerenv").exists() {
        let env_mode = std::env::var("TYYOJ_ENV").unwrap_or_default();
        if let Some(vol) =
            list_podman_volumes(bin).and_then(|s| select_cloudflared_volume(&s, &env_mode))
        {
            return vol;
        }
        return if env_mode.trim().eq_ignore_ascii_case("production") {
            "tyyoj_cloudflared_data".to_string()
        } else if env_mode.trim().eq_ignore_ascii_case("test") {
            "cloudflared_test_data".to_string()
        } else {
            "cloudflared_data".to_string()
        };
    }
    dir_str.to_string()
}

fn resolve_runtime_network_target(bin: &str) -> RuntimeNetworkTarget {
    let default_port = resolve_bridge_port();
    if Path::new("/run/.containerenv").exists() {
        for cname in backend_container_candidates() {
            let Ok(out) = Command::new(bin)
                .args([
                    "inspect",
                    &cname,
                    "--format",
                    "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}",
                ])
                .output()
            else {
                continue;
            };
            if out.status.success() {
                let nets = String::from_utf8_lossy(&out.stdout);
                if let Some(custom_net) = nets
                    .split_whitespace()
                    .find(|n| !matches!(*n, "podman" | "bridge" | "host" | "none"))
                {
                    return RuntimeNetworkTarget {
                        network_arg: custom_net.to_string(),
                        bridge_host: "tyyoj-backend".to_string(),
                        bridge_port: "9999".to_string(),
                    };
                }
            }
        }
    }

    RuntimeNetworkTarget {
        network_arg: "host".to_string(),
        bridge_host: "127.0.0.1".to_string(),
        bridge_port: default_port,
    }
}

/// Formats both `judge.yml` and a copy-paste-safe host `podman run` snippet for admins.
pub fn build_judge_snippets_with_volume(
    judge_name: &str,
    auth_key: &str,
    problems_volume: &str,
    bridge_port: &str,
) -> (String, String) {
    let container_name = judge_container_name(judge_name);
    let judge_yml = format!(
        "name: \"{}\"\nbridge_host: \"tyyoj-backend\"\nbridge_port: {}\nauth_key: \"{}\"\nproblems_dir: \"/var/problems\"\n",
        judge_name, bridge_port, auth_key
    );
    let podman_command = format!(
        "podman run -d --name {} \\\n  --restart=unless-stopped \\\n  --pull=never \\\n  --network=host \\\n  --cap-add=SYS_PTRACE --cap-add=SYS_ADMIN --security-opt seccomp=unconfined \\\n  -e TYYOJ_JUDGE_NAME=\"{}\" \\\n  -e TYYOJ_BRIDGE_HOST=\"127.0.0.1\" \\\n  -e TYYOJ_BRIDGE_PORT=\"{}\" \\\n  -e TYYOJ_BRIDGE_AUTH_KEY=\"{}\" \\\n  -v {}:/var/problems:ro \\\n  {}",
        container_name, judge_name, bridge_port, auth_key, problems_volume, QUALIFIED_JUDGE_IMAGE
    );
    (judge_yml, podman_command)
}

/// Returns `true` when `tyyoj-judge-<name>` currently exists in the Podman runtime.
pub fn judge_container_exists(judge_name: &str) -> bool {
    let bin = podman_bin();
    let cname = judge_container_name(judge_name);
    Command::new(&bin)
        .args(["container", "exists", &cname])
        .status()
        .is_ok_and(|s| s.success())
}

/// Resolves dynamic image/network/volume settings, builds snippets, and optionally spawns `tyyoj-judge-<name>`.
pub fn inspect_and_provision_judge(
    judge_name: &str,
    auth_key: &str,
    auto_start: bool,
) -> (String, JudgeProvisionOutcome) {
    let bin = podman_bin();
    let container_name = judge_container_name(judge_name);
    let existing_vol = resolve_existing_problems_volume(&bin);
    let snippet_vol = existing_vol
        .clone()
        .unwrap_or_else(|| resolve_snippet_volume(&bin));
    let bridge_port = resolve_bridge_port();
    let (judge_yml, podman_command) =
        build_judge_snippets_with_volume(judge_name, auth_key, &snippet_vol, &bridge_port);

    if !auto_start {
        return (
            judge_yml,
            JudgeProvisionOutcome {
                container_provisioned: false,
                container_name,
                container_error: None,
                podman_command,
            },
        );
    }

    let image_ref = match resolve_judge_image(&bin) {
        Ok(img) => img,
        Err(err) => {
            return (
                judge_yml,
                JudgeProvisionOutcome {
                    container_provisioned: false,
                    container_name,
                    container_error: Some(err),
                    podman_command,
                },
            );
        }
    };

    let target = resolve_runtime_network_target(&bin);
    let volume_source = if let Some(vol) = existing_vol {
        vol
    } else if !Path::new("/run/.containerenv").exists() {
        std::env::var("TYYOJ_PROBLEMS_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && Path::new(v).is_dir())
            .unwrap_or(snippet_vol)
    } else {
        snippet_vol
    };

    let _ = Command::new(&bin)
        .args(["rm", "-f", &container_name])
        .output();

    let run_res = Command::new(&bin)
        .args([
            "run",
            "-d",
            "--name",
            &container_name,
            "--restart=unless-stopped",
            "--pull=never",
            "--cap-add=SYS_PTRACE",
            "--cap-add=SYS_ADMIN",
            "--security-opt",
            "seccomp=unconfined",
            "--network",
            &target.network_arg,
            "-e",
            &format!("TYYOJ_JUDGE_NAME={}", judge_name),
            "-e",
            &format!("TYYOJ_BRIDGE_HOST={}", target.bridge_host),
            "-e",
            &format!("TYYOJ_BRIDGE_PORT={}", target.bridge_port),
            "-e",
            &format!("TYYOJ_BRIDGE_AUTH_KEY={}", auth_key),
            "-v",
            &format!("{}:/var/problems:ro", volume_source),
            &image_ref,
        ])
        .output();

    match run_res {
        Ok(out) if out.status.success() => (
            judge_yml,
            JudgeProvisionOutcome {
                container_provisioned: true,
                container_name,
                container_error: None,
                podman_command,
            },
        ),
        Ok(out) => (
            judge_yml,
            JudgeProvisionOutcome {
                container_provisioned: false,
                container_name,
                container_error: Some(format_podman_error(
                    &bin,
                    &String::from_utf8_lossy(&out.stderr),
                )),
                podman_command,
            },
        ),
        Err(e) => (
            judge_yml,
            JudgeProvisionOutcome {
                container_provisioned: false,
                container_name,
                container_error: Some(format!(
                    "Failed executing Podman CLI ('{}'): {}. Use the manual Podman command below.",
                    bin, e
                )),
                podman_command,
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_judge_image_tag() {
        let out = "docker.io/library/alpine:latest\nlocalhost/old_tyyoj-judge:v1\nlocalhost/podman_tyyoj-judge:latest\n";
        assert_eq!(
            select_judge_image_tag(out).as_deref(),
            Some("localhost/podman_tyyoj-judge:latest")
        );
        let with_exact = "tyyoj-judge:dev\nlocalhost/tyyoj-judge:latest\n";
        assert_eq!(
            select_judge_image_tag(with_exact).as_deref(),
            Some(QUALIFIED_JUDGE_IMAGE)
        );
    }

    #[test]
    fn test_select_problems_and_cloudflared_volumes() {
        let vols = "pg_data\ntyyoj_problems_data\nmedia_data\ntyyoj_cloudflared_data\n";
        assert_eq!(
            select_problems_volume(vols, "production").as_deref(),
            Some("tyyoj_problems_data")
        );
        // Test env must never fall back to production volume
        assert_eq!(select_problems_volume(vols, "test"), None);
        assert_eq!(
            select_cloudflared_volume(vols, "production").as_deref(),
            Some("tyyoj_cloudflared_data")
        );
        assert_eq!(select_cloudflared_volume(vols, "test"), None);

        let dev_vols = "podman_problems_data\nproblems_test_data\n";
        assert_eq!(
            select_problems_volume(dev_vols, "development").as_deref(),
            Some("podman_problems_data")
        );
        assert_eq!(
            select_problems_volume(dev_vols, "test").as_deref(),
            Some("problems_test_data")
        );
    }

    #[test]
    fn test_build_judge_snippets_uses_qualified_image_and_host_net() {
        let (yml, cmd) =
            build_judge_snippets_with_volume("worker-2", "abc123", "tyyoj_problems_data", "9999");
        assert!(yml.contains("name: \"worker-2\""));
        assert!(cmd.contains("--name tyyoj-judge-worker-2"));
        assert!(cmd.contains("--pull=never"));
        assert!(cmd.contains("--network=host"));
        assert!(cmd.contains("-e TYYOJ_BRIDGE_HOST=\"127.0.0.1\""));
        assert!(cmd.contains("-v tyyoj_problems_data:/var/problems:ro"));
        assert!(cmd.contains(QUALIFIED_JUDGE_IMAGE));
        assert!(!cmd.contains(" tyyoj-judge:latest"));
    }

    #[test]
    fn test_select_nginx_container_prefers_canonical_and_compose_prefix() {
        let ps_out = "tyyoj-backend\nmyproj_tyyoj-nginx_1\ntyyoj-postgres\n";
        assert_eq!(
            select_nginx_container(ps_out, None, false).as_deref(),
            Some("myproj_tyyoj-nginx_1")
        );

        let with_canonical = "myproj_tyyoj-nginx_1\ntyyoj-nginx\ntyyoj-nginx-test\n";
        assert_eq!(
            select_nginx_container(with_canonical, None, false).as_deref(),
            Some("tyyoj-nginx")
        );
        assert_eq!(
            select_nginx_container(with_canonical, None, true).as_deref(),
            Some("tyyoj-nginx-test")
        );
        // Test mode must never select production/live nginx containers
        assert_eq!(
            select_nginx_container("tyyoj-nginx\ntyyoj-nginx-prod\n", None, true),
            None
        );
        assert_eq!(
            select_nginx_container("tyyoj-nginx-prod\nprobe_tyyoj-nginx_42\n", None, true)
                .as_deref(),
            Some("probe_tyyoj-nginx_42")
        );
    }

    #[test]
    fn test_classify_cloudflared_network_from_nginx_strategies() {
        let custom = classify_cloudflared_network_from_nginx(
            Some("podman_tyyoj-nginx_1".into()),
            &["podman".into(), "podman_tyyoj_net".into()],
            "tyyoj-net",
            None,
        );
        assert_eq!(custom.network, "podman_tyyoj_net");
        assert_eq!(custom.add_host, None);
        assert_eq!(custom.resolution_mode, "nginx_container_dns");

        let default_bridge = classify_cloudflared_network_from_nginx(
            Some("tyyoj-nginx".into()),
            &["podman".into()],
            "tyyoj-net",
            None,
        );
        assert_eq!(default_bridge.network, "podman");
        assert_eq!(
            default_bridge.add_host.as_deref(),
            Some("tyyoj-nginx:host-gateway")
        );
        assert_eq!(default_bridge.resolution_mode, "nginx_container_bridge");

        let host_only = classify_cloudflared_network_from_nginx(None, &[], "tyyoj-net", None);
        assert_eq!(host_only.network, "tyyoj-net");
        assert_eq!(
            host_only.add_host.as_deref(),
            Some("tyyoj-nginx:host-gateway")
        );
        assert_eq!(host_only.resolution_mode, "host_gateway_fallback");
    }
}
