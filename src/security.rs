//! Outbound URL validation, SSRF IP/DNS guards, and constant-time comparison
//! wrappers backed by `tyyoj_shared::safety`.

use std::time::Duration;
pub use tyyoj_shared::safety::{
    constant_time_str_eq as constant_time_eq, is_forbidden_ip, validate_safe_http_url_syntax,
    ValidatedUrlParts,
};

/// Validates external HTTP(S) URLs against SSRF (loopback, private, link-local,
/// metadata hostnames) and dangerous schemes (`javascript:`, `data:`, `file:`, etc.),
/// resolving public hostnames asynchronously to reject internal DNS records.
///
/// # Arguments
/// * `raw` - Untrusted URL string supplied by a user or resource form.
/// * `allow_relative_prefix` - Optional safe relative prefix such as `"/media/"`.
///
/// # Returns
/// Trimmed, verified URL string safe for persistence or outbound fetch.
///
/// # Errors
/// Returns a static validation message when syntax checks fail or DNS resolves
/// to a forbidden internal address.
pub async fn validate_safe_http_url(
    raw: &str,
    allow_relative_prefix: Option<&str>,
) -> Result<String, &'static str> {
    let (cleaned, host_port) = validate_safe_http_url_syntax(raw, allow_relative_prefix)?;

    if let Some((host, port)) = host_port
        && let Ok(Ok(addrs)) = tokio::time::timeout(
            Duration::from_millis(1200),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
    {
        for addr in addrs {
            if is_forbidden_ip(addr.ip()) {
                return Err("Target hostname resolves to a restricted internal or private IP.");
            }
        }
    }

    Ok(cleaned)
}
