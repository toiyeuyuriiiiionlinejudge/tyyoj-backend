use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use subtle::ConstantTimeEq;

/// Constant-time string comparison using SHA-256 digest + length equality
/// to prevent timing side channels regardless of input length differences.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use sha2::{Digest, Sha256};
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let digest_eq: bool = ha.as_slice().ct_eq(hb.as_slice()).into();
    let len_eq: bool = (a.len() as u64).to_le_bytes().ct_eq(&(b.len() as u64).to_le_bytes()).into();
    digest_eq && len_eq
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // Unique Local Address fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // Link-Local fe80::/10
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_this_net = octets[0] == 0;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || is_cgnat
        || is_benchmark
        || is_this_net
}

pub type ValidatedUrlParts = (String, Option<(String, u16)>);

pub fn validate_safe_http_url_syntax(
    raw: &str,
    allow_relative_prefix: Option<&str>,
) -> Result<ValidatedUrlParts, &'static str> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("URL contains invalid control characters.");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((String::new(), None));
    }

    if let Some(prefix) = allow_relative_prefix
        && trimmed.starts_with(prefix) && !trimmed.starts_with("//") {
            if trimmed.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>')) {
                return Err("URL contains unsafe characters.");
            }
            return Ok((trimmed.to_string(), None));
        }

    if trimmed.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>')) {
        return Err("URL contains unsafe characters.");
    }

    let lower = trimmed.to_ascii_lowercase();
    let (default_port, rest) = if let Some(r) = lower.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = lower.strip_prefix("http://") {
        (80u16, r)
    } else {
        return Err("URL must use http:// or https://.");
    };

    let authority = rest.split(&['/', '?', '#'][..]).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("URL must specify a valid host without embedded credentials.");
    }

    let (host, port) = if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let h = &authority[1..end];
            let port_part = authority[end + 1..].strip_prefix(':');
            let p = port_part.and_then(|s| s.parse::<u16>().ok()).unwrap_or(default_port);
            (h.to_string(), p)
        } else {
            return Err("Invalid IPv6 host in URL.");
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().map_err(|_| "Invalid port in URL.")?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "metadata"
        || host == "metadata.google.internal"
    {
        return Err("Target host is restricted (internal/loopback addresses are forbidden).");
    }

    // Reject single-integer or hex/octal IP encodings (e.g., 2130706433, 0x7f000001, 0177.0.0.1)
    if host.parse::<u64>().is_ok()
        || host.starts_with("0x")
        || host.split('.').all(|seg| !seg.is_empty() && (seg.starts_with("0x") || (seg.len() > 1 && seg.starts_with('0') && seg.chars().all(|c| c.is_ascii_digit()))))
    {
        return Err("Encoded numeric or octal IP hosts are forbidden.");
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err("Target IP address is in a restricted internal or private range.");
        }
        return Ok((trimmed.to_string(), None));
    }

    Ok((trimmed.to_string(), Some((host, port))))
}

/// Validates external HTTP(S) URLs against SSRF (loopback, private, link-local,
/// metadata hostnames) and dangerous schemes (`javascript:`, `data:`, `file:`, etc.).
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
