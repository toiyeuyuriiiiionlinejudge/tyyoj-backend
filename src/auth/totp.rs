//! RFC 6238 SHA-1 TOTP secret provisioning and constant-time step verification
//! supporting +/-1 step clock skew and single-use replay protection.

use totp_rs::{Algorithm, Secret, TOTP};

/// Provisions a new Base32 TOTP secret and `otpauth://` provisioning URI for `username`.
///
/// # Arguments
/// * `username` - Account handle displayed in authenticator apps under issuer `TYYOJ`.
///
/// # Returns
/// Tuple `(secret_base32, otpauth_url)`.
pub fn generate_totp_secret(username: &str) -> (String, String) {
    let secret = Secret::generate_secret();
    let secret_bytes = secret.to_bytes().unwrap_or_default();
    let totp = TOTP::new_unchecked(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret_bytes,
        Some("TYYOJ".to_string()),
        username.to_string(),
    );
    let secret_base32 = totp.get_secret_base32();
    let qr_url = totp.get_url();
    (secret_base32, qr_url)
}

/// Verifies a 6-digit TOTP code against `secret_base32` across `-1..=+1` 30-second steps.
///
/// Uses constant-time string equality and returns the matching Unix time-step
/// index so callers can enforce anti-replay step persistence in `user_2fa`.
///
/// # Arguments
/// * `secret_base32` - Stored Base32 TOTP shared secret.
/// * `code` - 6-digit OTP input supplied by the user.
///
/// # Returns
/// `Some(step_index)` when valid within tolerance, or `None` otherwise.
pub fn verify_totp_code_with_step(secret_base32: &str, code: &str) -> Option<u64> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let secret = Secret::Encoded(secret_base32.to_string()).to_bytes().ok()?;

    let totp = TOTP::new_unchecked(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        Some("TYYOJ".to_string()),
        "user".to_string(),
    );

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let current_step = now_secs / 30;
    for delta in [-1i64, 0, 1] {
        let step_i64 = current_step as i64 + delta;
        if step_i64 < 0 {
            continue;
        }
        let step = step_i64 as u64;
        let expected = totp.generate(step * 30);
        if crate::security::constant_time_eq(&expected, trimmed) {
            return Some(step);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_totp_provision_and_verify() {
        let (secret, url) = generate_totp_secret("alice");
        assert!(!secret.is_empty());
        assert!(url.starts_with("otpauth://totp/"));

        let decoded = Secret::Encoded(secret.clone()).to_bytes().unwrap();
        let totp = TOTP::new_unchecked(Algorithm::SHA1, 6, 1, 30, decoded, None, "alice".into());
        let code = totp.generate_current().unwrap();
        assert!(verify_totp_code_with_step(&secret, &code).is_some());
        assert!(verify_totp_code_with_step(&secret, "000000").is_none() || code == "000000");
    }
}
