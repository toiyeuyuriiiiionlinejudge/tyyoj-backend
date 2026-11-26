#![allow(dead_code)]
use totp_rs::{Algorithm, Secret, TOTP};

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

pub fn verify_totp_code_with_step(secret_base32: &str, code: &str) -> Option<u64> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let secret = match Secret::Encoded(secret_base32.to_string()).to_bytes() {
        Ok(s) => s,
        Err(_) => return None,
    };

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

pub fn verify_totp_code(secret_base32: &str, code: &str) -> bool {
    verify_totp_code_with_step(secret_base32, code).is_some()
}
