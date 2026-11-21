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

pub fn verify_totp_code(secret_base32: &str, code: &str) -> bool {
    let secret = match Secret::Encoded(secret_base32.to_string()).to_bytes() {
        Ok(s) => s,
        Err(_) => return false,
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

    totp.check_current(code).unwrap_or(false)
}
