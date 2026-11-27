//! Password hashing (Argon2id) and constant-time verification supporting both
//! modern Argon2 hashes and legacy Django `pbkdf2_sha256` digests.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, PasswordVerifier, SaltString},
    Argon2, PasswordHash,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Hashes a plaintext password using Argon2 with a fresh cryptographic salt.
///
/// # Arguments
/// * `password` - Raw plaintext password input.
///
/// # Returns
/// PHC-formatted Argon2 hash string suitable for database storage.
///
/// # Errors
/// Returns a string error if salt generation or hashing fails.
pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();
    Ok(hash)
}

/// Verifies a plaintext password against either an Argon2 or legacy
/// `pbkdf2_sha256$<iter>$<salt>$<b64>` digest in constant time.
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    if stored_hash.starts_with("pbkdf2_sha256$") {
        // Django PBKDF2 format: pbkdf2_sha256$<iterations>$<salt>$<base64_hash>
        let parts: Vec<&str> = stored_hash.split('$').collect();
        if parts.len() != 4 {
            return false;
        }
        let iterations: u32 = match parts[1].parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let salt = parts[2].as_bytes();
        let expected_hash = match BASE64.decode(parts[3]) {
            Ok(v) => v,
            Err(_) => return false,
        };

        let mut computed_hash = [0u8; 32];
        let _ = pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt, iterations, &mut computed_hash);

        computed_hash.ct_eq(&expected_hash).into()
    } else if stored_hash.starts_with("$argon2") || stored_hash.starts_with("argon2$") {
        let hash_str = if let Some(stripped) = stored_hash.strip_prefix("argon2$") {
            stripped
        } else {
            stored_hash
        };
        match PasswordHash::new(hash_str) {
            Ok(parsed) => Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok(),
            Err(_) => false,
        }
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_hash_and_verify() {
        let pwd = "SuperSecretPassword123!";
        let hash = hash_password(pwd).unwrap();
        assert!(verify_password(pwd, &hash));
        assert!(!verify_password("wrong", &hash));
    }

    #[test]
    fn test_django_pbkdf2_verify() {
        // Django test hash: password 'admin'
        // pbkdf2_sha256$36000$eFRRZq4Dgk4m$Dq3b...
        // Let's generate a known Django PBKDF2 hash
        let salt = b"testsalt";
        let mut computed = [0u8; 32];
        let _ = pbkdf2::<Hmac<Sha256>>(b"demo_password", salt, 10000, &mut computed);
        let b64 = BASE64.encode(computed);
        let stored = format!("pbkdf2_sha256$10000$testsalt${}", b64);

        assert!(verify_password("demo_password", &stored));
        assert!(!verify_password("wrong_password", &stored));
    }
}
