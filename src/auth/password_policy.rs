//! Synchronized password strength enforcement (complexity rules, context
//! exclusion, weak-password blocklist, and HIBP k-anonymity range check).

use sha1::{Digest, Sha1};

const SPECIAL_CHARS: &str = "!@#$%^&*()_+-=[]{}|;':\",./<>?~`";

const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "password123",
    "password1234",
    "admin12345",
    "1234567890",
    "qwertyuiop",
    "welcome123",
    "iloveyou123",
    "changeme123",
    "letmein123",
    "pass123456",
    "administrator",
];

/// Validates password against TYYOJ synchronized password strength policy:
/// 1. Length 10..=128
/// 2. At least 1 uppercase letter (A-Z)
/// 3. At least 1 lowercase letter (a-z)
/// 4. At least 1 numeric digit (0-9)
/// 5. At least 1 special character
/// 6. Must NOT contain username or email local-part (case-insensitive, len >= 3)
/// 7. Must NOT match common weak passwords list
/// 8. HaveIBeenPwned k-anonymity SHA-1 prefix check with 1s timeout fallback
pub async fn validate_password(
    password: &str,
    username: &str,
    email: &str,
) -> Result<(), &'static str> {
    // 1. Length check
    if password.len() < 10 || password.len() > 128 {
        return Err("Password must be between 10 and 128 characters in length.");
    }

    // 2. Character complexity checks
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_special = false;

    for ch in password.chars() {
        if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if SPECIAL_CHARS.contains(ch) {
            has_special = true;
        }
    }

    if !has_upper {
        return Err("Password must contain at least one uppercase ASCII letter (A-Z).");
    }
    if !has_lower {
        return Err("Password must contain at least one lowercase ASCII letter (a-z).");
    }
    if !has_digit {
        return Err("Password must contain at least one numeric digit (0-9).");
    }
    if !has_special {
        return Err("Password must contain at least one special character.");
    }

    // 3. Username & Email context check
    let pwd_lower = password.to_lowercase();
    let trimmed_user = username.trim().to_lowercase();
    if trimmed_user.len() >= 3 && pwd_lower.contains(&trimmed_user) {
        return Err("Password must not contain your username or email address.");
    }

    let email_local = email.split('@').next().unwrap_or("").trim().to_lowercase();
    if email_local.len() >= 3 && pwd_lower.contains(&email_local) {
        return Err("Password must not contain your username or email address.");
    }

    // 4. Common weak blocklist
    for weak in COMMON_PASSWORDS {
        if pwd_lower == *weak {
            return Err(
                "Password is too common or easily guessable. Please choose a stronger password.",
            );
        }
    }

    // 5. HaveIBeenPwned k-anonymity check (with 1.0s timeout fallback)
    if let Ok(is_pwned) = check_haveibeenpwned(password).await
        && is_pwned
    {
        return Err("Password has appeared in a known data breach and cannot be used.");
    }

    Ok(())
}

async fn check_haveibeenpwned(password: &str) -> Result<bool, ()> {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let hash = hex::encode(hasher.finalize()).to_uppercase();
    if hash.len() != 40 {
        return Ok(false);
    }

    let prefix = &hash[..5];
    let suffix = &hash[5..];

    let url = format!("https://api.pwnedpasswords.com/range/{}", prefix);
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(1000))
        .build()
    {
        Ok(c) => c,
        Err(_) => return Ok(false),
    };

    match client
        .get(&url)
        .header("User-Agent", "TYYOJ-Auth-Validator")
        .send()
        .await
    {
        Ok(resp) => {
            if resp.status().is_success()
                && let Ok(text) = resp.text().await
            {
                for line in text.lines() {
                    let hash_part = line.split(':').next().unwrap_or("").trim();
                    if hash_part.eq_ignore_ascii_case(suffix) {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        Err(e) => {
            tracing::debug!("HIBP k-anonymity lookup skipped / timed out: {}", e);
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_password_policy_valid() {
        assert!(
            validate_password("SecureP@ssw0rd!2026", "newbie", "newbie@tyyoj.local")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_password_policy_too_short() {
        let res = validate_password("Short1!", "user", "user@test.org").await;
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "Password must be between 10 and 128 characters in length."
        );
    }

    #[tokio::test]
    async fn test_password_policy_missing_special() {
        let res = validate_password("NoSpecialChar123", "user", "user@test.org").await;
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "Password must contain at least one special character."
        );
    }

    #[tokio::test]
    async fn test_password_policy_contains_username() {
        let res = validate_password("AliceSpecial123!", "Alice", "test@test.org").await;
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "Password must not contain your username or email address."
        );
    }

    #[tokio::test]
    async fn test_password_policy_contains_email() {
        let res = validate_password("BobSecretPass1!", "cooluser", "bob@example.com").await;
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "Password must not contain your username or email address."
        );
    }
}
