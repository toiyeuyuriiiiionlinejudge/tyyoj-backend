//! Cryptographically random `tyyoj_<hex>` API bearer token generation.

use rand::RngCore;

/// Generates a secure random API token formatted as `tyyoj_<40 lowercase hex chars>`.
///
/// # Returns
/// A 46-character bearer token backed by 160 bits of CSPRNG entropy.
pub fn generate_api_token() -> String {
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("tyyoj_{}", hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate_token_format(token: &str) -> bool {
        token.starts_with("tyyoj_") && token.len() == 46
    }

    #[test]
    fn test_token_format() {
        let token = generate_api_token();
        assert!(token.starts_with("tyyoj_"));
        assert!(validate_token_format(&token));
    }
}
