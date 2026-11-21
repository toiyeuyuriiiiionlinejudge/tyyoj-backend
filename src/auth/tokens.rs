#![allow(dead_code)]
use rand::RngCore;

/// Generates a secure API token with the required `tyyoj_<hex>` format
pub fn generate_api_token() -> String {
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("tyyoj_{}", hex::encode(bytes))
}

pub fn validate_token_format(token: &str) -> bool {
    token.starts_with("tyyoj_") && token.len() == 46
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_format() {
        let token = generate_api_token();
        assert!(token.starts_with("tyyoj_"));
        assert!(validate_token_format(&token));
    }
}
