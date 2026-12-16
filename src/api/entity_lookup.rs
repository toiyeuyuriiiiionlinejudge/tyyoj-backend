//! Shared database lookup helpers accepting either human-readable slugs/keys/usernames
//! or canonical 64-character lowercase hexadecimal entity identifiers (`{type}id`).

use sqlx::PgPool;

/// Resolves `(id, username)` from either `username` or 64-char `userid`.
pub async fn resolve_user_ident(
    pool: &PgPool,
    ident: &str,
) -> Result<Option<(i32, String)>, sqlx::Error> {
    let is_hex = tyyoj_shared::is_valid_hex64(ident);
    sqlx::query_as::<_, (i32, String)>(
        "SELECT id, username FROM users WHERE username = $1 OR ($2 AND userid = $1) LIMIT 1",
    )
    .bind(ident)
    .bind(is_hex)
    .fetch_optional(pool)
    .await
}

/// Resolves `(id, key)` for an active contest from either `key` or 64-char `contestid`.
pub async fn resolve_contest_ident(
    pool: &PgPool,
    ident: &str,
) -> Result<Option<(i32, String)>, sqlx::Error> {
    let is_hex = tyyoj_shared::is_valid_hex64(ident);
    sqlx::query_as::<_, (i32, String)>(
        "SELECT id, key FROM contests WHERE deleted_at IS NULL AND (key = $1 OR ($2 AND contestid = $1)) LIMIT 1",
    )
    .bind(ident)
    .bind(is_hex)
    .fetch_optional(pool)
    .await
}

/// Resolves an organization's primary key from either `slug` or 64-char `orgid`.
pub async fn resolve_org_id(pool: &PgPool, ident: &str) -> Result<Option<i32>, sqlx::Error> {
    let is_hex = tyyoj_shared::is_valid_hex64(ident);
    sqlx::query_scalar::<_, i32>(
        "SELECT id FROM organizations WHERE slug = $1 OR ($2 AND orgid = $1) LIMIT 1",
    )
    .bind(ident)
    .bind(is_hex)
    .fetch_optional(pool)
    .await
}

/// Resolves a problem group's primary key from numeric `id`, 64-char `groupid`, or `shortname`.
pub async fn resolve_group_id(pool: &PgPool, ident: &str) -> Result<Option<i32>, sqlx::Error> {
    if let Ok(num_id) = ident.trim().parse::<i32>() {
        return sqlx::query_scalar::<_, i32>("SELECT id FROM problem_groups WHERE id = $1 LIMIT 1")
            .bind(num_id)
            .fetch_optional(pool)
            .await;
    }
    let is_hex = tyyoj_shared::is_valid_hex64(ident);
    sqlx::query_scalar::<_, i32>(
        "SELECT id FROM problem_groups WHERE ($2 AND groupid = $1) OR shortname = $1 LIMIT 1",
    )
    .bind(ident)
    .bind(is_hex)
    .fetch_optional(pool)
    .await
}

/// Pure helper indicating whether an identifier should be matched against a 64-char `{type}id` column.
pub fn is_hex64_ident(ident: &str) -> bool {
    tyyoj_shared::is_valid_hex64(ident)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex64_ident_matches_only_lowercase_64_hex() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(is_hex64_ident(&valid));
        assert!(!is_hex64_ident("admin"));
        assert!(!is_hex64_ident(&valid.to_uppercase()));
        assert!(!is_hex64_ident(&valid[..63]));
        assert!(!is_hex64_ident(&format!("{valid}0")));
    }
}
