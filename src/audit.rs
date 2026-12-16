//! Append-only Admin Audit Logging engine with automatic secret scrubbing
//! and deterministic JSON field-level diff calculation.

use crate::error::{redact_json, redact_secrets};
use crate::permissions::{AuthUser, extract_client_ip};
use axum::http::HeaderMap;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Executor, Postgres, Row};
use std::collections::BTreeSet;

/// Generates a unique collision-resistant audit reference (`AUD-YYYYMMDD-XXXXXX`).
pub fn generate_audit_id() -> String {
    let date_part = Utc::now().format("%Y%m%d");
    let rand_part = rand::random::<u32>() & 0x00FF_FFFF;
    format!("AUD-{}-{:06X}", date_part, rand_part)
}

/// Resolves an administrator's display role label for audit attribution.
pub fn actor_role_label(user: &AuthUser) -> String {
    if !user.admin_tier.is_empty() && user.admin_tier != "none" {
        user.admin_tier.clone()
    } else if user.is_superuser {
        "super_admin".to_string()
    } else if user.is_staff {
        "staff".to_string()
    } else {
        "user".to_string()
    }
}

/// Strips sensitive keys and secret tokens from snapshot values before DB storage.
pub fn sanitize_audit_snapshot(val: Value) -> Value {
    redact_json(val)
}

/// Computes sorted top-level field names that differ between `before` and `after` snapshots.
pub fn compute_changed_fields(before: Option<&Value>, after: Option<&Value>) -> Vec<String> {
    match (before, after) {
        (Some(Value::Object(b)), Some(Value::Object(a))) => {
            let keys: BTreeSet<&String> = b.keys().chain(a.keys()).collect();
            keys.into_iter()
                .filter(|k| b.get(*k) != a.get(*k))
                .cloned()
                .collect()
        }
        (None, Some(Value::Object(a))) => a
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        (Some(Value::Object(b)), None) => b
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// Field-level difference record returned by revert preview endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditFieldDiff {
    pub field: String,
    pub before: Value,
    pub after: Value,
}

/// Produces sorted field-by-field diffs transitioning `current -> target`.
pub fn compute_field_diffs(current: Option<&Value>, target: Option<&Value>) -> Vec<AuditFieldDiff> {
    match (current, target) {
        (Some(Value::Object(cur)), Some(Value::Object(tgt))) => {
            let keys: BTreeSet<&String> = cur.keys().chain(tgt.keys()).collect();
            keys.into_iter()
                .filter_map(|k| {
                    let b = cur.get(k).cloned().unwrap_or(Value::Null);
                    let a = tgt.get(k).cloned().unwrap_or(Value::Null);
                    if b != a {
                        Some(AuditFieldDiff {
                            field: k.clone(),
                            before: b,
                            after: a,
                        })
                    } else {
                        None
                    }
                })
                .collect()
        }
        (None, Some(Value::Object(tgt))) => tgt
            .iter()
            .map(|(k, v)| AuditFieldDiff {
                field: k.clone(),
                before: Value::Null,
                after: v.clone(),
            })
            .collect(),
        (Some(Value::Object(cur)), None) => cur
            .iter()
            .map(|(k, v)| AuditFieldDiff {
                field: k.clone(),
                before: v.clone(),
                after: Value::Null,
            })
            .collect(),
        (cur, tgt) if cur != tgt => vec![AuditFieldDiff {
            field: "value".to_string(),
            before: cur.cloned().unwrap_or(Value::Null),
            after: tgt.cloned().unwrap_or(Value::Null),
        }],
        _ => Vec::new(),
    }
}

/// Input parameters required to record a single immutable admin audit log entry.
#[derive(Debug, Clone)]
pub struct AuditLogInput {
    pub actor_user_id: Option<i64>,
    pub actor_username: String,
    pub actor_role: String,
    pub client_ip: String,
    pub action: &'static str,
    pub entity_type: String,
    pub entity_id: String,
    pub entity_label: String,
    pub summary: String,
    pub before_snapshot: Option<Value>,
    pub after_snapshot: Option<Value>,
    pub revertible: bool,
    pub reverted_from_audit_id: Option<String>,
    pub metadata: Option<Value>,
}

impl AuditLogInput {
    /// Constructs a pre-populated audit record anchored to `actor` and optional HTTP `headers`.
    #[allow(clippy::too_many_arguments)]
    pub fn for_actor(
        actor: &AuthUser,
        headers: Option<&HeaderMap>,
        action: &'static str,
        entity_type: impl Into<String>,
        entity_id: impl Into<String>,
        entity_label: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            actor_user_id: Some(actor.id as i64),
            actor_username: actor.username.clone(),
            actor_role: actor_role_label(actor),
            client_ip: headers.and_then(extract_client_ip).unwrap_or_default(),
            action,
            entity_type: entity_type.into(),
            entity_id: entity_id.into(),
            entity_label: entity_label.into(),
            summary: summary.into(),
            before_snapshot: None,
            after_snapshot: None,
            revertible: false,
            reverted_from_audit_id: None,
            metadata: None,
        }
    }

    /// Attaches scrubbed `before` / `after` snapshots and sets revertibility.
    pub fn with_snapshots(
        mut self,
        before: Option<Value>,
        after: Option<Value>,
        revertible: bool,
    ) -> Self {
        self.before_snapshot = before;
        self.after_snapshot = after;
        self.revertible = revertible;
        self
    }

    /// Attaches arbitrary redacted context metadata.
    pub fn with_metadata(mut self, metadata: Value) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// Persists a scrubbed audit row into `admin_audit_logs`, returning the assigned `audit_id`.
pub async fn record_admin_audit<'e, E>(
    executor: E,
    input: AuditLogInput,
) -> Result<String, sqlx::Error>
where
    E: Executor<'e, Database = Postgres>,
{
    let audit_id = generate_audit_id();
    let before_clean = input.before_snapshot.map(sanitize_audit_snapshot);
    let after_clean = input.after_snapshot.map(sanitize_audit_snapshot);
    let changed_fields = Value::Array(
        compute_changed_fields(before_clean.as_ref(), after_clean.as_ref())
            .into_iter()
            .map(Value::String)
            .collect(),
    );
    let metadata_clean = sanitize_audit_snapshot(input.metadata.unwrap_or_else(|| json!({})));
    let clean_summary = redact_secrets(&input.summary);
    let clean_label = redact_secrets(&input.entity_label);

    let row = sqlx::query(
        r#"
        INSERT INTO admin_audit_logs (
            audit_id, actor_user_id, actor_username, actor_role, client_ip,
            action, entity_type, entity_id, entity_label, summary,
            before_snapshot, after_snapshot, changed_fields,
            revertible, reverted_from_audit_id, metadata_json
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
        RETURNING audit_id
        "#,
    )
    .bind(&audit_id)
    .bind(input.actor_user_id)
    .bind(&input.actor_username)
    .bind(&input.actor_role)
    .bind(&input.client_ip)
    .bind(input.action)
    .bind(&input.entity_type)
    .bind(&input.entity_id)
    .bind(&clean_label)
    .bind(&clean_summary)
    .bind(before_clean)
    .bind(after_clean)
    .bind(changed_fields)
    .bind(input.revertible)
    .bind(input.reverted_from_audit_id)
    .bind(metadata_clean)
    .fetch_one(executor)
    .await?;

    Ok(row.get("audit_id"))
}

/// Best-effort audit recorder that logs warnings on persistence failure without breaking mutations.
pub async fn record_admin_audit_best_effort(pool: &sqlx::PgPool, input: AuditLogInput) {
    if let Err(err) = record_admin_audit(pool, input).await {
        tracing::warn!(error = %err, "Failed persisting admin_audit_logs entry");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_and_diff_scrubs_secrets_and_detects_changed_keys() {
        let before = json!({
            "name": "Old Problem",
            "difficulty_rating": 1200,
            "tunnel_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.real_secret_token_payload_12345"
        });
        let after = json!({
            "name": "New Problem",
            "difficulty_rating": 2400,
            "tunnel_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.other_secret_token_payload_67890"
        });
        let b_clean = sanitize_audit_snapshot(before);
        let a_clean = sanitize_audit_snapshot(after);

        assert_eq!(b_clean["tunnel_token"], "[REDACTED]");
        assert_eq!(a_clean["tunnel_token"], "[REDACTED]");
        assert_eq!(
            compute_changed_fields(Some(&b_clean), Some(&a_clean)),
            vec!["difficulty_rating".to_string(), "name".to_string()]
        );

        let diffs = compute_field_diffs(Some(&a_clean), Some(&b_clean));
        assert_eq!(diffs.len(), 2);
        assert_eq!(diffs[0].field, "difficulty_rating");
        assert_eq!(diffs[0].before, json!(2400));
        assert_eq!(diffs[0].after, json!(1200));
    }

    #[test]
    fn audit_id_matches_expected_format() {
        let id = generate_audit_id();
        assert!(id.starts_with("AUD-"));
        assert_eq!(id.len(), 19);
    }
}
