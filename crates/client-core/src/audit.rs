use crate::models::{AuditLogRecord, AuditVerifyResult};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone)]
pub struct AuditHashInput<'a> {
    pub ts: DateTime<Utc>,
    pub actor: &'a str,
    pub actor_ip: &'a str,
    pub action: &'a str,
    pub target_secret_id: &'a str,
    pub reason: &'a str,
    pub before_json: Option<&'a Value>,
    pub after_json: Option<&'a Value>,
    pub config_version: i64,
}

/// Recursively sort JSON object keys so PostgreSQL JSONB normalization never breaks audit hashes.
pub fn canonical_json(value: &Value) -> String {
    let normalized = sort_value(value);
    serde_json::to_string(&normalized).unwrap_or_else(|_| "null".to_string())
}

fn sort_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut sorted = Map::new();
            for (k, v) in entries {
                sorted.insert(k.clone(), sort_value(v));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_value).collect()),
        _ => value.clone(),
    }
}

pub fn compute_audit_hash(prev_hash: &str, input: &AuditHashInput<'_>) -> String {
    let payload = serde_json::json!({
        "ts_ms": input.ts.timestamp_millis(),
        "actor": input.actor,
        "actor_ip": input.actor_ip,
        "action": input.action,
        "target_secret_id": input.target_secret_id,
        "reason": input.reason,
        "before_json": input.before_json.cloned().unwrap_or(Value::Null),
        "after_json": input.after_json.cloned().unwrap_or(Value::Null),
        "config_version": input.config_version,
    });
    let canonical = canonical_json(&payload);
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn verify_audit_chain(records: &[AuditLogRecord]) -> AuditVerifyResult {
    let mut expected_prev = GENESIS_HASH.to_string();
    for record in records {
        if record.prev_hash != expected_prev {
            return AuditVerifyResult {
                valid: false,
                checked_count: records.len(),
                broken_seq: Some(record.seq),
                message: format!("审计链在 seq={} 处 prev_hash 不匹配", record.seq),
            };
        }
        let expected_hash = compute_audit_hash(
            &record.prev_hash,
            &AuditHashInput {
                ts: record.ts,
                actor: &record.actor,
                actor_ip: &record.actor_ip,
                action: &record.action,
                target_secret_id: &record.target_secret_id,
                reason: &record.reason,
                before_json: record.before_json.as_ref(),
                after_json: record.after_json.as_ref(),
                config_version: record.config_version,
            },
        );
        if record.hash != expected_hash {
            return AuditVerifyResult {
                valid: false,
                checked_count: records.len(),
                broken_seq: Some(record.seq),
                message: format!("审计链在 seq={} 处内容摘要被篡改或校验失败", record.seq),
            };
        }
        expected_prev = record.hash.clone();
    }

    AuditVerifyResult {
        valid: true,
        checked_count: records.len(),
        broken_seq: None,
        message: if records.is_empty() {
            "审计日志为空，链状态完整".to_string()
        } else {
            format!("审计链完整，已校验 {} 条记录", records.len())
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canonical_json_sorts_nested_keys() {
        let a = serde_json::json!({"b": 1, "a": {"d": 2, "c": 3}});
        let b = serde_json::json!({"a": {"c": 3, "d": 2}, "b": 1});
        assert_eq!(canonical_json(&a), canonical_json(&b));
    }

    #[test]
    fn test_audit_chain_verify_and_tamper_detection() {
        let t1 = Utc::now();
        let before = None;
        let after = Some(serde_json::json!({"name": "App1", "scopes": "qrcode"}));
        let h1 = compute_audit_hash(
            GENESIS_HASH,
            &AuditHashInput {
                ts: t1,
                actor: "admin",
                actor_ip: "127.0.0.1",
                action: "CLIENT_CREATE",
                target_secret_id: "ak_1",
                reason: "init",
                before_json: before.as_ref(),
                after_json: after.as_ref(),
                config_version: 2,
            },
        );
        let r1 = AuditLogRecord {
            seq: 1,
            ts: t1,
            actor: "admin".to_string(),
            actor_ip: "127.0.0.1".to_string(),
            action: "CLIENT_CREATE".to_string(),
            target_secret_id: "ak_1".to_string(),
            reason: "init".to_string(),
            before_json: before,
            after_json: after,
            config_version: 2,
            prev_hash: GENESIS_HASH.to_string(),
            hash: h1.clone(),
        };

        let mut records = vec![r1];
        assert!(verify_audit_chain(&records).valid);

        records[0].reason = "tampered".to_string();
        let res = verify_audit_chain(&records);
        assert!(!res.valid);
        assert_eq!(res.broken_seq, Some(1));
    }
}
