use chrono::Utc;
use client_core::models::{RuntimeClient, RuntimeSnapshot};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::Rng;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::sync::Arc;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const ALPHANUMERIC: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub fn generate_bearer_sign(secret_key: &str, seed: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret_key.as_bytes()).expect("HMAC accepts keys of any size");
    mac.update(seed.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn constant_time_eq_ascii_ignore_case(expected_lower_hex: &str, actual: &str) -> bool {
    let actual_lower = actual.to_ascii_lowercase();
    let expected_bytes = expected_lower_hex.as_bytes();
    let actual_bytes = actual_lower.as_bytes();
    if expected_bytes.len() != actual_bytes.len() {
        return false;
    }
    bool::from(expected_bytes.ct_eq(actual_bytes))
}

pub fn verify_bearer_token(
    snapshot: &RuntimeSnapshot,
    auth_header: Option<&str>,
) -> Option<Arc<RuntimeClient>> {
    let raw = auth_header?;
    let token = raw.strip_prefix("Bearer ")?;
    let mut parts = token.split(':');
    let token_id = parts.next()?;
    let token_seed = parts.next()?;
    let token_key = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    if token_seed.trim().is_empty() || token_seed.len() < 24 || token_key.trim().is_empty() {
        return None;
    }

    let client = snapshot.clients.get(token_id)?;
    let now = Utc::now();
    for secret in &client.secrets {
        if !secret.is_usable_at(now) {
            continue;
        }
        let expected = generate_bearer_sign(&secret.secret_key, token_seed);
        if constant_time_eq_ascii_ignore_case(&expected, token_key) {
            return Some(client.clone());
        }
    }
    None
}

pub fn sha1_hex(input: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn verify_weixin_callback_signature(
    token: &str,
    signature: Option<&str>,
    timestamp: Option<&str>,
    nonce: Option<&str>,
) -> bool {
    let (Some(sig), Some(ts), Some(nc)) = (signature, timestamp, nonce) else {
        return false;
    };
    if token.trim().is_empty()
        || sig.trim().is_empty()
        || ts.trim().is_empty()
        || nc.trim().is_empty()
    {
        return false;
    }
    let mut parts = [token, ts, nc];
    parts.sort_unstable();
    let expected = sha1_hex(&parts.concat());
    constant_time_eq_ascii_ignore_case(&expected, sig)
}

pub fn random_alphanumeric(len: usize) -> String {
    let mut rng = OsRng;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.gen_range(0..ALPHANUMERIC.len());
        out.push(ALPHANUMERIC[idx] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use client_core::models::{RuntimeSecret, RuntimeSystemConfig, SecretStatus};
    use std::collections::HashMap;
    use zeroize::Zeroizing;

    fn sample_snapshot() -> RuntimeSnapshot {
        let mut clients = HashMap::new();
        clients.insert(
            "secretId1".to_string(),
            Arc::new(RuntimeClient {
                secret_id: "secretId1".to_string(),
                name: "Demo".to_string(),
                description: "Desc".to_string(),
                scopes: vec!["qrcode".to_string()],
                secrets: vec![
                    RuntimeSecret {
                        fingerprint: "fp_active".to_string(),
                        secret_key: Zeroizing::new("secretKey1".to_string()),
                        status: SecretStatus::ACTIVE,
                        not_after: None,
                    },
                    RuntimeSecret {
                        fingerprint: "fp_retiring_valid".to_string(),
                        secret_key: Zeroizing::new("secretKeyRetiring".to_string()),
                        status: SecretStatus::RETIRING,
                        not_after: Some(Utc::now() + Duration::minutes(5)),
                    },
                    RuntimeSecret {
                        fingerprint: "fp_retiring_expired".to_string(),
                        secret_key: Zeroizing::new("secretKeyExpired".to_string()),
                        status: SecretStatus::RETIRING,
                        not_after: Some(Utc::now() - Duration::minutes(1)),
                    },
                    RuntimeSecret {
                        fingerprint: "fp_revoked".to_string(),
                        secret_key: Zeroizing::new("secretKeyRevoked".to_string()),
                        status: SecretStatus::REVOKED,
                        not_after: None,
                    },
                ],
            }),
        );
        RuntimeSnapshot {
            config_version: 1,
            system: RuntimeSystemConfig {
                hostname: "https://auth.example.com".to_string(),
                weixin_appid: "wx000".to_string(),
                weixin_secret: Zeroizing::new("sec".to_string()),
                weixin_secret_fingerprint: "fp".to_string(),
                weixin_token: Zeroizing::new(String::new()),
                qr_expire_seconds: 300,
                qr_confirm_min_seconds: 120,
                qr_completed_keep_seconds: 300,
                qr_login_reply: "ok".to_string(),
            },
            clients,
        }
    }

    #[test]
    fn test_bearer_sign_reference_vector() {
        let sign = generate_bearer_sign("secretKey1", "121324234234324111oooadfadfa");
        assert_eq!(
            sign,
            "5b00dfb3d90291bfb0c531bf0de7f60be008a76c73b4e9bba47be7a05ce20f6f"
        );
    }

    #[test]
    fn test_verify_bearer_token_and_rotation_states() {
        let snap = sample_snapshot();
        let seed = "121324234234324111oooadfadfa";
        let sign = generate_bearer_sign("secretKey1", seed);
        let valid = format!("Bearer secretId1:{seed}:{sign}");
        assert!(verify_bearer_token(&snap, Some(&valid)).is_some());

        let upper = format!("Bearer secretId1:{seed}:{}", sign.to_uppercase());
        assert!(verify_bearer_token(&snap, Some(&upper)).is_some());

        // Retiring key within grace period works
        let retiring_sign = generate_bearer_sign("secretKeyRetiring", seed);
        assert!(verify_bearer_token(
            &snap,
            Some(&format!("Bearer secretId1:{seed}:{retiring_sign}"))
        )
        .is_some());

        // Expired retiring key and revoked key must be rejected
        let expired_sign = generate_bearer_sign("secretKeyExpired", seed);
        assert!(verify_bearer_token(
            &snap,
            Some(&format!("Bearer secretId1:{seed}:{expired_sign}"))
        )
        .is_none());
        let revoked_sign = generate_bearer_sign("secretKeyRevoked", seed);
        assert!(verify_bearer_token(
            &snap,
            Some(&format!("Bearer secretId1:{seed}:{revoked_sign}"))
        )
        .is_none());

        let short_seed = format!("Bearer secretId1:short:{sign}");
        assert!(verify_bearer_token(&snap, Some(&short_seed)).is_none());

        let bad_sig = format!("Bearer secretId1:{seed}:deadbeef");
        assert!(verify_bearer_token(&snap, Some(&bad_sig)).is_none());

        let extra_colon = format!("Bearer secretId1:{seed}:{sign}:extra");
        assert!(verify_bearer_token(&snap, Some(&extra_colon)).is_none());

        assert!(verify_bearer_token(&snap, None).is_none());
    }

    #[test]
    fn test_verify_weixin_callback_signature() {
        let token = "myToken";
        let ts = "1731744000";
        let nonce = "nonce123";
        let mut parts = [token, ts, nonce];
        parts.sort_unstable();
        let sig = sha1_hex(&parts.concat());

        assert!(verify_weixin_callback_signature(
            token,
            Some(&sig),
            Some(ts),
            Some(nonce)
        ));
        assert!(verify_weixin_callback_signature(
            token,
            Some(&sig.to_uppercase()),
            Some(ts),
            Some(nonce)
        ));
        assert!(!verify_weixin_callback_signature(
            "",
            Some(&sig),
            Some(ts),
            Some(nonce)
        ));
        assert!(!verify_weixin_callback_signature(
            token,
            Some("bad"),
            Some(ts),
            Some(nonce)
        ));
    }
}
