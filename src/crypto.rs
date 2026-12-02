use crate::config::ClientConfig;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::Rng;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const ALPHANUMERIC: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub fn generate_bearer_sign(secret_key: &str, seed: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret_key.as_bytes())
        .expect("HMAC accepts keys of any size");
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

pub fn verify_bearer_token<'a>(
    clients: &'a [ClientConfig],
    auth_header: Option<&str>,
) -> Option<&'a ClientConfig> {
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

    let client = clients.iter().find(|c| c.secret_id == token_id)?;
    if client.secret_key.trim().is_empty() {
        return None;
    }

    let expected = generate_bearer_sign(&client.secret_key, token_seed);
    if constant_time_eq_ascii_ignore_case(&expected, token_key) {
        Some(client)
    } else {
        None
    }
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

    fn sample_clients() -> Vec<ClientConfig> {
        vec![ClientConfig {
            name: Some("Demo".to_string()),
            description: Some("Desc".to_string()),
            secret_id: "secretId1".to_string(),
            secret_key: "secretKey1".to_string(),
        }]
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
    fn test_verify_bearer_token() {
        let clients = sample_clients();
        let seed = "121324234234324111oooadfadfa";
        let sign = generate_bearer_sign("secretKey1", seed);
        let valid = format!("Bearer secretId1:{seed}:{sign}");
        assert!(verify_bearer_token(&clients, Some(&valid)).is_some());

        let upper = format!("Bearer secretId1:{seed}:{}", sign.to_uppercase());
        assert!(verify_bearer_token(&clients, Some(&upper)).is_some());

        let short_seed = format!("Bearer secretId1:short:{sign}");
        assert!(verify_bearer_token(&clients, Some(&short_seed)).is_none());

        let bad_sig = format!("Bearer secretId1:{seed}:deadbeef");
        assert!(verify_bearer_token(&clients, Some(&bad_sig)).is_none());

        let extra_colon = format!("Bearer secretId1:{seed}:{sign}:extra");
        assert!(verify_bearer_token(&clients, Some(&extra_colon)).is_none());

        assert!(verify_bearer_token(&clients, None).is_none());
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
