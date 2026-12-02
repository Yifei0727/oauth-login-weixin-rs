use anyhow::{bail, Result};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use scrypt::{scrypt, Params};
use subtle::ConstantTimeEq;

const DEFAULT_LOG_N: u8 = 15; // 32 MiB work factor; safe and responsive (<150ms)
const DEFAULT_R: u32 = 8;
const DEFAULT_P: u32 = 1;
const DK_LEN: usize = 32;
const DUMMY_HASH: &str =
    "scrypt$ln=15,r=8,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

pub fn hash_password(password: &str) -> Result<String> {
    hash_password_with_params(password, DEFAULT_LOG_N, DEFAULT_R, DEFAULT_P)
}

pub fn hash_password_with_params(password: &str, log_n: u8, r: u32, p: u32) -> Result<String> {
    if password.is_empty() {
        bail!("password must not be empty");
    }
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);

    let params =
        Params::new(log_n, r, p, DK_LEN).map_err(|_| anyhow::anyhow!("invalid scrypt params"))?;
    let mut dk = [0u8; DK_LEN];
    scrypt(password.as_bytes(), &salt, &params, &mut dk)
        .map_err(|_| anyhow::anyhow!("scrypt derivation failed"))?;

    Ok(format!(
        "scrypt$ln={log_n},r={r},p={p}${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(dk)
    ))
}

struct ParsedHash {
    log_n: u8,
    r: u32,
    p: u32,
    salt: Vec<u8>,
    dk: Vec<u8>,
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let Some(parsed) = parse_encoded(encoded) else {
        return false;
    };
    let Ok(params) = Params::new(parsed.log_n, parsed.r, parsed.p, parsed.dk.len()) else {
        return false;
    };
    let mut actual_dk = vec![0u8; parsed.dk.len()];
    if scrypt(password.as_bytes(), &parsed.salt, &params, &mut actual_dk).is_err() {
        return false;
    }
    bool::from(actual_dk.ct_eq(&parsed.dk))
}

/// Constant-time dummy check for non-existent usernames to mitigate timing enumeration.
pub fn dummy_verify_password(password: &str) {
    let _ = verify_password(password, DUMMY_HASH);
}

fn parse_encoded(encoded: &str) -> Option<ParsedHash> {
    let mut parts = encoded.split('$');
    if parts.next()? != "scrypt" {
        return None;
    }
    let param_str = parts.next()?;
    let salt_b64 = parts.next()?;
    let dk_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let mut log_n = None;
    let mut r = None;
    let mut p = None;
    for kv in param_str.split(',') {
        let (k, v) = kv.split_once('=')?;
        match k {
            "ln" => log_n = v.parse().ok(),
            "r" => r = v.parse().ok(),
            "p" => p = v.parse().ok(),
            _ => return None,
        }
    }

    let salt = STANDARD_NO_PAD.decode(salt_b64).ok()?;
    let dk = STANDARD_NO_PAD.decode(dk_b64).ok()?;
    if dk.len() < 16 {
        return None;
    }
    Some(ParsedHash {
        log_n: log_n?,
        r: r?,
        p: p?,
        salt,
        dk,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_hash_and_verify() {
        let encoded = hash_password_with_params("Str0ng!Pass#2026", 10, 8, 1).unwrap();
        assert!(verify_password("Str0ng!Pass#2026", &encoded));
        assert!(!verify_password("WrongPass!", &encoded));
        assert!(!verify_password("Str0ng!Pass#2026", "bad$format"));
    }
}
