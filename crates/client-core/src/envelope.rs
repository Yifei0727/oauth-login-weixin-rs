use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const ENVELOPE_HKDF_INFO: &[u8] = b"oauth-login-weixin-envelope-v1";
pub const SYSTEM_WEIXIN_SECRET_AAD: &[u8] = b"system:weixin_secret";
pub const SYSTEM_WEIXIN_TOKEN_AAD: &[u8] = b"system:weixin_token";

pub fn client_secret_aad(secret_id: &str) -> Vec<u8> {
    format!("client:{secret_id}").into_bytes()
}

pub fn secret_fingerprint(plaintext: &[u8]) -> String {
    let digest = Sha256::digest(plaintext);
    hex::encode(&digest[..8])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientPublicKey {
    pub key_id: String,
    pub pubkey: [u8; 32],
}

impl RecipientPublicKey {
    /// Parse `<key_id>:<base64url_no_pad_32_bytes>` (accepts optional surrounding whitespace).
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (key_id, b64) = trimmed
            .split_once(':')
            .context("public key must follow '<key_id>:<base64url>' format")?;
        validate_key_id(key_id)?;
        let decoded = URL_SAFE_NO_PAD
            .decode(b64.trim())
            .context("invalid base64url in recipient public key")?;
        let pubkey: [u8; 32] = decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("recipient public key must be exactly 32 bytes"))?;
        Ok(Self {
            key_id: key_id.to_string(),
            pubkey,
        })
    }

    pub fn encode(&self) -> String {
        format!("{}:{}", self.key_id, URL_SAFE_NO_PAD.encode(self.pubkey))
    }
}

#[derive(Clone)]
pub struct RecipientPrivateKey {
    pub key_id: String,
    pub secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for RecipientPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecipientPrivateKey")
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl RecipientPrivateKey {
    /// Parse `<key_id>:<base64url_no_pad_32_bytes>`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (key_id, b64) = trimmed
            .split_once(':')
            .context("private key must follow '<key_id>:<base64url>' format")?;
        validate_key_id(key_id)?;
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64.trim())
                .context("invalid base64url in recipient private key")?,
        );
        if decoded.len() != 32 {
            bail!("recipient private key must be exactly 32 bytes");
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&decoded);
        Ok(Self {
            key_id: key_id.to_string(),
            secret: arr,
        })
    }

    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}:{}",
            self.key_id,
            URL_SAFE_NO_PAD.encode(*self.secret)
        ))
    }

    pub fn public_key(&self) -> RecipientPublicKey {
        let static_sec = StaticSecret::from(*self.secret);
        let pubk = PublicKey::from(&static_sec);
        RecipientPublicKey {
            key_id: self.key_id.clone(),
            pubkey: pubk.to_bytes(),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct KeyRing {
    keys: HashMap<String, RecipientPrivateKey>,
}

impl KeyRing {
    pub fn from_single(key: RecipientPrivateKey) -> Self {
        let mut keys = HashMap::new();
        keys.insert(key.key_id.clone(), key);
        Self { keys }
    }

    /// Parse one or more `<key_id>:<base64url>` entries separated by comma or newline.
    pub fn parse(raw: &str) -> Result<Self> {
        let mut keys = HashMap::new();
        for part in raw.split([',', '\n', '\r']) {
            let trimmed = part.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let key = RecipientPrivateKey::parse(trimmed)?;
            if keys.contains_key(&key.key_id) {
                bail!("duplicate private key id: {}", key.key_id);
            }
            keys.insert(key.key_id.clone(), key);
        }
        if keys.is_empty() {
            bail!("at least one recipient private key is required");
        }
        Ok(Self { keys })
    }

    pub fn decrypt_envelope(
        &self,
        env: &EncryptedEnvelope,
        aad: &[u8],
    ) -> Result<Zeroizing<String>> {
        let priv_key = self.keys.get(&env.recipient_key_id).with_context(|| {
            format!(
                "missing X25519 private key for key_id={}",
                env.recipient_key_id
            )
        })?;
        let ephem_bytes: [u8; 32] = env
            .ephemeral_pub
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid ephemeral_pub length"))?;
        if env.nonce.len() != 12 {
            bail!("invalid AES-GCM nonce length");
        }

        let static_secret = StaticSecret::from(*priv_key.secret);
        let ephem_pub = PublicKey::from(ephem_bytes);
        let shared = Zeroizing::new(static_secret.diffie_hellman(&ephem_pub).to_bytes());

        let hk = Hkdf::<Sha256>::new(Some(&ephem_bytes), &*shared);
        let mut aes_key = Zeroizing::new([0u8; 32]);
        hk.expand(ENVELOPE_HKDF_INFO, &mut *aes_key)
            .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;

        let cipher = Aes256Gcm::new_from_slice(&*aes_key)
            .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&env.nonce),
                    Payload {
                        msg: &env.ciphertext,
                        aad,
                    },
                )
                .map_err(|_| anyhow::anyhow!("envelope decryption / authentication failed"))?,
        );
        let utf8 = String::from_utf8((*plaintext).clone())
            .context("decrypted secret is not valid UTF-8")?;
        Ok(Zeroizing::new(utf8))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub recipient_key_id: String,
    pub ephemeral_pub: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub fingerprint: String,
}

pub fn generate_keypair(key_id: &str) -> Result<(RecipientPublicKey, RecipientPrivateKey)> {
    validate_key_id(key_id)?;
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let mut secret_bytes = Zeroizing::new(secret.to_bytes());
    let priv_key = RecipientPrivateKey {
        key_id: key_id.to_string(),
        secret: std::mem::replace(&mut secret_bytes, Zeroizing::new([0u8; 32])),
    };
    let pub_key = RecipientPublicKey {
        key_id: key_id.to_string(),
        pubkey: public.to_bytes(),
    };
    Ok((pub_key, priv_key))
}

pub fn encrypt_envelope(
    recipient: &RecipientPublicKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<EncryptedEnvelope> {
    let ephem_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephem_pub = PublicKey::from(&ephem_secret).to_bytes();
    let recipient_pub = PublicKey::from(recipient.pubkey);
    let shared = Zeroizing::new(ephem_secret.diffie_hellman(&recipient_pub).to_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&ephem_pub), &*shared);
    let mut aes_key = Zeroizing::new([0u8; 32]);
    hk.expand(ENVELOPE_HKDF_INFO, &mut *aes_key)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let cipher = Aes256Gcm::new_from_slice(&*aes_key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("envelope encryption failed"))?;

    Ok(EncryptedEnvelope {
        recipient_key_id: recipient.key_id.clone(),
        ephemeral_pub: ephem_pub.to_vec(),
        nonce: nonce.to_vec(),
        ciphertext,
        fingerprint: secret_fingerprint(plaintext),
    })
}

fn validate_key_id(key_id: &str) -> Result<()> {
    let trimmed = key_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid key_id (must be 1..=32 chars of [A-Za-z0-9_-])");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_envelope_roundtrip_and_aad_binding() {
        let (pub_k, priv_k) = generate_keypair("k1").unwrap();
        let pub_parsed = RecipientPublicKey::parse(&pub_k.encode()).unwrap();
        assert_eq!(pub_k, pub_parsed);

        let priv_parsed = RecipientPrivateKey::parse(&priv_k.encode()).unwrap();
        assert_eq!(priv_parsed.public_key(), pub_k);

        let aad = client_secret_aad("ak_demo");
        let plaintext = b"sk_super_secret_key_value_1234567890";
        let env = encrypt_envelope(&pub_parsed, &aad, plaintext).unwrap();
        assert_eq!(env.fingerprint.len(), 16);

        let ring = KeyRing::parse(&priv_k.encode()).unwrap();
        let dec = ring.decrypt_envelope(&env, &aad).unwrap();
        assert_eq!(dec.as_str(), "sk_super_secret_key_value_1234567890");

        // Wrong AAD (cross-client splice attack) must fail
        assert!(ring
            .decrypt_envelope(&env, &client_secret_aad("ak_other"))
            .is_err());

        // Tampered ciphertext must fail
        let mut tampered = env.clone();
        tampered.ciphertext[0] ^= 0xff;
        assert!(ring.decrypt_envelope(&tampered, &aad).is_err());
    }

    #[test]
    fn test_multi_key_keyring_rotation() {
        let (pub1, priv1) = generate_keypair("k1").unwrap();
        let (pub2, priv2) = generate_keypair("k2").unwrap();
        let combined = format!("{}\n{}", priv1.encode().as_str(), priv2.encode().as_str());
        let ring = KeyRing::parse(&combined).unwrap();

        let e1 = encrypt_envelope(&pub1, SYSTEM_WEIXIN_SECRET_AAD, b"sec1").unwrap();
        let e2 = encrypt_envelope(&pub2, SYSTEM_WEIXIN_TOKEN_AAD, b"tok2").unwrap();
        assert_eq!(
            ring.decrypt_envelope(&e1, SYSTEM_WEIXIN_SECRET_AAD)
                .unwrap()
                .as_str(),
            "sec1"
        );
        assert_eq!(
            ring.decrypt_envelope(&e2, SYSTEM_WEIXIN_TOKEN_AAD)
                .unwrap()
                .as_str(),
            "tok2"
        );
    }
}
