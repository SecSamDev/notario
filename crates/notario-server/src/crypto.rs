//! Small crypto helpers: random tokens, hashing, password hashing, key-at-rest encryption.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, anyhow};
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use sha2::{Digest, Sha256};

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// URL-safe random token with `n` bytes of entropy.
pub fn random_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("password hashing failed: {e}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok()).unwrap_or(false)
}

/// AES-256-GCM with the server master key; output is nonce || ciphertext.
#[derive(Clone)]
pub struct KeyVault {
    cipher: Aes256Gcm,
}

impl KeyVault {
    pub fn new(master: &[u8; 32]) -> Self {
        KeyVault { cipher: Aes256Gcm::new(master.into()) }
    }

    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = random_bytes::<12>();
        let mut out = nonce.to_vec();
        out.extend(
            self.cipher.encrypt(Nonce::from_slice(&nonce), plaintext).map_err(|_| anyhow!("encryption failed"))?,
        );
        Ok(out)
    }

    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 12 {
            return Err(anyhow!("sealed data too short"));
        }
        let (nonce, ct) = sealed.split_at(12);
        self.cipher.decrypt(Nonce::from_slice(nonce), ct).map_err(|_| anyhow!("decryption failed (wrong master key?)"))
    }

    /// Like `seal`, bound to `aad` (e.g. the row it belongs to): it only opens with the same
    /// `aad`, so a sealed value copied to another row is useless.
    pub fn seal_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = random_bytes::<12>();
        let mut out = nonce.to_vec();
        out.extend(
            self.cipher
                .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
                .map_err(|_| anyhow!("encryption failed"))?,
        );
        Ok(out)
    }

    pub fn open_aad(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 12 {
            return Err(anyhow!("sealed data too short"));
        }
        let (nonce, ct) = sealed.split_at(12);
        self.cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
            .map_err(|_| anyhow!("decryption failed (wrong master key or row?)"))
    }
}

/// Constant-time string comparison.
pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vault_roundtrip() {
        let v = KeyVault::new(&random_bytes::<32>());
        let s = v.seal(b"secret").unwrap();
        assert_eq!(v.open(&s).unwrap(), b"secret");
        assert!(KeyVault::new(&random_bytes::<32>()).open(&s).is_err());
    }
    #[test]
    fn vault_aad_binds() {
        let v = KeyVault::new(&random_bytes::<32>());
        let s = v.seal_aad(b"secret", b"totp:1").unwrap();
        assert_eq!(v.open_aad(&s, b"totp:1").unwrap(), b"secret");
        assert!(v.open_aad(&s, b"totp:2").is_err());
        assert!(v.open(&s).is_err());
    }
    #[test]
    fn password() {
        let h = hash_password("hunter2").unwrap();
        assert!(verify_password("hunter2", &h));
        assert!(!verify_password("hunter3", &h));
    }
}
