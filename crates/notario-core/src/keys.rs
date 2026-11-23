//! Key generation and (encrypted) PKCS#8 handling.

use crate::{Error, Result};
use pkcs8::der::Decode;
use pkcs8::{EncryptedPrivateKeyInfo, LineEnding, PrivateKeyInfo};
use rand::RngCore;
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, SignatureAlgorithm};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// PBKDF2 iterations used when encrypting the offline root key.
const PBKDF2_ITERATIONS: u32 = 600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAlgorithm {
    #[default]
    EcdsaP256,
    EcdsaP384,
    Rsa2048,
    Rsa3072,
    Rsa4096,
}

impl KeyAlgorithm {
    pub const ALL: [KeyAlgorithm; 5] = [
        KeyAlgorithm::EcdsaP256,
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::Rsa2048,
        KeyAlgorithm::Rsa3072,
        KeyAlgorithm::Rsa4096,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            KeyAlgorithm::EcdsaP256 => "ecdsa-p256",
            KeyAlgorithm::EcdsaP384 => "ecdsa-p384",
            KeyAlgorithm::Rsa2048 => "rsa2048",
            KeyAlgorithm::Rsa3072 => "rsa3072",
            KeyAlgorithm::Rsa4096 => "rsa4096",
        }
    }

    pub fn is_rsa(self) -> bool {
        matches!(self, KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa3072 | KeyAlgorithm::Rsa4096)
    }

    /// Generate a new key pair.
    pub fn generate(self) -> Result<KeyPair> {
        match self {
            KeyAlgorithm::EcdsaP256 => Ok(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?),
            KeyAlgorithm::EcdsaP384 => Ok(KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?),
            KeyAlgorithm::Rsa2048 => generate_rsa(2048),
            KeyAlgorithm::Rsa3072 => generate_rsa(3072),
            KeyAlgorithm::Rsa4096 => generate_rsa(4096),
        }
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KeyAlgorithm {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().replace('_', "-").as_str() {
            "ecdsa-p256" | "p256" | "ec" | "ecdsa" => Ok(KeyAlgorithm::EcdsaP256),
            "ecdsa-p384" | "p384" => Ok(KeyAlgorithm::EcdsaP384),
            "rsa2048" | "rsa-2048" | "rsa" => Ok(KeyAlgorithm::Rsa2048),
            "rsa3072" | "rsa-3072" => Ok(KeyAlgorithm::Rsa3072),
            "rsa4096" | "rsa-4096" => Ok(KeyAlgorithm::Rsa4096),
            other => Err(Error::Key(format!("unknown key algorithm '{other}'"))),
        }
    }
}

fn generate_rsa(bits: usize) -> Result<KeyPair> {
    // ring cannot generate RSA keys, so generate with the `rsa` crate and load the PKCS#8.
    use rsa::pkcs8::EncodePrivateKey as _;
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, bits)
        .map_err(|e| Error::Key(format!("RSA key generation failed: {e}")))?;
    let der = key.to_pkcs8_der().map_err(|e| Error::Key(format!("RSA PKCS#8 encoding failed: {e}")))?;
    load_pkcs8_der(der.as_bytes())
}

/// Load an unencrypted PKCS#8 DER private key.
pub fn load_pkcs8_der(der: &[u8]) -> Result<KeyPair> {
    let pkd = rustls_pki_types::PrivatePkcs8KeyDer::from(der.to_vec());
    let alg = guess_alg(der)?;
    KeyPair::from_pkcs8_der_and_sign_algo(&pkd, alg).map_err(Error::from)
}

fn guess_alg(der: &[u8]) -> Result<&'static SignatureAlgorithm> {
    let info = PrivateKeyInfo::from_der(der).map_err(|e| Error::Key(format!("not a PKCS#8 key: {e}")))?;
    let oid = info.algorithm.oid.to_string();
    match oid.as_str() {
        "1.2.840.113549.1.1.1" => Ok(&rcgen::PKCS_RSA_SHA256),
        "1.2.840.10045.2.1" => {
            let curve = info
                .algorithm
                .parameters_oid()
                .map_err(|e| Error::Key(format!("EC key without curve: {e}")))?
                .to_string();
            match curve.as_str() {
                "1.2.840.10045.3.1.7" => Ok(&PKCS_ECDSA_P256_SHA256),
                "1.3.132.0.34" => Ok(&PKCS_ECDSA_P384_SHA384),
                c => Err(Error::Key(format!("unsupported EC curve {c}"))),
            }
        }
        "1.3.101.112" => Ok(&rcgen::PKCS_ED25519),
        o => Err(Error::Key(format!("unsupported key algorithm OID {o}"))),
    }
}

/// Load an unencrypted PKCS#8 PEM private key ("PRIVATE KEY").
pub fn load_pem(pem_str: &str) -> Result<KeyPair> {
    let p = pem::parse(pem_str)?;
    match p.tag() {
        "PRIVATE KEY" => load_pkcs8_der(p.contents()),
        "ENCRYPTED PRIVATE KEY" => Err(Error::Key("key is encrypted; a passphrase is required".into())),
        t => Err(Error::Key(format!("unsupported key PEM type '{t}' (expected PKCS#8 'PRIVATE KEY')"))),
    }
}

/// Encrypt a key as PKCS#8 PBES2 (PBKDF2-SHA256 + AES-256-CBC), compatible with OpenSSL.
pub fn encrypt_pem(key: &KeyPair, passphrase: &str) -> Result<String> {
    let info =
        PrivateKeyInfo::from_der(key.serialized_der()).map_err(|e| Error::Key(format!("invalid PKCS#8: {e}")))?;
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let params = pkcs8::pkcs5::pbes2::Parameters::pbkdf2_sha256_aes256cbc(PBKDF2_ITERATIONS, &salt, &iv)
        .map_err(|e| Error::Key(format!("PBES2 parameters: {e}")))?;
    let doc =
        info.encrypt_with_params(params, passphrase).map_err(|e| Error::Key(format!("encryption failed: {e}")))?;
    let pem = doc
        .to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)
        .map_err(|e| Error::Key(format!("PEM encoding failed: {e}")))?;
    Ok(pem.to_string())
}

/// Decrypt an "ENCRYPTED PRIVATE KEY" PEM (or pass through an unencrypted one).
pub fn decrypt_pem(pem_str: &str, passphrase: &str) -> Result<KeyPair> {
    let p = pem::parse(pem_str)?;
    match p.tag() {
        "ENCRYPTED PRIVATE KEY" => {
            let enc = EncryptedPrivateKeyInfo::from_der(p.contents())
                .map_err(|e| Error::Key(format!("invalid encrypted key: {e}")))?;
            let doc = enc.decrypt(passphrase).map_err(|_| Error::Key("wrong passphrase or corrupt key".into()))?;
            load_pkcs8_der(doc.as_bytes())
        }
        _ => load_pem(pem_str),
    }
}

/// True when the PEM holds an encrypted key.
pub fn is_encrypted_pem(pem_str: &str) -> bool {
    pem_str.contains("BEGIN ENCRYPTED PRIVATE KEY")
}
