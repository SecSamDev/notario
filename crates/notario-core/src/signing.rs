//! The key a CA signs with: a software key held in memory, or a non-extractable key on a
//! PKCS#11 token (YubiKey PIV, a TPM through tpm2-pkcs11, SoftHSM, a network HSM).
//!
//! Everything that signs (certificates, CRLs, CSRs, and later SSH certificates and timestamps)
//! goes through [`CaKey`], so the backend is chosen once, when the server starts.

use crate::{Error, Result};
use rcgen::{KeyPair, PublicKeyData, SignatureAlgorithm, SigningKey};

/// A signing key and where it lives.
pub enum CaKey {
    /// A key in memory (loaded from a PEM file).
    Software(KeyPair),
    /// A key on a PKCS#11 token. It never leaves the token.
    #[cfg(feature = "pkcs11")]
    Pkcs11(crate::pkcs11::Pkcs11Key),
}

impl CaKey {
    /// Short name of the backend, for logs and `status`.
    pub fn backend(&self) -> &'static str {
        match self {
            CaKey::Software(_) => "file",
            #[cfg(feature = "pkcs11")]
            CaKey::Pkcs11(_) => "pkcs11",
        }
    }

    /// The in-memory key, when there is one.
    pub fn software(&self) -> Option<&KeyPair> {
        match self {
            CaKey::Software(k) => Some(k),
            #[cfg(feature = "pkcs11")]
            CaKey::Pkcs11(_) => None,
        }
    }

    /// Sign `msg` with the key's own signature algorithm. The result is what goes into an
    /// X.509 signature: a DER `ECDSA-Sig-Value` or a PKCS#1 v1.5 signature.
    pub fn sign_message(&self, msg: &[u8]) -> Result<Vec<u8>> {
        match self {
            CaKey::Software(k) => Ok(SigningKey::sign(k, msg)?),
            #[cfg(feature = "pkcs11")]
            CaKey::Pkcs11(k) => k.sign_message(msg),
        }
    }

    /// Turn an rcgen error from a signing call into a useful one. rcgen only knows that an
    /// external key failed; the token backend remembers why.
    pub(crate) fn explain(&self, e: rcgen::Error) -> Error {
        match (self, &e) {
            #[cfg(feature = "pkcs11")]
            (CaKey::Pkcs11(k), rcgen::Error::RemoteKeyError) => {
                Error::Hsm(k.take_last_error().unwrap_or_else(|| "signing on the token failed".into()))
            }
            _ => Error::Rcgen(e),
        }
    }
}

impl From<KeyPair> for CaKey {
    fn from(k: KeyPair) -> Self {
        CaKey::Software(k)
    }
}

impl PublicKeyData for CaKey {
    fn der_bytes(&self) -> &[u8] {
        match self {
            CaKey::Software(k) => k.der_bytes(),
            #[cfg(feature = "pkcs11")]
            CaKey::Pkcs11(k) => k.der_bytes(),
        }
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self {
            CaKey::Software(k) => k.algorithm(),
            #[cfg(feature = "pkcs11")]
            CaKey::Pkcs11(k) => k.algorithm(),
        }
    }
}

impl SigningKey for CaKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        match self {
            CaKey::Software(k) => SigningKey::sign(k, msg),
            #[cfg(feature = "pkcs11")]
            CaKey::Pkcs11(k) => k.sign_message(msg).map_err(|e| {
                k.set_last_error(e.to_string());
                rcgen::Error::RemoteKeyError
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyAlgorithm;

    #[test]
    fn software_key_signs_and_reports_backend() {
        let kp = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let spki = kp.subject_public_key_info();
        let key = CaKey::from(kp);
        assert_eq!(key.backend(), "file");
        assert_eq!(key.subject_public_key_info(), spki);
        let sig = key.sign_message(b"hello").unwrap();
        // A DER ECDSA-Sig-Value is a SEQUENCE.
        assert_eq!(sig[0], 0x30);
        let pk = aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
            key.der_bytes(),
        );
        pk.verify(b"hello", &sig).unwrap();
    }
}
