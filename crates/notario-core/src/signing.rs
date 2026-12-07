//! The key a CA signs with: a software key held in memory, or a non-extractable key on a
//! PKCS#11 token (YubiKey PIV, a TPM through tpm2-pkcs11, SoftHSM, a network HSM).
//!
//! Everything that signs (certificates, CRLs, CSRs, and later SSH certificates and timestamps)
//! goes through [`CaKey`], so the backend is chosen once, when the server starts.

use crate::{Error, Result};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PublicKeyData, SignatureAlgorithm, SigningKey};

/// Hash algorithm of a digest that is signed as it is (code signing: signtool `/dg` hashes,
/// the server signs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlg {
    Sha256,
    Sha384,
}

impl DigestAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            DigestAlg::Sha256 => "sha256",
            DigestAlg::Sha384 => "sha384",
        }
    }

    /// Length of the digest in bytes.
    pub fn output_len(self) -> usize {
        match self {
            DigestAlg::Sha256 => 32,
            DigestAlg::Sha384 => 48,
        }
    }
}

impl std::str::FromStr for DigestAlg {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "").as_str() {
            "sha256" => Ok(DigestAlg::Sha256),
            "sha384" => Ok(DigestAlg::Sha384),
            _ => Err(Error::Key(format!("unsupported digest algorithm '{s}' (sha256, sha384)"))),
        }
    }
}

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

    /// The digest algorithms this key signs. RSA takes both; an ECDSA key takes the hash
    /// that matches its curve (P-256 with SHA-256, P-384 with SHA-384), as X.509 and
    /// Authenticode pair them.
    pub fn digest_algs(&self) -> &'static [DigestAlg] {
        let alg = self.algorithm();
        if alg == &PKCS_ECDSA_P256_SHA256 {
            &[DigestAlg::Sha256]
        } else if alg == &PKCS_ECDSA_P384_SHA384 {
            &[DigestAlg::Sha384]
        } else {
            &[DigestAlg::Sha256, DigestAlg::Sha384]
        }
    }

    /// Sign a digest that was computed elsewhere: RSA PKCS#1 v1.5 over a DigestInfo, or a DER
    /// `ECDSA-Sig-Value`. Refuses a digest of the wrong length or an algorithm the key
    /// doesn't pair with ([`CaKey::digest_algs`]).
    pub fn sign_digest(&self, alg: DigestAlg, digest: &[u8]) -> Result<Vec<u8>> {
        if digest.len() != alg.output_len() {
            return Err(Error::Key(format!(
                "a {} digest is {} bytes, not {}",
                alg.as_str(),
                alg.output_len(),
                digest.len()
            )));
        }
        if !self.digest_algs().contains(&alg) {
            return Err(Error::Key(format!(
                "this key signs {} digests, not {}",
                self.digest_algs().iter().map(|a| a.as_str()).collect::<Vec<_>>().join(" or "),
                alg.as_str()
            )));
        }
        match self {
            CaKey::Software(k) => software_sign_digest(k, alg, digest),
            #[cfg(feature = "pkcs11")]
            CaKey::Pkcs11(k) => k.sign_digest(alg, digest),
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

fn software_sign_digest(k: &KeyPair, alg: DigestAlg, digest: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::{digest as d, signature as s};
    let fail = |what: &str| Error::Key(format!("signing the digest failed: {what}"));
    let hash = match alg {
        DigestAlg::Sha256 => &d::SHA256,
        DigestAlg::Sha384 => &d::SHA384,
    };
    let digest = d::Digest::import_less_safe(digest, hash).map_err(|_| fail("bad digest length"))?;
    let pkcs8 = k.serialized_der();
    let alg_id = k.algorithm();
    if alg_id == &PKCS_ECDSA_P256_SHA256 || alg_id == &PKCS_ECDSA_P384_SHA384 {
        let signing = if alg_id == &PKCS_ECDSA_P256_SHA256 {
            &s::ECDSA_P256_SHA256_ASN1_SIGNING
        } else {
            &s::ECDSA_P384_SHA384_ASN1_SIGNING
        };
        let kp = s::EcdsaKeyPair::from_pkcs8(signing, pkcs8).map_err(|_| fail("unreadable ECDSA key"))?;
        let sig = kp.sign_digest(&digest).map_err(|_| fail("ECDSA"))?;
        return Ok(sig.as_ref().to_vec());
    }
    let kp = s::RsaKeyPair::from_pkcs8(pkcs8).map_err(|_| fail("not an RSA or ECDSA key"))?;
    let padding: &'static dyn s::RsaEncoding = match alg {
        DigestAlg::Sha256 => &s::RSA_PKCS1_SHA256,
        DigestAlg::Sha384 => &s::RSA_PKCS1_SHA384,
    };
    let mut sig = vec![0u8; kp.public_modulus_len()];
    kp.sign_digest(padding, &digest, &mut sig).map_err(|_| fail("RSA"))?;
    Ok(sig)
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

    #[test]
    fn digest_signatures_verify_as_message_signatures() {
        use aws_lc_rs::digest::{SHA256, SHA384, digest};
        use aws_lc_rs::signature as s;
        let msg = b"signed attributes";
        let cases: [(KeyAlgorithm, DigestAlg, &'static dyn s::VerificationAlgorithm); 5] = [
            (KeyAlgorithm::EcdsaP256, DigestAlg::Sha256, &s::ECDSA_P256_SHA256_ASN1),
            (KeyAlgorithm::EcdsaP384, DigestAlg::Sha384, &s::ECDSA_P384_SHA384_ASN1),
            (KeyAlgorithm::Rsa3072, DigestAlg::Sha256, &s::RSA_PKCS1_2048_8192_SHA256),
            (KeyAlgorithm::Rsa3072, DigestAlg::Sha384, &s::RSA_PKCS1_2048_8192_SHA384),
            (KeyAlgorithm::Rsa4096, DigestAlg::Sha256, &s::RSA_PKCS1_2048_8192_SHA256),
        ];
        for (ka, alg, verify) in cases {
            let key = CaKey::from(ka.generate().unwrap());
            let d = match alg {
                DigestAlg::Sha256 => digest(&SHA256, msg),
                DigestAlg::Sha384 => digest(&SHA384, msg),
            };
            let sig = key.sign_digest(alg, d.as_ref()).unwrap();
            s::UnparsedPublicKey::new(verify, key.der_bytes()).verify(msg, &sig).unwrap();
        }
    }

    #[test]
    fn digest_signing_refuses_mismatches() {
        let p256 = CaKey::from(KeyAlgorithm::EcdsaP256.generate().unwrap());
        assert_eq!(p256.digest_algs(), &[DigestAlg::Sha256]);
        assert!(p256.sign_digest(DigestAlg::Sha384, &[0; 48]).is_err());
        assert!(p256.sign_digest(DigestAlg::Sha256, &[0; 31]).is_err());
        assert!(p256.sign_digest(DigestAlg::Sha256, &[0; 48]).is_err());
        let p384 = CaKey::from(KeyAlgorithm::EcdsaP384.generate().unwrap());
        assert!(p384.sign_digest(DigestAlg::Sha256, &[0; 32]).is_err());
        let rsa = CaKey::from(KeyAlgorithm::Rsa3072.generate().unwrap());
        assert_eq!(rsa.digest_algs().len(), 2);
        assert!(rsa.sign_digest(DigestAlg::Sha384, &[0; 32]).is_err());
        assert_eq!("SHA-256".parse::<DigestAlg>().unwrap(), DigestAlg::Sha256);
        assert!("md5".parse::<DigestAlg>().is_err());
    }
}
