//! An SSH certificate authority key: a [`CaKey`] (file or PKCS#11 token) seen through SSH.

use super::pubkey::{SshKeyType, blob_of, fingerprint};
use super::wire::Writer;
use crate::{CaKey, Error, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PKCS_RSA_SHA256, PublicKeyData};

/// Signature algorithm an SSH CA key signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigAlg {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    RsaSha256,
}

impl SigAlg {
    fn name(self) -> &'static str {
        match self {
            SigAlg::Ed25519 => "ssh-ed25519",
            SigAlg::EcdsaP256 => "ecdsa-sha2-nistp256",
            SigAlg::EcdsaP384 => "ecdsa-sha2-nistp384",
            SigAlg::RsaSha256 => "rsa-sha2-256",
        }
    }
}

/// A CA key that signs SSH certificates.
pub struct SshCaKey {
    key: CaKey,
    alg: SigAlg,
    kind: SshKeyType,
    blob: Vec<u8>,
}

impl std::fmt::Debug for SshCaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshCaKey").field("type", &self.kind.name()).field("fingerprint", &self.fingerprint()).finish()
    }
}

/// Generate a software Ed25519 key, the default for SSH CAs kept in a file.
pub fn generate_ed25519() -> Result<KeyPair> {
    Ok(KeyPair::generate_for(&PKCS_ED25519)?)
}

impl SshCaKey {
    /// Wrap a CA key. Ed25519, ECDSA P-256/P-384 and RSA keys can sign SSH certificates.
    pub fn new(key: CaKey) -> Result<Self> {
        let alg = key.algorithm();
        let raw = key.der_bytes();
        let (alg, kind, blob) = if *alg == PKCS_ED25519 {
            if raw.len() != 32 {
                return Err(Error::Ssh("Ed25519 public key is not 32 bytes".into()));
            }
            (
                SigAlg::Ed25519,
                SshKeyType::Ed25519,
                blob_of(SshKeyType::Ed25519, |w| {
                    w.string(raw);
                }),
            )
        } else if *alg == PKCS_ECDSA_P256_SHA256 || *alg == PKCS_ECDSA_P384_SHA384 {
            let (sig, kind, curve, len) = if *alg == PKCS_ECDSA_P256_SHA256 {
                (SigAlg::EcdsaP256, SshKeyType::EcdsaP256, "nistp256", 65)
            } else {
                (SigAlg::EcdsaP384, SshKeyType::EcdsaP384, "nistp384", 97)
            };
            if raw.len() != len || raw[0] != 0x04 {
                return Err(Error::Ssh("ECDSA public key is not an uncompressed point".into()));
            }
            (
                sig,
                kind,
                blob_of(kind, |w| {
                    w.string(curve.as_bytes()).string(raw);
                }),
            )
        } else if *alg == PKCS_RSA_SHA256 {
            // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            let (n, e) = der_two_integers(raw).ok_or_else(|| Error::Ssh("cannot read the RSA public key".into()))?;
            (
                SigAlg::RsaSha256,
                SshKeyType::Rsa,
                blob_of(SshKeyType::Rsa, |w| {
                    w.mpint(e).mpint(n);
                }),
            )
        } else {
            return Err(Error::Ssh("this key type cannot sign SSH certificates".into()));
        };
        Ok(SshCaKey { key, alg, kind, blob })
    }

    pub fn key(&self) -> &CaKey {
        &self.key
    }

    /// The SSH key type, e.g. `ssh-ed25519`.
    pub fn type_name(&self) -> &'static str {
        self.kind.name()
    }

    pub fn public_blob(&self) -> &[u8] {
        &self.blob
    }

    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.blob)
    }

    /// The public key as one line, for `TrustedUserCAKeys` or after `@cert-authority`.
    pub fn public_line(&self, comment: &str) -> String {
        let mut s = format!("{} {}", self.kind.name(), STANDARD.encode(&self.blob));
        if !comment.is_empty() {
            s.push(' ');
            s.push_str(comment);
        }
        s
    }

    /// Sign `data` and return an SSH signature blob (`string alg, string signature`).
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let sig = self.key.sign_message(data)?;
        let body = match self.alg {
            SigAlg::Ed25519 | SigAlg::RsaSha256 => sig,
            SigAlg::EcdsaP256 | SigAlg::EcdsaP384 => {
                // DER ECDSA-Sig-Value → `mpint r, mpint s` (RFC 5656, section 3.1.2).
                let (r, s) = der_two_integers(&sig)
                    .ok_or_else(|| Error::Ssh("the key returned a malformed ECDSA signature".into()))?;
                let mut w = Writer::new();
                w.mpint(r).mpint(s);
                w.into_vec()
            }
        };
        let mut w = Writer::new();
        w.string(self.alg.name().as_bytes()).string(&body);
        Ok(w.into_vec())
    }
}

/// Read `SEQUENCE { INTEGER, INTEGER }` and return both magnitudes. Only what our own keys and
/// tokens produce needs to parse; anything unexpected is `None`.
fn der_two_integers(der: &[u8]) -> Option<(&[u8], &[u8])> {
    fn tlv(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&t, rest) = b.split_first()?;
        if t != tag {
            return None;
        }
        let (&l, rest) = rest.split_first()?;
        let (len, rest) = match l {
            0..=0x7f => (l as usize, rest),
            0x81 => (*rest.first()? as usize, &rest[1..]),
            0x82 => (u16::from_be_bytes([*rest.first()?, *rest.get(1)?]) as usize, rest.get(2..)?),
            _ => return None,
        };
        (rest.len() >= len).then(|| rest.split_at(len))
    }
    let (body, rest) = tlv(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (a, body) = tlv(body, 0x02)?;
    let (b, body) = tlv(body, 0x02)?;
    if !body.is_empty() || a.is_empty() || b.is_empty() || a[0] & 0x80 != 0 || b[0] & 0x80 != 0 {
        return None;
    }
    Some((a, b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyAlgorithm;
    use crate::ssh::pubkey::SshPublicKey;
    use crate::ssh::wire::Reader;

    #[test]
    fn ed25519_ca_signs() {
        let ca = SshCaKey::new(generate_ed25519().unwrap().into()).unwrap();
        assert_eq!(ca.type_name(), "ssh-ed25519");
        let parsed = SshPublicKey::parse_line(&ca.public_line("ca")).unwrap();
        assert_eq!(parsed.blob(), ca.public_blob());
        assert_eq!(parsed.fingerprint(), ca.fingerprint());
        let sig = ca.sign(b"data").unwrap();
        let mut r = Reader::new(&sig);
        assert_eq!(r.str().unwrap(), "ssh-ed25519");
        let raw = r.string().unwrap();
        r.finish().unwrap();
        let pk = aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, ca.key().der_bytes());
        pk.verify(b"data", raw).unwrap();
    }

    #[test]
    fn ecdsa_ca_signs() {
        for (alg, verify, name) in [
            (KeyAlgorithm::EcdsaP256, &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED, "ecdsa-sha2-nistp256"),
            (KeyAlgorithm::EcdsaP384, &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED, "ecdsa-sha2-nistp384"),
        ] {
            let ca = SshCaKey::new(alg.generate().unwrap().into()).unwrap();
            assert_eq!(ca.type_name(), name);
            SshPublicKey::from_blob(ca.public_blob()).unwrap();
            let sig = ca.sign(b"data").unwrap();
            let mut r = Reader::new(&sig);
            assert_eq!(r.str().unwrap(), name);
            let mut inner = Reader::new(r.string().unwrap());
            let half = if name.ends_with("256") { 32 } else { 48 };
            let mut fixed = Vec::new();
            for _ in 0..2 {
                let v = inner.positive_mpint().unwrap();
                fixed.extend(std::iter::repeat_n(0, half - v.len()));
                fixed.extend_from_slice(v);
            }
            inner.finish().unwrap();
            let pk = aws_lc_rs::signature::UnparsedPublicKey::new(verify, ca.key().der_bytes());
            pk.verify(b"data", &fixed).unwrap();
        }
    }

    #[test]
    fn rsa_ca_blob() {
        let ca = SshCaKey::new(KeyAlgorithm::Rsa2048.generate().unwrap().into()).unwrap();
        assert_eq!(ca.type_name(), "ssh-rsa");
        SshPublicKey::from_blob(ca.public_blob()).unwrap();
        let sig = ca.sign(b"data").unwrap();
        assert_eq!(Reader::new(&sig).str().unwrap(), "rsa-sha2-256");
    }

    #[test]
    fn der_integers() {
        assert_eq!(der_two_integers(&[0x30, 6, 2, 1, 5, 2, 1, 7]), Some((&[5u8][..], &[7u8][..])));
        assert_eq!(der_two_integers(&[0x30, 6, 2, 1, 5, 2, 1, 0x87]), None);
        assert_eq!(der_two_integers(&[0x30, 7, 2, 1, 5, 2, 1, 7]), None);
        assert_eq!(der_two_integers(&[0x30, 6, 2, 1, 5, 2, 1, 7, 0]), None);
    }
}
