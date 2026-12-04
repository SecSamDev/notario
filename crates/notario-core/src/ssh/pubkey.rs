//! OpenSSH public keys, as users paste them (`ssh-ed25519 AAAA… comment`).
//!
//! Only key types that can be put in a certificate are accepted. The input is untrusted:
//! sizes are bounded, every field is checked, and nothing panics.

use super::wire::{Reader, Writer};
use crate::{Error, Result};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};

/// Longest public-key line or blob accepted (a 16384-bit RSA key is about 2.8 KiB).
pub const MAX_KEY_LEN: usize = 16 * 1024;
const MAX_COMMENT: usize = 1024;
const MAX_APPLICATION: usize = 256;

fn err(what: impl Into<String>) -> Error {
    Error::Ssh(what.into())
}

/// The key types Notario certifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKeyType {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    Rsa,
    /// A FIDO security key (YubiKey) holding an Ed25519 key.
    SkEd25519,
    /// A FIDO security key holding an ECDSA P-256 key.
    SkEcdsaP256,
}

impl SshKeyType {
    pub const ALL: [SshKeyType; 6] = [
        SshKeyType::Ed25519,
        SshKeyType::EcdsaP256,
        SshKeyType::EcdsaP384,
        SshKeyType::Rsa,
        SshKeyType::SkEd25519,
        SshKeyType::SkEcdsaP256,
    ];

    /// The name in key blobs and authorized_keys lines.
    pub fn name(self) -> &'static str {
        match self {
            SshKeyType::Ed25519 => "ssh-ed25519",
            SshKeyType::EcdsaP256 => "ecdsa-sha2-nistp256",
            SshKeyType::EcdsaP384 => "ecdsa-sha2-nistp384",
            SshKeyType::Rsa => "ssh-rsa",
            SshKeyType::SkEd25519 => "sk-ssh-ed25519@openssh.com",
            SshKeyType::SkEcdsaP256 => "sk-ecdsa-sha2-nistp256@openssh.com",
        }
    }

    /// The type of a certificate for a key of this type (PROTOCOL.certkeys).
    pub fn cert_name(self) -> &'static str {
        match self {
            SshKeyType::Ed25519 => "ssh-ed25519-cert-v01@openssh.com",
            SshKeyType::EcdsaP256 => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            SshKeyType::EcdsaP384 => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            SshKeyType::Rsa => "ssh-rsa-cert-v01@openssh.com",
            SshKeyType::SkEd25519 => "sk-ssh-ed25519-cert-v01@openssh.com",
            SshKeyType::SkEcdsaP256 => "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        SshKeyType::ALL.into_iter().find(|t| t.name() == name)
    }
}

/// A parsed public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPublicKey {
    kind: SshKeyType,
    /// The whole key blob (type name included).
    blob: Vec<u8>,
    /// Where the type-specific fields start in `blob`.
    fields_at: usize,
    comment: String,
}

impl SshPublicKey {
    /// Parse one authorized_keys-style line: `<type> <base64> [comment]`. Options before the
    /// type (`from="…" ssh-ed25519 …`) are not accepted.
    pub fn parse_line(line: &str) -> Result<Self> {
        if line.len() > MAX_KEY_LEN {
            return Err(err("public key line is too long"));
        }
        let line = line.trim();
        let mut parts = line.splitn(3, |c: char| c.is_ascii_whitespace());
        let type_name = parts.next().unwrap_or_default();
        if SshKeyType::from_name(type_name).is_none() {
            return Err(unsupported(type_name));
        }
        let b64 = parts.next().ok_or_else(|| err("public key line has no key data"))?;
        let blob = STANDARD.decode(b64).map_err(|_| err("public key data is not valid base64"))?;
        let mut key = SshPublicKey::from_blob(&blob)?;
        if key.kind.name() != type_name {
            return Err(err(format!("the line says {type_name} but the key is {}", key.kind.name())));
        }
        let comment = parts.next().unwrap_or_default().trim();
        if comment.len() > MAX_COMMENT || comment.chars().any(char::is_control) {
            return Err(err("public key comment is too long or has control characters"));
        }
        key.comment = comment.to_string();
        Ok(key)
    }

    /// Parse a key blob (the base64-decoded middle part of a public key line).
    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        if blob.len() > MAX_KEY_LEN {
            return Err(err("public key is too long"));
        }
        let mut r = Reader::new(blob);
        let type_name = r.str().map_err(|_| err("not an SSH public key"))?;
        let kind = SshKeyType::from_name(type_name).ok_or_else(|| unsupported(type_name))?;
        let fields_at = blob.len() - r.remaining();
        read_fields(kind, &mut r)?;
        r.finish()?;
        Ok(SshPublicKey { kind, blob: blob.to_vec(), fields_at, comment: String::new() })
    }

    pub fn kind(&self) -> SshKeyType {
        self.kind
    }

    pub fn type_name(&self) -> &'static str {
        self.kind.name()
    }

    /// The key blob, as it appears base64-encoded in a public key line.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// The type-specific fields (everything after the type name). They are copied as they are
    /// into a certificate.
    pub(crate) fn fields(&self) -> &[u8] {
        &self.blob[self.fields_at..]
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.blob)
    }

    /// The key as one line, `<type> <base64>` plus the comment when there is one.
    pub fn to_line(&self) -> String {
        let mut s = format!("{} {}", self.kind.name(), STANDARD.encode(&self.blob));
        if !self.comment.is_empty() {
            s.push(' ');
            s.push_str(&self.comment);
        }
        s
    }
}

/// Read and check the type-specific fields of a `kind` key (everything after the type name).
pub(crate) fn read_fields(kind: SshKeyType, r: &mut Reader) -> Result<()> {
    let type_name = kind.name();
    match kind {
        SshKeyType::Ed25519 | SshKeyType::SkEd25519 => {
            if r.string()?.len() != 32 {
                return Err(err("Ed25519 public key must be 32 bytes"));
            }
        }
        SshKeyType::EcdsaP256 | SshKeyType::EcdsaP384 | SshKeyType::SkEcdsaP256 => {
            let (curve, len) = if kind == SshKeyType::EcdsaP384 { ("nistp384", 97) } else { ("nistp256", 65) };
            if r.str()? != curve {
                return Err(err(format!("{type_name} key must use curve {curve}")));
            }
            let q = r.string()?;
            if q.len() != len || q[0] != 0x04 {
                return Err(err("ECDSA public key must be an uncompressed point"));
            }
        }
        SshKeyType::Rsa => {
            let e = r.positive_mpint()?;
            let n = r.positive_mpint()?;
            if e.len() > 8 || e.last().is_none_or(|b| b & 1 == 0) || (e.len() == 1 && e[0] < 3) {
                return Err(err("RSA public exponent is invalid"));
            }
            let bits = n.len() * 8 - n[0].leading_zeros() as usize;
            if !(2048..=16384).contains(&bits) {
                return Err(err(format!("RSA key has {bits} bits; 2048 to 16384 are accepted")));
            }
        }
    }
    if matches!(kind, SshKeyType::SkEd25519 | SshKeyType::SkEcdsaP256) {
        let app = r.string()?;
        if app.is_empty() || app.len() > MAX_APPLICATION {
            return Err(err("security key application is empty or too long"));
        }
    }
    Ok(())
}

/// `SHA256:<base64 without padding>` of a key blob.
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

fn unsupported(type_name: &str) -> Error {
    if type_name.contains("-cert-v01@openssh.com") {
        return err("that is a certificate; paste the public key (the .pub file without -cert)");
    }
    let shown: String = type_name.chars().take(64).filter(|c| !c.is_control()).collect();
    err(format!("unsupported key type '{shown}' (use {})", SshKeyType::ALL.map(SshKeyType::name).join(", ")))
}

/// Encode a public key blob from its parts (used for CA keys).
pub(crate) fn blob_of(kind: SshKeyType, fields: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(kind.name().as_bytes());
    fields(&mut w);
    w.into_vec()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Public keys made with ssh-keygen 9.6; the fingerprints are what `ssh-keygen -l` prints.
    pub const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL59ILn27m056bpaaU7q8nAoGpW0EI4KBn+RNTfY8qQf alice@laptop";
    pub const ED25519_FP: &str = "SHA256:7E232S93771wvLU0HUg7ILT/Q248/MAA5yYlOinGoA0";
    pub const P256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBM7QtbSCNHXfyP8CC9v7HUzPi2IAt616vnGNJwkXpI9txDYS0r3XUdh8zA9EjuuHU8p38qTie9E52msGLUxe7aE= p256";
    pub const P256_FP: &str = "SHA256:q++18brRVd3hHDBS9/Hc/uk8RM+yY8Hk89a6YZ6/PC4";

    #[test]
    fn parses_ed25519_and_fingerprint() {
        let k = SshPublicKey::parse_line(ED25519).unwrap();
        assert_eq!(k.kind(), SshKeyType::Ed25519);
        assert_eq!(k.comment(), "alice@laptop");
        assert_eq!(k.fingerprint(), ED25519_FP);
        assert_eq!(k.to_line(), ED25519);
        assert_eq!(k.fields().len(), 4 + 32);
    }

    #[test]
    fn parses_ecdsa() {
        let k = SshPublicKey::parse_line(&format!("  {P256}\n")).unwrap();
        assert_eq!(k.kind(), SshKeyType::EcdsaP256);
        assert_eq!(k.fingerprint(), P256_FP);
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 !!!!",
            "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
            "from=\"10.0.0.1\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL59ILn27m056bpaaU7q8nAoGpW0EI4KBn+RNTfY8qQf",
            // ecdsa blob under an ed25519 label
            "ssh-ed25519 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBM7QtbSCNHXfyP8CC9v7HUzPi2IAt616vnGNJwkXpI9txDYS0r3XUdh8zA9EjuuHU8p38qTie9E52msGLUxe7aE=",
        ] {
            assert!(SshPublicKey::parse_line(bad).is_err(), "accepted {bad:?}");
        }
        let cert = "ssh-ed25519-cert-v01@openssh.com AAAA";
        assert!(SshPublicKey::parse_line(cert).unwrap_err().to_string().contains("certificate"));
        assert!(SshPublicKey::parse_line(&"a".repeat(MAX_KEY_LEN + 1)).is_err());
    }

    #[test]
    fn rejects_truncated_and_trailing_blobs() {
        let k = SshPublicKey::parse_line(ED25519).unwrap();
        for n in 0..k.blob().len() {
            assert!(SshPublicKey::from_blob(&k.blob()[..n]).is_err(), "accepted a {n}-byte prefix");
        }
        let mut long = k.blob().to_vec();
        long.push(0);
        assert!(SshPublicKey::from_blob(&long).is_err());
    }

    #[test]
    fn rsa_bounds() {
        let rsa = |bits: usize, e: &[u8]| {
            let mut n = vec![0xffu8; bits / 8];
            n[bits / 8 - 1] |= 1;
            blob_of(SshKeyType::Rsa, |w| {
                w.mpint(e).mpint(&n);
            })
        };
        assert!(SshPublicKey::from_blob(&rsa(2048, &[1, 0, 1])).is_ok());
        assert!(SshPublicKey::from_blob(&rsa(1024, &[1, 0, 1])).is_err());
        assert!(SshPublicKey::from_blob(&rsa(2048, &[1, 0, 0])).is_err());
        assert!(SshPublicKey::from_blob(&rsa(2048, &[1])).is_err());
    }

    #[test]
    fn security_keys() {
        let sk = blob_of(SshKeyType::SkEd25519, |w| {
            w.string(&[7; 32]).string(b"ssh:");
        });
        let k = SshPublicKey::from_blob(&sk).unwrap();
        assert_eq!(k.kind().cert_name(), "sk-ssh-ed25519-cert-v01@openssh.com");
        let no_app = blob_of(SshKeyType::SkEd25519, |w| {
            w.string(&[7; 32]).string(b"");
        });
        assert!(SshPublicKey::from_blob(&no_app).is_err());
    }
}
