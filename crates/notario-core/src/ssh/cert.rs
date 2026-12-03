//! OpenSSH certificates (PROTOCOL.certkeys): a user's public key plus principals, validity
//! and options, signed by a CA key.

use super::ca::SshCaKey;
use super::pubkey::SshPublicKey;
use super::wire::Writer;
use crate::{Error, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;

/// Most principals one certificate may name.
pub const MAX_PRINCIPALS: usize = 256;
/// Longest principal, key id or option name.
pub const MAX_NAME: usize = 255;

fn err(what: impl Into<String>) -> Error {
    Error::Ssh(what.into())
}

/// Who the certificate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertKind {
    /// Logs a user in to servers that trust the user CA.
    User = 1,
    /// Identifies a server to clients that trust the host CA.
    Host = 2,
}

/// What to put in a certificate.
#[derive(Debug, Clone)]
pub struct CertRequest {
    pub key: SshPublicKey,
    /// Non-zero (a KRL cannot revoke serial 0).
    pub serial: u64,
    pub kind: CertKind,
    /// Free text logged by sshd when the certificate is used.
    pub key_id: String,
    /// User names (user certificates) or host names (host certificates). At least one.
    pub principals: Vec<String>,
    /// Seconds since the epoch.
    pub valid_after: u64,
    /// Seconds since the epoch; `u64::MAX` means forever.
    pub valid_before: u64,
    /// Critical options, e.g. `("force-command", "/bin/true")`. An empty value is a flag.
    pub critical_options: Vec<(String, String)>,
    /// Extensions, e.g. `permit-pty`. All the standard ones are flags.
    pub extensions: Vec<String>,
}

/// A signed certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCertificate {
    pub cert_type: &'static str,
    pub blob: Vec<u8>,
}

impl SshCertificate {
    /// The certificate as one line, like the `-cert.pub` file ssh-keygen writes.
    pub fn to_line(&self, comment: &str) -> String {
        let mut s = format!("{} {}", self.cert_type, STANDARD.encode(&self.blob));
        if !comment.is_empty() {
            s.push(' ');
            s.push_str(comment);
        }
        s
    }
}

fn check_name(what: &str, v: &str, extra_forbidden: &[char]) -> Result<()> {
    if v.is_empty() || v.len() > MAX_NAME {
        return Err(err(format!("{what} must be 1 to {MAX_NAME} bytes")));
    }
    if v.chars().any(|c| c.is_control() || c.is_whitespace() || extra_forbidden.contains(&c)) {
        return Err(err(format!("{what} '{}' has spaces or forbidden characters", v.escape_debug())));
    }
    Ok(())
}

impl CertRequest {
    fn check(&self) -> Result<()> {
        if self.serial == 0 {
            return Err(err("certificate serial must not be 0"));
        }
        if self.valid_after >= self.valid_before {
            return Err(err("certificate validity ends before it starts"));
        }
        if self.principals.is_empty() {
            // An empty list means "any principal": never issue that.
            return Err(err("a certificate needs at least one principal"));
        }
        if self.principals.len() > MAX_PRINCIPALS {
            return Err(err(format!("at most {MAX_PRINCIPALS} principals")));
        }
        for p in &self.principals {
            check_name("principal", p, &[','])?;
        }
        if self.key_id.len() > MAX_NAME || self.key_id.chars().any(char::is_control) {
            return Err(err(format!("key id must be at most {MAX_NAME} bytes without control characters")));
        }
        for (name, value) in &self.critical_options {
            check_name("critical option", name, &[])?;
            if value.len() > 4096 || value.chars().any(char::is_control) {
                return Err(err(format!("critical option {name} has a bad value")));
            }
        }
        for e in &self.extensions {
            check_name("extension", e, &[])?;
        }
        Ok(())
    }
}

/// Options and extensions: sorted by name, each name once (PROTOCOL.certkeys requires both).
fn options(items: Vec<(&str, &str)>, what: &str) -> Result<Vec<u8>> {
    let mut items = items;
    items.sort_by(|a, b| a.0.cmp(b.0));
    if items.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(err(format!("duplicate {what}")));
    }
    let mut w = Writer::new();
    for (name, value) in items {
        w.string(name.as_bytes());
        if value.is_empty() {
            w.string(b"");
        } else {
            let mut inner = Writer::new();
            inner.string(value.as_bytes());
            w.string(&inner.into_vec());
        }
    }
    Ok(w.into_vec())
}

/// The signed part of the certificate.
fn to_be_signed(req: &CertRequest, ca: &SshCaKey, nonce: &[u8; 32]) -> Result<Vec<u8>> {
    req.check()?;
    let mut principals = Writer::new();
    for p in &req.principals {
        principals.string(p.as_bytes());
    }
    let critical =
        options(req.critical_options.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect(), "critical option")?;
    let extensions = options(req.extensions.iter().map(|e| (e.as_str(), "")).collect(), "extension")?;
    let mut w = Writer::new();
    w.string(req.key.kind().cert_name().as_bytes())
        .string(nonce)
        .raw(req.key.fields())
        .u64(req.serial)
        .u32(req.kind as u32)
        .string(req.key_id.as_bytes())
        .string(&principals.into_vec())
        .u64(req.valid_after)
        .u64(req.valid_before)
        .string(&critical)
        .string(&extensions)
        .string(b"")
        .string(ca.public_blob());
    Ok(w.into_vec())
}

/// Build and sign a certificate.
pub fn sign(req: &CertRequest, ca: &SshCaKey) -> Result<SshCertificate> {
    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let tbs = to_be_signed(req, ca, &nonce)?;
    let sig = ca.sign(&tbs)?;
    let mut w = Writer::new();
    w.raw(&tbs).string(&sig);
    Ok(SshCertificate { cert_type: req.key.kind().cert_name(), blob: w.into_vec() })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::KeyAlgorithm;
    use crate::ssh::ca::generate_ed25519;
    use crate::ssh::pubkey::tests::{ED25519, P256};
    use crate::ssh::wire::Reader;
    use rcgen::PublicKeyData;

    pub fn request(key: &str, serial: u64) -> CertRequest {
        CertRequest {
            key: SshPublicKey::parse_line(key).unwrap(),
            serial,
            kind: CertKind::User,
            key_id: "alice@notario".into(),
            principals: vec!["alice".into(), "deploy".into()],
            valid_after: 1_700_000_000,
            valid_before: 1_700_086_400,
            critical_options: vec![("source-address".into(), "10.0.0.0/8".into())],
            extensions: vec!["permit-pty".into(), "permit-agent-forwarding".into()],
        }
    }

    /// ssh-keygen on PATH, or None (then the test only checks what Rust can).
    pub fn ssh_keygen() -> Option<std::path::PathBuf> {
        let ok = std::process::Command::new("ssh-keygen")
            .arg("-?")
            .stderr(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok();
        if ok { Some("ssh-keygen".into()) } else { None }
    }

    pub fn scratch(name: &str) -> std::path::PathBuf {
        let mut id = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let d = std::env::temp_dir().join(format!("notario-ssh-{name}-{}", hex::encode(id)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn signature_covers_the_body() {
        let ca = SshCaKey::new(generate_ed25519().unwrap().into()).unwrap();
        let cert = sign(&request(ED25519, 42), &ca).unwrap();
        assert_eq!(cert.cert_type, "ssh-ed25519-cert-v01@openssh.com");
        // The blob ends with string(signature blob); everything before it is signed. An
        // Ed25519 signature blob is string("ssh-ed25519") + string(64 bytes).
        let sig_len = 4 + 11 + 4 + 64;
        let last = cert.blob.len() - 4 - sig_len;
        assert_eq!(cert.blob[last..last + 4], (sig_len as u32).to_be_bytes());
        let tbs = &cert.blob[..last];
        let mut sig = Reader::new(&cert.blob[last + 4..]);
        assert_eq!(sig.str().unwrap(), "ssh-ed25519");
        let pk = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, ca.key().der_bytes());
        pk.verify(tbs, sig.string().unwrap()).unwrap();
    }

    #[test]
    fn refuses_bad_requests() {
        let ca = SshCaKey::new(generate_ed25519().unwrap().into()).unwrap();
        let base = request(ED25519, 1);
        let mut cases: Vec<CertRequest> = Vec::new();
        let mut r = base.clone();
        r.serial = 0;
        cases.push(r);
        let mut r = base.clone();
        r.principals.clear();
        cases.push(r);
        let mut r = base.clone();
        r.principals = vec!["a,b".into()];
        cases.push(r);
        let mut r = base.clone();
        r.principals = vec!["a b".into()];
        cases.push(r);
        let mut r = base.clone();
        r.valid_before = r.valid_after;
        cases.push(r);
        let mut r = base.clone();
        r.extensions = vec!["permit-pty".into(), "permit-pty".into()];
        cases.push(r);
        let mut r = base.clone();
        r.principals = (0..=MAX_PRINCIPALS).map(|i| format!("u{i}")).collect();
        cases.push(r);
        let mut r = base;
        r.key_id = "x\n".into();
        cases.push(r);
        for (i, c) in cases.iter().enumerate() {
            assert!(sign(c, &ca).is_err(), "case {i} accepted");
        }
    }

    /// `ssh-keygen -L` reads back what we wrote, for each CA key type.
    #[test]
    fn ssh_keygen_reads_certificates() {
        let Some(keygen) = ssh_keygen() else {
            eprintln!("SKIP: ssh-keygen not found");
            return;
        };
        let dir = scratch("cert");
        let cas = [
            SshCaKey::new(generate_ed25519().unwrap().into()).unwrap(),
            SshCaKey::new(KeyAlgorithm::EcdsaP256.generate().unwrap().into()).unwrap(),
            SshCaKey::new(KeyAlgorithm::EcdsaP384.generate().unwrap().into()).unwrap(),
            SshCaKey::new(KeyAlgorithm::Rsa2048.generate().unwrap().into()).unwrap(),
        ];
        for (i, ca) in cas.iter().enumerate() {
            for key in [ED25519, P256] {
                let mut req = request(key, 1000 + i as u64);
                if i == 1 {
                    req.kind = CertKind::Host;
                    req.principals = vec!["web.example.lan".into()];
                    req.critical_options.clear();
                    req.extensions.clear();
                }
                let cert = sign(&req, ca).unwrap();
                let path = dir.join(format!("c{i}-cert.pub"));
                std::fs::write(&path, cert.to_line("test")).unwrap();
                let out = std::process::Command::new(&keygen).arg("-L").arg("-f").arg(&path).output().unwrap();
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(out.status.success(), "ssh-keygen -L failed: {}", String::from_utf8_lossy(&out.stderr));
                assert!(text.contains(&format!("Serial: {}", 1000 + i)), "{text}");
                assert!(text.contains(&ca.fingerprint()), "{text}");
                if i == 1 {
                    assert!(text.contains("host certificate") && text.contains("web.example.lan"), "{text}");
                } else {
                    assert!(text.contains("user certificate"), "{text}");
                    assert!(text.contains("Key ID: \"alice@notario\""), "{text}");
                    assert!(text.contains("alice") && text.contains("deploy"), "{text}");
                    assert!(text.contains("source-address 10.0.0.0/8"), "{text}");
                    assert!(text.contains("permit-agent-forwarding") && text.contains("permit-pty"), "{text}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
