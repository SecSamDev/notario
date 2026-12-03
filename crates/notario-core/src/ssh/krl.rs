//! OpenSSH key revocation lists (PROTOCOL.krl), the certificate part only: for each CA, the
//! serials it has revoked. sshd reads the file named by `RevokedKeys`; clients read it through
//! `RevokedHostKeys`.

use super::wire::Writer;
use crate::{Error, Result};

const MAGIC: u64 = 0x5353_484b_524c_0a00; // "SSHKRL\n\0"
const FORMAT_VERSION: u32 = 1;
const SECTION_CERTIFICATES: u8 = 1;
const CERT_SERIAL_LIST: u8 = 0x20;
const CERT_SERIAL_RANGE: u8 = 0x21;
/// Runs at least this long are written as a range (16 bytes) instead of a list (8 per serial).
const MIN_RANGE: u64 = 3;

/// The revoked serials of one CA.
#[derive(Debug, Clone, Default)]
pub struct CaSection {
    /// The CA's public key blob.
    pub ca_blob: Vec<u8>,
    pub serials: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Krl {
    /// Increases with every change; clients can tell a newer KRL from an older one.
    pub version: u64,
    /// Seconds since the epoch.
    pub generated_at: u64,
    pub comment: String,
    pub sections: Vec<CaSection>,
}

impl Krl {
    /// Encode the KRL. Serial 0 cannot be revoked (sshd refuses the file), so it is an error.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u64(MAGIC)
            .u32(FORMAT_VERSION)
            .u64(self.version)
            .u64(self.generated_at)
            .u64(0)
            .string(b"")
            .string(self.comment.as_bytes());
        for s in &self.sections {
            let mut serials = s.serials.clone();
            serials.sort_unstable();
            serials.dedup();
            if serials.first() == Some(&0) {
                return Err(Error::Ssh("serial 0 cannot be revoked".into()));
            }
            let mut body = Writer::new();
            body.string(&s.ca_blob).string(b"");
            let mut list = Writer::new();
            let mut listed = false;
            let mut i = 0;
            while i < serials.len() {
                let mut j = i;
                while j + 1 < serials.len() && serials[j + 1] == serials[j] + 1 {
                    j += 1;
                }
                if (j - i + 1) as u64 >= MIN_RANGE {
                    let mut range = Writer::new();
                    range.u64(serials[i]).u64(serials[j]);
                    body.u8(CERT_SERIAL_RANGE).string(&range.into_vec());
                } else {
                    for &serial in &serials[i..=j] {
                        list.u64(serial);
                        listed = true;
                    }
                }
                i = j + 1;
            }
            if listed {
                body.u8(CERT_SERIAL_LIST).string(&list.into_vec());
            }
            w.u8(SECTION_CERTIFICATES).string(&body.into_vec());
        }
        Ok(w.into_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::ca::{SshCaKey, generate_ed25519};
    use crate::ssh::cert::sign;
    use crate::ssh::cert::tests::{request, scratch, ssh_keygen};
    use crate::ssh::pubkey::tests::ED25519;

    #[test]
    fn header_and_ranges() {
        let krl = Krl {
            version: 7,
            generated_at: 1,
            comment: "c".into(),
            sections: vec![CaSection { ca_blob: vec![1, 2], serials: vec![9, 3, 4, 5, 3, 20] }],
        };
        let b = krl.encode().unwrap();
        assert_eq!(&b[..8], b"SSHKRL\n\0");
        assert_eq!(&b[8..12], &[0, 0, 0, 1]);
        // One range (3-5) and a list with 9 and 20.
        let body = &b[b.len() - (4 + 2 + 4) - (1 + 4 + 16) - (1 + 4 + 16)..];
        assert_eq!(body[10], CERT_SERIAL_RANGE);
        assert_eq!(body[10 + 21], CERT_SERIAL_LIST);
        let zero = Krl { sections: vec![CaSection { ca_blob: vec![1], serials: vec![0, 1] }], ..Krl::default() };
        assert!(zero.encode().is_err());
    }

    /// `ssh-keygen -Q` agrees on what is revoked.
    #[test]
    fn ssh_keygen_checks_revocation() {
        let Some(keygen) = ssh_keygen() else {
            eprintln!("SKIP: ssh-keygen not found");
            return;
        };
        let dir = scratch("krl");
        let ca = SshCaKey::new(generate_ed25519().unwrap().into()).unwrap();
        let other = SshCaKey::new(generate_ed25519().unwrap().into()).unwrap();
        let krl = Krl {
            version: 1,
            generated_at: 1_700_000_000,
            comment: "notario test".into(),
            sections: vec![
                CaSection { ca_blob: ca.public_blob().to_vec(), serials: vec![5, 6, 7, 8, 12, 40] },
                CaSection { ca_blob: other.public_blob().to_vec(), serials: vec![100] },
            ],
        };
        let krl_path = dir.join("krl");
        std::fs::write(&krl_path, krl.encode().unwrap()).unwrap();
        // (CA, serial, revoked?)
        for (signer, serial, revoked) in
            [(&ca, 6, true), (&ca, 12, true), (&ca, 40, true), (&ca, 9, false), (&ca, 100, false), (&other, 100, true)]
        {
            let path = dir.join(format!("s{serial}-cert.pub"));
            std::fs::write(&path, sign(&request(ED25519, serial), signer).unwrap().to_line("t")).unwrap();
            let out =
                std::process::Command::new(&keygen).arg("-Q").arg("-f").arg(&krl_path).arg(&path).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
            assert_eq!(text.contains("REVOKED"), revoked, "serial {serial}: {text}");
            assert_eq!(out.status.success(), !revoked, "serial {serial}: {text}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
