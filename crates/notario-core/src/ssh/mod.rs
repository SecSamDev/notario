//! SSH certificate authority: public-key parsing, certificate signing and KRLs.
//!
//! Written from the OpenSSH protocol documents (PROTOCOL.certkeys, PROTOCOL.krl, RFC 4251,
//! RFC 5656), with no SSH library. CA keys are [`crate::CaKey`]s, so they can live in a file
//! or on a PKCS#11 token like the intermediate.

pub mod ca;
pub mod cert;
pub mod krl;
pub mod pubkey;
mod wire;

pub use ca::{SshCaKey, generate_ed25519};
pub use cert::{CertKind, CertRequest, ParsedCert, SshCertificate};
pub use krl::{CaSection, Krl};
pub use pubkey::{SshKeyType, SshPublicKey};
