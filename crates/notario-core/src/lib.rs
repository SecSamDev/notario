//! notario-core: the PKI engine behind Notario.
//!
//! - [`keys`]: key generation and encrypted PKCS#8.
//! - [`ca`]: root creation, intermediate signing, leaf issuance, CRLs.
//! - [`csr`]: CSR parsing.
//! - [`inspect`]: certificate inspection and chain checks.
//! - [`export`]: PEM and PKCS#12 output.

pub mod ca;
pub mod csr;
mod der;
pub mod error;
pub mod export;
pub mod inspect;
pub mod keys;
pub mod names;
pub mod profiles;

pub use ca::{CaUrls, CertificateAuthority, IntermediateOptions, Issued, LeafRequest, RevokedEntry, Subject};
pub use error::{Error, Result};
pub use keys::KeyAlgorithm;
pub use names::San;
pub use profiles::Profile;
pub use rcgen::{KeyPair, PublicKeyData, RevocationReason};
