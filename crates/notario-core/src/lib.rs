//! notario-core: the PKI engine behind Notario.
//!
//! - [`keys`]: key generation and encrypted PKCS#8.
//! - [`ca`]: root creation, intermediate signing, leaf issuance, CRLs.
//! - [`csr`]: CSR parsing.
//! - [`inspect`]: certificate inspection and chain checks.
//! - [`export`]: PEM and PKCS#12 output.
//! - [`signing`]: the CA signing key, in memory or on a PKCS#11 token (feature `pkcs11`).
//! - [`ssh`]: SSH certificates and KRLs, signed with the same kind of keys.
//! - [`tsa`]: an RFC 3161 timestamp authority.

pub mod ca;
pub mod csr;
mod der;
pub mod error;
pub mod export;
pub mod inspect;
pub mod keys;
pub mod names;
pub mod ocsp;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod profiles;
pub mod signing;
pub mod ssh;
pub mod tsa;

pub use ca::{CaUrls, CertificateAuthority, IntermediateOptions, Issued, LeafRequest, RevokedEntry, Subject};
pub use error::{Error, Result};
pub use keys::KeyAlgorithm;
pub use names::San;
pub use profiles::Profile;
pub use rcgen::{KeyPair, PublicKeyData, RevocationReason};
pub use signing::{CaKey, DigestAlg};
