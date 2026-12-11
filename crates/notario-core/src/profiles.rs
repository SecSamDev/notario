//! Certificate profiles: what each kind of certificate may contain and how long it lives.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Leaf certificate profiles issued by the intermediate CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// TLS server (web servers, firewall GUI, APIs). Requires at least one SAN.
    #[default]
    TlsServer,
    /// TLS client authentication (mTLS).
    TlsClient,
    /// Authenticode / code signing (EXEs, MSIs, PowerShell scripts).
    CodeSigning,
    /// The RFC 3161 timestamp authority's own certificate (critical EKU `timeStamping`).
    /// Only `notario-server tsa init` issues it: it is not in [`Profile::ALL`], and
    /// [`CertificateAuthority::issue_leaf`](crate::CertificateAuthority::issue_leaf) refuses it.
    Timestamping,
    /// The OCSP responder's delegated certificate (EKU `OCSPSigning`, `id-pkix-ocsp-nocheck`).
    /// Only `notario-server ocsp init` issues it, like [`Profile::Timestamping`].
    OcspSigning,
}

impl Profile {
    /// The profiles people and clients can request.
    pub const ALL: [Profile; 3] = [Profile::TlsServer, Profile::TlsClient, Profile::CodeSigning];

    pub fn as_str(self) -> &'static str {
        match self {
            Profile::TlsServer => "tls-server",
            Profile::TlsClient => "tls-client",
            Profile::CodeSigning => "code-signing",
            Profile::Timestamping => "timestamping",
            Profile::OcspSigning => "ocsp-signing",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Profile::TlsServer => "TLS server (web / service)",
            Profile::TlsClient => "TLS client (mTLS)",
            Profile::CodeSigning => "Code signing (EXE / MSI / scripts)",
            Profile::Timestamping => "Timestamp authority (RFC 3161)",
            Profile::OcspSigning => "OCSP responder (RFC 6960)",
        }
    }

    /// Default validity in days when the requester does not choose one.
    pub fn default_days(self) -> u32 {
        match self {
            Profile::TlsServer | Profile::TlsClient => 365,
            Profile::CodeSigning => 730,
            Profile::Timestamping => 365 * 5,
            Profile::OcspSigning => 365,
        }
    }

    /// Maximum validity in days. 825 days is the limit Apple enforces for TLS
    /// certificates chaining to user-installed roots.
    pub fn max_days(self) -> u32 {
        match self {
            Profile::TlsServer | Profile::TlsClient => 825,
            Profile::CodeSigning => 1095,
            Profile::Timestamping => 365 * 5,
            // id-pkix-ocsp-nocheck means clients never check it for revocation: keep it short.
            Profile::OcspSigning => 730,
        }
    }

    pub fn requires_san(self) -> bool {
        matches!(self, Profile::TlsServer)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Profile {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().replace('_', "-").as_str() {
            "tls-server" | "server" | "web" | "tls" => Ok(Profile::TlsServer),
            "tls-client" | "client" | "mtls" => Ok(Profile::TlsClient),
            "code-signing" | "codesigning" | "code" | "authenticode" => Ok(Profile::CodeSigning),
            "timestamping" => Ok(Profile::Timestamping),
            "ocsp-signing" => Ok(Profile::OcspSigning),
            other => Err(Error::Policy(format!("unknown profile '{other}'"))),
        }
    }
}

/// Root CA validity (20 years).
pub const ROOT_DAYS: u32 = 365 * 20;
/// Intermediate CA validity (5 years).
pub const INTERMEDIATE_DAYS: u32 = 365 * 5;
