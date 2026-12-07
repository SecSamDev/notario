//! Shared application state.

use crate::acme::AcmeState;
use crate::config::Config;
use crate::crypto::KeyVault;
use crate::db::Db;
use crate::paths::DataDir;
use notario_core::CertificateAuthority;
use std::ops::Deref;
use std::sync::Arc;

pub struct Inner {
    pub cfg: Config,
    pub data: DataDir,
    pub db: Db,
    /// The intermediate CA that signs everything.
    pub ca: CertificateAuthority,
    pub root_pem: String,
    pub root_der: Vec<u8>,
    pub vault: KeyVault,
    /// The SSH user and host CAs (each `None` until `ssh init` has created it).
    pub ssh: crate::keystore::SshCas,
    /// The RFC 3161 timestamp authority (`None` until `tsa init` has created it).
    pub tsa: Option<notario_core::tsa::Tsa>,
    /// Timestamps signed at once (`tsa.max_concurrent`).
    pub tsa_slots: tokio::sync::Semaphore,
    /// Code signatures made at once (`codesign::MAX_CONCURRENT`).
    pub sign_slots: tokio::sync::Semaphore,
    /// Serialises CRL generation.
    pub crl_lock: tokio::sync::Mutex<()>,
    /// Serialises KRL generation.
    pub krl_lock: tokio::sync::Mutex<()>,
    /// Serialises full endpoint scans.
    pub scan_lock: tokio::sync::Mutex<()>,
    pub acme: AcmeState,
    /// Failed-login throttling.
    pub login_limiter: crate::ratelimit::LoginLimiter,
    /// Logins waiting for their second factor.
    pub pending_2fa: crate::web::mfa::PendingLogins,
    /// Command-line logins waiting for approval in the browser.
    pub device: crate::device::DeviceFlows,
    /// Single sign-on (None when `[oidc]` is disabled).
    pub oidc: Option<crate::oidc::Provider>,
    /// Handle to hot-reload the HTTPS certificate.
    pub tls: std::sync::OnceLock<axum_server::tls_rustls::RustlsConfig>,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl Inner {
    pub fn intermediate_pem(&self) -> &str {
        self.ca.cert_pem()
    }
    pub fn chain_pem(&self) -> String {
        format!("{}{}", self.ca.cert_pem(), self.root_pem)
    }
    pub fn root_sha256(&self) -> String {
        notario_core::inspect::sha256_fingerprint(&self.root_der)
    }
    pub fn root_thumbprint(&self) -> String {
        notario_core::inspect::sha1_thumbprint(&self.root_der)
    }
    pub fn root_name(&self) -> String {
        notario_core::inspect::parse_der(&self.root_der).map(|i| i.common_name).unwrap_or_else(|_| "Root CA".into())
    }
}
