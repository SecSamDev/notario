//! The server's own HTTPS certificate, issued by the intermediate it hosts.

use crate::paths::{DataDir, write_private};
use crate::signer::Origin;
use crate::state::AppState;
use anyhow::{Context, Result};
use notario_core::names::parse_sans;
use notario_core::{KeyAlgorithm, LeafRequest, Profile, Subject, inspect};

/// Make aws-lc-rs the process-wide rustls provider, once. It offers the hybrid post-quantum key
/// exchange X25519MLKEM768 first. reqwest and axum-server are built without a provider of their
/// own, so this must run before any client or listener is built (they panic otherwise).
pub fn ensure_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

const SELF_CERT_DAYS: u32 = 90;
const RENEW_BEFORE_DAYS: i64 = 30;

fn wanted_names(state: &AppState) -> Vec<String> {
    let mut v = vec![state.cfg.hostname.clone()];
    v.extend(state.cfg.extra_names.iter().cloned());
    v
}

/// Is the certificate on disk usable as-is?
fn current_is_good(state: &AppState, data: &DataDir) -> bool {
    let (Ok(cert), Ok(_key)) = (std::fs::read_to_string(data.tls_cert()), std::fs::read_to_string(data.tls_key()))
    else {
        return false;
    };
    let Ok(ders) = inspect::pem_bundle_to_ders(&cert) else { return false };
    let Ok(info) = inspect::parse_der(&ders[0]) else { return false };
    if inspect::verify_signed_by(&ders[0], state.ca.cert_der()).is_err() {
        return false;
    }
    let Ok(want) = parse_sans(wanted_names(state)) else { return false };
    let have: Vec<String> = info.sans.clone();
    if !want.iter().all(|s| have.contains(&s.value())) {
        return false;
    }
    (info.not_after - time::OffsetDateTime::now_utc()).whole_days() > RENEW_BEFORE_DAYS
}

/// Make sure a valid server certificate exists; returns true when a new one was issued.
pub async fn ensure_server_cert(state: &AppState) -> Result<bool> {
    let data = &state.data;
    if current_is_good(state, data) {
        return Ok(false);
    }
    std::fs::create_dir_all(data.tls_dir())?;
    let key = KeyAlgorithm::EcdsaP256.generate()?;
    let req = LeafRequest {
        profile: Profile::TlsServer,
        subject: Subject::cn(&state.cfg.hostname),
        sans: parse_sans(wanted_names(state)).context("invalid hostname / extra_names in config")?,
        days: SELF_CERT_DAYS,
        client_auth: false,
    };
    let row = state
        .issue_for_spki(
            &req,
            &key.subject_public_key_info_der(),
            Origin { source: "self", requested_by: "notario-server", acme_account_id: None, ip: None, policy: None },
        )
        .await
        .map_err(|e| anyhow::anyhow!("issuing server certificate: {e}"))?;
    write_private(&data.tls_key(), key.serialize_pem().as_bytes())?;
    std::fs::write(data.tls_cert(), state.fullchain_pem(&row))?;
    tracing::info!(serial = %row.serial, names = ?wanted_names(state), "issued new HTTPS certificate for this server");
    if let Some(tls) = state.tls.get() {
        tls.reload_from_pem_file(data.tls_cert(), data.tls_key()).await?;
    }
    Ok(true)
}

trait SpkiDer {
    fn subject_public_key_info_der(&self) -> Vec<u8>;
}
impl SpkiDer for notario_core::KeyPair {
    fn subject_public_key_info_der(&self) -> Vec<u8> {
        use notario_core::PublicKeyData;
        self.subject_public_key_info()
    }
}
