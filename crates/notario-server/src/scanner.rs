//! TLS endpoint scanner: connects to the hosts that should be serving our certificates and
//! reports what they actually serve.
//!
//! Targets come from the SANs of active `tls-server` certificates (`source = auto`, port
//! `scanner.default_port`) plus entries added by hand (`source = manual`). The probe accepts
//! any certificate chain: it only observes, and nothing it sees is trusted.

use crate::audit::{self, Actor, Outcome};
use crate::db::{self, CertRow, Db, now};
use crate::state::AppState;
use anyhow::{Context, Result};
use notario_core::inspect;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::Serialize;
use serde_json::json;
use sqlx::FromRow;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;

// ------------------------------------------------------------------ classification

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Expiring,
    Outdated,
    NameMismatch,
    Expired,
    Revoked,
    Foreign,
    Unreachable,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Expiring => "expiring",
            Status::Outdated => "outdated",
            Status::NameMismatch => "name_mismatch",
            Status::Expired => "expired",
            Status::Revoked => "revoked",
            Status::Foreign => "foreign",
            Status::Unreachable => "unreachable",
        }
    }
}

/// The result of one probe.
#[derive(Debug, Clone)]
pub struct Classification {
    pub status: Status,
    pub detail: String,
    pub sha256: Option<String>,
    pub serial: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_after: Option<i64>,
    /// Whether the server sends our intermediate (None when the certificate isn't ours).
    pub chain_complete: Option<bool>,
    /// Negotiated TLS version and key-exchange group (None when the handshake failed).
    pub tls_version: Option<String>,
    pub kx_group: Option<String>,
    /// Whether the server stapled an OCSP response (None when the handshake failed).
    pub ocsp_stapled: Option<bool>,
}

impl Classification {
    fn unreachable(detail: impl Into<String>) -> Self {
        Classification {
            status: Status::Unreachable,
            detail: detail.into(),
            sha256: None,
            serial: None,
            subject: None,
            issuer: None,
            not_after: None,
            chain_complete: None,
            tls_version: None,
            kx_group: None,
            ocsp_stapled: None,
        }
    }
}

/// Does certificate name `san` cover `host`? Handles one-label wildcards and IPs.
pub fn name_covers(san: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let san = san.trim_end_matches('.').to_ascii_lowercase();
    if let (Ok(a), Ok(b)) = (san.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        return a == b;
    }
    if san == host {
        return true;
    }
    match san.strip_prefix("*.") {
        Some(parent) => host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
        None => false,
    }
}

/// Classify what an endpoint served.
///
/// - `chain`: the certificates the server sent, leaf first.
/// - `ours`: the database row for the leaf, when this CA issued it.
/// - `successor`: serial of a newer active certificate that replaces it, if any.
pub fn classify(
    chain: &[Vec<u8>],
    host: &str,
    ca_der: &[u8],
    ours: Option<&CertRow>,
    successor: Option<&str>,
    now: i64,
) -> Classification {
    let Some(leaf) = chain.first() else { return Classification::unreachable("the server sent no certificate") };
    let info = match inspect::parse_der(leaf) {
        Ok(i) => i,
        Err(e) => return Classification::unreachable(format!("unparsable certificate: {e}")),
    };
    let mut c = Classification {
        status: Status::Ok,
        detail: String::new(),
        sha256: Some(info.sha256.clone()),
        serial: Some(info.serial.clone()),
        subject: Some(info.subject.clone()),
        issuer: Some(info.issuer.clone()),
        not_after: Some(info.not_after.unix_timestamp()),
        chain_complete: None,
        tls_version: None,
        kx_group: None,
        ocsp_stapled: None,
    };
    if inspect::verify_signed_by(leaf, ca_der).is_err() {
        c.status = Status::Foreign;
        c.detail = format!("not issued by this CA (issuer: {})", info.issuer);
        return c;
    }
    let Some(row) = ours.filter(|r| r.der() == *leaf) else {
        c.status = Status::Foreign;
        c.detail = "signed by this CA's intermediate but not in its database".into();
        return c;
    };
    c.serial = Some(row.serial.clone());
    c.chain_complete = Some(chain.iter().skip(1).any(|d| d == ca_der));
    let not_after = info.not_after.unix_timestamp();
    let days_left = (not_after - now) / 86400;
    if row.revoked_at.is_some() {
        c.status = Status::Revoked;
        c.detail = format!("revoked ({})", row.revocation_reason.as_deref().unwrap_or("unspecified"));
    } else if not_after <= now {
        c.status = Status::Expired;
        c.detail = format!("expired on {}", db::fmt_date(not_after));
    } else if !info.sans.iter().any(|s| name_covers(s, host)) {
        c.status = Status::NameMismatch;
        c.detail = format!("certificate is for {}, not {host}", info.sans.join(", "));
    } else if let Some(next) = successor {
        c.status = Status::Outdated;
        c.detail = format!("a newer certificate ({next}) was issued but is not deployed");
    } else if not_after < now + db::EXPIRING_DAYS * 86400 {
        c.status = Status::Expiring;
        c.detail = format!("expires in {days_left} days");
    } else {
        c.detail = format!("{days_left} days left");
    }
    if c.chain_complete == Some(false) {
        c.detail.push_str("; the intermediate is not sent (incomplete chain)");
    }
    c
}

// ------------------------------------------------------------------ probing

/// Accepts any certificate: the scanner reports what it sees, it never trusts it.
/// Handshake signatures are still checked, so the server must hold the certificate's key.
/// It notes whether the server stapled an OCSP response: rustls shows it only here.
#[derive(Debug)]
struct ObserveOnly {
    provider: Arc<rustls::crypto::CryptoProvider>,
    stapled: std::sync::atomic::AtomicBool,
}

impl ServerCertVerifier for ObserveOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.stapled.store(!ocsp_response.is_empty(), std::sync::atomic::Ordering::Relaxed);
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// A connector for one probe, with its own verifier so the stapling flag is that probe's.
fn connector() -> (tokio_rustls::TlsConnector, Arc<ObserveOnly>) {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    let provider = PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())).clone();
    let verifier = Arc::new(ObserveOnly { provider: provider.clone(), stapled: Default::default() });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    (tokio_rustls::TlsConnector::from(Arc::new(cfg)), verifier)
}

/// What a successful handshake showed.
#[derive(Debug, Default)]
pub struct Probed {
    /// The certificates the server sent, leaf first.
    pub chain: Vec<Vec<u8>>,
    /// "TLS 1.3" or "TLS 1.2".
    pub tls_version: Option<String>,
    /// The key-exchange group, e.g. "X25519MLKEM768" (hybrid post-quantum) or "X25519".
    pub kx_group: Option<String>,
    /// The server stapled an OCSP response.
    pub ocsp_stapled: bool,
}

/// Is this key-exchange group post-quantum (ML-KEM, alone or in a hybrid)?
pub fn is_post_quantum(group: &str) -> bool {
    group.to_ascii_uppercase().contains("MLKEM")
}

fn version_name(v: rustls::ProtocolVersion) -> String {
    match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".into(),
        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".into(),
        other => format!("{other:?}"),
    }
}

/// Connect and return what the server sends and what was negotiated.
pub async fn probe(host: &str, port: u16, sni: &str, timeout: Duration) -> Result<Probed, String> {
    let host_ip = host.trim_matches(|c| c == '[' || c == ']');
    let addrs: Vec<std::net::SocketAddr> = match host_ip.parse::<IpAddr>() {
        Ok(ip) => vec![(ip, port).into()],
        Err(_) => tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| "DNS lookup timed out".to_string())?
            .map_err(|e| format!("DNS lookup failed: {e}"))?
            .collect(),
    };
    let mut last = format!("{host} has no addresses");
    let mut stream = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                stream = Some(s);
                break;
            }
            Ok(Err(e)) => last = format!("connecting to {addr}: {e}"),
            Err(_) => last = format!("connecting to {addr}: timed out"),
        }
    }
    let stream = stream.ok_or(last)?;
    let name = if sni.is_empty() { host_ip } else { sni };
    let server_name =
        ServerName::try_from(name.to_string()).map_err(|_| format!("'{name}' is not a valid TLS server name"))?;
    let (connector, verifier) = connector();
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let conn = tls.get_ref().1;
    let certs = conn.peer_certificates().unwrap_or_default();
    Ok(Probed {
        chain: certs.iter().map(|c| c.as_ref().to_vec()).collect(),
        tls_version: conn.protocol_version().map(version_name),
        kx_group: conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())),
        ocsp_stapled: verifier.stapled.load(std::sync::atomic::Ordering::Relaxed),
    })
}

// ------------------------------------------------------------------ storage

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Endpoint {
    pub id: i64,
    pub host: String,
    pub port: i64,
    pub sni: String,
    pub source: String,
    pub muted: bool,
    pub status: Option<String>,
    pub detail: Option<String>,
    pub observed_sha256: Option<String>,
    pub observed_serial: Option<String>,
    pub observed_subject: Option<String>,
    pub observed_issuer: Option<String>,
    pub observed_not_after: Option<i64>,
    pub chain_complete: Option<bool>,
    pub tls_version: Option<String>,
    pub kx_group: Option<String>,
    pub ocsp_stapled: Option<bool>,
    pub last_scan_at: Option<i64>,
    pub last_change_at: Option<i64>,
    pub created_at: i64,
    /// The viewer may scan, mute or delete it (web UI only).
    #[sqlx(skip)]
    #[serde(skip)]
    pub manageable: bool,
}

impl Endpoint {
    pub fn label(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        format!("{host}:{}", self.port)
    }
    /// Needs attention: a bad status, or our certificate without its intermediate.
    pub fn is_problem(&self) -> bool {
        matches!(self.status.as_deref(), Some(s) if s != "ok") || self.chain_complete == Some(false)
    }
    /// The last handshake used a post-quantum (hybrid) key exchange.
    pub fn is_post_quantum(&self) -> bool {
        self.kx_group.as_deref().is_some_and(is_post_quantum)
    }
    /// The observed certificate is in our database (link it).
    pub fn is_ours(&self) -> bool {
        self.chain_complete.is_some()
    }
    /// CSS class for the status badge.
    pub fn badge_class(&self) -> &'static str {
        match self.status.as_deref() {
            None => "neutral",
            Some("ok") => "valid",
            Some("expiring" | "outdated" | "name_mismatch") => "expiring",
            Some(_) => "revoked",
        }
    }
    pub fn status_label(&self) -> &str {
        match self.status.as_deref() {
            None => "not scanned",
            Some("name_mismatch") => "name mismatch",
            Some(s) => s,
        }
    }
}

const COLS: &str = "id, host, port, sni, source, muted, status, detail, observed_sha256, observed_serial, \
    observed_subject, observed_issuer, observed_not_after, chain_complete, tls_version, kx_group, ocsp_stapled, \
    last_scan_at, last_change_at, created_at";

pub async fn list(db: &Db) -> Result<Vec<Endpoint>> {
    Ok(sqlx::query_as::<_, Endpoint>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM endpoints ORDER BY
           CASE WHEN muted = 0 AND (COALESCE(status, 'ok') != 'ok' OR chain_complete = 0) THEN 0 ELSE 1 END,
           host, port"
    )))
    .fetch_all(db)
    .await?)
}

pub async fn get(db: &Db, id: i64) -> Result<Option<Endpoint>> {
    Ok(sqlx::query_as::<_, Endpoint>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM endpoints WHERE id = ?")))
        .bind(id)
        .fetch_optional(db)
        .await?)
}

/// Endpoints currently serving the certificate with this SHA-256 fingerprint.
pub async fn serving(db: &Db, sha256: &str) -> Result<Vec<Endpoint>> {
    Ok(sqlx::query_as::<_, Endpoint>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM endpoints WHERE observed_sha256 = ? ORDER BY host"
    )))
    .bind(sha256)
    .fetch_all(db)
    .await?)
}

/// Normalise and validate a host typed by a user.
pub fn clean_host(raw: &str) -> Result<String, String> {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare = h.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    notario_core::names::validate_dns_name(&h).map_err(|e| e.to_string())?;
    if h.starts_with("*.") {
        return Err("a wildcard is not a host; add a concrete name".into());
    }
    Ok(h)
}

pub async fn add_manual(db: &Db, host: &str, port: u16, sni: &str) -> Result<i64> {
    // An auto entry for the same target becomes manual instead of failing.
    let id: (i64,) = sqlx::query_as(
        "INSERT INTO endpoints (host, port, sni, source, created_at) VALUES (?, ?, ?, 'manual', ?)
         ON CONFLICT (host, port, sni) DO UPDATE SET source = 'manual' RETURNING id",
    )
    .bind(host)
    .bind(i64::from(port))
    .bind(sni)
    .bind(now())
    .fetch_one(db)
    .await?;
    Ok(id.0)
}

pub async fn set_muted(db: &Db, id: i64, muted: bool) -> Result<()> {
    sqlx::query("UPDATE endpoints SET muted = ? WHERE id = ?").bind(muted).bind(id).execute(db).await?;
    Ok(())
}

/// Delete a manual endpoint (auto entries come back on the next sync; mute them instead).
pub async fn delete_manual(db: &Db, id: i64) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM endpoints WHERE id = ? AND source = 'manual'")
        .bind(id)
        .execute(db)
        .await?
        .rows_affected()
        > 0)
}

/// Make the auto entries match the SANs of the active tls-server certificates.
pub async fn sync_auto(db: &Db, port: u16) -> Result<()> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT sans FROM certificates WHERE profile = 'tls-server' AND revoked_at IS NULL AND not_after > ?",
    )
    .bind(now())
    .fetch_all(db)
    .await?;
    let mut names = BTreeSet::new();
    for (sans,) in rows {
        for n in serde_json::from_str::<Vec<String>>(&sans).unwrap_or_default() {
            if let Ok(h) = clean_host(&n) {
                names.insert(h);
            }
        }
    }
    let mut tx = db.begin().await?;
    for n in &names {
        sqlx::query(
            "INSERT INTO endpoints (host, port, sni, source, created_at) VALUES (?, ?, '', 'auto', ?)
             ON CONFLICT (host, port, sni) DO NOTHING",
        )
        .bind(n)
        .bind(i64::from(port))
        .bind(now())
        .execute(&mut *tx)
        .await?;
    }
    let autos: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, host FROM endpoints WHERE source = 'auto' AND muted = 0")
            .fetch_all(&mut *tx)
            .await?;
    for (id, host) in autos {
        if !names.contains(&host) {
            sqlx::query("DELETE FROM endpoints WHERE id = ?").bind(id).execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Newest active certificate that replaces `row`: a renewal of it, or a later certificate
/// with exactly the same names and profile.
async fn successor(db: &Db, row: &CertRow) -> Result<Option<String>> {
    let r: Option<(String,)> = sqlx::query_as(
        "SELECT serial FROM certificates
         WHERE revoked_at IS NULL AND not_after > ? AND serial != ? AND created_at >= ? AND profile = ?
           AND (renewed_from = ? OR sans = ?)
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(now())
    .bind(&row.serial)
    .bind(row.created_at)
    .bind(&row.profile)
    .bind(&row.serial)
    .bind(&row.sans)
    .fetch_optional(db)
    .await?;
    // Same-second issuance: only count rows inserted after this one.
    match r {
        Some((serial,)) => {
            let newer: Option<(i64,)> = sqlx::query_as("SELECT id FROM certificates WHERE serial = ? AND id > ?")
                .bind(&serial)
                .bind(row.id)
                .fetch_optional(db)
                .await?;
            Ok(newer.map(|_| serial))
        }
        None => Ok(None),
    }
}

// ------------------------------------------------------------------ running scans

async fn evaluate(state: &AppState, e: &Endpoint, result: Result<Probed, String>) -> Classification {
    let Probed { chain, tls_version, kx_group, ocsp_stapled } = match result {
        Ok(p) => p,
        Err(msg) => return Classification::unreachable(msg),
    };
    let lookup = async {
        let Some(leaf) = chain.first() else { return Ok::<_, anyhow::Error>((None, None)) };
        let Ok(info) = inspect::parse_der(leaf) else { return Ok((None, None)) };
        let row = db::get_cert(&state.db, &info.serial).await?;
        let next = match &row {
            Some(r) => successor(&state.db, r).await?,
            None => None,
        };
        Ok((row, next))
    };
    let (row, next) = match lookup.await {
        Ok(v) => v,
        Err(err) => {
            tracing::error!("scanner lookup for {} failed: {err:#}", e.label());
            (None, None)
        }
    };
    let mut c = classify(&chain, &e.host, state.ca.cert_der(), row.as_ref(), next.as_deref(), now());
    c.tls_version = tls_version;
    c.kx_group = kx_group;
    c.ocsp_stapled = Some(ocsp_stapled);
    if c.status == Status::Foreign
        && let Some(leaf) = chain.first()
    {
        record_external(state, e, leaf).await;
    }
    c
}

/// Keep a certificate from another CA in the inventory, so its expiry is tracked.
async fn record_external(state: &AppState, e: &Endpoint, leaf: &[u8]) {
    let r = async {
        let (row, new) = crate::external::upsert(&state.db, leaf, "scan", "scanner").await?;
        crate::external::link(&state.db, &row.sha256, e.id).await?;
        if new {
            let detail = serde_json::json!({ "subject": row.subject, "issuer": row.issuer, "endpoint": e.label() });
            audit::record(&state.db, &Actor::system(), "external.discover", Some(&row.sha256), Outcome::Ok, detail)
                .await;
        }
        Ok::<_, anyhow::Error>(())
    };
    if let Err(err) = r.await {
        tracing::warn!("keeping the certificate {} serves: {err:#}", e.label());
    }
}

async fn store(state: &AppState, e: &Endpoint, c: &Classification) -> Result<()> {
    let t = now();
    let changed = e.status.as_deref() != Some(c.status.as_str());
    sqlx::query(
        "UPDATE endpoints SET status = ?, detail = ?, observed_sha256 = ?, observed_serial = ?, observed_subject = ?,
           observed_issuer = ?, observed_not_after = ?, chain_complete = ?, tls_version = ?, kx_group = ?,
           ocsp_stapled = ?, last_scan_at = ?,
           last_change_at = CASE WHEN ? THEN ? ELSE last_change_at END
         WHERE id = ?",
    )
    .bind(c.status.as_str())
    .bind(&c.detail)
    .bind(&c.sha256)
    .bind(&c.serial)
    .bind(&c.subject)
    .bind(&c.issuer)
    .bind(c.not_after)
    .bind(c.chain_complete)
    .bind(&c.tls_version)
    .bind(&c.kx_group)
    .bind(c.ocsp_stapled)
    .bind(t)
    .bind(changed)
    .bind(t)
    .bind(e.id)
    .execute(&state.db)
    .await?;
    // Record transitions; the very first scan only when it finds a problem.
    if changed && (e.status.is_some() || c.status != Status::Ok) {
        let outcome = if c.status == Status::Ok { Outcome::Ok } else { Outcome::Failed };
        audit::record(
            &state.db,
            &Actor::system(),
            "endpoint.status",
            Some(&e.label()),
            outcome,
            json!({ "from": e.status, "to": c.status.as_str(), "detail": c.detail, "serial": c.serial }),
        )
        .await;
    }
    Ok(())
}

/// Probe a set of endpoints with bounded concurrency and store the results.
async fn scan(state: &AppState, endpoints: Vec<Endpoint>) -> Result<usize> {
    let cfg = &state.cfg.scanner;
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let sem = Arc::new(tokio::sync::Semaphore::new(cfg.concurrency.max(1)));
    let mut set = tokio::task::JoinSet::new();
    for e in endpoints {
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let port = u16::try_from(e.port).unwrap_or(443);
            let r = probe(&e.host, port, &e.sni, timeout).await;
            (e, r)
        });
    }
    let mut n = 0;
    while let Some(joined) = set.join_next().await {
        let (e, r) = joined.context("scanner task panicked")?;
        let c = evaluate(state, &e, r).await;
        store(state, &e, &c).await?;
        n += 1;
    }
    Ok(n)
}

/// Sync the auto targets and scan every endpoint. Returns the number scanned.
pub async fn run_all(state: &AppState) -> Result<usize> {
    let _guard = state.scan_lock.lock().await;
    sync_auto(&state.db, state.cfg.scanner.default_port).await?;
    let endpoints = list(&state.db).await?;
    let n = scan(state, endpoints).await?;
    let problems = list(&state.db).await?.iter().filter(|e| !e.muted && e.is_problem()).count();
    if problems > 0 {
        tracing::warn!("endpoint scan: {n} checked, {problems} need attention (see /endpoints)");
    } else {
        tracing::info!("endpoint scan: {n} checked, all fine");
    }
    Ok(n)
}

/// Scan one endpoint now.
pub async fn run_one(state: &AppState, id: i64) -> Result<Option<Endpoint>> {
    let Some(e) = get(&state.db, id).await? else { return Ok(None) };
    scan(state, vec![e]).await?;
    get(&state.db, id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use notario_core::ca::create_root;
    use notario_core::names::parse_sans;
    use notario_core::{CaUrls, CertificateAuthority, KeyAlgorithm, LeafRequest, Profile, Subject};

    fn ca(name: &str) -> CertificateAuthority {
        let (key, root) = create_root(&Subject::cn(name), KeyAlgorithm::EcdsaP256, None).unwrap();
        CertificateAuthority::new(&root.pem, key).unwrap()
    }

    fn leaf(ca: &CertificateAuthority, names: &[&str], days: u32) -> Vec<u8> {
        let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let req = LeafRequest {
            profile: Profile::TlsServer,
            subject: Subject::cn(names[0]),
            sans: parse_sans(names.iter().copied()).unwrap(),
            days,
            client_auth: false,
        };
        ca.issue_leaf_with_key(&req, &key, &CaUrls::default()).unwrap().der
    }

    fn row_for(der: &[u8]) -> CertRow {
        let info = inspect::parse_der(der).unwrap();
        CertRow {
            id: 1,
            serial: info.serial,
            profile: "tls-server".into(),
            common_name: info.common_name,
            sans: serde_json::to_string(&info.sans).unwrap(),
            subject: info.subject,
            not_before: info.not_before.unix_timestamp(),
            not_after: info.not_after.unix_timestamp(),
            sha256: info.sha256,
            key_type: String::new(),
            pem: notario_core::export::cert_pem(der),
            key_enc: None,
            source: "api".into(),
            requested_by: String::new(),
            acme_account_id: None,
            renewed_from: None,
            revoked_at: None,
            revocation_reason: None,
            invalidity_at: None,
            created_at: 0,
            exportable: true,
        }
    }

    #[test]
    fn wildcard_and_ip_matching() {
        assert!(name_covers("nas.lan", "NAS.lan."));
        assert!(name_covers("*.k8s.lan", "a.k8s.lan"));
        assert!(!name_covers("*.k8s.lan", "a.b.k8s.lan"));
        assert!(!name_covers("*.k8s.lan", "k8s.lan"));
        assert!(name_covers("10.0.0.5", "10.0.0.5"));
        assert!(!name_covers("10.0.0.5", "10.0.0.6"));
    }

    #[test]
    fn statuses() {
        let ours = ca("Ours");
        let other = ca("Someone else");
        let ca_der = ours.cert_der().to_vec();
        let now = db::now();

        let good = leaf(&ours, &["nas.lan", "10.0.0.20"], 365);
        let row = row_for(&good);
        let full = vec![good.clone(), ca_der.clone()];

        let c = classify(&full, "nas.lan", &ca_der, Some(&row), None, now);
        assert_eq!(c.status, Status::Ok, "{}", c.detail);
        assert_eq!(c.chain_complete, Some(true));
        assert_eq!(classify(&full, "10.0.0.20", &ca_der, Some(&row), None, now).status, Status::Ok);

        // Leaf only: still ok, but flagged.
        let c = classify(std::slice::from_ref(&good), "nas.lan", &ca_der, Some(&row), None, now);
        assert_eq!(c.chain_complete, Some(false));
        assert!(c.detail.contains("incomplete chain"));

        assert_eq!(classify(&full, "other.lan", &ca_der, Some(&row), None, now).status, Status::NameMismatch);
        assert_eq!(classify(&full, "nas.lan", &ca_der, Some(&row), Some("ABCD"), now).status, Status::Outdated);
        assert_eq!(classify(&full, "nas.lan", &ca_der, None, None, now).status, Status::Foreign);

        let mut revoked = row.clone();
        revoked.revoked_at = Some(now);
        revoked.revocation_reason = Some("superseded".into());
        let c = classify(&full, "nas.lan", &ca_der, Some(&revoked), None, now);
        assert_eq!(c.status, Status::Revoked);
        assert!(c.detail.contains("superseded"));

        // Pretend we're a year in the future: expired; 350 days on: expiring.
        assert_eq!(classify(&full, "nas.lan", &ca_der, Some(&row), None, now + 400 * 86400).status, Status::Expired);
        assert_eq!(classify(&full, "nas.lan", &ca_der, Some(&row), None, now + 350 * 86400).status, Status::Expiring);

        let foreign = leaf(&other, &["nas.lan"], 365);
        let c = classify(&[foreign], "nas.lan", &ca_der, None, None, now);
        assert_eq!(c.status, Status::Foreign);
        assert_eq!(c.chain_complete, None);
        assert!(c.detail.contains("Someone else"));

        assert_eq!(classify(&[], "nas.lan", &ca_der, None, None, now).status, Status::Unreachable);
    }

    /// A one-connection TLS server on localhost that offers only `groups`; returns its port.
    async fn tls_server(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> u16 {
        tls_server_stapling(groups, vec![]).await
    }

    /// Like [`tls_server`], stapling `ocsp` (when not empty) to the handshake.
    async fn tls_server_stapling(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>, ocsp: Vec<u8>) -> u16 {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let ca = ca("Scanner Test CA");
        let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let req = LeafRequest {
            profile: Profile::TlsServer,
            subject: Subject::cn("localhost"),
            sans: parse_sans(["localhost"]).unwrap(),
            days: 30,
            client_auth: false,
        };
        let der = ca.issue_leaf_with_key(&req, &key, &CaUrls::default()).unwrap().der;
        let provider =
            rustls::crypto::CryptoProvider { kx_groups: groups, ..rustls::crypto::aws_lc_rs::default_provider() };
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert_with_ocsp(
                vec![CertificateDer::from(der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                ocsp,
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(tcp).await;
        });
        port
    }

    #[tokio::test]
    async fn probe_reports_the_key_exchange_group() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let pq = tls_server(vec![kx_group::X25519MLKEM768, kx_group::X25519]).await;
        let p = probe("127.0.0.1", pq, "localhost", Duration::from_secs(5)).await.unwrap();
        assert_eq!(p.chain.len(), 1);
        assert_eq!(p.tls_version.as_deref(), Some("TLS 1.3"));
        assert_eq!(p.kx_group.as_deref(), Some("X25519MLKEM768"));
        assert!(is_post_quantum(p.kx_group.as_deref().unwrap()));

        let classical = tls_server(vec![kx_group::SECP256R1]).await;
        let p = probe("127.0.0.1", classical, "localhost", Duration::from_secs(5)).await.unwrap();
        assert_eq!(p.kx_group.as_deref(), Some("secp256r1"));
        assert!(!is_post_quantum("secp256r1") && !is_post_quantum("X25519"));
    }

    #[tokio::test]
    async fn probe_reports_ocsp_stapling() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let port = tls_server(vec![kx_group::X25519]).await;
        let p = probe("127.0.0.1", port, "localhost", Duration::from_secs(5)).await.unwrap();
        assert!(!p.ocsp_stapled);
        // The scanner never parses the stapled bytes, so any non-empty response will do.
        let port = tls_server_stapling(vec![kx_group::X25519], vec![0x30, 0x03, 0x0a, 0x01, 0x00]).await;
        let p = probe("127.0.0.1", port, "localhost", Duration::from_secs(5)).await.unwrap();
        assert!(p.ocsp_stapled);
    }

    #[tokio::test]
    async fn probe_closed_port_is_unreachable() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let r = probe("127.0.0.1", port, "", Duration::from_secs(2)).await;
        assert!(r.unwrap_err().contains("connecting"));
    }

    #[test]
    fn host_cleaning() {
        assert_eq!(clean_host(" NAS.lan. ").unwrap(), "nas.lan");
        assert_eq!(clean_host("[::1]").unwrap(), "::1");
        assert!(clean_host("*.lan").is_err());
        assert!(clean_host("bad host").is_err());
    }
}
