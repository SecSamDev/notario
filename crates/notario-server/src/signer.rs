//! Certificate service: issuance, renewal, revocation, CRL and exports.
//! Shared by the web UI, the REST API, ACME and the server's own TLS certificate.

use crate::audit::{self, Actor, Outcome};
use crate::authz::Principal;
use crate::db::{self, CertRow, CrlState, NewCert};
use crate::error::{ServiceError, ServiceResult};
use crate::state::AppState;
use anyhow::Context;
use notario_core::ca::{RevokedEntry, parse_reason};
use notario_core::names::parse_sans;
use notario_core::{KeyAlgorithm, KeyPair, LeafRequest, Profile, PublicKeyData, Subject, csr, export, keys};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

/// Most URIs in the CRL's Issuing Distribution Point.
const MAX_IDP_URIS: usize = 8;

/// Parameters for a new certificate. Used by the web form, the API and the CLI.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct IssueParams {
    #[serde(default)]
    pub profile: Profile,
    #[serde(default)]
    pub common_name: String,
    #[serde(default)]
    pub sans: Vec<String>,
    #[serde(default)]
    pub days: Option<u32>,
    #[serde(default)]
    pub key_type: Option<KeyAlgorithm>,
    #[serde(default)]
    pub client_auth: bool,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub organizational_unit: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
}

impl IssueParams {
    fn subject(&self) -> Subject {
        let clean = |o: &Option<String>| o.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Subject {
            common_name: self.common_name.trim().to_string(),
            organization: clean(&self.organization),
            organizational_unit: clean(&self.organizational_unit),
            country: clean(&self.country),
        }
    }

    fn leaf_request(&self) -> ServiceResult<LeafRequest> {
        let days = self.days.filter(|d| *d > 0).unwrap_or(self.profile.default_days());
        Ok(LeafRequest {
            profile: self.profile,
            subject: self.subject(),
            sans: parse_sans(&self.sans)?,
            days,
            client_auth: self.client_auth,
        })
    }
}

/// Who/what asked for a certificate.
pub struct Origin<'a> {
    pub source: &'a str,
    pub requested_by: &'a str,
    pub acme_account_id: Option<i64>,
    /// Client address of the request, for the audit log.
    pub ip: Option<IpAddr>,
    /// Who is asking and what they may issue (None: unrestricted, e.g. the server itself).
    pub policy: Option<&'a Principal>,
}

impl Origin<'_> {
    pub fn actor(&self) -> Actor {
        Actor::new(self.requested_by, self.ip)
    }
}

pub struct IssuedWithKey {
    pub row: CertRow,
    /// PKCS#8 PEM of the generated key (only for server-generated keys).
    pub key_pem: Option<String>,
}

fn default_key_for(profile: Profile) -> KeyAlgorithm {
    match profile {
        // RSA-3072 code signing certs work with every signtool/osslsigncode/Windows version.
        Profile::CodeSigning => KeyAlgorithm::Rsa3072,
        _ => KeyAlgorithm::EcdsaP256,
    }
}

impl AppState {
    /// Issue a leaf off the async workers: a signature on a token can take a while.
    async fn sign_leaf(&self, req: LeafRequest, spki: Vec<u8>) -> ServiceResult<notario_core::Issued> {
        let st = self.clone();
        let urls = self.ca_urls();
        Ok(tokio::task::spawn_blocking(move || timed("leaf", || st.ca.issue_leaf(&req, &spki, &urls)))
            .await
            .context("signing task")??)
    }

    /// Apply the caller's grants to a request about to be signed. When the caller did not ask
    /// for a validity, the grant's `max_days` caps the default instead of refusing.
    async fn enforce(&self, origin: &Origin<'_>, req: &mut LeafRequest, explicit_days: bool) -> ServiceResult<()> {
        let Some(p) = origin.policy else { return Ok(()) };
        if let Err(e) = p.check_request(req, explicit_days) {
            audit::record(
                &self.db,
                &origin.actor(),
                p.deny_action(),
                Some(&p.name),
                Outcome::Denied,
                json!({ "reason": e.to_string() }),
            )
            .await;
            return Err(e);
        }
        Ok(())
    }

    async fn store(
        &self,
        issued: &notario_core::Issued,
        profile: Profile,
        key: Option<&KeyPair>,
        origin: &Origin<'_>,
        renewed_from: Option<&str>,
        exportable: bool,
    ) -> ServiceResult<CertRow> {
        let key_enc = match key {
            Some(k) if self.cfg.store_private_keys => Some(self.vault.seal(k.serialized_der())?),
            _ => None,
        };
        db::insert_cert(
            &self.db,
            NewCert {
                issued,
                profile: profile.as_str(),
                key_enc,
                source: origin.source,
                requested_by: origin.requested_by,
                acme_account_id: origin.acme_account_id,
                renewed_from,
                exportable,
            },
        )
        .await?;
        let mut detail = json!({
            "cn": issued.info.common_name,
            "profile": profile.as_str(),
            "source": origin.source,
        });
        if let Some(old) = renewed_from {
            detail["renewed_from"] = json!(old);
        }
        let action = if renewed_from.is_some() { "cert.renew" } else { "cert.issue" };
        crate::metrics::inc(
            "notario_certificates_issued_total",
            &[
                ("kind", if renewed_from.is_some() { "renew" } else { "issue" }),
                ("profile", profile.as_str()),
                ("source", origin.source),
            ],
        );
        audit::record(&self.db, &origin.actor(), action, Some(&issued.info.serial), Outcome::Ok, detail).await;
        db::get_cert(&self.db, &issued.info.serial)
            .await?
            .ok_or_else(|| ServiceError::Internal(anyhow::anyhow!("certificate vanished after insert")))
    }

    /// Record the certificate of the timestamp authority or OCSP responder (made by `tsa init`
    /// or `ocsp init`) in the inventory, so it shows on the certificates page, can be revoked,
    /// and gets expiry notifications.
    pub async fn record_delegate_cert(
        &self,
        issued: &notario_core::Issued,
        profile: Profile,
    ) -> ServiceResult<CertRow> {
        let origin = Origin { source: "cli", requested_by: "cli", acme_account_id: None, ip: None, policy: None };
        self.store(issued, profile, None, &origin, None, true).await
    }

    /// Generate a key pair on the server and issue a certificate for it.
    pub async fn issue_with_new_key(&self, p: &IssueParams, origin: Origin<'_>) -> ServiceResult<IssuedWithKey> {
        let mut req = p.leaf_request()?;
        self.enforce(&origin, &mut req, p.days.is_some_and(|d| d > 0)).await?;
        let alg = p.key_type.unwrap_or(default_key_for(p.profile));
        let key = tokio::task::spawn_blocking(move || alg.generate()).await.context("key generation task")??;
        let issued = self.sign_leaf(req, key.subject_public_key_info()).await?;
        let row = self.store(&issued, p.profile, Some(&key), &origin, None, true).await?;
        Ok(IssuedWithKey { row, key_pem: Some(key.serialize_pem()) })
    }

    /// Sign a CSR. SANs from `p.sans` are used when given, otherwise the CSR's SANs.
    /// The CN falls back to the CSR subject CN.
    pub async fn issue_from_csr(
        &self,
        csr_input: &[u8],
        p: &IssueParams,
        origin: Origin<'_>,
    ) -> ServiceResult<CertRow> {
        let parsed = csr::parse_csr(csr_input)?;
        let mut p = p.clone();
        if p.common_name.trim().is_empty() {
            p.common_name = parsed.subject.common_name.clone();
        }
        if p.organization.is_none() {
            p.organization = parsed.subject.organization.clone();
        }
        let mut req = p.leaf_request()?;
        if req.sans.is_empty() && p.profile != Profile::CodeSigning {
            req.sans = parsed.sans.clone();
        }
        self.enforce(&origin, &mut req, p.days.is_some_and(|d| d > 0)).await?;
        let issued = self.sign_leaf(req, parsed.spki_der.clone()).await?;
        self.store(&issued, p.profile, None, &origin, None, true).await
    }

    /// Issue with an explicit SPKI and request (used by ACME, which has already validated names).
    pub async fn issue_for_spki(
        &self,
        req: &LeafRequest,
        spki_der: &[u8],
        origin: Origin<'_>,
    ) -> ServiceResult<CertRow> {
        let mut req = req.clone();
        self.enforce(&origin, &mut req, true).await?;
        let profile = req.profile;
        let issued = self.sign_leaf(req, spki_der.to_vec()).await?;
        self.store(&issued, profile, None, &origin, None, true).await
    }

    /// Re-issue a certificate with the same names and key, and a fresh validity period.
    pub async fn renew(&self, serial: &str, days: Option<u32>, origin: Origin<'_>) -> ServiceResult<CertRow> {
        let old = self.get_cert(serial).await?;
        let profile: Profile = old.profile.parse()?;
        let info = notario_core::inspect::parse_der(&old.der())?;
        let mut req = LeafRequest {
            profile,
            subject: Subject {
                common_name: info.common_name.clone(),
                organization: info.organization.clone(),
                ..Default::default()
            },
            sans: parse_sans(info.sans.iter().filter(|s| !s.contains(':') || s.parse::<std::net::IpAddr>().is_ok()))?,
            days: days
                .filter(|d| *d > 0)
                .unwrap_or(((old.not_after - old.not_before) / 86400).clamp(1, profile.max_days() as i64) as u32),
            client_auth: info.ext_key_usage.iter().any(|e| e == "clientAuth") && profile == Profile::TlsServer,
        };
        self.enforce(&origin, &mut req, days.is_some_and(|d| d > 0)).await?;
        let spki = notario_core::inspect::spki_der(&old.der())?;
        let key = match &old.key_enc {
            Some(enc) => Some(keys::load_pkcs8_der(&self.vault.open(enc)?)?),
            None => None,
        };
        let issued = self.sign_leaf(req, spki).await?;
        let row = self.store(&issued, profile, key.as_ref(), &origin, Some(&old.serial), old.exportable).await?;
        // A managed signing key moves on to the renewed certificate.
        if !old.exportable {
            db::signing_key_follow_renewal(&self.db, &old.serial, &row.serial).await?;
        }
        Ok(row)
    }

    /// Issue the certificate of a managed signing key: code signing, never exportable. The
    /// key itself is kept by [`crate::codesign`].
    pub async fn issue_managed(
        &self,
        req: &LeafRequest,
        spki_der: &[u8],
        origin: Origin<'_>,
    ) -> ServiceResult<CertRow> {
        let mut req = req.clone();
        self.enforce(&origin, &mut req, true).await?;
        let issued = self.sign_leaf(req, spki_der.to_vec()).await?;
        self.store(&issued, Profile::CodeSigning, None, &origin, None, false).await
    }

    pub async fn get_cert(&self, serial: &str) -> ServiceResult<CertRow> {
        db::get_cert(&self.db, serial)
            .await?
            .ok_or_else(|| ServiceError::not_found(format!("no certificate with serial {serial}")))
    }

    /// Revoke a certificate and re-sign the CRL. `compromised_at` (seconds since the epoch) is
    /// when the key was compromised; it is only accepted with `key-compromise`.
    pub async fn revoke(
        &self,
        serial: &str,
        reason: &str,
        compromised_at: Option<i64>,
        actor: &Actor,
    ) -> ServiceResult<()> {
        let reason = if reason.trim().is_empty() { "unspecified" } else { reason.trim() };
        let Some(parsed) = parse_reason(reason) else {
            return Err(ServiceError::bad(format!("unknown revocation reason '{reason}'")));
        };
        if let Some(t) = compromised_at {
            if parsed != notario_core::RevocationReason::KeyCompromise {
                return Err(ServiceError::bad("a compromise time is only allowed with the key-compromise reason"));
            }
            if t > db::now() + 60 {
                return Err(ServiceError::bad("the compromise time is in the future"));
            }
            if t < 0 {
                return Err(ServiceError::bad("the compromise time is before 1970"));
            }
        }
        let row = self.get_cert(serial).await?;
        if !db::revoke_cert(&self.db, &row.serial, reason, compromised_at).await? {
            return Err(ServiceError::bad("certificate is already revoked"));
        }
        let mut detail = json!({ "cn": row.common_name, "reason": reason });
        if let Some(t) = compromised_at {
            detail["compromised_at"] = json!(db::fmt_ts(t));
        }
        audit::record(&self.db, actor, "cert.revoke", Some(&row.serial), Outcome::Ok, detail).await;
        self.ocsp_cache.clear();
        self.refresh_crl().await?;
        Ok(())
    }

    /// The URIs for the CRL's Issuing Distribution Point: this server's CRL URL, then every
    /// other CRL distribution point of a certificate that hasn't expired (one issued under an
    /// earlier host name, say), so each certificate still matches the CRL. At most
    /// [`MAX_IDP_URIS`].
    async fn idp_urls(&self) -> ServiceResult<Vec<String>> {
        let mut urls: Vec<String> = self.cfg.ca_urls().crl_url.into_iter().collect();
        for pem in db::unexpired_cert_pems(&self.db).await? {
            let Ok(ders) = notario_core::inspect::pem_bundle_to_ders(&pem) else { continue };
            let Some(der) = ders.first() else { continue };
            for u in notario_core::inspect::crl_distribution_points(der).unwrap_or_default() {
                if urls.contains(&u) {
                    continue;
                }
                if urls.len() >= MAX_IDP_URIS {
                    tracing::warn!(
                        "certificates name more than {MAX_IDP_URIS} CRL URLs; {u} is left out of the CRL's \
                         issuing distribution point, and strict clients won't check those certificates"
                    );
                    continue;
                }
                urls.push(u);
            }
        }
        Ok(urls)
    }

    /// Re-sign the CRL.
    pub async fn refresh_crl(&self) -> ServiceResult<CrlState> {
        let _guard = self.crl_lock.lock().await;
        let prev = db::get_crl(&self.db).await?;
        let revoked = db::revoked_for_crl(&self.db)
            .await?
            .into_iter()
            .map(|r| RevokedEntry {
                serial: hex::decode(if r.serial.len() % 2 == 1 { format!("0{}", r.serial) } else { r.serial })
                    .unwrap_or_default(),
                revoked_at: db::ts(r.revoked_at),
                reason: r.revocation_reason.as_deref().and_then(parse_reason),
                invalidity_date: r.invalidity_at.map(db::ts),
            })
            .collect::<Vec<_>>();
        let idp = self.idp_urls().await?;
        let now = OffsetDateTime::now_utc();
        let next = now + Duration::hours(self.cfg.crl.validity_hours.max(2) as i64);
        let number = prev.map(|p| p.crl_number + 1).unwrap_or(1);
        let st = self.clone();
        let count = revoked.len();
        let der = tokio::task::spawn_blocking(move || {
            timed("crl", || st.ca.crl(&revoked, number as u64, now - Duration::minutes(5), next, &idp))
        })
        .await
        .context("CRL signing task")??;
        let state =
            CrlState { crl_number: number, der, this_update: now.unix_timestamp(), next_update: next.unix_timestamp() };
        db::put_crl(&self.db, &state).await?;
        tracing::info!(crl_number = number, revoked = count, "CRL signed");
        Ok(state)
    }

    /// Current CRL, regenerating it when missing or due.
    pub async fn current_crl(&self) -> ServiceResult<Vec<u8>> {
        let refresh_secs = self.cfg.crl.refresh_hours.max(1) as i64 * 3600;
        let n = db::now();
        match db::get_crl(&self.db).await? {
            Some(c) if n < c.this_update + refresh_secs && n < c.next_update - 3600 => Ok(c.der),
            _ => Ok(self.refresh_crl().await?.der),
        }
    }

    pub fn key_pem(&self, row: &CertRow) -> ServiceResult<String> {
        if !row.exportable {
            return Err(ServiceError::forbidden(
                "this certificate belongs to a managed signing key: its private key never leaves the server",
            ));
        }
        let enc = row.key_enc.as_ref().ok_or_else(|| {
            ServiceError::not_found("the private key for this certificate is not stored on the server")
        })?;
        let der = self.vault.open(enc)?;
        Ok(export::pem_encode("PRIVATE KEY", &der))
    }

    pub fn fullchain_pem(&self, row: &CertRow) -> String {
        format!("{}{}", ensure_nl(&row.pem), self.intermediate_pem())
    }

    pub fn pfx(&self, row: &CertRow, password: &str, legacy: bool, include_root: bool) -> ServiceResult<Vec<u8>> {
        if !row.exportable {
            return Err(ServiceError::forbidden(
                "this certificate belongs to a managed signing key: its private key never leaves the server",
            ));
        }
        let enc = row.key_enc.as_ref().ok_or_else(|| {
            ServiceError::not_found("the private key for this certificate is not stored on the server")
        })?;
        let key_der = self.vault.open(enc)?;
        let mut chain = vec![row.der(), self.ca.cert_der().to_vec()];
        if include_root {
            chain.push(self.root_der.clone());
        }
        let name = if row.common_name.is_empty() { row.serial.clone() } else { row.common_name.clone() };
        Ok(export::pkcs12(&key_der, &chain, password, &name, legacy)?)
    }
}

/// Run a signing operation and record its latency. Policy refusals are not signing errors.
fn timed<T>(op: &str, f: impl FnOnce() -> notario_core::Result<T>) -> notario_core::Result<T> {
    let start = std::time::Instant::now();
    let r = f();
    match &r {
        Err(notario_core::Error::Policy(_)) => {}
        r => crate::metrics::observe_signing(op, start.elapsed().as_secs_f64(), r.is_ok()),
    }
    r
}

pub fn ensure_nl(s: &str) -> String {
    if s.ends_with('\n') { s.to_string() } else { format!("{s}\n") }
}
