//! The inventory of certificates from other CAs: what the scanner found on endpoints (`Foreign`)
//! and what people imported (appliance, VPN or public-CA certificates that aren't served where
//! the scanner looks). They get expiry notifications like Notario's own certificates.
//!
//! A certificate belongs to the teams whose names cover one of its names (SANs, or the CN
//! when it has none), worked out when it is shown or notified, so it follows team changes.
//! Nobody's names cover it: only administrators see it.

use crate::authz::{Grant, Principal, Role};
use crate::db::{Db, Team, now};
use crate::scope::Scope;
use anyhow::{Context, Result};
use serde::Serialize;
use sqlx::FromRow;

/// Largest certificate accepted (DER). Real leaf certificates are 1 to 3 KiB.
pub const MAX_DER: usize = 16 * 1024;
/// Largest PEM paste accepted: a leaf plus a chain, with room to spare.
pub const MAX_PEM: usize = 64 * 1024;

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct ExternalCert {
    pub sha256: String,
    #[serde(skip)]
    pub der: Vec<u8>,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    /// JSON array of names.
    #[serde(skip)]
    pub sans: String,
    pub not_before: i64,
    pub not_after: i64,
    /// `scan` or `import`.
    pub source: String,
    pub muted: bool,
    pub note: Option<String>,
    pub added_by: String,
    pub first_seen: i64,
    pub last_seen: i64,
    /// The viewer may mute or delete it (web UI only).
    #[sqlx(skip)]
    #[serde(skip)]
    pub manageable: bool,
}

impl ExternalCert {
    pub fn sans_vec(&self) -> Vec<String> {
        serde_json::from_str(&self.sans).unwrap_or_default()
    }

    /// The names that decide ownership: the SANs, or the CN when there are none.
    pub fn names(&self) -> Vec<String> {
        let sans = self.sans_vec();
        if !sans.is_empty() {
            return sans;
        }
        notario_core::inspect::parse_der(&self.der).map(|i| vec![i.common_name]).unwrap_or_default()
    }

    pub fn days_left(&self) -> i64 {
        (self.not_after - now()).div_euclid(86400)
    }

    /// `expired`, `expiring` (30 days or less) or `valid`.
    pub fn status(&self) -> &'static str {
        match self.days_left() {
            d if self.not_after <= now() || d < 0 => "expired",
            d if d <= 30 => "expiring",
            _ => "valid",
        }
    }

    pub fn badge_class(&self) -> &'static str {
        match self.status() {
            "valid" => "valid",
            "expiring" => "expiring",
            _ => "revoked",
        }
    }

    pub fn pem(&self) -> String {
        notario_core::export::cert_pem(&self.der)
    }

    /// The viewer may see it: one of its names is within a grant with `scope`, or the viewer
    /// sees everything.
    pub fn visible_to(&self, p: &Principal, scope: Scope) -> bool {
        p.sees_everything(scope) || self.names().iter().any(|n| p.name_allowed(scope, n))
    }

    /// The viewer may mute or delete it: every name is within the names they may issue for.
    pub fn manageable_by(&self, p: &Principal) -> bool {
        p.sees_everything(Scope::Issue) || {
            let names = self.names();
            !names.is_empty() && names.iter().all(|n| p.name_allowed(Scope::Issue, n))
        }
    }
}

/// The teams one of whose names covers one of the certificate's names.
pub fn owners<'a>(teams: &'a [Team], c: &ExternalCert) -> Vec<&'a Team> {
    let names = c.names();
    teams.iter().filter(|t| names.iter().any(|n| Grant::team(t, Role::Viewer).name_allowed(n))).collect()
}

/// The key a certificate is stored under: its SHA-256 in lowercase hex without separators.
/// Accepts the colon-separated uppercase form fingerprints are shown in.
pub fn key(fingerprint: &str) -> String {
    fingerprint.trim().chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase()
}

/// The certificates in a PEM paste. Only the first is the one to track; the rest may be its
/// chain.
pub fn parse_pem(pem: &str) -> Result<Vec<u8>, String> {
    if pem.len() > MAX_PEM {
        return Err(format!("the PEM is larger than {} KiB", MAX_PEM / 1024));
    }
    let ders = notario_core::inspect::pem_bundle_to_ders(pem).map_err(|e| format!("not a PEM certificate: {e}"))?;
    ders.into_iter().next().ok_or_else(|| "the PEM holds no certificate".to_string())
}

/// Add a certificate, or note that it was seen again. Returns the row and whether it is new.
pub async fn upsert(db: &Db, der: &[u8], source: &str, added_by: &str) -> Result<(ExternalCert, bool)> {
    anyhow::ensure!(der.len() <= MAX_DER, "the certificate is larger than {} KiB", MAX_DER / 1024);
    let info = notario_core::inspect::parse_der(der).context("not an X.509 certificate")?;
    let sha = key(&info.sha256);
    let t = now();
    // Only decides whether to audit a discovery, so a race with another insert is harmless.
    let existed = get(db, &sha).await?.is_some();
    sqlx::query(
        "INSERT INTO external_certs (sha256, der, subject, issuer, serial, sans, not_before, not_after, source,
            added_by, first_seen, last_seen)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(sha256) DO UPDATE SET last_seen = excluded.last_seen",
    )
    .bind(&sha)
    .bind(der)
    .bind(&info.subject)
    .bind(&info.issuer)
    .bind(&info.serial)
    .bind(serde_json::to_string(&info.sans)?)
    .bind(info.not_before.unix_timestamp())
    .bind(info.not_after.unix_timestamp())
    .bind(source)
    .bind(added_by)
    .bind(t)
    .bind(t)
    .execute(db)
    .await?;
    let row = get(db, &sha).await?.context("external certificate vanished after insert")?;
    Ok((row, !existed))
}

/// Note that `endpoint_id` served the certificate.
pub async fn link(db: &Db, sha256: &str, endpoint_id: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO external_cert_endpoints (sha256, endpoint_id, last_seen) VALUES (?, ?, ?)
         ON CONFLICT(sha256, endpoint_id) DO UPDATE SET last_seen = excluded.last_seen",
    )
    .bind(sha256)
    .bind(endpoint_id)
    .bind(now())
    .execute(db)
    .await?;
    Ok(())
}

pub async fn get(db: &Db, sha256: &str) -> Result<Option<ExternalCert>> {
    Ok(sqlx::query_as::<_, ExternalCert>("SELECT * FROM external_certs WHERE sha256 = ?")
        .bind(key(sha256))
        .fetch_optional(db)
        .await?)
}

/// Every certificate, soonest expiry first.
pub async fn list(db: &Db) -> Result<Vec<ExternalCert>> {
    Ok(sqlx::query_as::<_, ExternalCert>("SELECT * FROM external_certs ORDER BY not_after, sha256")
        .fetch_all(db)
        .await?)
}

/// The endpoints that served it, as `host:port` labels with when they were last seen.
pub async fn endpoints_of(db: &Db, sha256: &str) -> Result<Vec<(String, i64)>> {
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT e.host, e.port, x.last_seen FROM external_cert_endpoints x JOIN endpoints e ON e.id = x.endpoint_id
         WHERE x.sha256 = ? ORDER BY x.last_seen DESC",
    )
    .bind(sha256)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(h, p, t)| (if h.contains(':') { format!("[{h}]:{p}") } else { format!("{h}:{p}") }, t))
        .collect())
}

pub async fn set_muted(db: &Db, sha256: &str, muted: bool) -> Result<bool> {
    Ok(sqlx::query("UPDATE external_certs SET muted = ? WHERE sha256 = ?")
        .bind(muted)
        .bind(sha256)
        .execute(db)
        .await?
        .rows_affected()
        == 1)
}

pub async fn set_note(db: &Db, sha256: &str, note: Option<&str>) -> Result<()> {
    sqlx::query("UPDATE external_certs SET note = ? WHERE sha256 = ?").bind(note).bind(sha256).execute(db).await?;
    Ok(())
}

pub async fn delete(db: &Db, sha256: &str) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM external_certs WHERE sha256 = ?").bind(sha256).execute(db).await?.rows_affected() == 1)
}

/// Not muted and expiring within `days` (expired ones too), for the metrics gauge.
pub async fn count_expiring(db: &Db, days: i64) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM external_certs WHERE muted = 0 AND not_after < ?")
        .bind(now() + days * 86400)
        .fetch_one(db)
        .await?)
}

/// A note, trimmed, at most 500 characters; empty means none.
pub fn clean_note(note: &str) -> Result<Option<String>, String> {
    let n = note.trim();
    if n.chars().count() > 500 {
        return Err("the note is longer than 500 characters".into());
    }
    if n.chars().any(|c| c.is_control()) {
        return Err("the note may not contain control characters".into());
    }
    Ok((!n.is_empty()).then(|| n.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> Db {
        let db = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::query("PRAGMA foreign_keys = ON").execute(&db).await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        db
    }

    /// A certificate from some other CA: a leaf with `sans`, or with none, the CA's own
    /// certificate (named only by its CN).
    fn other_ca_cert(cn: &str, sans: &[&str]) -> Vec<u8> {
        use notario_core::{CaUrls, CertificateAuthority, KeyAlgorithm, LeafRequest, Profile, Subject};
        let (key, root) = notario_core::ca::create_root(&Subject::cn(cn), KeyAlgorithm::EcdsaP256, None).unwrap();
        if sans.is_empty() {
            return root.der;
        }
        let ca = CertificateAuthority::new(&root.pem, key).unwrap();
        let req = LeafRequest {
            profile: Profile::TlsServer,
            subject: Subject::cn(sans[0]),
            sans: notario_core::names::parse_sans(sans.iter().copied()).unwrap(),
            days: 90,
            client_auth: false,
        };
        ca.issue_leaf_with_key(&req, &KeyAlgorithm::EcdsaP256.generate().unwrap(), &CaUrls::default()).unwrap().der
    }

    #[tokio::test]
    async fn upsert_links_and_lists() {
        let db = db().await;
        let der = other_ca_cert("Vendor CA", &["vpn.lan"]);
        let (row, new) = upsert(&db, &der, "import", "web:alice").await.unwrap();
        assert!(new);
        assert_eq!(row.sans_vec(), vec!["vpn.lan"]);
        assert_eq!(row.names(), vec!["vpn.lan"]);
        assert_eq!(row.source, "import");
        let (again, new) = upsert(&db, &der, "scan", "system").await.unwrap();
        assert!(!new, "seen again");
        assert_eq!(again.source, "import", "the first source stays");
        assert!(set_muted(&db, &row.sha256, true).await.unwrap());
        assert_eq!(row.sha256.len(), 64, "plain lowercase hex");
        assert!(get(&db, &row.sha256.to_uppercase()).await.unwrap().unwrap().muted, "lookup ignores case");
        assert_eq!(count_expiring(&db, 400).await.unwrap(), 0, "muted ones are not counted");
        set_muted(&db, &row.sha256, false).await.unwrap();
        assert_eq!(count_expiring(&db, 400).await.unwrap(), 1);
        assert_eq!(list(&db).await.unwrap().len(), 1);
        assert!(delete(&db, &row.sha256).await.unwrap());
        assert!(list(&db).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn names_fall_back_to_the_cn() {
        let db = db().await;
        let (row, _) = upsert(&db, &other_ca_cert("Appliance 7", &[]), "import", "cli").await.unwrap();
        assert!(row.sans_vec().is_empty());
        assert_eq!(row.names(), vec!["Appliance 7"]);
    }

    #[test]
    fn pem_and_note_limits() {
        assert!(parse_pem("not pem").is_err());
        assert!(parse_pem(&"A".repeat(MAX_PEM + 1)).is_err());
        let der = other_ca_cert("Vendor CA", &["x.lan"]);
        assert_eq!(parse_pem(&notario_core::export::cert_pem(&der)).unwrap(), der);
        assert_eq!(clean_note("  "), Ok(None));
        assert_eq!(clean_note(" renew via vendor portal "), Ok(Some("renew via vendor portal".into())));
        assert!(clean_note(&"x".repeat(501)).is_err());
        assert!(clean_note("a\u{7}b").is_err());
    }
}
