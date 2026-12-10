//! SQLite persistence.

use anyhow::Result;
use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{FromRow, SqlitePool};
use std::path::Path;
use std::str::FromStr;
use time::OffsetDateTime;

pub type Db = SqlitePool;

pub fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

pub fn ts(t: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(t).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

pub fn fmt_ts(t: impl std::borrow::Borrow<i64>) -> String {
    let d = ts(*t.borrow());
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", d.year(), d.month() as u8, d.day(), d.hour(), d.minute())
}

pub fn fmt_date(t: impl std::borrow::Borrow<i64>) -> String {
    let d = ts(*t.borrow());
    format!("{:04}-{:02}-{:02}", d.year(), d.month() as u8, d.day())
}

pub async fn open(path: &Path) -> Result<Db> {
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(10));
    let pool = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

// ---------------------------------------------------------------- certificates

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct CertRow {
    #[serde(skip)]
    #[allow(dead_code)]
    pub id: i64,
    pub serial: String,
    pub profile: String,
    pub common_name: String,
    #[serde(skip)]
    pub sans: String,
    pub subject: String,
    pub not_before: i64,
    pub not_after: i64,
    pub sha256: String,
    pub key_type: String,
    #[serde(skip)]
    pub pem: String,
    #[serde(skip)]
    pub key_enc: Option<Vec<u8>>,
    pub source: String,
    pub requested_by: String,
    #[serde(skip)]
    pub acme_account_id: Option<i64>,
    pub renewed_from: Option<String>,
    pub revoked_at: Option<i64>,
    pub revocation_reason: Option<String>,
    /// When the key was compromised, for keyCompromise revocations that give it.
    pub invalidity_at: Option<i64>,
    pub created_at: i64,
    /// False for the certificate of a managed signing key: its key never leaves the server.
    pub exportable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CertStatus {
    Valid,
    Expiring,
    Expired,
    Revoked,
}

impl CertStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CertStatus::Valid => "valid",
            CertStatus::Expiring => "expiring",
            CertStatus::Expired => "expired",
            CertStatus::Revoked => "revoked",
        }
    }
}

pub const EXPIRING_DAYS: i64 = 30;

impl CertRow {
    pub fn sans_vec(&self) -> Vec<String> {
        serde_json::from_str(&self.sans).unwrap_or_default()
    }
    pub fn status(&self) -> CertStatus {
        let n = now();
        if self.revoked_at.is_some() {
            CertStatus::Revoked
        } else if self.not_after < n {
            CertStatus::Expired
        } else if self.not_after < n + EXPIRING_DAYS * 86400 {
            CertStatus::Expiring
        } else {
            CertStatus::Valid
        }
    }
    pub fn days_left(&self) -> i64 {
        (self.not_after - now()) / 86400
    }
    /// A downloadable key is stored for this certificate.
    pub fn has_key(&self) -> bool {
        self.exportable && self.key_enc.is_some()
    }
    pub fn der(&self) -> Vec<u8> {
        pem::parse(&self.pem).map(|p| p.into_contents()).unwrap_or_default()
    }
}

pub struct NewCert<'a> {
    pub issued: &'a notario_core::Issued,
    pub profile: &'a str,
    pub key_enc: Option<Vec<u8>>,
    pub source: &'a str,
    pub requested_by: &'a str,
    pub acme_account_id: Option<i64>,
    pub renewed_from: Option<&'a str>,
    /// False for a managed signing key's certificate.
    pub exportable: bool,
}

pub async fn insert_cert(db: &Db, c: NewCert<'_>) -> Result<()> {
    let i = &c.issued.info;
    sqlx::query(
        "INSERT INTO certificates (serial, profile, common_name, sans, subject, not_before, not_after, sha256, key_type, pem,
            key_enc, source, requested_by, acme_account_id, renewed_from, created_at, exportable)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&i.serial)
    .bind(c.profile)
    .bind(&i.common_name)
    .bind(serde_json::to_string(&i.sans)?)
    .bind(&i.subject)
    .bind(i.not_before.unix_timestamp())
    .bind(i.not_after.unix_timestamp())
    .bind(&i.sha256)
    .bind(&i.key_type)
    .bind(&c.issued.pem)
    .bind(c.key_enc)
    .bind(c.source)
    .bind(c.requested_by)
    .bind(c.acme_account_id)
    .bind(c.renewed_from)
    .bind(now())
    .bind(c.exportable)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn get_cert(db: &Db, serial: &str) -> Result<Option<CertRow>> {
    let serial = normalize_serial(serial);
    Ok(sqlx::query_as::<_, CertRow>("SELECT * FROM certificates WHERE serial = ?")
        .bind(serial)
        .fetch_optional(db)
        .await?)
}

pub fn normalize_serial(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase()
        .trim_start_matches('0')
        .to_string()
}

#[derive(Debug, Default, Clone)]
pub struct CertFilter {
    pub query: Option<String>,
    /// valid | expiring | expired | revoked | active (valid+expiring)
    pub status: Option<String>,
    pub profile: Option<String>,
    pub include_self: bool,
    /// Only certificates issued to this ACME account.
    pub acme_account: Option<i64>,
    pub limit: i64,
}

pub async fn list_certs(db: &Db, f: &CertFilter) -> Result<Vec<CertRow>> {
    let n = now();
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT * FROM certificates WHERE 1=1");
    if !f.include_self {
        qb.push(" AND source != 'self'");
    }
    match f.status.as_deref() {
        Some("revoked") => {
            qb.push(" AND revoked_at IS NOT NULL");
        }
        Some("expired") => {
            qb.push(" AND revoked_at IS NULL AND not_after < ").push_bind(n);
        }
        Some("expiring") => {
            qb.push(" AND revoked_at IS NULL AND not_after >= ")
                .push_bind(n)
                .push(" AND not_after < ")
                .push_bind(n + EXPIRING_DAYS * 86400);
        }
        Some("valid") | Some("active") => {
            qb.push(" AND revoked_at IS NULL AND not_after >= ").push_bind(n);
        }
        _ => {}
    }
    if let Some(p) = f.profile.as_deref().filter(|p| !p.is_empty()) {
        qb.push(" AND profile = ").push_bind(p.to_string());
    }
    if let Some(a) = f.acme_account {
        qb.push(" AND acme_account_id = ").push_bind(a);
    }
    if let Some(q) = f.query.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        let like = format!("%{q}%");
        qb.push(" AND (common_name LIKE ")
            .push_bind(like.clone())
            .push(" OR sans LIKE ")
            .push_bind(like.clone())
            .push(" OR serial LIKE ")
            .push_bind(like.clone())
            .push(" OR subject LIKE ")
            .push_bind(like)
            .push(")");
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ").push_bind(if f.limit > 0 { f.limit } else { 500 });
    Ok(qb.build_query_as::<CertRow>().fetch_all(db).await?)
}

pub async fn revoke_cert(db: &Db, serial: &str, reason: &str, invalidity_at: Option<i64>) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE certificates SET revoked_at = ?, revocation_reason = ?, invalidity_at = ?
         WHERE serial = ? AND revoked_at IS NULL",
    )
    .bind(now())
    .bind(reason)
    .bind(invalidity_at)
    .bind(normalize_serial(serial))
    .execute(db)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Revoked, not yet expired certificates (expired ones can be dropped from the CRL).
pub async fn revoked_for_crl(db: &Db) -> Result<Vec<RevokedRow>> {
    Ok(sqlx::query_as::<_, RevokedRow>(
        "SELECT serial, revoked_at, revocation_reason, invalidity_at FROM certificates
         WHERE revoked_at IS NOT NULL AND not_after > ? ORDER BY revoked_at",
    )
    .bind(now() - 86400)
    .fetch_all(db)
    .await?)
}

#[derive(Debug, FromRow)]
pub struct RevokedRow {
    pub serial: String,
    pub revoked_at: i64,
    pub revocation_reason: Option<String>,
    pub invalidity_at: Option<i64>,
}

/// PEM of every certificate that has not expired yet, revoked or not: the CRL's Issuing
/// Distribution Point must name each of their CRL distribution points.
pub async fn unexpired_cert_pems(db: &Db) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT pem FROM certificates WHERE not_after > ?").bind(now()).fetch_all(db).await?)
}

#[derive(Debug, Default, Serialize)]
pub struct Stats {
    pub total: i64,
    pub active: i64,
    pub expiring: i64,
    pub expired: i64,
    pub revoked: i64,
}

impl Stats {
    /// Counts for an already filtered list (`stats` does the same in SQL).
    pub fn from_rows(rows: &[CertRow]) -> Self {
        let mut st = Stats { total: rows.len() as i64, ..Default::default() };
        for r in rows {
            match r.status() {
                CertStatus::Valid => st.active += 1,
                CertStatus::Expiring => {
                    st.active += 1;
                    st.expiring += 1
                }
                CertStatus::Expired => st.expired += 1,
                CertStatus::Revoked => st.revoked += 1,
            }
        }
        st
    }
}

pub async fn stats(db: &Db) -> Result<Stats> {
    let n = now();
    let soon = n + EXPIRING_DAYS * 86400;
    let row: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*),
            COALESCE(SUM(revoked_at IS NULL AND not_after >= ?1), 0),
            COALESCE(SUM(revoked_at IS NULL AND not_after >= ?1 AND not_after < ?2), 0),
            COALESCE(SUM(revoked_at IS NULL AND not_after < ?1), 0),
            COALESCE(SUM(revoked_at IS NOT NULL), 0)
         FROM certificates WHERE source != 'self'",
    )
    .bind(n)
    .bind(soon)
    .fetch_one(db)
    .await?;
    Ok(Stats { total: row.0, active: row.1, expiring: row.2, expired: row.3, revoked: row.4 })
}

/// Active certificates (the server's own excluded) expiring within `days`.
pub async fn count_expiring(db: &Db, days: i64) -> Result<i64> {
    let n = now();
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM certificates
         WHERE source != 'self' AND revoked_at IS NULL AND not_after >= ? AND not_after < ?",
    )
    .bind(n)
    .bind(n + days * 86400)
    .fetch_one(db)
    .await?)
}

/// Expiry of the newest unrevoked certificate the server issued for itself.
pub async fn newest_self_cert_not_after(db: &Db) -> Result<Option<i64>> {
    Ok(sqlx::query_scalar("SELECT MAX(not_after) FROM certificates WHERE source = 'self' AND revoked_at IS NULL")
        .fetch_one(db)
        .await?)
}

/// Unmuted endpoints by last scan status (`pending` = never scanned), and the latest scan time.
pub async fn endpoint_status_counts(db: &Db) -> Result<(Vec<(String, i64)>, Option<i64>)> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT COALESCE(status, 'pending'), COUNT(*) FROM endpoints WHERE muted = 0 GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(db)
    .await?;
    let last: Option<i64> = sqlx::query_scalar("SELECT MAX(last_scan_at) FROM endpoints").fetch_one(db).await?;
    Ok((rows, last))
}

// ---------------------------------------------------------------- CRL

pub struct CrlState {
    pub crl_number: i64,
    pub der: Vec<u8>,
    pub this_update: i64,
    pub next_update: i64,
}

pub async fn get_crl(db: &Db) -> Result<Option<CrlState>> {
    let r: Option<(i64, Vec<u8>, i64, i64)> =
        sqlx::query_as("SELECT crl_number, der, this_update, next_update FROM crl_state WHERE id = 1")
            .fetch_optional(db)
            .await?;
    Ok(r.map(|(crl_number, der, this_update, next_update)| CrlState { crl_number, der, this_update, next_update }))
}

pub async fn put_crl(db: &Db, s: &CrlState) -> Result<()> {
    sqlx::query(
        "INSERT INTO crl_state (id, crl_number, der, this_update, next_update) VALUES (1, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET crl_number = excluded.crl_number, der = excluded.der,
            this_update = excluded.this_update, next_update = excluded.next_update",
    )
    .bind(s.crl_number)
    .bind(&s.der)
    .bind(s.this_update)
    .bind(s.next_update)
    .execute(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- users & sessions

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    #[serde(skip)]
    pub password_hash: String,
    pub is_admin: bool,
    pub disabled: bool,
    pub created_at: i64,
    /// OpenID Connect subject this user logs in as (single sign-on), if linked.
    pub oidc_sub: Option<String>,
}

/// Password hash of users created by single sign-on: not a PHC string, so no password
/// ever matches it (`verify_password` returns false).
pub const NO_PASSWORD: &str = "!oidc";

impl User {
    /// Has a password that can be used to log in (break-glass accounts).
    pub fn has_password(&self) -> bool {
        self.password_hash != NO_PASSWORD
    }
}

const USER_COLS: &str = "id, username, password_hash, is_admin, disabled, created_at, oidc_sub";

pub async fn user_by_name(db: &Db, name: &str) -> Result<Option<User>> {
    Ok(sqlx::query_as::<_, User>(sqlx::AssertSqlSafe(format!("SELECT {USER_COLS} FROM users WHERE username = ?")))
        .bind(name)
        .fetch_optional(db)
        .await?)
}

pub async fn get_user(db: &Db, id: i64) -> Result<Option<User>> {
    Ok(sqlx::query_as::<_, User>(sqlx::AssertSqlSafe(format!("SELECT {USER_COLS} FROM users WHERE id = ?")))
        .bind(id)
        .fetch_optional(db)
        .await?)
}

pub async fn list_users(db: &Db) -> Result<Vec<User>> {
    Ok(sqlx::query_as::<_, User>(sqlx::AssertSqlSafe(format!("SELECT {USER_COLS} FROM users ORDER BY username")))
        .fetch_all(db)
        .await?)
}

/// User names: letters, digits and `._@-`, at most 64 characters.
pub fn validate_username(name: &str) -> std::result::Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("user names have 1-64 characters".into());
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c)) {
        return Err(format!("invalid user name '{name}': use letters, digits and . _ @ -"));
    }
    Ok(())
}

/// Create a user; fails when the name is taken.
pub async fn create_user(db: &Db, name: &str, password_hash: &str, admin: bool) -> Result<i64> {
    if user_by_name(db, name).await?.is_some() {
        anyhow::bail!("user '{name}' already exists");
    }
    let r: (i64,) = sqlx::query_as(
        "INSERT INTO users (username, password_hash, created_at, is_admin) VALUES (?, ?, ?, ?) RETURNING id",
    )
    .bind(name)
    .bind(password_hash)
    .bind(now())
    .bind(admin)
    .fetch_one(db)
    .await?;
    Ok(r.0)
}

/// The SQL condition "another enabled administrator exists besides user ?".
const OTHER_ADMIN: &str = "(SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0 AND id != ?) > 0";

/// Grant or remove admin rights. Refuses (returns false) to demote the last enabled admin.
pub async fn set_user_admin(db: &Db, id: i64, admin: bool) -> Result<bool> {
    let r = if admin {
        sqlx::query("UPDATE users SET is_admin = 1 WHERE id = ?").bind(id).execute(db).await?
    } else {
        sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE users SET is_admin = 0 WHERE id = ? AND {OTHER_ADMIN}")))
            .bind(id)
            .bind(id)
            .execute(db)
            .await?
    };
    Ok(r.rows_affected() == 1)
}

/// Disable or enable a user. Disabling ends their sessions. Refuses (returns false) to
/// disable the last enabled admin.
pub async fn set_user_disabled(db: &Db, id: i64, disabled: bool) -> Result<bool> {
    let r = if disabled {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE users SET disabled = 1 WHERE id = ? AND (is_admin = 0 OR {OTHER_ADMIN})"
        )))
        .bind(id)
        .bind(id)
        .execute(db)
        .await?
    } else {
        sqlx::query("UPDATE users SET disabled = 0 WHERE id = ?").bind(id).execute(db).await?
    };
    if disabled && r.rows_affected() == 1 {
        delete_user_sessions(db, id).await?;
    }
    Ok(r.rows_affected() == 1)
}

pub async fn user_by_oidc_sub(db: &Db, sub: &str) -> Result<Option<User>> {
    Ok(sqlx::query_as::<_, User>(sqlx::AssertSqlSafe(format!("SELECT {USER_COLS} FROM users WHERE oidc_sub = ?")))
        .bind(sub)
        .fetch_optional(db)
        .await?)
}

/// Create a user that logs in only through single sign-on. Fails when the name is taken.
pub async fn create_oidc_user(db: &Db, name: &str, sub: &str, admin: bool) -> Result<i64> {
    if user_by_name(db, name).await?.is_some() {
        anyhow::bail!("user '{name}' already exists");
    }
    let r: (i64,) = sqlx::query_as(
        "INSERT INTO users (username, password_hash, created_at, is_admin, oidc_sub) VALUES (?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(name)
    .bind(NO_PASSWORD)
    .bind(now())
    .bind(admin)
    .bind(sub)
    .fetch_one(db)
    .await?;
    Ok(r.0)
}

/// Link a user to an OpenID Connect subject, or unlink it with `None`. Fails when another
/// user already has that subject.
pub async fn set_oidc_sub(db: &Db, id: i64, sub: Option<&str>) -> Result<()> {
    if let Some(s) = sub
        && let Some(other) = user_by_oidc_sub(db, s).await?
        && other.id != id
    {
        anyhow::bail!("subject is already linked to user '{}'", other.username);
    }
    sqlx::query("UPDATE users SET oidc_sub = ? WHERE id = ?").bind(sub).bind(id).execute(db).await?;
    Ok(())
}

pub async fn upsert_user(db: &Db, name: &str, password_hash: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)
         ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash",
    )
    .bind(name)
    .bind(password_hash)
    .bind(now())
    .execute(db)
    .await?;
    Ok(())
}

pub async fn delete_user_sessions(db: &Db, user_id: i64) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = ?").bind(user_id).execute(db).await?;
    Ok(())
}

pub struct Session {
    pub user: User,
    pub csrf: String,
    /// How the session was opened: `password`, `totp` (password + second factor) or `oidc`.
    pub auth: String,
}

pub async fn create_session(
    db: &Db,
    token_hash: &str,
    user_id: i64,
    csrf: &str,
    ttl_secs: i64,
    auth: &str,
) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE expires_at < ?").bind(now()).execute(db).await?;
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, csrf, expires_at, auth, kind, created_at)
         VALUES (?, ?, ?, ?, ?, 'web', ?)",
    )
    .bind(token_hash)
    .bind(user_id)
    .bind(csrf)
    .bind(now() + ttl_secs)
    .bind(auth)
    .bind(now())
    .execute(db)
    .await?;
    Ok(())
}

/// A command-line session (`notario login --web`): a bearer token for the REST API that acts
/// as the user. `client` is the host name the client reported; `ip` the address that asked.
pub async fn create_cli_session(
    db: &Db,
    token_hash: &str,
    user_id: i64,
    ttl_secs: i64,
    auth: &str,
    client: &str,
    ip: Option<&str>,
) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE expires_at < ?").bind(now()).execute(db).await?;
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, csrf, expires_at, auth, kind, created_at, client, ip)
         VALUES (?, ?, '', ?, ?, 'cli', ?, ?, ?)",
    )
    .bind(token_hash)
    .bind(user_id)
    .bind(now() + ttl_secs)
    .bind(auth)
    .bind(now())
    .bind(client)
    .bind(ip)
    .execute(db)
    .await?;
    Ok(())
}

#[derive(FromRow)]
struct SessionRow {
    #[sqlx(flatten)]
    user: User,
    csrf: String,
    auth: String,
    session_id: i64,
    expires_at: i64,
}

async fn session_of_kind(db: &Db, token_hash: &str, kind: &str) -> Result<Option<SessionRow>> {
    Ok(sqlx::query_as::<_, SessionRow>(
        "SELECT u.id, u.username, u.password_hash, u.is_admin, u.disabled, u.created_at, u.oidc_sub, s.csrf, s.auth,
                s.rowid AS session_id, s.expires_at
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ? AND s.kind = ? AND s.expires_at > ? AND u.disabled = 0",
    )
    .bind(token_hash)
    .bind(kind)
    .bind(now())
    .fetch_optional(db)
    .await?)
}

/// A live web session of an enabled user. Disabling a user ends their sessions at once.
pub async fn get_session(db: &Db, token_hash: &str) -> Result<Option<Session>> {
    Ok(session_of_kind(db, token_hash, "web").await?.map(|r| Session { user: r.user, csrf: r.csrf, auth: r.auth }))
}

/// A live command-line session.
pub struct CliSessionAuth {
    pub id: i64,
    pub user: User,
    pub auth: String,
    pub expires_at: i64,
}

/// A live command-line session of an enabled user; records its use.
pub async fn use_cli_session(db: &Db, token_hash: &str) -> Result<Option<CliSessionAuth>> {
    let Some(r) = session_of_kind(db, token_hash, "cli").await? else { return Ok(None) };
    sqlx::query("UPDATE sessions SET last_used_at = ? WHERE rowid = ?")
        .bind(now())
        .bind(r.session_id)
        .execute(db)
        .await?;
    Ok(Some(CliSessionAuth { id: r.session_id, user: r.user, auth: r.auth, expires_at: r.expires_at }))
}

/// A command-line session as Settings lists it (never the token or its hash).
#[derive(Debug, Clone, FromRow)]
pub struct CliSession {
    pub id: i64,
    pub client: Option<String>,
    pub ip: Option<String>,
    pub auth: String,
    pub created_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub expires_at: i64,
}

pub async fn list_cli_sessions(db: &Db, user_id: i64) -> Result<Vec<CliSession>> {
    Ok(sqlx::query_as::<_, CliSession>(
        "SELECT rowid AS id, client, ip, auth, created_at, last_used_at, expires_at FROM sessions
         WHERE user_id = ? AND kind = 'cli' AND expires_at > ? ORDER BY created_at DESC",
    )
    .bind(user_id)
    .bind(now())
    .fetch_all(db)
    .await?)
}

/// End one of the user's command-line sessions. True when it existed.
pub async fn delete_cli_session(db: &Db, user_id: i64, id: i64) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM sessions WHERE rowid = ? AND user_id = ? AND kind = 'cli'")
        .bind(id)
        .bind(user_id)
        .execute(db)
        .await?
        .rows_affected()
        == 1)
}

/// Mark a session as two-factor (after enrolling during it).
pub async fn set_session_auth(db: &Db, token_hash: &str, auth: &str) -> Result<()> {
    sqlx::query("UPDATE sessions SET auth = ? WHERE token_hash = ?").bind(auth).bind(token_hash).execute(db).await?;
    Ok(())
}

pub async fn delete_session(db: &Db, token_hash: &str) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = ?").bind(token_hash).execute(db).await?;
    Ok(())
}

// ---------------------------------------------------------------- two-factor (TOTP)

#[derive(Debug, Clone, FromRow)]
pub struct Totp {
    pub secret_enc: Vec<u8>,
    pub enabled_at: Option<i64>,
    pub last_step: i64,
}

pub async fn totp_get(db: &Db, user_id: i64) -> Result<Option<Totp>> {
    Ok(sqlx::query_as::<_, Totp>("SELECT secret_enc, enabled_at, last_step FROM user_totp WHERE user_id = ?")
        .bind(user_id)
        .fetch_optional(db)
        .await?)
}

/// Is two-factor login on for this user (enrolment confirmed)?
pub async fn totp_enabled(db: &Db, user_id: i64) -> Result<bool> {
    Ok(totp_get(db, user_id).await?.is_some_and(|t| t.enabled_at.is_some()))
}

/// Start (or restart) enrolment with a new secret. Refuses (returns false) when two-factor is
/// already on: it has to be turned off first.
pub async fn totp_start(db: &Db, user_id: i64, secret_enc: &[u8]) -> Result<bool> {
    let r = sqlx::query(
        "INSERT INTO user_totp (user_id, secret_enc, created_at, enabled_at, last_step) VALUES (?, ?, ?, NULL, 0)
         ON CONFLICT (user_id) DO UPDATE SET secret_enc = excluded.secret_enc, created_at = excluded.created_at,
             last_step = 0
         WHERE user_totp.enabled_at IS NULL",
    )
    .bind(user_id)
    .bind(secret_enc)
    .bind(now())
    .execute(db)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Finish enrolment: two-factor is on from now, `step` is used, and the recovery codes are
/// replaced by `recovery_hashes`.
pub async fn totp_enable(db: &Db, user_id: i64, step: i64, recovery_hashes: &[String]) -> Result<bool> {
    let mut tx = db.begin().await?;
    let r = sqlx::query(
        "UPDATE user_totp SET enabled_at = ?, last_step = ? WHERE user_id = ? AND enabled_at IS NULL AND last_step < ?",
    )
    .bind(now())
    .bind(step)
    .bind(user_id)
    .bind(step)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() != 1 {
        return Ok(false);
    }
    replace_recovery(&mut tx, user_id, recovery_hashes).await?;
    tx.commit().await?;
    Ok(true)
}

async fn replace_recovery(tx: &mut sqlx::SqliteConnection, user_id: i64, hashes: &[String]) -> Result<()> {
    sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = ?").bind(user_id).execute(&mut *tx).await?;
    for h in hashes {
        sqlx::query("INSERT INTO user_recovery_codes (user_id, code_hash) VALUES (?, ?)")
            .bind(user_id)
            .bind(h)
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

pub async fn recovery_replace(db: &Db, user_id: i64, hashes: &[String]) -> Result<()> {
    let mut tx = db.begin().await?;
    replace_recovery(&mut tx, user_id, hashes).await?;
    tx.commit().await?;
    Ok(())
}

/// Accept the code of time step `step` once: false when it (or a later one) was used already,
/// also by a concurrent request.
pub async fn totp_use_step(db: &Db, user_id: i64, step: i64) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE user_totp SET last_step = ? WHERE user_id = ? AND enabled_at IS NOT NULL AND last_step < ?",
    )
    .bind(step)
    .bind(user_id)
    .bind(step)
    .execute(db)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Spend a recovery code: false when it doesn't exist or was used.
pub async fn recovery_use(db: &Db, user_id: i64, code_hash: &str) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE user_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
    )
    .bind(now())
    .bind(user_id)
    .bind(code_hash)
    .execute(db)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn recovery_left(db: &Db, user_id: i64) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL")
        .bind(user_id)
        .fetch_one(db)
        .await?)
}

/// Turn two-factor off (or abandon an enrolment). True when there was something to delete.
pub async fn totp_delete(db: &Db, user_id: i64) -> Result<bool> {
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = ?").bind(user_id).execute(&mut *tx).await?;
    let r = sqlx::query("DELETE FROM user_totp WHERE user_id = ?").bind(user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(r.rows_affected() == 1)
}

/// After two-factor was turned off: the user's sessions count as password-only again.
pub async fn downgrade_sessions(db: &Db, user_id: i64) -> Result<()> {
    sqlx::query("UPDATE sessions SET auth = 'password' WHERE user_id = ? AND auth = 'totp'")
        .bind(user_id)
        .execute(db)
        .await?;
    Ok(())
}

/// Ids of users with two-factor on (for user lists).
pub async fn totp_user_ids(db: &Db) -> Result<std::collections::HashSet<i64>> {
    Ok(sqlx::query_scalar::<_, i64>("SELECT user_id FROM user_totp WHERE enabled_at IS NOT NULL")
        .fetch_all(db)
        .await?
        .into_iter()
        .collect())
}

// ---------------------------------------------------------------- API tokens

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct ApiToken {
    pub id: i64,
    pub name: String,
    pub prefix: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub scopes: String,
    pub profiles: Option<String>,
    pub name_patterns: Option<String>,
    pub max_days: Option<i64>,
    /// Owning team; `None` = global token (admins only).
    pub team_id: Option<i64>,
    pub created_by: Option<String>,
    /// JSON list of signing keys (tokens with the `sign` scope).
    #[sqlx(default)]
    pub signing_keys: Option<String>,
    /// Filled by queries that join the team.
    #[sqlx(default)]
    pub team_name: Option<String>,
}

impl ApiToken {
    /// `team/name` for team tokens, `name` for global ones (also the audit actor).
    pub fn display_name(&self) -> String {
        match &self.team_name {
            Some(t) => format!("{t}/{}", self.name),
            None => self.name.clone(),
        }
    }
    pub fn spec(&self) -> crate::scope::TokenSpec {
        let list = |s: &Option<String>| s.as_deref().and_then(|s| serde_json::from_str::<Vec<String>>(s).ok());
        crate::scope::TokenSpec {
            // Unreadable scopes mean no scopes (fail closed).
            scopes: serde_json::from_str(&self.scopes).unwrap_or_default(),
            profiles: list(&self.profiles),
            name_patterns: list(&self.name_patterns),
            max_days: self.max_days.and_then(|d| u32::try_from(d).ok()),
            expires_at: self.expires_at,
            signing_keys: list(&self.signing_keys),
        }
    }
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|t| t <= now())
    }
}

const TOKEN_COLS: &str = "a.id, a.name, a.prefix, a.created_at, a.last_used_at, a.expires_at, a.scopes, a.profiles,
     a.name_patterns, a.max_days, a.team_id, a.created_by, a.signing_keys, t.name AS team_name";
const TOKEN_FROM: &str = "api_tokens a LEFT JOIN teams t ON t.id = a.team_id";

/// `NULL` (no filter) or a JSON array of team ids, for `team_id IN (SELECT value FROM json_each(?))`.
fn team_filter(teams: Option<&[i64]>) -> Option<String> {
    teams.map(|t| serde_json::to_string(t).unwrap_or_else(|_| "[]".into()))
}

pub async fn create_token(
    db: &Db,
    name: &str,
    token_hash: &str,
    prefix: &str,
    spec: &crate::scope::TokenSpec,
    team_id: Option<i64>,
    created_by: &str,
) -> Result<()> {
    if let Some(t) = team_id {
        let taken: Option<(i64,)> = sqlx::query_as("SELECT id FROM api_tokens WHERE team_id = ? AND name = ?")
            .bind(t)
            .bind(name)
            .fetch_optional(db)
            .await?;
        if taken.is_some() {
            anyhow::bail!("this team already has a token named '{name}'");
        }
    }
    let json = |v: &Option<Vec<String>>| v.as_ref().map(|v| serde_json::to_string(v).unwrap());
    sqlx::query(
        "INSERT INTO api_tokens (name, token_hash, prefix, created_at, expires_at, scopes, profiles, name_patterns, max_days,
            team_id, created_by, signing_keys)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(name)
    .bind(token_hash)
    .bind(prefix)
    .bind(now())
    .bind(spec.expires_at)
    .bind(serde_json::to_string(&spec.scopes)?)
    .bind(json(&spec.profiles))
    .bind(json(&spec.name_patterns))
    .bind(spec.max_days.map(i64::from))
    .bind(team_id)
    .bind(created_by)
    .bind(json(&spec.signing_keys))
    .execute(db)
    .await?;
    Ok(())
}

/// Tokens, all of them or only those of some teams.
pub async fn list_tokens(db: &Db, teams: Option<&[i64]>) -> Result<Vec<ApiToken>> {
    Ok(sqlx::query_as::<_, ApiToken>(sqlx::AssertSqlSafe(format!(
        "SELECT {TOKEN_COLS} FROM {TOKEN_FROM}
         WHERE ?1 IS NULL OR a.team_id IN (SELECT value FROM json_each(?1)) ORDER BY a.created_at DESC"
    )))
    .bind(team_filter(teams))
    .fetch_all(db)
    .await?)
}

pub async fn get_token(db: &Db, id: i64) -> Result<Option<ApiToken>> {
    Ok(sqlx::query_as::<_, ApiToken>(sqlx::AssertSqlSafe(format!(
        "SELECT {TOKEN_COLS} FROM {TOKEN_FROM} WHERE a.id = ?"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

pub async fn delete_token(db: &Db, id: i64) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM api_tokens WHERE id = ?").bind(id).execute(db).await?.rows_affected() == 1)
}

/// Delete expired tokens (of some teams, or all); returns their display names.
pub async fn delete_expired_tokens(db: &Db, teams: Option<&[i64]>) -> Result<Vec<String>> {
    let expired: Vec<ApiToken> = list_tokens(db, teams).await?.into_iter().filter(ApiToken::is_expired).collect();
    for t in &expired {
        delete_token(db, t.id).await?;
    }
    Ok(expired.iter().map(ApiToken::display_name).collect())
}

/// Look up a token by hash. Records its use unless it has expired.
pub async fn use_token(db: &Db, token_hash: &str) -> Result<Option<ApiToken>> {
    let t = sqlx::query_as::<_, ApiToken>(sqlx::AssertSqlSafe(format!(
        "SELECT {TOKEN_COLS} FROM {TOKEN_FROM} WHERE a.token_hash = ?"
    )))
    .bind(token_hash)
    .fetch_optional(db)
    .await?;
    if let Some(t) = &t
        && !t.is_expired()
    {
        sqlx::query("UPDATE api_tokens SET last_used_at = ? WHERE id = ?").bind(now()).bind(t.id).execute(db).await?;
    }
    Ok(t)
}

// ---------------------------------------------------------------- SSH certificates

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct SshCertRow {
    pub serial: i64,
    /// `user` or `host`.
    pub kind: String,
    pub ca_fp: String,
    pub key_id: String,
    /// JSON array.
    pub principals: String,
    pub pubkey_fp: String,
    pub pubkey_type: String,
    pub cert: String,
    pub valid_after: i64,
    pub valid_before: i64,
    pub requested_by: String,
    pub user_id: Option<i64>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub revoked_by: Option<String>,
}

impl SshCertRow {
    pub fn principals_vec(&self) -> Vec<String> {
        serde_json::from_str(&self.principals).unwrap_or_default()
    }
    pub fn status(&self) -> &'static str {
        if self.revoked_at.is_some() {
            "revoked"
        } else if self.valid_before <= now() {
            "expired"
        } else {
            "valid"
        }
    }
}

const SSH_COLS: &str =
    "serial, kind, ca_fp, key_id, principals, pubkey_fp, pubkey_type, cert, valid_after, valid_before,
     requested_by, user_id, created_at, revoked_at, revoked_by";

/// Store a new SSH certificate. False when the serial is taken (pick another).
pub async fn insert_ssh_cert(db: &Db, c: &SshCertRow) -> Result<bool> {
    let r = sqlx::query(
        "INSERT INTO ssh_certs (serial, kind, ca_fp, key_id, principals, pubkey_fp, pubkey_type, cert, valid_after,
            valid_before, requested_by, user_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(serial) DO NOTHING",
    )
    .bind(c.serial)
    .bind(&c.kind)
    .bind(&c.ca_fp)
    .bind(&c.key_id)
    .bind(&c.principals)
    .bind(&c.pubkey_fp)
    .bind(&c.pubkey_type)
    .bind(&c.cert)
    .bind(c.valid_after)
    .bind(c.valid_before)
    .bind(&c.requested_by)
    .bind(c.user_id)
    .bind(c.created_at)
    .execute(db)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn get_ssh_cert(db: &Db, serial: i64) -> Result<Option<SshCertRow>> {
    Ok(sqlx::query_as::<_, SshCertRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SSH_COLS} FROM ssh_certs WHERE serial = ?"
    )))
    .bind(serial)
    .fetch_optional(db)
    .await?)
}

/// SSH certificates, newest first; `kind` and `user_id` narrow the list.
pub async fn list_ssh_certs(db: &Db, kind: Option<&str>, user_id: Option<i64>, limit: i64) -> Result<Vec<SshCertRow>> {
    Ok(sqlx::query_as::<_, SshCertRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SSH_COLS} FROM ssh_certs WHERE (?1 IS NULL OR kind = ?1) AND (?2 IS NULL OR user_id = ?2)
         ORDER BY created_at DESC, serial DESC LIMIT ?3"
    )))
    .bind(kind)
    .bind(user_id)
    .bind(limit)
    .fetch_all(db)
    .await?)
}

/// Mark a certificate revoked. False when it already was (or doesn't exist).
pub async fn revoke_ssh_cert(db: &Db, serial: i64, by: &str) -> Result<bool> {
    Ok(sqlx::query("UPDATE ssh_certs SET revoked_at = ?, revoked_by = ? WHERE serial = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(by)
        .bind(serial)
        .execute(db)
        .await?
        .rows_affected()
        == 1)
}

/// `(CA fingerprint, serials)` of revoked certificates that have not expired yet: expired
/// ones are refused by sshd anyway and leave the KRL.
pub async fn revoked_ssh_for_krl(db: &Db) -> Result<Vec<(String, Vec<u64>)>> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT ca_fp, serial FROM ssh_certs WHERE revoked_at IS NOT NULL AND valid_before > ? ORDER BY ca_fp, serial",
    )
    .bind(now())
    .fetch_all(db)
    .await?;
    let mut out: Vec<(String, Vec<u64>)> = Vec::new();
    for (fp, serial) in rows {
        let Ok(serial) = u64::try_from(serial) else { continue };
        match out.last_mut() {
            Some((f, v)) if *f == fp => v.push(serial),
            _ => out.push((fp, vec![serial])),
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, FromRow)]
pub struct KrlState {
    pub version: i64,
    pub generated_at: i64,
    pub krl: Vec<u8>,
}

pub async fn get_krl(db: &Db) -> Result<Option<KrlState>> {
    Ok(sqlx::query_as::<_, KrlState>("SELECT version, generated_at, krl FROM krl_state WHERE id = 1")
        .fetch_optional(db)
        .await?)
}

pub async fn put_krl(db: &Db, k: &KrlState) -> Result<()> {
    sqlx::query(
        "INSERT INTO krl_state (id, version, generated_at, krl) VALUES (1, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET version = excluded.version, generated_at = excluded.generated_at, krl = excluded.krl",
    )
    .bind(k.version)
    .bind(k.generated_at)
    .bind(&k.krl)
    .execute(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- teams

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Team {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub profiles: Option<String>,
    pub name_patterns: String,
    pub max_days: Option<i64>,
    pub created_at: i64,
    /// JSON array: SSH principals for the team's operators and admins.
    pub ssh_principals: String,
    /// Number of members (only filled by `list_teams`).
    #[sqlx(default)]
    pub members: i64,
}

const TEAM_COLS: &str = "id, name, description, profiles, name_patterns, max_days, created_at, ssh_principals";

impl Team {
    /// The team's limits as a token spec with the given scopes. Unreadable patterns mean no
    /// names (fail closed).
    pub fn spec(&self, scopes: &[&str]) -> crate::scope::TokenSpec {
        crate::scope::TokenSpec {
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            profiles: self.profiles.as_deref().and_then(|s| serde_json::from_str(s).ok()),
            name_patterns: Some(serde_json::from_str(&self.name_patterns).unwrap_or_default()),
            max_days: self.max_days.and_then(|d| u32::try_from(d).ok()),
            expires_at: None,
            signing_keys: None,
        }
    }
    pub fn patterns(&self) -> Vec<String> {
        serde_json::from_str(&self.name_patterns).unwrap_or_default()
    }
    /// Principals the team's operators and admins get in SSH user certificates. Unreadable
    /// means none (fail closed).
    pub fn ssh_principals(&self) -> Vec<String> {
        serde_json::from_str(&self.ssh_principals).unwrap_or_default()
    }
    /// Names, profiles and validity, for listings.
    pub fn summary(&self) -> String {
        self.spec(&["*"]).limits().unwrap_or_default()
    }
}

/// Team names: lowercase letters, digits, `.`, `_` and `-`, at most 64 characters.
pub fn validate_team_name(name: &str) -> std::result::Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("team names have 1-64 characters".into());
    }
    if !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c)) {
        return Err(format!("invalid team name '{name}': use lowercase letters, digits and . _ -"));
    }
    Ok(())
}

pub async fn list_teams(db: &Db) -> Result<Vec<Team>> {
    Ok(sqlx::query_as::<_, Team>(sqlx::AssertSqlSafe(format!(
        "SELECT {TEAM_COLS}, (SELECT COUNT(*) FROM team_members m WHERE m.team_id = teams.id) AS members
         FROM teams ORDER BY name"
    )))
    .fetch_all(db)
    .await?)
}

pub async fn get_team(db: &Db, id: i64) -> Result<Option<Team>> {
    Ok(sqlx::query_as::<_, Team>(sqlx::AssertSqlSafe(format!("SELECT {TEAM_COLS} FROM teams WHERE id = ?")))
        .bind(id)
        .fetch_optional(db)
        .await?)
}

pub async fn team_by_name(db: &Db, name: &str) -> Result<Option<Team>> {
    Ok(sqlx::query_as::<_, Team>(sqlx::AssertSqlSafe(format!("SELECT {TEAM_COLS} FROM teams WHERE name = ?")))
        .bind(name)
        .fetch_optional(db)
        .await?)
}

fn json_list(v: &Option<Vec<String>>) -> Option<String> {
    v.as_ref().map(|v| serde_json::to_string(v).unwrap_or_default())
}

/// Create a team from a validated policy (see `TokenSpec::validate_team`).
pub async fn create_team(db: &Db, name: &str, description: &str, spec: &crate::scope::TokenSpec) -> Result<i64> {
    if team_by_name(db, name).await?.is_some() {
        anyhow::bail!("team '{name}' already exists");
    }
    let r: (i64,) = sqlx::query_as(
        "INSERT INTO teams (name, description, profiles, name_patterns, max_days, created_at)
         VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(name)
    .bind(description)
    .bind(json_list(&spec.profiles))
    .bind(json_list(&spec.name_patterns).unwrap_or_else(|| "[]".into()))
    .bind(spec.max_days.map(i64::from))
    .bind(now())
    .fetch_one(db)
    .await?;
    Ok(r.0)
}

/// Set the team's SSH principals (already checked with [`validate_ssh_principals`]).
pub async fn set_team_ssh_principals(db: &Db, id: i64, principals: &[String]) -> Result<()> {
    sqlx::query("UPDATE teams SET ssh_principals = ? WHERE id = ?")
        .bind(serde_json::to_string(principals)?)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Most SSH principals one team may grant.
pub const MAX_TEAM_PRINCIPALS: usize = 32;

/// Trim, drop empties and duplicates, and check each principal like a certificate would:
/// 1 to 255 bytes, no spaces, commas or control characters.
pub fn validate_ssh_principals<S: AsRef<str>>(list: &[S]) -> std::result::Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for p in list.iter().flat_map(|p| p.as_ref().split(',')).map(str::trim).filter(|p| !p.is_empty()) {
        if p.len() > notario_core::ssh::cert::MAX_NAME
            || p.chars().any(|c| c.is_control() || c.is_whitespace() || c == ',')
        {
            return Err(format!(
                "SSH principal '{}' must be 1 to 255 characters without spaces or commas",
                p.escape_debug()
            ));
        }
        if !out.iter().any(|x| x == p) {
            out.push(p.to_string());
        }
    }
    if out.len() > MAX_TEAM_PRINCIPALS {
        return Err(format!("at most {MAX_TEAM_PRINCIPALS} SSH principals per team"));
    }
    Ok(out)
}

pub async fn update_team(db: &Db, id: i64, description: &str, spec: &crate::scope::TokenSpec) -> Result<()> {
    sqlx::query("UPDATE teams SET description = ?, profiles = ?, name_patterns = ?, max_days = ? WHERE id = ?")
        .bind(description)
        .bind(json_list(&spec.profiles))
        .bind(json_list(&spec.name_patterns).unwrap_or_else(|| "[]".into()))
        .bind(spec.max_days.map(i64::from))
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Delete a team. Its members, tokens and EAB keys go with it, and its ACME accounts are
/// deactivated in the same transaction. Returns the name and the deactivated account ids.
pub async fn delete_team(db: &Db, id: i64) -> Result<Option<(String, Vec<i64>)>> {
    let mut tx = db.begin().await?;
    let accounts: Vec<(i64,)> = sqlx::query_as(
        "UPDATE acme_accounts SET status = 'deactivated' WHERE team_id = ? AND status = 'valid' RETURNING id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let r: Option<(String,)> =
        sqlx::query_as("DELETE FROM teams WHERE id = ? RETURNING name").bind(id).fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    Ok(r.map(|r| (r.0, accounts.into_iter().map(|a| a.0).collect())))
}

/// A user's team and role.
#[derive(Debug, Clone, FromRow)]
pub struct Membership {
    #[sqlx(flatten)]
    pub team: Team,
    pub role: String,
}

pub async fn memberships(db: &Db, user_id: i64) -> Result<Vec<Membership>> {
    Ok(sqlx::query_as::<_, Membership>(
        "SELECT t.id, t.name, t.description, t.profiles, t.name_patterns, t.max_days, t.created_at, t.ssh_principals,
                m.role
         FROM team_members m JOIN teams t ON t.id = m.team_id WHERE m.user_id = ? ORDER BY t.name",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Member {
    pub user_id: i64,
    pub username: String,
    pub role: String,
    pub disabled: bool,
    pub added_at: i64,
}

pub async fn team_members(db: &Db, team_id: i64) -> Result<Vec<Member>> {
    Ok(sqlx::query_as::<_, Member>(
        "SELECT m.user_id, u.username, m.role, u.disabled, m.added_at
         FROM team_members m JOIN users u ON u.id = m.user_id WHERE m.team_id = ? ORDER BY u.username",
    )
    .bind(team_id)
    .fetch_all(db)
    .await?)
}

/// Add a member or change their role; returns the previous role.
pub async fn set_member(db: &Db, team_id: i64, user_id: i64, role: &str) -> Result<Option<String>> {
    let prev: Option<(String,)> = sqlx::query_as("SELECT role FROM team_members WHERE team_id = ? AND user_id = ?")
        .bind(team_id)
        .bind(user_id)
        .fetch_optional(db)
        .await?;
    sqlx::query(
        "INSERT INTO team_members (team_id, user_id, role, added_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(team_id, user_id) DO UPDATE SET role = excluded.role",
    )
    .bind(team_id)
    .bind(user_id)
    .bind(role)
    .bind(now())
    .execute(db)
    .await?;
    Ok(prev.map(|p| p.0))
}

pub async fn remove_member(db: &Db, team_id: i64, user_id: i64) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM team_members WHERE team_id = ? AND user_id = ?")
        .bind(team_id)
        .bind(user_id)
        .execute(db)
        .await?
        .rows_affected()
        == 1)
}

// ---------------------------------------------------------------- notifications

/// Where a team wants its notifications.
#[derive(Debug, Clone, FromRow, Serialize, Default)]
pub struct TeamNotify {
    pub team_id: i64,
    pub notify_emails: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_kind: String,
    pub notify_endpoints: bool,
}

impl TeamNotify {
    pub fn emails(&self) -> Vec<String> {
        self.notify_emails.as_deref().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default()
    }
    pub fn is_configured(&self) -> bool {
        !self.emails().is_empty() || self.webhook_url.is_some()
    }
}

const NOTIFY_COLS: &str = "id AS team_id, notify_emails, webhook_url, webhook_kind, notify_endpoints";

pub async fn team_notify(db: &Db, team_id: i64) -> Result<TeamNotify> {
    Ok(sqlx::query_as::<_, TeamNotify>(sqlx::AssertSqlSafe(format!("SELECT {NOTIFY_COLS} FROM teams WHERE id = ?")))
        .bind(team_id)
        .fetch_optional(db)
        .await?
        .unwrap_or_default())
}

pub async fn all_team_notify(db: &Db) -> Result<Vec<TeamNotify>> {
    Ok(sqlx::query_as::<_, TeamNotify>(sqlx::AssertSqlSafe(format!("SELECT {NOTIFY_COLS} FROM teams")))
        .fetch_all(db)
        .await?)
}

pub async fn set_team_notify(
    db: &Db,
    team_id: i64,
    emails: &[String],
    webhook_url: Option<&str>,
    webhook_kind: &str,
    endpoints: bool,
) -> Result<()> {
    let emails = (!emails.is_empty()).then(|| serde_json::to_string(emails).unwrap_or_default());
    sqlx::query(
        "UPDATE teams SET notify_emails = ?, webhook_url = ?, webhook_kind = ?, notify_endpoints = ? WHERE id = ?",
    )
    .bind(emails)
    .bind(webhook_url)
    .bind(webhook_kind)
    .bind(endpoints)
    .bind(team_id)
    .execute(db)
    .await?;
    Ok(())
}

/// `(kind, subject, threshold)` already sent to this recipient over this channel.
pub async fn was_sent(db: &Db, kind: &str, subject: &str, threshold: i64, team_id: i64, channel: &str) -> Result<bool> {
    let r: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM notifications_sent WHERE kind = ? AND subject = ? AND threshold = ? AND team_id = ? AND channel = ?",
    )
    .bind(kind)
    .bind(subject)
    .bind(threshold)
    .bind(team_id)
    .bind(channel)
    .fetch_optional(db)
    .await?;
    Ok(r.is_some())
}

/// Record a successful delivery of `(kind, subject, threshold)` items.
pub async fn mark_sent(db: &Db, items: &[(&str, String, i64)], team_id: i64, channel: &str) -> Result<()> {
    let mut tx = db.begin().await?;
    for (kind, subject, threshold) in items {
        sqlx::query(
            "INSERT OR IGNORE INTO notifications_sent (kind, subject, threshold, team_id, channel, sent_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(kind)
        .bind(subject)
        .bind(threshold)
        .bind(team_id)
        .bind(channel)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn meta_get(db: &Db, key: &str) -> Result<Option<String>> {
    let r: Option<(String,)> =
        sqlx::query_as("SELECT value FROM meta WHERE key = ?").bind(key).fetch_optional(db).await?;
    Ok(r.map(|r| r.0))
}

pub async fn meta_set(db: &Db, key: &str, value: &str) -> Result<()> {
    sqlx::query("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn mem_db() -> Db {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::query("PRAGMA foreign_keys = ON").execute(&pool).await.unwrap();
        pool
    }

    /// Users that existed before teams keep full power.
    #[tokio::test]
    async fn teams_migration_makes_existing_users_admins() {
        let db = mem_db().await;
        let m = sqlx::migrate!("./migrations");
        let pos = m.migrations.iter().position(|x| x.description.contains("teams")).unwrap();
        for x in &m.migrations[..pos] {
            sqlx::raw_sql(x.sql.clone()).execute(&db).await.unwrap();
        }
        upsert_user(&db, "old", "hash").await.unwrap();
        for x in &m.migrations[pos..] {
            sqlx::raw_sql(x.sql.clone()).execute(&db).await.unwrap();
        }
        let u = user_by_name(&db, "old").await.unwrap().unwrap();
        assert!(u.is_admin && !u.disabled);
        // New users are not.
        create_user(&db, "new", "hash", false).await.unwrap();
        assert!(!user_by_name(&db, "new").await.unwrap().unwrap().is_admin);
    }

    #[tokio::test]
    async fn last_admin_stays() {
        let db = mem_db().await;
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let a = create_user(&db, "a", "h", true).await.unwrap();
        let b = create_user(&db, "b", "h", false).await.unwrap();
        assert!(create_user(&db, "a", "h", false).await.is_err());
        // The only admin can be neither demoted nor disabled.
        assert!(!set_user_admin(&db, a, false).await.unwrap());
        assert!(!set_user_disabled(&db, a, true).await.unwrap());
        // With a second admin, both work; a disabled admin doesn't count.
        assert!(set_user_admin(&db, b, true).await.unwrap());
        assert!(set_user_disabled(&db, b, true).await.unwrap());
        assert!(!set_user_admin(&db, a, false).await.unwrap());
        assert!(set_user_disabled(&db, b, false).await.unwrap());
        assert!(set_user_admin(&db, a, false).await.unwrap());
        assert!(set_user_disabled(&db, a, true).await.unwrap());
        // Disabling ends sessions, and get_session ignores disabled users anyway.
        create_session(&db, "t", b, "c", 60, "password").await.unwrap();
        assert!(get_session(&db, "t").await.unwrap().is_some());
        assert!(set_user_admin(&db, a, true).await.unwrap());
        sqlx::query("UPDATE users SET disabled = 0 WHERE id = ?").bind(a).execute(&db).await.unwrap();
        assert!(set_user_disabled(&db, b, true).await.unwrap());
        assert!(get_session(&db, "t").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn totp_steps_and_recovery_codes_are_single_use() {
        let db = mem_db().await;
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let a = create_user(&db, "a", "h", true).await.unwrap();
        assert!(!totp_enabled(&db, a).await.unwrap());
        assert!(totp_start(&db, a, b"s1").await.unwrap());
        assert!(totp_start(&db, a, b"s2").await.unwrap(), "restart before confirming");
        // Not on yet: a step can't be used for login.
        assert!(!totp_use_step(&db, a, 5).await.unwrap());
        let hashes: Vec<String> = (0..3).map(|i| format!("h{i}")).collect();
        assert!(totp_enable(&db, a, 10, &hashes).await.unwrap());
        assert!(!totp_enable(&db, a, 11, &hashes).await.unwrap(), "already on");
        assert!(!totp_start(&db, a, b"s3").await.unwrap(), "on: must turn off first");
        let t = totp_get(&db, a).await.unwrap().unwrap();
        assert_eq!((t.secret_enc.as_slice(), t.last_step), (&b"s2"[..], 10));
        assert!(totp_enabled(&db, a).await.unwrap());
        assert!(!totp_use_step(&db, a, 10).await.unwrap(), "the enrolment code is used");
        assert!(totp_use_step(&db, a, 11).await.unwrap());
        assert!(!totp_use_step(&db, a, 11).await.unwrap());
        assert!(!totp_use_step(&db, a, 9).await.unwrap());
        assert_eq!(recovery_left(&db, a).await.unwrap(), 3);
        assert!(recovery_use(&db, a, "h1").await.unwrap());
        assert!(!recovery_use(&db, a, "h1").await.unwrap());
        assert!(!recovery_use(&db, a, "nope").await.unwrap());
        assert_eq!(recovery_left(&db, a).await.unwrap(), 2);
        recovery_replace(&db, a, &["n1".to_string()]).await.unwrap();
        assert_eq!(recovery_left(&db, a).await.unwrap(), 1);
        assert!(!recovery_use(&db, a, "h0").await.unwrap(), "old codes are gone");
        assert_eq!(totp_user_ids(&db).await.unwrap().into_iter().collect::<Vec<_>>(), vec![a]);
        assert!(totp_delete(&db, a).await.unwrap());
        assert!(!totp_delete(&db, a).await.unwrap());
        assert_eq!(recovery_left(&db, a).await.unwrap(), 0);
        assert!(!totp_enabled(&db, a).await.unwrap());
        // Sessions remember how they were opened.
        create_session(&db, "t", a, "c", 60, "password").await.unwrap();
        assert_eq!(get_session(&db, "t").await.unwrap().unwrap().auth, "password");
        set_session_auth(&db, "t", "totp").await.unwrap();
        assert_eq!(get_session(&db, "t").await.unwrap().unwrap().auth, "totp");
    }

    fn ssh_row(serial: i64, kind: &str, ca: &str, user: Option<i64>, valid_before: i64) -> SshCertRow {
        SshCertRow {
            serial,
            kind: kind.into(),
            ca_fp: ca.into(),
            key_id: format!("k{serial}"),
            principals: r#"["alice"]"#.into(),
            pubkey_fp: "SHA256:x".into(),
            pubkey_type: "ssh-ed25519".into(),
            cert: "c".into(),
            valid_after: 0,
            valid_before,
            requested_by: "cli:alice".into(),
            user_id: user,
            created_at: serial,
            revoked_at: None,
            revoked_by: None,
        }
    }

    #[tokio::test]
    async fn ssh_certs_and_krl_groups() {
        let db = mem_db().await;
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let a = create_user(&db, "a", "h", false).await.unwrap();
        let later = now() + 3600;
        assert!(insert_ssh_cert(&db, &ssh_row(5, "user", "U", Some(a), later)).await.unwrap());
        assert!(!insert_ssh_cert(&db, &ssh_row(5, "host", "H", None, later)).await.unwrap(), "serial taken");
        for (serial, kind, ca, vb) in [(6, "user", "U", later), (7, "host", "H", later), (8, "user", "U", now() - 10)] {
            insert_ssh_cert(&db, &ssh_row(serial, kind, ca, Some(a), vb)).await.unwrap();
        }
        assert_eq!(list_ssh_certs(&db, Some("user"), Some(a), 100).await.unwrap().len(), 3);
        assert_eq!(list_ssh_certs(&db, Some("host"), None, 100).await.unwrap().len(), 1);
        assert_eq!(get_ssh_cert(&db, 5).await.unwrap().unwrap().status(), "valid");
        assert_eq!(get_ssh_cert(&db, 8).await.unwrap().unwrap().status(), "expired");
        for serial in [5, 6, 7, 8] {
            assert!(revoke_ssh_cert(&db, serial, "web:a").await.unwrap());
        }
        assert!(!revoke_ssh_cert(&db, 5, "web:a").await.unwrap(), "already revoked");
        assert!(!revoke_ssh_cert(&db, 99, "web:a").await.unwrap());
        // The expired certificate (8) is left out; the rest are grouped by CA.
        assert_eq!(revoked_ssh_for_krl(&db).await.unwrap(), vec![("H".into(), vec![7]), ("U".into(), vec![5, 6])]);
        assert!(get_krl(&db).await.unwrap().is_none());
        put_krl(&db, &KrlState { version: 1, generated_at: 1, krl: vec![1] }).await.unwrap();
        put_krl(&db, &KrlState { version: 2, generated_at: 2, krl: vec![2] }).await.unwrap();
        assert_eq!(get_krl(&db).await.unwrap().unwrap().version, 2);
        // Team principals.
        assert_eq!(validate_ssh_principals(&[" deploy, root ", "deploy", ""]).unwrap(), vec!["deploy", "root"]);
        assert!(validate_ssh_principals(&["a b"]).is_err());
        assert!(validate_ssh_principals(&(0..33).map(|i| format!("u{i}")).collect::<Vec<_>>()).is_err());
    }

    #[tokio::test]
    async fn cli_sessions_are_separate_from_web_sessions() {
        let db = mem_db().await;
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let a = create_user(&db, "a", "h", false).await.unwrap();
        let b = create_user(&db, "b", "h", false).await.unwrap();
        create_session(&db, "web", a, "c", 60, "password").await.unwrap();
        create_cli_session(&db, "cli", a, 60, "totp", "laptop", Some("10.0.0.5")).await.unwrap();
        // Neither credential works in the other's place.
        assert!(get_session(&db, "cli").await.unwrap().is_none());
        assert!(use_cli_session(&db, "web").await.unwrap().is_none());
        let c = use_cli_session(&db, "cli").await.unwrap().unwrap();
        assert_eq!((c.user.username.as_str(), c.auth.as_str()), ("a", "totp"));
        let list = list_cli_sessions(&db, a).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].client.as_deref(), list[0].ip.as_deref()), (Some("laptop"), Some("10.0.0.5")));
        assert!(list[0].last_used_at.is_some());
        assert!(list_cli_sessions(&db, b).await.unwrap().is_empty());
        // Another user can't end it; the owner can.
        assert!(!delete_cli_session(&db, b, c.id).await.unwrap());
        assert!(delete_cli_session(&db, a, c.id).await.unwrap());
        assert!(use_cli_session(&db, "cli").await.unwrap().is_none());
        // Turning 2FA off downgrades them, and ending all sessions ends them too.
        create_cli_session(&db, "cli2", a, 60, "totp", "laptop", None).await.unwrap();
        downgrade_sessions(&db, a).await.unwrap();
        assert_eq!(use_cli_session(&db, "cli2").await.unwrap().unwrap().auth, "password");
        delete_user_sessions(&db, a).await.unwrap();
        assert!(use_cli_session(&db, "cli2").await.unwrap().is_none());
        assert!(get_session(&db, "web").await.unwrap().is_none());
        // Expired ones are gone.
        create_cli_session(&db, "old", a, -1, "password", "x", None).await.unwrap();
        assert!(use_cli_session(&db, "old").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn teams_and_members() {
        let db = mem_db().await;
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let spec = crate::scope::TokenSpec {
            name_patterns: Some(vec!["*.payments.lan".into()]),
            max_days: Some(90),
            ..Default::default()
        }
        .validate_team()
        .unwrap();
        let t = create_team(&db, "payments", "", &spec).await.unwrap();
        assert!(create_team(&db, "payments", "", &spec).await.is_err());
        let u = create_user(&db, "alice", "h", false).await.unwrap();
        assert_eq!(set_member(&db, t, u, "operator").await.unwrap(), None);
        assert_eq!(set_member(&db, t, u, "admin").await.unwrap().as_deref(), Some("operator"));
        let m = memberships(&db, u).await.unwrap();
        assert_eq!((m[0].team.name.as_str(), m[0].role.as_str()), ("payments", "admin"));
        assert_eq!(m[0].team.summary(), "names: *.payments.lan · ≤ 90 days");
        assert_eq!(list_teams(&db).await.unwrap()[0].members, 1);
        assert!(sqlx::query("UPDATE team_members SET role = 'owner'").execute(&db).await.is_err());
        // Deleting the team removes its memberships and tokens.
        create_token(&db, "ci", "hash1", "p", &crate::scope::TokenSpec::default(), Some(t), "web:x").await.unwrap();
        assert!(
            create_token(&db, "ci", "hash2", "p", &crate::scope::TokenSpec::default(), Some(t), "web:x").await.is_err()
        );
        create_token(&db, "ci", "hash3", "p", &crate::scope::TokenSpec::default(), None, "cli").await.unwrap();
        assert_eq!(list_tokens(&db, Some(&[t])).await.unwrap()[0].display_name(), "payments/ci");
        assert_eq!(list_tokens(&db, None).await.unwrap().len(), 2);
        assert_eq!(delete_team(&db, t).await.unwrap().map(|x| x.0).as_deref(), Some("payments"));
        assert_eq!(list_tokens(&db, None).await.unwrap().len(), 1);
        assert!(memberships(&db, u).await.unwrap().is_empty());
        // Teams need names.
        assert!(crate::scope::TokenSpec::default().validate_team().is_err());
    }
}

// ---------------------------------------------------------------- managed signing keys

/// A managed code-signing key (codesign.rs), with its team's name.
#[derive(Debug, Clone, FromRow)]
pub struct SigningKeyRow {
    pub id: i64,
    pub name: String,
    pub team_id: Option<i64>,
    pub team_name: Option<String>,
    pub cert_serial: String,
    pub backend: String,
    pub key_ref: Vec<u8>,
    pub key_type: String,
    pub require_approval: bool,
    pub created_by: String,
    pub created_at: i64,
    pub retired_at: Option<i64>,
}

pub struct NewSigningKey<'a> {
    pub name: &'a str,
    pub team_id: Option<i64>,
    pub cert_serial: &'a str,
    pub backend: &'a str,
    pub key_ref: &'a [u8],
    pub key_type: &'a str,
    pub require_approval: bool,
    pub created_by: &'a str,
}

const SIGNING_KEY_SELECT: &str = "SELECT k.id, k.name, k.team_id, t.name AS team_name, k.cert_serial, k.backend,
    k.key_ref, k.key_type, k.require_approval, k.created_by, k.created_at, k.retired_at
    FROM signing_keys k LEFT JOIN teams t ON t.id = k.team_id";

pub async fn insert_signing_key(db: &Db, k: NewSigningKey<'_>) -> Result<i64> {
    let r = sqlx::query(
        "INSERT INTO signing_keys (name, team_id, cert_serial, backend, key_ref, key_type, require_approval,
            created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
    )
    .bind(k.name)
    .bind(k.team_id)
    .bind(k.cert_serial)
    .bind(k.backend)
    .bind(k.key_ref)
    .bind(k.key_type)
    .bind(k.require_approval)
    .bind(k.created_by)
    .bind(now())
    .execute(db)
    .await?;
    Ok(r.last_insert_rowid())
}

pub async fn signing_key_by_name(db: &Db, name: &str) -> Result<Option<SigningKeyRow>> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(SIGNING_KEY_SELECT);
    qb.push(" WHERE k.name = ").push_bind(name);
    Ok(qb.build_query_as::<SigningKeyRow>().fetch_optional(db).await?)
}

pub async fn signing_key_by_cert(db: &Db, serial: &str) -> Result<Option<SigningKeyRow>> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(SIGNING_KEY_SELECT);
    qb.push(" WHERE k.cert_serial = ").push_bind(normalize_serial(serial));
    Ok(qb.build_query_as::<SigningKeyRow>().fetch_optional(db).await?)
}

/// All keys, or only those of the given teams. Active keys first, then by name.
pub async fn list_signing_keys(db: &Db, teams: Option<&[i64]>) -> Result<Vec<SigningKeyRow>> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(SIGNING_KEY_SELECT);
    if let Some(teams) = teams {
        if teams.is_empty() {
            return Ok(Vec::new());
        }
        qb.push(" WHERE k.team_id IN (");
        let mut sep = qb.separated(", ");
        for t in teams {
            sep.push_bind(*t);
        }
        qb.push(")");
    }
    qb.push(" ORDER BY k.retired_at IS NOT NULL, k.name");
    Ok(qb.build_query_as::<SigningKeyRow>().fetch_all(db).await?)
}

pub async fn set_signing_key_approval(db: &Db, id: i64, on: bool) -> Result<()> {
    sqlx::query("UPDATE signing_keys SET require_approval = ? WHERE id = ?").bind(on).bind(id).execute(db).await?;
    Ok(())
}

pub async fn retire_signing_key(db: &Db, id: i64) -> Result<()> {
    sqlx::query("UPDATE signing_keys SET retired_at = ? WHERE id = ? AND retired_at IS NULL")
        .bind(now())
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// A renewed managed certificate: the key now signs with the new one.
pub async fn signing_key_follow_renewal(db: &Db, old_serial: &str, new_serial: &str) -> Result<()> {
    sqlx::query("UPDATE signing_keys SET cert_serial = ? WHERE cert_serial = ?")
        .bind(new_serial)
        .bind(old_serial)
        .execute(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------- signing requests

/// A signing request (codesign.rs), with its key's name and team.
#[derive(Debug, Clone, FromRow)]
pub struct SignRequestRow {
    pub id: String,
    pub key_name: String,
    pub key_team_id: Option<i64>,
    pub digest_alg: String,
    pub digest: Vec<u8>,
    pub file_name: String,
    pub reason: String,
    pub requested_by: String,
    pub requester: Option<String>,
    pub status: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub decided_by: Option<String>,
    pub decided_at: Option<i64>,
    pub note: Option<String>,
    pub signature: Option<Vec<u8>>,
}

impl SignRequestRow {
    /// The stored status, with a pending request past its hour shown as expired.
    pub fn effective_status(&self) -> &str {
        if self.status == "pending" && self.expires_at <= now() { "expired" } else { &self.status }
    }
}

pub struct NewSignRequest<'a> {
    pub id: &'a str,
    pub key_id: i64,
    pub digest_alg: &'a str,
    pub digest: &'a [u8],
    pub file_name: &'a str,
    pub reason: &'a str,
    pub requested_by: &'a str,
    pub requester: Option<&'a str>,
    pub expires_at: i64,
}

const SIGN_REQUEST_SELECT: &str = "SELECT r.id, k.name AS key_name, k.team_id AS key_team_id, r.digest_alg,
    r.digest, r.file_name, r.reason, r.requested_by, r.requester, r.status, r.created_at, r.expires_at, r.decided_by,
    r.decided_at, r.note, r.signature
    FROM sign_requests r JOIN signing_keys k ON k.id = r.key_id";

pub async fn insert_sign_request(db: &Db, r: NewSignRequest<'_>) -> Result<()> {
    sqlx::query(
        "INSERT INTO sign_requests (id, key_id, digest_alg, digest, file_name, reason, requested_by, requester, status,
            created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,'pending',?,?)",
    )
    .bind(r.id)
    .bind(r.key_id)
    .bind(r.digest_alg)
    .bind(r.digest)
    .bind(r.file_name)
    .bind(r.reason)
    .bind(r.requested_by)
    .bind(r.requester)
    .bind(now())
    .bind(r.expires_at)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn sign_request(db: &Db, id: &str) -> Result<Option<SignRequestRow>> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(SIGN_REQUEST_SELECT);
    qb.push(" WHERE r.id = ").push_bind(id);
    Ok(qb.build_query_as::<SignRequestRow>().fetch_optional(db).await?)
}

/// Requests, newest first: of one key, or of keys in `teams` (`None` = every key), only
/// pending ones when `pending` is set (expired ones excluded).
pub async fn list_sign_requests(
    db: &Db,
    key_id: Option<i64>,
    teams: Option<&[i64]>,
    pending: bool,
    limit: i64,
) -> Result<Vec<SignRequestRow>> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(SIGN_REQUEST_SELECT);
    qb.push(" WHERE 1 = 1");
    if let Some(k) = key_id {
        qb.push(" AND r.key_id = ").push_bind(k);
    }
    if let Some(teams) = teams {
        if teams.is_empty() {
            return Ok(Vec::new());
        }
        qb.push(" AND k.team_id IN (");
        let mut sep = qb.separated(", ");
        for t in teams {
            sep.push_bind(*t);
        }
        qb.push(")");
    }
    if pending {
        qb.push(" AND r.status = 'pending' AND r.expires_at > ").push_bind(now());
    }
    qb.push(" ORDER BY r.created_at DESC, r.id LIMIT ").push_bind(limit.clamp(1, 500));
    Ok(qb.build_query_as::<SignRequestRow>().fetch_all(db).await?)
}

/// Pending, unexpired requests of one key (to cap them).
pub async fn count_pending_sign_requests(db: &Db, key_id: i64) -> Result<i64> {
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM sign_requests WHERE key_id = ? AND status = 'pending' AND expires_at > ?")
            .bind(key_id)
            .bind(now())
            .fetch_one(db)
            .await?;
    Ok(n)
}

/// Move a pending, unexpired request to `status` (`signing` or `denied`). Returns false
/// when someone else decided first or it expired, so two approvers never both sign.
pub async fn claim_sign_request(db: &Db, id: &str, status: &str, by: &str, note: Option<&str>) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE sign_requests SET status = ?, decided_by = ?, decided_at = ?, note = ?
         WHERE id = ? AND status = 'pending' AND expires_at > ?",
    )
    .bind(status)
    .bind(by)
    .bind(now())
    .bind(note)
    .bind(id)
    .bind(now())
    .execute(db)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Finish a claimed request: `signed` with its signature, or `failed`.
pub async fn finish_sign_request(db: &Db, id: &str, signature: Option<&[u8]>) -> Result<()> {
    sqlx::query("UPDATE sign_requests SET status = ?, signature = ? WHERE id = ? AND status = 'signing'")
        .bind(if signature.is_some() { "signed" } else { "failed" })
        .bind(signature)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Deny every pending request of a key (it was retired).
pub async fn cancel_sign_requests(db: &Db, key_id: i64, by: &str, note: &str) -> Result<u64> {
    let r = sqlx::query(
        "UPDATE sign_requests SET status = 'denied', decided_by = ?, decided_at = ?, note = ?
         WHERE key_id = ? AND status = 'pending'",
    )
    .bind(by)
    .bind(now())
    .bind(note)
    .bind(key_id)
    .execute(db)
    .await?;
    Ok(r.rows_affected())
}

/// Housekeeping: mark pending requests past their hour as expired, and delete finished
/// requests older than `keep_secs` (the audit log keeps the record). Returns
/// `(expired, deleted)`.
pub async fn sweep_sign_requests(db: &Db, keep_secs: i64) -> Result<(u64, u64)> {
    let t = now();
    let expired =
        sqlx::query("UPDATE sign_requests SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?")
            .bind(t)
            .execute(db)
            .await?
            .rows_affected();
    let deleted = sqlx::query("DELETE FROM sign_requests WHERE status != 'pending' AND created_at < ?")
        .bind(t - keep_secs)
        .execute(db)
        .await?
        .rows_affected();
    Ok((expired, deleted))
}
