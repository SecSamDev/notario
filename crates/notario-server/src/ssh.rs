//! SSH certificates: user certificates for people, host certificates for allowed names,
//! revocation and the KRL that sshd reads (`RevokedKeys`).
//!
//! - **User certificates** name the user plus the `ssh_principals` of every team where the
//!   user is an operator or admin. Global administrators follow the same rule: principals are
//!   granted on teams, where the grant is visible and audited. Only people (web and
//!   command-line sessions) get them, never API tokens.
//! - **Host certificates** name hosts that one single grant with `ssh-host` allows, like TLS
//!   issuance (`Principal::check_request`).

use crate::audit::{self, Actor, Outcome};
use crate::authz::{Grant, Principal, Role};
use crate::db::{self, SshCertRow};
use crate::error::{ServiceError, ServiceResult};
use crate::keystore::SshCaKind;
use crate::scope::Scope;
use crate::state::AppState;
use notario_core::ssh::{CaSection, CertKind, CertRequest, Krl, SshPublicKey};
use rand::RngCore;
use serde_json::{Value, json};

/// Most host names in one host certificate.
pub const MAX_HOST_NAMES: usize = 32;
/// Certificates start this long before they are issued (clock skew).
const BACKDATE_SECS: i64 = 300;

impl SshCaKind {
    fn cert_kind(self) -> CertKind {
        match self {
            SshCaKind::User => CertKind::User,
            SshCaKind::Host => CertKind::Host,
        }
    }
}

/// The SSH CA of this kind, or 503 when `ssh init` has not created it.
fn require_ca(s: &AppState, kind: SshCaKind) -> ServiceResult<()> {
    match s.ssh.get(kind) {
        Some(_) => Ok(()),
        None => Err(ServiceError::Unavailable(format!(
            "the SSH {} CA is not set up on this server (notario-server ssh init)",
            kind.as_str()
        ))),
    }
}

fn parse_key(public_key: &str) -> ServiceResult<SshPublicKey> {
    SshPublicKey::parse_line(public_key.trim()).map_err(|e| ServiceError::bad(format!("public_key: {e}")))
}

/// A random serial: non-zero (a KRL can't revoke 0) and below 2^63 (SQLite INTEGER).
fn random_serial() -> i64 {
    loop {
        let v = (rand::rngs::OsRng.next_u64() >> 1) as i64;
        if v != 0 {
            return v;
        }
    }
}

/// The principals a user may have in a user certificate: their name, then the team
/// principals of every team where they are operator or admin (deduplicated, in order).
pub fn user_principals(username: &str, memberships: &[db::Membership]) -> Vec<String> {
    let mut out = vec![username.to_string()];
    for m in memberships {
        if !matches!(m.role.parse::<Role>(), Ok(Role::Operator | Role::Admin)) {
            continue;
        }
        for p in m.team.ssh_principals() {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// What to sign.
struct Signing {
    kind: SshCaKind,
    key: SshPublicKey,
    principals: Vec<String>,
    valid_before: i64,
    extensions: Vec<String>,
    /// `key_id` from the serial.
    key_id: Box<dyn Fn(i64) -> String + Send>,
    requested_by: String,
    user_id: Option<i64>,
}

/// Sign and store; picks a fresh serial when one is taken.
async fn sign_and_store(s: &AppState, x: Signing) -> ServiceResult<SshCertRow> {
    require_ca(s, x.kind)?;
    let now = db::now();
    let valid_after = now - BACKDATE_SECS;
    for _ in 0..5 {
        let serial = random_serial();
        let req = CertRequest {
            key: x.key.clone(),
            serial: serial as u64,
            kind: x.kind.cert_kind(),
            key_id: (x.key_id)(serial),
            principals: x.principals.clone(),
            valid_after: valid_after as u64,
            valid_before: x.valid_before as u64,
            critical_options: Vec::new(),
            extensions: x.extensions.clone(),
        };
        let st = s.clone();
        let kind = x.kind;
        let key_id = req.key_id.clone();
        // PKCS#11 tokens block: sign off the async runtime, like the intermediate does.
        let (cert, ca_fp) = tokio::task::spawn_blocking(move || -> ServiceResult<(String, String)> {
            let ca = st.ssh.get(kind).ok_or_else(|| ServiceError::Unavailable("SSH CA vanished".into()))?;
            let cert = notario_core::ssh::cert::sign(&req, ca).map_err(|e| ServiceError::bad(e.to_string()))?;
            Ok((cert.to_line(&req.key_id), ca.fingerprint()))
        })
        .await
        .map_err(|e| ServiceError::Internal(anyhow::anyhow!("SSH signing task: {e}")))??;
        let row = SshCertRow {
            serial,
            kind: x.kind.as_str().to_string(),
            ca_fp,
            key_id,
            principals: serde_json::to_string(&x.principals).map_err(anyhow::Error::from)?,
            pubkey_fp: x.key.fingerprint(),
            pubkey_type: x.key.type_name().to_string(),
            cert,
            valid_after,
            valid_before: x.valid_before,
            requested_by: x.requested_by.clone(),
            user_id: x.user_id,
            created_at: now,
            revoked_at: None,
            revoked_by: None,
        };
        if db::insert_ssh_cert(&s.db, &row).await? {
            crate::metrics::ssh_issued(x.kind.as_str());
            return Ok(row);
        }
    }
    Err(ServiceError::Internal(anyhow::anyhow!("could not find a free SSH certificate serial")))
}

fn issue_detail(row: &SshCertRow) -> Value {
    json!({
        "principals": row.principals_vec(),
        "key_type": row.pubkey_type,
        "key_fp": row.pubkey_fp,
        "valid_before": db::fmt_ts(row.valid_before),
        "ca": row.ca_fp,
    })
}

async fn refuse(s: &AppState, actor: &Actor, p: &Principal, target: &str, e: ServiceError, what: &str) -> ServiceError {
    audit::record(
        &s.db,
        actor,
        p.deny_action(),
        Some(target),
        Outcome::Denied,
        json!({ "reason": e.to_string(), "request": what }),
    )
    .await;
    e
}

/// A user certificate for `user` (a person: web or command-line session). `want` picks some
/// of the allowed principals; `None` takes them all.
pub async fn issue_user(
    s: &AppState,
    actor: &Actor,
    principal: &Principal,
    user: &db::User,
    public_key: &str,
    want: Option<Vec<String>>,
    hours: Option<u32>,
) -> ServiceResult<SshCertRow> {
    if let Err(e) = principal.require(Scope::SshUser) {
        return Err(refuse(s, actor, principal, &user.username, e, "ssh user certificate").await);
    }
    require_ca(s, SshCaKind::User)?;
    let key = parse_key(public_key)?;
    let cfg = &s.cfg.ssh;
    let hours = hours.unwrap_or(cfg.user_hours);
    if hours == 0 || hours > cfg.user_max_hours {
        return Err(ServiceError::bad(format!("hours must be 1 to {}", cfg.user_max_hours)));
    }
    let allowed = user_principals(&user.username, &db::memberships(&s.db, user.id).await?);
    let principals = match want {
        None => allowed,
        Some(w) => {
            let mut chosen: Vec<String> = Vec::new();
            for p in w.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
                if !allowed.iter().any(|a| a == p) {
                    let e = ServiceError::forbidden(format!(
                        "you may not log in as '{}' (allowed: {})",
                        p.escape_debug(),
                        allowed.join(", ")
                    ));
                    return Err(refuse(s, actor, principal, &user.username, e, "ssh user certificate").await);
                }
                if !chosen.iter().any(|c| c == p) {
                    chosen.push(p.to_string());
                }
            }
            if chosen.is_empty() {
                return Err(ServiceError::bad("principals: name at least one, or leave it out for all you may use"));
            }
            chosen
        }
    };
    let username = user.username.clone();
    let row = sign_and_store(
        s,
        Signing {
            kind: SshCaKind::User,
            key,
            principals,
            valid_before: db::now() + i64::from(hours) * 3600,
            extensions: cfg.user_extensions.clone(),
            key_id: Box::new(move |serial| format!("notario:{username}:{serial}")),
            requested_by: actor.who.clone(),
            user_id: Some(user.id),
        },
    )
    .await?;
    audit::record(&s.db, actor, "ssh.user.issue", Some(&target(row.serial)), Outcome::Ok, issue_detail(&row)).await;
    Ok(row)
}

/// The grant that allows every name with `ssh-host`, if one does.
fn host_grant<'a>(p: &'a Principal, names: &[String]) -> Option<&'a Grant> {
    p.grants.iter().find(|g| g.has(Scope::SshHost) && names.iter().all(|n| g.name_allowed(n)))
}

/// Check and normalise host names: DNS names or IP addresses, no wildcards, 1 to 32.
pub fn host_names(names: &[String]) -> ServiceResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for n in names.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
        if n.contains('*') {
            return Err(ServiceError::bad(format!("host name '{n}': no wildcards in host certificates")));
        }
        let v = notario_core::names::San::parse(n).map_err(|e| ServiceError::bad(e.to_string()))?.value();
        if !out.contains(&v) {
            out.push(v);
        }
    }
    if out.is_empty() || out.len() > MAX_HOST_NAMES {
        return Err(ServiceError::bad(format!("names: 1 to {MAX_HOST_NAMES} host names")));
    }
    Ok(out)
}

/// A host certificate for `names`.
pub async fn issue_host(
    s: &AppState,
    actor: &Actor,
    principal: &Principal,
    public_key: &str,
    names: &[String],
    days: Option<u32>,
) -> ServiceResult<SshCertRow> {
    if let Err(e) = principal.require(Scope::SshHost) {
        return Err(refuse(s, actor, principal, &principal.name, e, "ssh host certificate").await);
    }
    require_ca(s, SshCaKind::Host)?;
    let names = host_names(names)?;
    let key = parse_key(public_key)?;
    let Some(grant) = host_grant(principal, &names) else {
        let e = ServiceError::forbidden(format!(
            "no single team or token of yours allows SSH host certificates for all of: {}",
            names.join(", ")
        ));
        return Err(refuse(s, actor, principal, &names[0], e, "ssh host certificate").await);
    };
    let cfg = &s.cfg.ssh;
    let max = grant.max_days().map_or(cfg.host_max_days, |m| m.min(cfg.host_max_days));
    let days = match days {
        Some(d) if d == 0 || d > max => return Err(ServiceError::bad(format!("days must be 1 to {max}"))),
        Some(d) => d,
        None => cfg.host_days.min(max),
    };
    let first = names[0].clone();
    let row = sign_and_store(
        s,
        Signing {
            kind: SshCaKind::Host,
            key,
            principals: names,
            valid_before: db::now() + i64::from(days) * 86400,
            extensions: Vec::new(),
            key_id: Box::new(move |serial| format!("notario-host:{first}:{serial}")),
            requested_by: actor.who.clone(),
            user_id: None,
        },
    )
    .await?;
    audit::record(&s.db, actor, "ssh.host.issue", Some(&target(row.serial)), Outcome::Ok, issue_detail(&row)).await;
    Ok(row)
}

/// The audit target of an SSH certificate.
pub fn target(serial: i64) -> String {
    format!("ssh:{serial}")
}

/// May see this certificate: admins all; people their own user certificates; host
/// certificates whose names all fit one grant with `read` or `ssh-host`.
pub fn visible(p: &Principal, user_id: Option<i64>, row: &SshCertRow) -> bool {
    if p.admin {
        return true;
    }
    match row.kind.as_str() {
        "user" => user_id.is_some() && row.user_id == user_id,
        _ => {
            let names = row.principals_vec();
            p.grants
                .iter()
                .any(|g| (g.has(Scope::Read) || g.has(Scope::SshHost)) && names.iter().all(|n| g.name_allowed(n)))
        }
    }
}

pub fn may_revoke(p: &Principal, user_id: Option<i64>, row: &SshCertRow) -> bool {
    if p.admin {
        return true;
    }
    match row.kind.as_str() {
        "user" => user_id.is_some() && row.user_id == user_id,
        _ => host_grant(p, &row.principals_vec()).is_some(),
    }
}

/// A certificate the caller may see; others look absent (404) so serials can't be probed.
pub async fn get_visible(
    s: &AppState,
    actor: &Actor,
    p: &Principal,
    user_id: Option<i64>,
    serial: i64,
    what: &str,
) -> ServiceResult<SshCertRow> {
    let missing = || ServiceError::not_found(format!("no SSH certificate with serial {serial}"));
    let row = db::get_ssh_cert(&s.db, serial).await?.ok_or_else(missing)?;
    if visible(p, user_id, &row) {
        return Ok(row);
    }
    let _ = refuse(s, actor, p, &target(serial), ServiceError::forbidden("SSH certificate is not yours"), what).await;
    Err(missing())
}

/// Revoke a certificate and publish a new KRL.
pub async fn revoke(
    s: &AppState,
    actor: &Actor,
    p: &Principal,
    user_id: Option<i64>,
    serial: i64,
) -> ServiceResult<SshCertRow> {
    let row = get_visible(s, actor, p, user_id, serial, "ssh revoke").await?;
    if !may_revoke(p, user_id, &row) {
        let e = ServiceError::forbidden(
            "you may see this SSH certificate but not revoke it (needs ssh-host for its names)",
        );
        return Err(refuse(s, actor, p, &target(serial), e, "ssh revoke").await);
    }
    if !db::revoke_ssh_cert(&s.db, serial, &actor.who).await? {
        return Err(ServiceError::bad("this SSH certificate is already revoked"));
    }
    audit::record(
        &s.db,
        actor,
        "ssh.revoke",
        Some(&target(serial)),
        Outcome::Ok,
        json!({ "kind": row.kind, "principals": row.principals_vec(), "key_id": row.key_id }),
    )
    .await;
    refresh_krl(s).await?;
    Ok(db::get_ssh_cert(&s.db, serial).await?.unwrap_or(row))
}

/// Build and store a new KRL from the revoked certificates that have not expired.
pub async fn refresh_krl(s: &AppState) -> ServiceResult<db::KrlState> {
    let _guard = s.krl_lock.lock().await;
    let prev = db::get_krl(&s.db).await?;
    let mut sections = Vec::new();
    for (ca_fp, serials) in db::revoked_ssh_for_krl(&s.db).await? {
        match SshCaKind::ALL.into_iter().filter_map(|k| s.ssh.get(k)).find(|ca| ca.fingerprint() == ca_fp) {
            Some(ca) => sections.push(CaSection { ca_blob: ca.public_blob().to_vec(), serials }),
            // Certificates of a CA that is no longer configured can't be valid anywhere that
            // trusts the current CAs.
            None => tracing::warn!(%ca_fp, "revoked SSH certificates of an unknown CA left out of the KRL"),
        }
    }
    let revoked: usize = sections.iter().map(|c| c.serials.len()).sum();
    let k = Krl {
        version: prev.map(|p| p.version as u64 + 1).unwrap_or(1),
        generated_at: db::now() as u64,
        comment: format!("notario {}", s.cfg.hostname),
        sections,
    };
    let state = db::KrlState {
        version: k.version as i64,
        generated_at: k.generated_at as i64,
        krl: k.encode().map_err(|e| ServiceError::Internal(anyhow::anyhow!("KRL: {e}")))?,
    };
    db::put_krl(&s.db, &state).await?;
    tracing::info!(version = state.version, revoked, "SSH KRL updated");
    Ok(state)
}

/// The current KRL, made on first use.
pub async fn current_krl(s: &AppState) -> ServiceResult<db::KrlState> {
    match db::get_krl(&s.db).await? {
        Some(k) => Ok(k),
        None => refresh_krl(s).await,
    }
}

/// JSON form of a certificate (API).
pub fn cert_json(row: &SshCertRow) -> Value {
    let t = |v: i64| db::ts(v).format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    json!({
        "serial": row.serial.to_string(),
        "kind": row.kind,
        "status": row.status(),
        "key_id": row.key_id,
        "principals": row.principals_vec(),
        "key_type": row.pubkey_type,
        "key_fp": row.pubkey_fp,
        "ca_fp": row.ca_fp,
        "valid_after": t(row.valid_after),
        "valid_before": t(row.valid_before),
        "requested_by": row.requested_by,
        "revoked_at": row.revoked_at.map(t),
        "certificate": row.cert,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::tests::{spec, team};

    fn member(t: &db::Team, role: &str) -> db::Membership {
        db::Membership { team: t.clone(), role: role.into() }
    }

    fn with_principals(mut t: db::Team, p: &[&str]) -> db::Team {
        t.ssh_principals = serde_json::to_string(p).unwrap();
        t
    }

    #[test]
    fn principals_come_from_operator_teams() {
        let a = with_principals(team(1, "a", None, &["*.a.lan"], None), &["deploy", "alice"]);
        let b = with_principals(team(2, "b", None, &["*.b.lan"], None), &["root"]);
        assert_eq!(user_principals("alice", &[]), vec!["alice"]);
        assert_eq!(user_principals("alice", &[member(&a, "viewer")]), vec!["alice"]);
        assert_eq!(user_principals("alice", &[member(&a, "operator")]), vec!["alice", "deploy"]);
        assert_eq!(
            user_principals("alice", &[member(&a, "admin"), member(&b, "operator")]),
            vec!["alice", "deploy", "root"]
        );
        assert_eq!(user_principals("alice", &[member(&b, "owner")]), vec!["alice"], "unknown roles grant nothing");
    }

    #[test]
    fn host_names_and_grants() {
        assert_eq!(
            host_names(&[" H1.Lan. ".into(), "h1.lan".into(), "10.0.0.1".into()]).unwrap(),
            vec!["h1.lan", "10.0.0.1"]
        );
        assert!(host_names(&[]).is_err());
        assert!(host_names(&["*.lan".into()]).is_err());
        assert!(host_names(&["bad name".into()]).is_err());
        assert!(host_names(&(0..33).map(|i| format!("h{i}.lan")).collect::<Vec<_>>()).is_err());
        let a = team(1, "a", None, &["*.a.lan"], None);
        let b = team(2, "b", None, &["*.b.lan"], None);
        let p = Principal::from_memberships("u", false, &[member(&a, "operator"), member(&b, "operator")]);
        assert!(host_grant(&p, &["x.a.lan".into()]).is_some());
        // Names of two teams: no single grant allows both.
        assert!(host_grant(&p, &["x.a.lan".into(), "x.b.lan".into()]).is_none());
        let viewer = Principal::from_memberships("v", false, &[member(&a, "viewer")]);
        assert!(host_grant(&viewer, &["x.a.lan".into()]).is_none());
        let star = Principal::from_token("all", spec(&["*"], None, None, None), None);
        assert!(host_grant(&star, &["x.a.lan".into()]).is_none());
    }

    fn row(kind: &str, user: Option<i64>, names: &[&str]) -> SshCertRow {
        SshCertRow {
            serial: 1,
            kind: kind.into(),
            ca_fp: String::new(),
            key_id: String::new(),
            principals: serde_json::to_string(names).unwrap(),
            pubkey_fp: String::new(),
            pubkey_type: String::new(),
            cert: String::new(),
            valid_after: 0,
            valid_before: 0,
            requested_by: String::new(),
            user_id: user,
            created_at: 0,
            revoked_at: None,
            revoked_by: None,
        }
    }

    #[test]
    fn visibility_and_revocation() {
        let a = team(1, "a", None, &["*.a.lan"], None);
        let op = Principal::from_memberships("u", false, &[member(&a, "operator")]);
        let viewer = Principal::from_memberships("v", false, &[member(&a, "viewer")]);
        let mine = row("user", Some(7), &["u"]);
        assert!(visible(&op, Some(7), &mine) && may_revoke(&op, Some(7), &mine));
        assert!(!visible(&op, Some(8), &mine) && !may_revoke(&op, Some(8), &mine));
        assert!(!visible(&op, None, &row("user", None, &["x"])), "no owner: only admins");
        let host = row("host", None, &["h.a.lan"]);
        assert!(visible(&viewer, Some(8), &host) && !may_revoke(&viewer, Some(8), &host));
        assert!(may_revoke(&op, Some(7), &host));
        assert!(!visible(&op, Some(7), &row("host", None, &["h.a.lan", "nas.lan"])));
        let admin = Principal::admin("root", crate::authz::Kind::Web);
        assert!(visible(&admin, Some(1), &mine) && may_revoke(&admin, Some(1), &mine));
    }

    #[test]
    fn serials_are_positive() {
        for _ in 0..1000 {
            assert!(random_serial() > 0);
        }
    }
}
