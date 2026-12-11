//! Audit log: who did what, from where. Stored in `audit_events` and mirrored to tracing;
//! forward.rs sends it on to a SIEM when `[audit.forward]` is enabled.

use crate::db::{Db, now};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use std::net::IpAddr;

/// Who performed an action.
#[derive(Debug, Clone)]
pub struct Actor {
    pub who: String,
    pub ip: Option<IpAddr>,
}

impl Actor {
    pub fn new(who: impl Into<String>, ip: Option<IpAddr>) -> Self {
        Actor { who: who.into(), ip }
    }
    pub fn web(user: &str, ip: Option<IpAddr>) -> Self {
        Actor::new(format!("web:{user}"), ip)
    }
    pub fn token(name: &str, ip: Option<IpAddr>) -> Self {
        Actor::new(format!("token:{name}"), ip)
    }
    /// `name` is the account's display name, e.g. `acme:opnsense#3`.
    pub fn acme(name: &str, ip: Option<IpAddr>) -> Self {
        Actor::new(name, ip)
    }
    pub fn system() -> Self {
        Actor::new("system", None)
    }
    /// A user acting through a command-line session (`notario login --web`).
    pub fn cli_user(user: &str, ip: Option<IpAddr>) -> Self {
        Actor::new(format!("cli:{user}"), ip)
    }
    pub fn cli() -> Self {
        Actor::new("cli", None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Denied,
    Failed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Denied => "denied",
            Outcome::Failed => "failed",
        }
    }
}

/// Record an event. Never fails the caller: a database error is only logged.
pub async fn record(db: &Db, actor: &Actor, action: &str, target: Option<&str>, outcome: Outcome, detail: Value) {
    crate::metrics::inc("notario_audit_events_total", &[("action", action), ("outcome", outcome.as_str())]);
    let ip = actor.ip.map(|i| i.to_string());
    let client = ip.as_deref().unwrap_or("-");
    let tgt = target.unwrap_or("-");
    match outcome {
        Outcome::Ok => tracing::info!(target: "audit", actor = %actor.who, %client, %action, target = %tgt, %detail),
        _ => {
            tracing::warn!(target: "audit", actor = %actor.who, %client, %action, target = %tgt, outcome = outcome.as_str(), %detail)
        }
    }
    let detail = if detail.is_null() { None } else { Some(detail.to_string()) };
    let r = crate::audit_chain::insert(
        db,
        now(),
        &actor.who,
        ip.as_deref(),
        action,
        target,
        outcome.as_str(),
        detail.as_deref(),
    )
    .await;
    match r {
        Ok(_) => crate::forward::wake(),
        Err(e) => tracing::error!("writing audit event {action} failed: {e:#}"),
    }
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Event {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub client_ip: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub outcome: String,
    pub detail: Option<String>,
    /// Its link in the hash chain (audit_chain.rs).
    pub hash: Option<String>,
}

impl Event {
    /// The target is a certificate serial (link it in the UI).
    pub fn target_is_serial(&self) -> bool {
        self.action.starts_with("cert.") || self.action.starts_with("key.") || self.action.starts_with("pfx.")
    }
    /// `detail` as compact `key=value` pairs for display.
    pub fn detail_text(&self) -> String {
        let Some(d) = &self.detail else { return String::new() };
        match serde_json::from_str::<Value>(d) {
            Ok(Value::Object(m)) => m
                .iter()
                .map(|(k, v)| match v {
                    Value::String(s) => format!("{k}={s}"),
                    other => format!("{k}={other}"),
                })
                .collect::<Vec<_>>()
                .join(" "),
            _ => d.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Filter {
    /// Prefix match, e.g. `cert.` or `auth.login`.
    pub action: Option<String>,
    /// Substring match.
    pub actor: Option<String>,
    /// Exact match.
    pub target: Option<String>,
    pub outcome: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: i64,
    pub offset: i64,
    /// Only events about one of these targets (team members).
    #[serde(skip)]
    pub restrict: Option<Restrict>,
}

#[derive(Debug, Clone, Default)]
pub struct Restrict {
    /// Every event about these.
    pub targets: Vec<String>,
    /// Events about these certificates, except refusals. A refusal recorded against a
    /// certificate is someone outside its teams probing it: who did that is for admins only.
    pub certs: Vec<String>,
}

impl Restrict {
    /// What a non-admin may see of one certificate's history.
    pub fn cert(serial: &str) -> Self {
        Restrict { targets: Vec::new(), certs: vec![serial.to_string()] }
    }
}

/// What part of the audit log a principal may read: everything (`None`) for admins and
/// global tokens with the audit scope; otherwise events about the certificates, endpoints,
/// team, members and credentials of the teams where it has the audit scope. Matching on
/// targets only (not actors) keeps a member's actions elsewhere out of view; refusals about
/// certificates are hidden too (see [`Restrict::certs`]).
pub async fn scope_for(s: &crate::state::AppState, p: &crate::authz::Principal) -> anyhow::Result<Option<Restrict>> {
    use crate::scope::Scope;
    if p.admin || p.grants.iter().any(|g| g.team.is_none() && g.has(Scope::Audit)) {
        return Ok(None);
    }
    let teams: Vec<i64> =
        p.grants.iter().filter(|g| g.has(Scope::Audit)).filter_map(|g| g.team.as_ref().map(|t| t.0)).collect();
    let mut r = Restrict::default();
    if teams.is_empty() {
        return Ok(Some(r));
    }
    for id in &teams {
        let Some(team) = crate::db::get_team(&s.db, *id).await? else { continue };
        r.targets.push(team.name.clone());
        for m in crate::db::team_members(&s.db, *id).await? {
            r.targets.push(m.username);
        }
    }
    for k in crate::db::list_signing_keys(&s.db, Some(&teams)).await? {
        r.targets.push(crate::codesign::target(&k.name));
    }
    for t in crate::db::list_tokens(&s.db, Some(&teams)).await? {
        r.targets.push(t.display_name());
    }
    for k in crate::acme::list_eab(s, Some(&teams)).await? {
        r.targets.push(k.kid);
    }
    for a in crate::acme::list_accounts(s, Some(&teams)).await? {
        r.targets.push(a.id.to_string());
    }
    let certs = crate::db::list_certs(&s.db, &crate::db::CertFilter { limit: 1_000_000, ..Default::default() }).await?;
    r.certs.extend(certs.into_iter().filter(|c| p.allows_cert(Scope::Audit, c)).map(|c| c.serial));
    // SSH certificates: members' user certificates and host certificates for the team's names.
    let mut members = std::collections::HashSet::new();
    for id in &teams {
        for m in crate::db::team_members(&s.db, *id).await? {
            members.insert(m.user_id);
        }
    }
    for c in crate::db::list_ssh_certs(&s.db, None, None, 1_000_000).await? {
        let mine = c.kind == "user" && c.user_id.is_some_and(|u| members.contains(&u));
        let names = c.principals_vec();
        let host =
            c.kind == "host" && p.grants.iter().any(|g| g.has(Scope::Audit) && names.iter().all(|n| g.name_allowed(n)));
        if mine || host {
            r.targets.push(crate::ssh::target(c.serial));
        }
    }
    for e in crate::scanner::list(&s.db).await? {
        if p.name_allowed(Scope::Audit, &e.host) {
            r.targets.push(e.label());
        }
    }
    Ok(Some(r))
}

fn nonempty(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

pub async fn list(db: &Db, f: &Filter) -> anyhow::Result<Vec<Event>> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
        "SELECT id, ts, actor, client_ip, action, target, outcome, detail, hash FROM audit_events WHERE 1=1",
    );
    if let Some(a) = nonempty(&f.action) {
        qb.push(" AND action LIKE ").push_bind(format!("{}%", like_escape(a))).push(" ESCAPE '\\'");
    }
    if let Some(a) = nonempty(&f.actor) {
        qb.push(" AND actor LIKE ").push_bind(format!("%{}%", like_escape(a))).push(" ESCAPE '\\'");
    }
    if let Some(t) = nonempty(&f.target) {
        qb.push(" AND target = ").push_bind(t.to_string());
    }
    if let Some(o) = nonempty(&f.outcome) {
        qb.push(" AND outcome = ").push_bind(o.to_string());
    }
    if let Some(s) = f.since {
        qb.push(" AND ts >= ").push_bind(s);
    }
    if let Some(u) = f.until {
        qb.push(" AND ts < ").push_bind(u);
    }
    if let Some(r) = &f.restrict {
        qb.push(" AND (target IN (SELECT value FROM json_each(")
            .push_bind(serde_json::to_string(&r.targets)?)
            .push(")) OR (outcome != 'denied' AND target IN (SELECT value FROM json_each(")
            .push_bind(serde_json::to_string(&r.certs)?)
            .push("))))");
    }
    qb.push(" ORDER BY ts DESC, id DESC LIMIT ").push_bind(f.limit.clamp(1, 1000));
    qb.push(" OFFSET ").push_bind(f.offset.max(0));
    Ok(qb.build_query_as::<Event>().fetch_all(db).await?)
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

/// Delete events older than `days`, keeping the hash chain verifiable (audit_chain.rs). Returns
/// the number of rows removed.
pub async fn purge(db: &Db, days: u32) -> anyhow::Result<u64> {
    crate::audit_chain::purge_before(db, now() - i64::from(days) * 86400).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn mem_db() -> Db {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn record_filter_purge() {
        let db = mem_db().await;
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        record(&db, &Actor::web("admin", Some(ip)), "cert.issue", Some("AB01"), Outcome::Ok, json!({"cn": "nas.lan"}))
            .await;
        record(&db, &Actor::token("ci", None), "cert.revoke", Some("AB01"), Outcome::Ok, Value::Null).await;
        record(&db, &Actor::web("bob", Some(ip)), "auth.login", Some("bob"), Outcome::Failed, Value::Null).await;

        let all = list(&db, &Filter { limit: 100, ..Default::default() }).await.unwrap();
        assert_eq!(all.len(), 3);

        let certs =
            list(&db, &Filter { action: Some("cert.".into()), limit: 100, ..Default::default() }).await.unwrap();
        assert_eq!(certs.len(), 2);
        let first_issue = certs.iter().find(|e| e.action == "cert.issue").unwrap();
        assert_eq!(first_issue.client_ip.as_deref(), Some("10.0.0.7"));
        assert_eq!(first_issue.detail_text(), "cn=nas.lan");
        assert!(first_issue.target_is_serial());

        let by_target =
            list(&db, &Filter { target: Some("AB01".into()), limit: 100, ..Default::default() }).await.unwrap();
        assert_eq!(by_target.len(), 2);

        let by_actor =
            list(&db, &Filter { actor: Some("token".into()), limit: 100, ..Default::default() }).await.unwrap();
        assert_eq!(by_actor.len(), 1);
        assert_eq!(by_actor[0].actor, "token:ci");

        let failed =
            list(&db, &Filter { outcome: Some("failed".into()), limit: 100, ..Default::default() }).await.unwrap();
        assert_eq!(failed.len(), 1);

        // Restricted to some actors and targets.
        let restricted = list(
            &db,
            &Filter {
                restrict: Some(Restrict { targets: vec!["bob".into(), "AB01".into()], certs: vec![] }),
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            restricted.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
            ["auth.login", "cert.revoke", "cert.issue"]
        );
        // Refusals about a certificate are hidden from its history for non-admins.
        record(&db, &Actor::web("eve", None), "access.denied", Some("AB01"), Outcome::Denied, Value::Null).await;
        let history = list(
            &db,
            &Filter {
                target: Some("AB01".into()),
                restrict: Some(Restrict::cert("AB01")),
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(history.len(), 2);
        assert!(history.iter().all(|e| e.outcome == "ok"));
        let all = list(&db, &Filter { target: Some("AB01".into()), limit: 100, ..Default::default() }).await.unwrap();
        assert_eq!(all.len(), 3);
        let nothing =
            list(&db, &Filter { restrict: Some(Restrict::default()), limit: 100, ..Default::default() }).await.unwrap();
        assert!(nothing.is_empty());

        // `_` is not a wildcard.
        let none = list(&db, &Filter { action: Some("cert_".into()), limit: 100, ..Default::default() }).await.unwrap();
        assert!(none.is_empty());

        // Retention deletes from the front of the log (audit_chain.rs): an old event in the
        // middle waits for the ones before it.
        sqlx::query("UPDATE audit_events SET ts = ts - 400 * 86400 WHERE action = 'auth.login'")
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(purge(&db, 365).await.unwrap(), 0);
        sqlx::query("UPDATE audit_events SET ts = ts - 400 * 86400 WHERE id = (SELECT MIN(id) FROM audit_events)")
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(purge(&db, 365).await.unwrap(), 1);
        assert_eq!(list(&db, &Filter { limit: 100, ..Default::default() }).await.unwrap().len(), 3);
    }
}
