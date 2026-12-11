//! Expiry and endpoint notifications.
//!
//! Once a day (or on `notario-server notify run`) every active certificate that crosses an
//! expiry threshold, and every endpoint that needs attention, is announced to the teams that
//! own it, by email and/or webhook, in one digest per team and channel. What no team owns
//! goes to the administrators. Each (item, threshold, recipient, channel) is sent once: the
//! record is written only after that channel accepted the digest, so a failed send is
//! retried on the next run.

use crate::audit::{self, Actor, Outcome};
use crate::authz::{self, Grant, Role};
use crate::db::{self, CertRow, Team, TeamNotify};
use crate::scanner::Endpoint;
use crate::scope::NamePattern;
use crate::state::AppState;
use anyhow::{Context, Result, bail};
use askama::Template;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

/// `team_id` used for the administrators.
pub const ADMINS: i64 = 0;

/// The threshold a certificate with `days_left` has reached: the smallest threshold that is
/// at least `days_left`. A certificate first seen late (5 days left with thresholds 30/14/7)
/// is announced once, for 7, not three times.
pub fn due_threshold(days_left: i64, thresholds: &[u32]) -> Option<u32> {
    if days_left < 0 {
        return None;
    }
    thresholds.iter().copied().filter(|t| i64::from(*t) >= days_left).min()
}

/// `a`'s names all fall within `b`'s.
fn within(a: &Team, b: &Team) -> bool {
    let bs: Vec<NamePattern> = b.patterns().iter().filter_map(|p| p.parse().ok()).collect();
    a.patterns().iter().filter_map(|p| p.parse::<NamePattern>().ok()).all(|p| bs.iter().any(|b| p.covered_by(b)))
}

/// Which owners to notify: all of them, or only the most specific ones (an owner is dropped
/// when another owner's names are strictly narrower).
pub fn route(owners: Vec<&Team>, all: bool) -> Vec<&Team> {
    if all {
        return owners;
    }
    owners.iter().filter(|o| !owners.iter().any(|x| x.id != o.id && within(x, o) && !within(o, x))).copied().collect()
}

fn name_set(c: &CertRow) -> Vec<String> {
    let mut v: Vec<String> = c.sans_vec().into_iter().map(|s| s.to_ascii_lowercase()).collect();
    v.push(c.common_name.trim().to_ascii_lowercase());
    v.sort();
    v.dedup();
    v
}

/// A newer active certificate replaces this one: a renewal of it, or (ACME renewals don't
/// link) a later certificate of the same profile for the same names that lasts longer.
pub fn superseded(c: &CertRow, all: &[CertRow]) -> bool {
    all.iter().any(|o| {
        o.serial != c.serial
            && o.revoked_at.is_none()
            && o.not_after > c.not_after
            && (o.renewed_from.as_deref() == Some(c.serial.as_str())
                || (o.created_at >= c.created_at && o.profile == c.profile && name_set(o) == name_set(c)))
    })
}

/// Teams owning an endpoint: those whose names include its host.
fn endpoint_owners<'a>(teams: &'a [Team], e: &Endpoint) -> Vec<&'a Team> {
    teams.iter().filter(|t| Grant::team(t, Role::Viewer).name_allowed(&e.host)).collect()
}

fn endpoint_subject(e: &Endpoint) -> String {
    format!("{}:{}:{}", e.id, e.status.as_deref().unwrap_or("-"), e.observed_sha256.as_deref().unwrap_or("-"))
}

// ------------------------------------------------------------------ digests

#[derive(Debug, Clone, Serialize)]
pub struct CertLine {
    pub serial: String,
    pub name: String,
    pub sans: Vec<String>,
    pub profile: String,
    pub not_after: String,
    pub days_left: i64,
    pub threshold: u32,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointLine {
    pub endpoint: String,
    pub status: String,
    pub detail: String,
    pub url: String,
    #[serde(skip)]
    subject: String,
}

/// A certificate from another CA that is expiring (external.rs).
#[derive(Debug, Clone, Serialize)]
pub struct ExternalLine {
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    pub not_after: String,
    pub days_left: i64,
    pub threshold: u32,
    pub url: String,
}

/// What one recipient gets.
#[derive(Debug, Clone, Default)]
pub struct Digest {
    /// `None` = administrators.
    pub team: Option<String>,
    pub certs: Vec<CertLine>,
    pub endpoints: Vec<EndpointLine>,
    pub external: Vec<ExternalLine>,
    pub base: String,
    pub test: bool,
}

impl Digest {
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty() && self.endpoints.is_empty() && self.external.is_empty()
    }

    fn audience(&self) -> String {
        self.team.as_ref().map(|t| format!("team {t}")).unwrap_or_else(|| "administrators".into())
    }

    pub fn subject(&self) -> String {
        if self.test {
            return format!("[Notario] Test notification for {}", self.audience());
        }
        let mut parts = Vec::new();
        match self.certs.len() {
            0 => {}
            1 => parts.push("1 certificate expiring".to_string()),
            n => parts.push(format!("{n} certificates expiring")),
        }
        match self.endpoints.len() {
            0 => {}
            1 => parts.push("1 endpoint needs attention".to_string()),
            n => parts.push(format!("{n} endpoints need attention")),
        }
        match self.external.len() {
            0 => {}
            1 => parts.push("1 certificate from another CA expiring".to_string()),
            n => parts.push(format!("{n} certificates from other CAs expiring")),
        }
        format!("[Notario] {} ({})", parts.join(", "), self.audience())
    }

    fn text(&self) -> String {
        DigestText { d: self }.render().unwrap_or_else(|e| format!("template error: {e}"))
    }

    fn html(&self) -> String {
        DigestHtml { d: self }.render().unwrap_or_else(|e| format!("template error: {e}"))
    }

    /// Webhook body for `kind` (json, slack or teams).
    pub fn payload(&self, kind: &str) -> Value {
        match kind {
            "slack" => json!({ "text": format!("*{}*\n{}", self.subject(), self.text()) }),
            "teams" => json!({
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            { "type": "TextBlock", "text": self.subject(), "weight": "Bolder", "wrap": true },
                            { "type": "TextBlock", "text": self.text(), "wrap": true },
                        ],
                    },
                }],
            }),
            _ => json!({
                "event": if self.test { "notario.test" } else { "notario.digest" },
                "team": self.team,
                "certificates": self.certs,
                "endpoints": self.endpoints,
                "external": self.external,
            }),
        }
    }
}

#[derive(Template)]
#[template(path = "notify/digest.txt")]
struct DigestText<'a> {
    d: &'a Digest,
}

#[derive(Template)]
#[template(path = "notify/digest.html")]
struct DigestHtml<'a> {
    d: &'a Digest,
}

// ------------------------------------------------------------------ channels

/// A way to reach a recipient.
#[derive(Debug, Clone)]
pub enum Channel {
    Email(Vec<String>),
    Webhook { url: String, kind: String, checked: bool },
}

impl Channel {
    pub fn id(&self) -> &'static str {
        match self {
            Channel::Email(_) => "email",
            Channel::Webhook { .. } => "webhook",
        }
    }
    pub fn describe(&self) -> String {
        match self {
            Channel::Email(to) => format!("email to {}", to.join(", ")),
            Channel::Webhook { url, kind, .. } => format!("{kind} webhook {}", redact(url)),
        }
    }
}

/// Webhook URLs often carry a secret in the path: show only scheme and host.
fn redact(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => format!("{}://{}/…", u.scheme(), u.host_str().unwrap_or("?")),
        Err(_) => "(invalid URL)".into(),
    }
}

/// Team admins may only point webhooks at allowed hosts (an SSRF guard: the server sends
/// these requests from inside the network).
pub fn check_webhook_url(allowed: &[String], raw: &str) -> Result<(), String> {
    let u = url::Url::parse(raw.trim()).map_err(|e| format!("invalid webhook URL: {e}"))?;
    if !matches!(u.scheme(), "https" | "http") {
        return Err("webhook URLs must use https".into());
    }
    let host = u.host_str().unwrap_or("").trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    let ok = allowed.iter().any(|a| {
        let a = a.trim().to_ascii_lowercase();
        match a.strip_prefix("*.") {
            Some(sfx) => host.ends_with(&format!(".{sfx}")),
            None => host == a,
        }
    });
    if ok {
        Ok(())
    } else {
        Err(format!("webhook host '{host}' is not allowed (notify.webhook_allowed_hosts: {})", allowed.join(", ")))
    }
}

pub fn check_email(addr: &str) -> Result<(), String> {
    addr.trim().parse::<lettre::Address>().map(|_| ()).map_err(|e| format!("invalid email address '{addr}': {e}"))
}

fn team_channels(n: &TeamNotify) -> Vec<Channel> {
    let mut v = Vec::new();
    let emails = n.emails();
    if !emails.is_empty() {
        v.push(Channel::Email(emails));
    }
    if let Some(url) = &n.webhook_url {
        v.push(Channel::Webhook { url: url.clone(), kind: n.webhook_kind.clone(), checked: true });
    }
    v
}

fn admin_channels(s: &AppState) -> Vec<Channel> {
    let c = &s.cfg.notify;
    let mut v = Vec::new();
    if !c.admin_emails.is_empty() {
        v.push(Channel::Email(c.admin_emails.clone()));
    }
    if let Some(url) = &c.admin_webhook {
        // Set in config.toml by whoever runs the server: not limited to the allowed hosts.
        v.push(Channel::Webhook { url: url.clone(), kind: c.admin_webhook_kind.clone(), checked: false });
    }
    v
}

async fn send(s: &AppState, channel: &Channel, d: &Digest) -> Result<()> {
    match channel {
        Channel::Email(to) => send_email(s, to, d).await,
        Channel::Webhook { url, kind, checked } => {
            if *checked {
                check_webhook_url(&s.cfg.notify.webhook_allowed_hosts, url).map_err(anyhow::Error::msg)?;
            }
            post_webhook(s, url, &d.payload(kind)).await
        }
    }
}

async fn send_email(s: &AppState, to: &[String], d: &Digest) -> Result<()> {
    use lettre::message::{Mailbox, MultiPart};
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    let smtp = s.cfg.notify.smtp.as_ref().context("email needs [notify.smtp] in config.toml")?;
    let mut b = Message::builder().from(smtp.from.parse::<Mailbox>().context("notify.smtp.from")?).subject(d.subject());
    for t in to {
        b = b.to(t.parse::<Mailbox>().with_context(|| format!("recipient {t}"))?);
    }
    let msg = b.multipart(MultiPart::alternative_plain_html(d.text(), d.html()))?;
    // Internal relays often have a certificate from this CA: trust our root too.
    let tls = TlsParameters::builder(smtp.host.clone())
        .add_root_certificate(Certificate::from_der(s.root_der.clone())?)
        .build_rustls()?;
    let tls = match smtp.tls.as_str() {
        "tls" => Tls::Wrapper(tls),
        "none" => Tls::None,
        _ => Tls::Required(tls),
    };
    let mut t = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host)
        .port(smtp.port)
        .tls(tls)
        .timeout(Some(Duration::from_secs(30)));
    if let Some(user) = &smtp.username {
        let password = match (&smtp.password_file, std::env::var("NOTARIO_SMTP_PASSWORD")) {
            (_, Ok(p)) => p,
            (Some(f), _) => std::fs::read_to_string(f)
                .with_context(|| format!("reading {}", f.display()))?
                .trim_end_matches(['\r', '\n'])
                .to_string(),
            (None, _) => bail!("notify.smtp.username needs password_file or NOTARIO_SMTP_PASSWORD"),
        };
        t = t.credentials(Credentials::new(user.clone(), password));
    }
    t.build().send(msg).await?;
    Ok(())
}

async fn post_webhook(s: &AppState, url: &str, body: &Value) -> Result<()> {
    crate::tls::ensure_provider();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_der(&s.root_der)?)
        .build()?;
    let r = client.post(url).json(body).send().await.map_err(|e| anyhow::anyhow!("{}: {e}", redact(url)))?;
    if !r.status().is_success() {
        bail!("{} answered {}", redact(url), r.status());
    }
    Ok(())
}

// ------------------------------------------------------------------ the run

/// One digest for one recipient over one channel, and how it went.
#[derive(Debug)]
pub struct Delivery {
    pub audience: String,
    pub channel: String,
    pub certs: usize,
    pub endpoints: usize,
    pub external: usize,
    /// `None` on a dry run.
    pub result: Option<Result<(), String>>,
}

/// Everything due now, per recipient (`ADMINS` or a team id). Not yet filtered by what was
/// already sent.
async fn collect(s: &AppState, teams: &[Team]) -> Result<BTreeMap<i64, Digest>> {
    let cfg = &s.cfg.notify;
    let base = s.cfg.https_base();
    let notify: Vec<TeamNotify> = db::all_team_notify(&s.db).await?;
    let endpoints_wanted = |t: &Team| notify.iter().find(|n| n.team_id == t.id).is_none_or(|n| n.notify_endpoints);
    let mut out: BTreeMap<i64, Digest> = BTreeMap::new();
    let mut add = |recipients: Vec<i64>, f: &dyn Fn(&mut Digest)| {
        for r in recipients {
            let d = out.entry(r).or_insert_with(|| Digest {
                team: teams.iter().find(|t| t.id == r).map(|t| t.name.clone()),
                base: base.clone(),
                ..Default::default()
            });
            f(d);
        }
    };
    let recipients = |owners: Vec<&Team>| -> Vec<i64> {
        let mut r: Vec<i64> = route(owners.clone(), cfg.route == "all").iter().map(|t| t.id).collect();
        if owners.is_empty() || cfg.admin_digest == "all" {
            r.push(ADMINS);
        }
        r
    };

    let certs = db::list_certs(
        &s.db,
        &db::CertFilter { status: Some("active".into()), limit: 1_000_000, ..Default::default() },
    )
    .await?;
    for c in &certs {
        let Some(threshold) = due_threshold(c.days_left(), &cfg.expiry_days) else { continue };
        if superseded(c, &certs) {
            continue;
        }
        let line = CertLine {
            serial: c.serial.clone(),
            name: c.common_name.clone(),
            sans: c.sans_vec(),
            profile: c.profile.clone(),
            not_after: db::fmt_ts(c.not_after),
            days_left: c.days_left(),
            threshold,
            url: format!("{base}/certs/{}", c.serial),
        };
        add(recipients(authz::owners(teams, c)), &|d| d.certs.push(line.clone()));
    }

    if cfg.endpoints {
        for e in crate::scanner::list(&s.db).await?.into_iter().filter(|e| !e.muted && e.is_problem()) {
            let line = EndpointLine {
                endpoint: e.label(),
                status: e.status_label().to_string(),
                detail: e.detail.clone().unwrap_or_default(),
                url: format!("{base}/endpoints"),
                subject: endpoint_subject(&e),
            };
            let owners = endpoint_owners(teams, &e);
            let mut r = recipients(owners.clone());
            // A team that turned endpoint alerts off still owns the endpoint (it is not
            // "unowned"); it just isn't told.
            r.retain(|id| *id == ADMINS || owners.iter().any(|t| t.id == *id && endpoints_wanted(t)));
            add(r, &|d| d.endpoints.push(line.clone()));
        }
    }

    for x in crate::external::list(&s.db).await?.into_iter().filter(|x| !x.muted) {
        let Some(threshold) = due_threshold(x.days_left(), &cfg.expiry_days) else { continue };
        let line = ExternalLine {
            sha256: x.sha256.clone(),
            subject: x.subject.clone(),
            issuer: x.issuer.clone(),
            names: x.names(),
            not_after: db::fmt_ts(x.not_after),
            days_left: x.days_left(),
            threshold,
            url: format!("{base}/external/{}", x.sha256),
        };
        add(recipients(crate::external::owners(teams, &x)), &|d| d.external.push(line.clone()));
    }
    Ok(out)
}

/// Send what is due. With `dry_run`, only report what would be sent.
pub async fn run(s: &AppState, dry_run: bool) -> Result<Vec<Delivery>> {
    let teams = db::list_teams(&s.db).await?;
    let notify = db::all_team_notify(&s.db).await?;
    let mut report = Vec::new();
    for (recipient, digest) in collect(s, &teams).await? {
        let channels = if recipient == ADMINS {
            admin_channels(s)
        } else {
            notify.iter().find(|n| n.team_id == recipient).map(team_channels).unwrap_or_default()
        };
        for ch in channels {
            // Drop what this channel already got.
            let mut d = digest.clone();
            let mut certs = Vec::new();
            for c in d.certs {
                if !db::was_sent(&s.db, "expiry", &c.serial, i64::from(c.threshold), recipient, ch.id()).await? {
                    certs.push(c);
                }
            }
            d.certs = certs;
            let mut eps = Vec::new();
            for e in d.endpoints {
                if !db::was_sent(&s.db, "endpoint", &e.subject, 0, recipient, ch.id()).await? {
                    eps.push(e);
                }
            }
            d.endpoints = eps;
            let mut ext = Vec::new();
            for x in d.external {
                if !db::was_sent(&s.db, "external", &x.sha256, i64::from(x.threshold), recipient, ch.id()).await? {
                    ext.push(x);
                }
            }
            d.external = ext;
            if d.is_empty() {
                continue;
            }
            let mut delivery = Delivery {
                audience: d.audience(),
                channel: ch.describe(),
                certs: d.certs.len(),
                endpoints: d.endpoints.len(),
                external: d.external.len(),
                result: None,
            };
            if !dry_run {
                let target = d.team.clone().unwrap_or_else(|| "admins".into());
                let detail = json!({
                    "channel": ch.describe(),
                    "certificates": d.certs.len(),
                    "endpoints": d.endpoints.len(),
                    "external": d.external.len(),
                });
                match send(s, &ch, &d).await {
                    Ok(()) => {
                        let mut items: Vec<(&str, String, i64)> =
                            d.certs.iter().map(|c| ("expiry", c.serial.clone(), i64::from(c.threshold))).collect();
                        items.extend(d.endpoints.iter().map(|e| ("endpoint", e.subject.clone(), 0)));
                        items.extend(d.external.iter().map(|x| ("external", x.sha256.clone(), i64::from(x.threshold))));
                        db::mark_sent(&s.db, &items, recipient, ch.id()).await?;
                        audit::record(&s.db, &Actor::system(), "notify.sent", Some(&target), Outcome::Ok, detail).await;
                        delivery.result = Some(Ok(()));
                    }
                    Err(e) => {
                        let mut detail = detail;
                        detail["error"] = json!(format!("{e:#}"));
                        audit::record(&s.db, &Actor::system(), "notify.failed", Some(&target), Outcome::Failed, detail)
                            .await;
                        delivery.result = Some(Err(format!("{e:#}")));
                    }
                }
            }
            report.push(delivery);
        }
    }
    Ok(report)
}

/// Send a test message to a team's channels (or the administrators'). Returns
/// `(channel, result)` per channel; nothing is recorded as sent.
pub async fn send_test(s: &AppState, team: Option<&Team>, actor: &Actor) -> Result<Vec<(String, Result<(), String>)>> {
    let channels = match team {
        Some(t) => team_channels(&db::team_notify(&s.db, t.id).await?),
        None => admin_channels(s),
    };
    if channels.is_empty() {
        bail!("no notification channels configured for {}", team.map(|t| t.name.as_str()).unwrap_or("administrators"));
    }
    let d = Digest { team: team.map(|t| t.name.clone()), base: s.cfg.https_base(), test: true, ..Default::default() };
    let mut out = Vec::new();
    for ch in channels {
        let r = send(s, &ch, &d).await.map_err(|e| format!("{e:#}"));
        let target = team.map(|t| t.name.clone()).unwrap_or_else(|| "admins".into());
        let (outcome, detail) = match &r {
            Ok(()) => (Outcome::Ok, json!({ "channel": ch.describe() })),
            Err(e) => (Outcome::Failed, json!({ "channel": ch.describe(), "error": e })),
        };
        audit::record(&s.db, actor, "notify.test", Some(&target), outcome, detail).await;
        out.push((ch.describe(), r));
    }
    Ok(out)
}

/// The scheduled daily run: once per UTC day, after `hour_utc`.
pub async fn daily(s: &AppState) -> Result<()> {
    if !s.cfg.notify.enabled {
        return Ok(());
    }
    let now = time::OffsetDateTime::now_utc();
    let today = db::fmt_date(now.unix_timestamp());
    if now.hour() < s.cfg.notify.hour_utc || db::meta_get(&s.db, "notify.last_run").await?.as_deref() == Some(&today) {
        return Ok(());
    }
    let report = run(s, false).await?;
    db::meta_set(&s.db, "notify.last_run", &today).await?;
    let failed = report.iter().filter(|d| matches!(d.result, Some(Err(_)))).count();
    tracing::info!(deliveries = report.len(), failed, "daily notifications sent");
    Ok(())
}

/// Validate and store a team's notification settings.
pub async fn configure_team(
    s: &AppState,
    team: &Team,
    emails: &[String],
    webhook: Option<&str>,
    kind: &str,
    endpoints: bool,
) -> Result<(), String> {
    for e in emails {
        check_email(e)?;
    }
    if !crate::config::WEBHOOK_KINDS.contains(&kind) {
        return Err(format!("webhook kind must be one of {}", crate::config::WEBHOOK_KINDS.join(", ")));
    }
    if let Some(url) = webhook {
        check_webhook_url(&s.cfg.notify.webhook_allowed_hosts, url)?;
    }
    db::set_team_notify(&s.db, team.id, emails, webhook, kind, endpoints).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::tests::{row, team};

    #[test]
    fn thresholds() {
        let t = [30, 14, 7, 1];
        assert_eq!(due_threshold(45, &t), None);
        assert_eq!(due_threshold(30, &t), Some(30));
        assert_eq!(due_threshold(20, &t), Some(30));
        // First seen with 5 days left: announced once, for 7.
        assert_eq!(due_threshold(5, &t), Some(7));
        assert_eq!(due_threshold(0, &t), Some(1));
        assert_eq!(due_threshold(-1, &t), None);
        assert_eq!(due_threshold(3, &[]), None);
    }

    #[test]
    fn routing() {
        let platform = team(1, "platform", None, &["*.corp"], None);
        let payments = team(2, "payments", None, &["*.payments.corp"], None);
        let other = team(3, "other", None, &["*.other.lan"], None);
        let teams = [platform.clone(), payments.clone(), other.clone()];
        let c = row("tls-server", "a.payments.corp", &["a.payments.corp"]);
        let owners = authz::owners(&teams, &c);
        assert_eq!(owners.len(), 2);
        assert_eq!(route(owners.clone(), false).iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["payments"]);
        assert_eq!(route(owners, true).len(), 2);
        // Only the platform team owns a.corp.
        let c = row("tls-server", "a.corp", &["a.corp"]);
        assert_eq!(route(authz::owners(&teams, &c), false)[0].name, "platform");
        // Unowned.
        assert!(authz::owners(&teams, &row("tls-server", "nas.home", &["nas.home"])).is_empty());
        // Two teams with the same names are both told.
        let twin = team(4, "twin", None, &["*.payments.corp"], None);
        let teams = [payments, twin];
        assert_eq!(
            route(authz::owners(&teams, &row("tls-server", "x.payments.corp", &["x.payments.corp"])), false).len(),
            2
        );
    }

    #[test]
    fn supersession() {
        let mut old = row("tls-server", "a.lan", &["a.lan"]);
        old.serial = "01".into();
        old.not_after = 100;
        old.created_at = 0;
        let mut renewed = old.clone();
        renewed.serial = "02".into();
        renewed.not_after = 200;
        renewed.renewed_from = Some("01".into());
        assert!(superseded(&old, &[old.clone(), renewed.clone()]));
        assert!(!superseded(&renewed, &[old.clone(), renewed.clone()]));
        // ACME renewal: no link, same names, later and longer.
        let mut acme = old.clone();
        acme.serial = "03".into();
        acme.not_after = 300;
        acme.created_at = 10;
        acme.sans = serde_json::to_string(&["A.lan"]).unwrap();
        assert!(superseded(&old, &[old.clone(), acme.clone()]));
        // A revoked replacement doesn't count; nor do other names.
        acme.revoked_at = Some(1);
        assert!(!superseded(&old, &[old.clone(), acme.clone()]));
        let mut other = renewed.clone();
        other.renewed_from = None;
        other.sans = serde_json::to_string(&["b.lan"]).unwrap();
        other.common_name = "b.lan".into();
        assert!(!superseded(&old, &[old.clone(), other]));
    }

    #[test]
    fn webhook_hosts() {
        let allowed = vec!["hooks.slack.com".to_string(), "*.webhook.office.com".to_string()];
        assert!(check_webhook_url(&allowed, "https://hooks.slack.com/services/T/B/x").is_ok());
        assert!(check_webhook_url(&allowed, "https://acme.webhook.office.com/x").is_ok());
        assert!(check_webhook_url(&allowed, "https://webhook.office.com/x").is_err());
        assert!(check_webhook_url(&allowed, "https://hooks.slack.com.evil.io/x").is_err());
        assert!(check_webhook_url(&allowed, "http://10.0.0.1/admin").is_err());
        assert!(check_webhook_url(&allowed, "file:///etc/passwd").is_err());
        assert!(check_webhook_url(&allowed, "not a url").is_err());
        assert_eq!(redact("https://hooks.slack.com/services/T/B/secret"), "https://hooks.slack.com/…");
        assert!(check_email("ops@payments.lan").is_ok() && check_email("nope").is_err());
    }

    fn digest() -> Digest {
        Digest {
            team: Some("payments".into()),
            certs: vec![CertLine {
                serial: "ab".into(),
                name: "a.payments.lan".into(),
                sans: vec!["a.payments.lan".into()],
                profile: "tls-server".into(),
                not_after: "2026-01-01 00:00 UTC".into(),
                days_left: 5,
                threshold: 7,
                url: "https://ca.lan/certs/ab".into(),
            }],
            endpoints: vec![EndpointLine {
                endpoint: "pay.payments.lan:443".into(),
                status: "outdated".into(),
                detail: "serves an old certificate".into(),
                url: "https://ca.lan/endpoints".into(),
                subject: "1:outdated:x".into(),
            }],
            external: vec![],
            base: "https://ca.lan".into(),
            test: false,
        }
    }

    #[test]
    fn payloads() {
        let d = digest();
        assert_eq!(d.subject(), "[Notario] 1 certificate expiring, 1 endpoint needs attention (team payments)");
        let j = d.payload("json");
        assert_eq!(j["event"], "notario.digest");
        assert_eq!(j["team"], "payments");
        assert_eq!(j["certificates"][0]["serial"], "ab");
        assert_eq!(j["certificates"][0]["days_left"], 5);
        assert_eq!(j["endpoints"][0]["status"], "outdated");
        assert!(j["endpoints"][0].get("subject").is_none());
        let s = d.payload("slack");
        assert!(
            s["text"].as_str().unwrap().contains("a.payments.lan") && s["text"].as_str().unwrap().contains("5 days")
        );
        let t = d.payload("teams");
        assert_eq!(t["attachments"][0]["content"]["type"], "AdaptiveCard");
        assert!(d.html().contains("a.payments.lan") && d.html().contains("https://ca.lan/certs/ab"));
        let mut ext = digest();
        ext.external = vec![ExternalLine {
            sha256: "cd".into(),
            subject: "CN=vpn.payments.lan".into(),
            issuer: "CN=Vendor CA".into(),
            names: vec!["vpn.payments.lan".into()],
            not_after: "2026-01-03 00:00 UTC".into(),
            days_left: 6,
            threshold: 7,
            url: "https://ca.lan/external/cd".into(),
        }];
        assert_eq!(
            ext.subject(),
            "[Notario] 1 certificate expiring, 1 endpoint needs attention, 1 certificate from another CA expiring (team payments)"
        );
        assert_eq!(ext.payload("json")["external"][0]["sha256"], "cd");
        assert!(ext.text().contains("Certificates from other CAs expiring") && ext.text().contains("CN=Vendor CA"));
        assert!(ext.html().contains("https://ca.lan/external/cd"));
        assert!(!d.text().contains("other CAs"), "no section when there is nothing");
        let test = Digest { team: None, test: true, ..Default::default() };
        assert_eq!(test.subject(), "[Notario] Test notification for administrators");
        assert_eq!(test.payload("json")["event"], "notario.test");
    }
}
