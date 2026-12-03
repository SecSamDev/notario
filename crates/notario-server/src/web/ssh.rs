//! `/ssh`: SSH certificates in the web UI. Issuing, listing and revoking all go through
//! [`crate::ssh`], like the API.

use super::{Ctx, WebResult, WebUser, render};
use crate::db::{self, SshCertRow};
use crate::error::ServiceError;
use crate::keystore::SshCaKind;
use crate::scope::Scope;
use crate::ssh;
use crate::state::AppState;
use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use serde::Deserialize;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ssh", get(page))
        .route("/ssh/user", post(issue_user))
        .route("/ssh/host", post(issue_host))
        .route("/ssh/certs/{serial}", get(cert_page))
        .route("/ssh/certs/{serial}/cert.pub", get(download))
        .route("/ssh/certs/{serial}/revoke", post(revoke))
}

/// One CA as the Setup section shows it.
pub struct CaView {
    pub kind: &'static str,
    pub line: String,
    pub fingerprint: String,
}

/// A certificate row for the table and the detail page.
pub struct CertView {
    pub serial: String,
    pub kind: String,
    pub status: &'static str,
    pub principals: String,
    pub key_type: String,
    pub key_fp: String,
    pub key_id: String,
    pub ca_fp: String,
    pub valid_after: String,
    pub valid_before: String,
    pub requested_by: String,
    pub created: String,
    pub revoked: Option<String>,
    pub cert: String,
}

impl From<&SshCertRow> for CertView {
    fn from(r: &SshCertRow) -> Self {
        CertView {
            serial: r.serial.to_string(),
            kind: r.kind.clone(),
            status: r.status(),
            principals: r.principals_vec().join(", "),
            key_type: r.pubkey_type.clone(),
            key_fp: r.pubkey_fp.clone(),
            key_id: r.key_id.clone(),
            ca_fp: r.ca_fp.clone(),
            valid_after: db::fmt_ts(r.valid_after),
            valid_before: db::fmt_ts(r.valid_before),
            requested_by: r.requested_by.clone(),
            created: db::fmt_ts(r.created_at),
            revoked: r.revoked_at.map(db::fmt_ts),
            cert: r.cert.clone(),
        }
    }
}

#[derive(Deserialize, Default, Clone)]
pub struct Filter {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub q: String,
}

impl Filter {
    /// Kind, status and a case-insensitive search over serial, key id and principals.
    fn matches(&self, r: &SshCertRow) -> bool {
        if !self.kind.is_empty() && r.kind != self.kind {
            return false;
        }
        if !self.status.is_empty() && r.status() != self.status {
            return false;
        }
        let q = self.q.trim().to_lowercase();
        q.is_empty()
            || r.serial.to_string().contains(&q)
            || r.key_id.to_lowercase().contains(&q)
            || r.principals_vec().iter().any(|p| p.to_lowercase().contains(&q))
    }
}

/// Input kept when a form fails, so it can be corrected.
#[derive(Default)]
pub struct Forms {
    pub user_key: String,
    pub hours: String,
    /// Principals ticked on the user form (all, when the form is fresh).
    pub picked: Vec<String>,
    pub host_key: String,
    pub host_names: String,
    pub host_days: String,
}

impl Forms {
    pub fn picked(&self, p: &str) -> bool {
        self.picked.iter().any(|x| x == p)
    }
}

#[derive(Template)]
#[template(path = "web/ssh.html")]
struct SshPage {
    ctx: Ctx,
    /// What a user certificate of this user would name.
    principals: Vec<String>,
    can_user: bool,
    can_host: bool,
    user_hours: u32,
    user_max_hours: u32,
    host_days: u32,
    host_max_days: u32,
    forms: Forms,
    /// A certificate just issued: `(view, kind)`.
    issued: Option<CertView>,
    certs: Vec<CertView>,
    filter: Filter,
    cas: Vec<CaView>,
    missing_cas: Vec<&'static str>,
    known_hosts: Option<String>,
    krl: Option<(i64, String)>,
    http_base: String,
}

async fn render_page(
    s: &AppState,
    u: &WebUser,
    ctx: Ctx,
    forms: Forms,
    issued: Option<CertView>,
    filter: Filter,
) -> WebResult {
    let principals = ssh::user_principals(&u.name, &u.memberships);
    let rows = db::list_ssh_certs(&s.db, None, None, 100_000).await?;
    let certs = rows
        .iter()
        .filter(|r| ssh::visible(&u.principal, Some(u.id), r) && filter.matches(r))
        .take(500)
        .map(CertView::from)
        .collect();
    let mut cas = Vec::new();
    let mut missing_cas = Vec::new();
    for kind in SshCaKind::ALL {
        match s.ssh.get(kind) {
            Some(ca) => cas.push(CaView {
                kind: kind.as_str(),
                line: ca.public_line(&format!("notario-ssh-{}-ca@{}", kind.as_str(), s.cfg.hostname)),
                fingerprint: ca.fingerprint(),
            }),
            None => missing_cas.push(kind.as_str()),
        }
    }
    let known_hosts = s.ssh.host.as_ref().map(|ca| {
        format!(
            "@cert-authority {} {}",
            s.cfg.ssh.known_hosts_patterns(&s.cfg.acme.allowed_suffixes).join(","),
            ca.public_line(&format!("notario-ssh-host-ca@{}", s.cfg.hostname))
        )
    });
    let krl = db::get_krl(&s.db).await?.map(|k| (k.version, db::fmt_ts(k.generated_at)));
    let cfg = &s.cfg.ssh;
    let forms = if forms.picked.is_empty() && forms.user_key.is_empty() {
        Forms { picked: principals.clone(), ..forms }
    } else {
        forms
    };
    Ok(render(SshPage {
        ctx,
        can_user: u.principal.has(Scope::SshUser),
        can_host: u.principal.has(Scope::SshHost),
        principals,
        user_hours: cfg.user_hours,
        user_max_hours: cfg.user_max_hours,
        host_days: cfg.host_days,
        host_max_days: cfg.host_max_days,
        forms,
        issued,
        certs,
        filter,
        cas,
        missing_cas,
        known_hosts,
        krl,
        http_base: s.cfg.http_base(),
    }))
}

async fn page(State(s): State<AppState>, u: WebUser, Query(f): Query<Filter>) -> WebResult {
    render_page(&s, &u, Ctx::new(&u, "ssh"), Forms::default(), None, f).await
}

/// Parse a form body with repeated keys (`principal` checkboxes).
fn parse_form(body: &[u8]) -> (String, Forms) {
    let mut csrf = String::new();
    let mut f = Forms::default();
    for (k, v) in url::form_urlencoded::parse(body) {
        let v = v.into_owned();
        match k.as_ref() {
            "csrf" => csrf = v,
            "public_key" => f.user_key = v,
            "hours" => f.hours = v,
            "principal" => f.picked.push(v),
            "host_key" => f.host_key = v,
            "names" => f.host_names = v,
            "days" => f.host_days = v,
            _ => {}
        }
    }
    (csrf, f)
}

fn number(v: &str, what: &str) -> Result<Option<u32>, String> {
    match v.trim() {
        "" => Ok(None),
        n => n.parse::<u32>().map(Some).map_err(|_| format!("{what} must be a whole number")),
    }
}

async fn issue_user(State(s): State<AppState>, u: WebUser, body: axum::body::Bytes) -> WebResult {
    let (csrf, f) = parse_form(&body);
    u.check_csrf(&csrf)?;
    let fail = |msg: String, f: Forms| {
        let s = s.clone();
        let u = u.clone();
        async move { render_page(&s, &u, Ctx::new(&u, "ssh").flash("err", msg), f, None, Filter::default()).await }
    };
    let hours = match number(&f.hours, "Hours") {
        Ok(h) => h,
        Err(e) => return fail(e, f).await,
    };
    if f.picked.is_empty() {
        return fail("Tick at least one login name.".into(), f).await;
    }
    let user = db::get_user(&s.db, u.id).await?.ok_or_else(|| u.err(ServiceError::not_found("user not found")))?;
    match ssh::issue_user(&s, &u.actor(), &u.principal, &user, &f.user_key, Some(f.picked.clone()), hours).await {
        Ok(row) => {
            let ctx = Ctx::new(&u, "ssh").flash("ok", "SSH certificate issued.");
            render_page(&s, &u, ctx, Forms::default(), Some(CertView::from(&row)), Filter::default()).await
        }
        Err(e @ (ServiceError::BadRequest(_) | ServiceError::Forbidden(_) | ServiceError::Unavailable(_))) => {
            fail(e.to_string(), f).await
        }
        Err(e) => Err(u.err(e)),
    }
}

async fn issue_host(State(s): State<AppState>, u: WebUser, body: axum::body::Bytes) -> WebResult {
    let (csrf, f) = parse_form(&body);
    u.check_csrf(&csrf)?;
    let fail = |msg: String, f: Forms| {
        let s = s.clone();
        let u = u.clone();
        async move { render_page(&s, &u, Ctx::new(&u, "ssh").flash("err", msg), f, None, Filter::default()).await }
    };
    let days = match number(&f.host_days, "Days") {
        Ok(d) => d,
        Err(e) => return fail(e, f).await,
    };
    let names: Vec<String> = f
        .host_names
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|n| !n.is_empty())
        .map(String::from)
        .collect();
    match ssh::issue_host(&s, &u.actor(), &u.principal, &f.host_key, &names, days).await {
        Ok(row) => {
            let ctx = Ctx::new(&u, "ssh").flash("ok", "SSH host certificate issued.");
            render_page(&s, &u, ctx, Forms::default(), Some(CertView::from(&row)), Filter::default()).await
        }
        Err(e @ (ServiceError::BadRequest(_) | ServiceError::Forbidden(_) | ServiceError::Unavailable(_))) => {
            fail(e.to_string(), f).await
        }
        Err(e) => Err(u.err(e)),
    }
}

fn parse_serial(u: &WebUser, serial: &str) -> Result<i64, super::WebError> {
    serial
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| u.err(ServiceError::not_found(format!("no SSH certificate with serial {serial}"))))
}

#[derive(Template)]
#[template(path = "web/ssh_cert.html")]
struct CertPage {
    ctx: Ctx,
    c: CertView,
    can_revoke: bool,
}

#[derive(Deserialize, Default)]
struct CertQuery {
    revoked: Option<String>,
}

async fn cert_page(
    State(s): State<AppState>,
    u: WebUser,
    Path(serial): Path<String>,
    Query(q): Query<CertQuery>,
) -> WebResult {
    let serial = parse_serial(&u, &serial)?;
    let row =
        ssh::get_visible(&s, &u.actor(), &u.principal, Some(u.id), serial, "ssh show").await.map_err(|e| u.err(e))?;
    let mut ctx = Ctx::new(&u, "ssh");
    if q.revoked.is_some() {
        ctx = ctx.flash("ok", "Revoked. The KRL at /ssh/krl lists it now; servers refuse it once they fetch it.");
    }
    let can_revoke = row.revoked_at.is_none() && ssh::may_revoke(&u.principal, Some(u.id), &row);
    Ok(render(CertPage { ctx, c: CertView::from(&row), can_revoke }))
}

async fn download(State(s): State<AppState>, u: WebUser, Path(serial): Path<String>) -> WebResult {
    let serial = parse_serial(&u, &serial)?;
    let row = ssh::get_visible(&s, &u.actor(), &u.principal, Some(u.id), serial, "ssh download")
        .await
        .map_err(|e| u.err(e))?;
    let name = format!("notario-{}-{serial}-cert.pub", row.kind);
    Ok((
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        format!("{}\n", row.cert),
    )
        .into_response())
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn revoke(
    State(s): State<AppState>,
    u: WebUser,
    Path(serial): Path<String>,
    axum::extract::Form(f): axum::extract::Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let serial = parse_serial(&u, &serial)?;
    ssh::revoke(&s, &u.actor(), &u.principal, Some(u.id), serial).await.map_err(|e| u.err(e))?;
    Ok(Redirect::to(&format!("/ssh/certs/{serial}?revoked=1")).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(serial: i64, kind: &str, key_id: &str, principals: &[&str]) -> SshCertRow {
        SshCertRow {
            serial,
            kind: kind.into(),
            ca_fp: String::new(),
            key_id: key_id.into(),
            principals: serde_json::to_string(principals).unwrap(),
            pubkey_fp: String::new(),
            pubkey_type: String::new(),
            cert: String::new(),
            valid_after: 0,
            valid_before: db::now() + 60,
            requested_by: String::new(),
            user_id: None,
            created_at: 0,
            revoked_at: None,
            revoked_by: None,
        }
    }

    #[test]
    fn filter() {
        let r = row(12345, "user", "notario:Alice:12345", &["alice", "Deploy"]);
        let f = |kind: &str, status: &str, q: &str| Filter { kind: kind.into(), status: status.into(), q: q.into() };
        assert!(f("", "", "").matches(&r));
        assert!(f("user", "valid", "deploy").matches(&r));
        assert!(f("", "", "234").matches(&r));
        assert!(f("", "", "notario:alice").matches(&r));
        assert!(!f("host", "", "").matches(&r));
        assert!(!f("", "revoked", "").matches(&r));
        assert!(!f("", "", "root").matches(&r));
    }
}
