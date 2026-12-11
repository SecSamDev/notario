//! Server-rendered web UI.

mod admin;
mod device;
mod external;
pub(crate) mod mfa;
mod signing;
mod ssh;
mod sso;
mod teams;

use crate::acme;
use crate::audit::{self, Actor, Outcome};
use crate::authz::Principal;
use crate::crypto::{ct_eq, hash_password, random_token, sha256_hex, verify_password};
use crate::db::{self, CertFilter, CertRow};
use crate::error::ServiceError;
use crate::scope::Scope;
use crate::signer::{IssueParams, Origin};
use crate::state::AppState;
use askama::Template;
use axum::Router;
use axum::extract::{Form, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use notario_core::{KeyAlgorithm, Profile};
use serde::Deserialize;
use serde_json::json;
use std::io::Write;
use std::net::IpAddr;

const SESSION_COOKIE: &str = "notario_session";
const SESSION_TTL: i64 = 12 * 3600;

// ------------------------------------------------------------------ rendering helpers

/// Data every page needs.
#[derive(Default)]
pub struct Ctx {
    pub user: Option<String>,
    pub csrf: String,
    pub active: &'static str,
    pub flash: Option<(String, String)>,
    pub version: &'static str,
    /// Global administrator.
    pub is_admin: bool,
    /// What the navigation offers.
    pub can_issue: bool,
    pub can_tokens: bool,
    pub can_acme: bool,
    pub can_audit: bool,
    pub can_teams: bool,
    /// SSH certificates: some grant has `ssh-user` or `ssh-host`.
    pub can_ssh: bool,
    /// Managed signing keys: administrators and team admins.
    pub can_signing: bool,
    /// An administrator whose rights wait for a second factor (`auth.require_mfa_for_admins`).
    pub needs_mfa: bool,
}

impl Ctx {
    fn new(user: &WebUser, active: &'static str) -> Self {
        let p = &user.principal;
        Ctx {
            user: Some(user.name.clone()),
            csrf: user.csrf.clone(),
            active,
            version: env!("CARGO_PKG_VERSION"),
            is_admin: p.admin,
            can_issue: p.has(Scope::Issue),
            can_tokens: p.admin || !p.team_admin_of.is_empty(),
            can_acme: p.admin || !p.team_admin_of.is_empty(),
            can_audit: p.has(Scope::Audit),
            can_teams: p.admin || !user.memberships.is_empty(),
            can_ssh: p.has(Scope::SshUser) || p.has(Scope::SshHost),
            can_signing: p.admin || !p.team_admin_of.is_empty(),
            needs_mfa: user.needs_mfa,
            flash: None,
        }
    }
    fn anon(active: &'static str) -> Self {
        Ctx { active, version: env!("CARGO_PKG_VERSION"), ..Default::default() }
    }
    /// For public pages: show the nav for logged-in users.
    pub async fn maybe_user(state: &AppState, headers: &HeaderMap, active: &'static str) -> Self {
        match session_from_headers(state, headers).await {
            Some(u) => Ctx::new(&u, active),
            None => Ctx::anon(active),
        }
    }
    fn flash(mut self, kind: &str, msg: impl Into<String>) -> Self {
        self.flash = Some((kind.to_string(), msg.into()));
        self
    }
}

pub fn render<T: Template>(t: T) -> Response {
    match t.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!("template error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "template error").into_response()
        }
    }
}

#[derive(Template)]
#[template(path = "web/error.html")]
struct ErrorPage {
    ctx: Ctx,
    status: u16,
    message: String,
}

/// Errors in the web UI render as an HTML page.
pub struct WebError(ServiceError, Option<Box<WebUser>>);

impl From<ServiceError> for WebError {
    fn from(e: ServiceError) -> Self {
        WebError(e, None)
    }
}
impl From<anyhow::Error> for WebError {
    fn from(e: anyhow::Error) -> Self {
        WebError(ServiceError::Internal(e), None)
    }
}
impl From<sqlx::Error> for WebError {
    fn from(e: sqlx::Error) -> Self {
        WebError(ServiceError::Internal(e.into()), None)
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        let status = self.0.status();
        if let ServiceError::Internal(e) = &self.0 {
            tracing::error!("{e:#}");
        }
        let ctx = match &self.1 {
            Some(u) => Ctx::new(u, ""),
            None => Ctx::anon(""),
        };
        let mut r = render(ErrorPage { ctx, status: status.as_u16(), message: self.0.to_string() });
        *r.status_mut() = status;
        r
    }
}

type WebResult = Result<Response, WebError>;

// ------------------------------------------------------------------ sessions

#[derive(Clone)]
pub struct WebUser {
    pub id: i64,
    pub name: String,
    pub csrf: String,
    pub password_hash: String,
    token_hash: String,
    pub ip: Option<IpAddr>,
    /// Built fresh on every request, so role changes apply at once.
    pub principal: Principal,
    pub memberships: Vec<db::Membership>,
    /// Administrator acting as a plain user until they add a second factor.
    pub needs_mfa: bool,
    /// How the session was opened: `password`, `totp` or `oidc`.
    pub auth: String,
}

impl WebUser {
    pub fn has_password(&self) -> bool {
        self.password_hash != db::NO_PASSWORD
    }
    /// The same session read again (after a change to it).
    async fn refresh(&self, s: &AppState) -> Option<WebUser> {
        let mut u = session_by_hash(s, self.token_hash.clone()).await?;
        u.ip = self.ip;
        Some(u)
    }
    fn check_csrf(&self, token: &str) -> Result<(), WebError> {
        if ct_eq(token, &self.csrf) {
            Ok(())
        } else {
            Err(WebError(
                ServiceError::bad("invalid or expired form token; reload the page and try again"),
                Some(Box::new(self.clone())),
            ))
        }
    }
    fn err(&self, e: impl Into<ServiceError>) -> WebError {
        WebError(e.into(), Some(Box::new(self.clone())))
    }
    pub fn actor(&self) -> Actor {
        Actor::web(&self.name, self.ip)
    }
    fn origin<'a>(&'a self, requested_by: &'a str) -> Origin<'a> {
        Origin { source: "web", requested_by, acme_account_id: None, ip: self.ip, policy: Some(&self.principal) }
    }

    /// Record a refusal and turn it into an error page.
    async fn denied(&self, s: &AppState, e: ServiceError, what: &str) -> WebError {
        self.denied_on(s, e, what, &self.name).await
    }

    async fn denied_on(&self, s: &AppState, e: ServiceError, what: &str, target: &str) -> WebError {
        audit::record(
            &s.db,
            &self.actor(),
            self.principal.deny_action(),
            Some(target),
            Outcome::Denied,
            json!({ "reason": e.to_string(), "request": what }),
        )
        .await;
        self.err(e)
    }

    async fn require_admin(&self, s: &AppState, what: &str) -> Result<(), WebError> {
        if self.principal.admin {
            return Ok(());
        }
        Err(self.denied(s, ServiceError::forbidden("only administrators can do this"), what).await)
    }

    async fn require(&self, s: &AppState, scope: Scope, what: &str) -> Result<(), WebError> {
        match self.principal.require(scope) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.denied(s, e, what).await),
        }
    }

    /// Load a certificate the user may act on with `scope`. Certificates the user cannot
    /// see look like they don't exist.
    async fn cert(&self, s: &AppState, serial: &str, scope: Scope, what: &str) -> Result<CertRow, WebError> {
        let row = s.get_cert(serial).await.map_err(|e| self.err(e))?;
        if self.principal.allows_cert(scope, &row) {
            return Ok(row);
        }
        if self.principal.allows_cert(Scope::Read, &row) {
            let e = ServiceError::forbidden(format!(
                "your role does not allow you to {what} this certificate (needs '{}')",
                scope.as_str()
            ));
            return Err(self.denied(s, e, what).await);
        }
        // Recorded against the certificate: team-scoped audit views must not reveal that it
        // exists either.
        let _ =
            self.denied_on(s, ServiceError::forbidden("certificate is outside your teams"), what, &row.serial).await;
        Err(self.err(ServiceError::not_found(format!("no certificate with serial {serial}"))))
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

async fn session_from_headers(state: &AppState, headers: &HeaderMap) -> Option<WebUser> {
    let token = cookie_value(headers, SESSION_COOKIE)?;
    session_by_hash(state, sha256_hex(token.as_bytes())).await
}

/// What a user may do in a session opened with `auth` (`password`, `totp`, `oidc`). Built
/// fresh on every request, for web and command-line sessions alike. Returns the principal,
/// the memberships, and whether an administrator's rights wait for a second factor.
pub(crate) async fn user_principal(
    state: &AppState,
    user: &db::User,
    auth: &str,
) -> anyhow::Result<(Principal, Vec<db::Membership>, bool)> {
    // With `require_mfa_for_admins`, a password-only session of an administrator gets no
    // administrator rights: only its team roles, plus Settings to add a second factor.
    let needs_mfa = state.cfg.auth.require_mfa_for_admins && user.is_admin && auth == "password";
    let is_admin = user.is_admin && !needs_mfa;
    let memberships = if is_admin { Vec::new() } else { db::memberships(&state.db, user.id).await? };
    Ok((Principal::from_memberships(&user.username, is_admin, &memberships), memberships, needs_mfa))
}

async fn session_by_hash(state: &AppState, token_hash: String) -> Option<WebUser> {
    let s = db::get_session(&state.db, &token_hash).await.ok()??;
    let (principal, memberships, needs_mfa) = user_principal(state, &s.user, &s.auth).await.ok()?;
    Some(WebUser {
        principal,
        memberships,
        id: s.user.id,
        name: s.user.username,
        csrf: s.csrf,
        password_hash: s.user.password_hash,
        token_hash,
        ip: None,
        needs_mfa,
        auth: s.auth,
    })
}

impl FromRequestParts<AppState> for WebUser {
    type Rejection = Response;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match session_from_headers(state, &parts.headers).await {
            Some(mut u) => {
                u.ip = crate::clientip::ClientIp::of(parts);
                Ok(u)
            }
            None => {
                let next = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
                let next = if parts.method == axum::http::Method::GET { next } else { "/" };
                Err(Redirect::to(&format!("/login?next={}", urlencode(next))).into_response())
            }
        }
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn session_cookie(value: &str, max_age: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}"
    ))
    .unwrap()
}

// ------------------------------------------------------------------ routes

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
        .route("/certs", get(certs))
        .route("/certs/new", get(new_cert_page).post(new_cert))
        .route("/certs/{serial}", get(cert_page))
        .route("/certs/{serial}/pfx", post(cert_pfx))
        .route("/certs/{serial}/revoke", post(cert_revoke))
        .route("/certs/{serial}/renew", post(cert_renew))
        .route("/certs/{serial}/{file}", get(cert_download))
        .route("/tokens", get(tokens_page).post(create_token))
        .route("/tokens/{id}/delete", post(delete_token))
        .route("/tokens/delete-expired", post(delete_expired_tokens))
        .route("/audit", get(audit_page))
        .route("/endpoints", get(endpoints_page).post(add_endpoint))
        .route("/endpoints/scan", post(scan_all))
        .route("/endpoints/{id}/scan", post(scan_endpoint))
        .route("/endpoints/{id}/mute", post(mute_endpoint))
        .route("/endpoints/{id}/delete", post(delete_endpoint))
        .route("/acme-admin", get(acme_page))
        .route("/acme-admin/eab", post(create_eab))
        .route("/acme-admin/eab/{kid}/delete", post(delete_eab))
        .route("/acme-admin/accounts/{id}/deactivate", post(deactivate_account))
        .route("/settings", get(settings_page))
        .route("/settings/password", post(change_password))
        .merge(admin::router())
        .merge(device::router())
        .merge(external::router())
        .merge(ssh::router())
        .merge(signing::router())
        .merge(mfa::router())
        .merge(teams::router())
        .merge(sso::router())
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

// ------------------------------------------------------------------ login

#[derive(Template)]
#[template(path = "web/login.html")]
struct LoginPage {
    ctx: Ctx,
    error: Option<String>,
    next: String,
    /// Label of the single sign-on button, when SSO is on.
    sso: Option<String>,
    password_login: bool,
}

impl LoginPage {
    fn new(s: &AppState, error: Option<String>, next: String) -> Self {
        let sso = s.oidc.as_ref().map(|_| s.cfg.oidc.button_label.clone());
        LoginPage { ctx: Ctx::anon("login"), error, next, sso, password_login: password_login_allowed(s) }
    }
}

/// The username/password form is on unless SSO is on and `oidc.password_login` is off.
fn password_login_allowed(s: &AppState) -> bool {
    s.oidc.is_none() || s.cfg.oidc.password_login
}

#[derive(Deserialize)]
struct NextQuery {
    next: Option<String>,
}

fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') => n.to_string(),
        _ => "/".to_string(),
    }
}

async fn login_page(State(s): State<AppState>, Query(q): Query<NextQuery>) -> Response {
    render(LoginPage::new(&s, None, safe_next(q.next.as_deref())))
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    next: Option<String>,
}

async fn login(
    State(s): State<AppState>,
    crate::clientip::MaybeClientIp(ip): crate::clientip::MaybeClientIp,
    Form(f): Form<LoginForm>,
) -> WebResult {
    if !password_login_allowed(&s) {
        return Err(ServiceError::not_found("password login is turned off; use single sign-on").into());
    }
    let next = safe_next(f.next.as_deref());
    let name = f.username.trim();
    if let Err(wait) = s.login_limiter.check(ip, name) {
        audit::record(
            &s.db,
            &Actor::web(name, ip),
            "auth.login",
            Some(name),
            Outcome::Denied,
            json!({ "method": "password", "reason": "rate limited" }),
        )
        .await;
        let msg = format!("Too many failed logins. Try again in {wait} seconds.");
        let mut r = render(LoginPage::new(&s, Some(msg), next));
        *r.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(wait));
        return Ok(r);
    }
    let user = db::user_by_name(&s.db, name).await?;
    let ok = match &user {
        // A disabled user is refused like a wrong password (same work, same answer).
        Some(u) => verify_password(&f.password, &u.password_hash) && !u.disabled,
        None => {
            // Spend the same time as a real check so unknown usernames are not revealed.
            static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            let dummy = DUMMY.get_or_init(|| hash_password("timing-equaliser").unwrap_or_default());
            let _ = verify_password(&f.password, dummy);
            false
        }
    };
    if !ok {
        s.login_limiter.failed(ip, name);
        let detail = if user.as_ref().is_some_and(|u| u.disabled) {
            json!({ "method": "password", "reason": "disabled" })
        } else {
            json!({ "method": "password" })
        };
        audit::record(&s.db, &Actor::web(name, ip), "auth.login", Some(name), Outcome::Failed, detail).await;
        let mut r = render(LoginPage::new(&s, Some("Wrong username or password.".into()), next));
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        return Ok(r);
    }
    let user = user.unwrap();
    if db::totp_enabled(&s.db, user.id).await? {
        return Ok(mfa::begin(&s, &user, next));
    }
    s.login_limiter.succeeded(name);
    open_session(&s, &user, ip, &next, json!({ "method": "password" }), "password").await
}

/// Log `user` in: a new session, the audit record, and the redirect to `next`. `auth` says
/// how: `password`, `totp` (password + second factor) or `oidc`.
async fn open_session(
    s: &AppState,
    user: &db::User,
    ip: Option<IpAddr>,
    next: &str,
    detail: serde_json::Value,
    auth: &str,
) -> WebResult {
    let token = random_token(32);
    db::create_session(&s.db, &sha256_hex(token.as_bytes()), user.id, &random_token(24), SESSION_TTL, auth).await?;
    audit::record(&s.db, &Actor::web(&user.username, ip), "auth.login", Some(&user.username), Outcome::Ok, detail)
        .await;
    let mut r = Redirect::to(next).into_response();
    r.headers_mut().append(header::SET_COOKIE, session_cookie(&token, SESSION_TTL));
    Ok(r)
}

async fn logout(State(s): State<AppState>, u: WebUser, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    db::delete_session(&s.db, &u.token_hash).await?;
    audit::record(&s.db, &u.actor(), "auth.logout", Some(&u.name), Outcome::Ok, json!({})).await;
    let mut r = Redirect::to("/login").into_response();
    r.headers_mut().insert(header::SET_COOKIE, session_cookie("", 0));
    Ok(r)
}

// ------------------------------------------------------------------ dashboard

#[derive(Template)]
#[template(path = "web/dashboard.html")]
struct Dashboard {
    ctx: Ctx,
    stats: db::Stats,
    root: notario_core::inspect::CertInfo,
    root_expires: String,
    int: notario_core::inspect::CertInfo,
    int_expires: String,
    int_days_left: i64,
    crl_number: i64,
    crl_next: String,
    expiring: Vec<CertRow>,
    recent: Vec<CertRow>,
    endpoint_problems: Vec<crate::scanner::Endpoint>,
}

/// Certificates the user may see. Users limited to some names need everything loaded and
/// filtered here; `limit` applies after filtering.
async fn visible_certs(s: &AppState, u: &WebUser, f: CertFilter) -> Result<Vec<CertRow>, WebError> {
    let p = &u.principal;
    if p.sees_everything(Scope::Read) {
        return Ok(db::list_certs(&s.db, &f).await?);
    }
    let limit = f.limit.max(1) as usize;
    let rows = db::list_certs(&s.db, &CertFilter { limit: 1_000_000, ..f }).await?;
    Ok(rows.into_iter().filter(|c| p.allows_cert(Scope::Read, c)).take(limit).collect())
}

async fn dashboard(State(s): State<AppState>, u: WebUser) -> WebResult {
    let p = &u.principal;
    let stats = if p.sees_everything(Scope::Read) {
        db::stats(&s.db).await?
    } else {
        db::Stats::from_rows(&visible_certs(&s, &u, CertFilter { limit: 1_000_000, ..Default::default() }).await?)
    };
    let root = notario_core::inspect::parse_der(&s.root_der).map_err(|e| u.err(ServiceError::from(e)))?;
    let int = s.ca.info().clone();
    let crl = db::get_crl(&s.db).await?;
    let expiring =
        visible_certs(&s, &u, CertFilter { status: Some("expiring".into()), limit: 20, ..Default::default() }).await?;
    let recent = visible_certs(&s, &u, CertFilter { limit: 10, ..Default::default() }).await?;
    let endpoint_problems = crate::scanner::list(&s.db)
        .await?
        .into_iter()
        .filter(|e| !e.muted && e.is_problem() && p.name_allowed(Scope::Read, &e.host))
        .collect();
    Ok(render(Dashboard {
        endpoint_problems,
        ctx: Ctx::new(&u, "dash"),
        stats,
        root_expires: db::fmt_date(root.not_after.unix_timestamp()),
        root,
        int_expires: db::fmt_date(int.not_after.unix_timestamp()),
        int_days_left: (int.not_after.unix_timestamp() - db::now()) / 86400,
        int,
        crl_number: crl.as_ref().map(|c| c.crl_number).unwrap_or(0),
        crl_next: crl.map(|c| db::fmt_ts(c.next_update)).unwrap_or_else(|| "-".into()),
        expiring,
        recent,
    }))
}

// ------------------------------------------------------------------ certificates

#[derive(Template)]
#[template(path = "web/certs.html")]
struct CertsPage {
    ctx: Ctx,
    certs: Vec<CertRow>,
    q: String,
    status: String,
    profile: String,
    profiles: [Profile; 3],
    owner: String,
    /// `(id, name)` of the teams offered in the owner filter.
    teams: Vec<(String, String)>,
    /// Set when listing the certificates of one ACME account (link from the ACME page).
    acme_account: Option<i64>,
}

#[derive(Deserialize, Default)]
struct CertsQuery {
    q: Option<String>,
    status: Option<String>,
    profile: Option<String>,
    /// `none` (no team owns it; admins only) or a team id.
    owner: Option<String>,
    acme_account: Option<i64>,
}

async fn certs(State(s): State<AppState>, u: WebUser, Query(q): Query<CertsQuery>) -> WebResult {
    let owner = q.owner.clone().unwrap_or_default();
    let mut f = CertFilter {
        query: q.q.clone(),
        status: q.status.clone(),
        profile: q.profile.clone(),
        acme_account: q.acme_account,
        limit: 500,
        ..Default::default()
    };
    let all_teams = db::list_teams(&s.db).await?;
    let teams: Vec<(String, String)> = if u.principal.admin {
        all_teams.iter().map(|t| (t.id.to_string(), t.name.clone())).collect()
    } else {
        u.memberships.iter().map(|m| (m.team.id.to_string(), m.team.name.clone())).collect()
    };
    let certs = if owner.is_empty() {
        visible_certs(&s, &u, f).await?
    } else {
        f.limit = 1_000_000;
        let rows = visible_certs(&s, &u, f).await?;
        let wanted = |c: &CertRow| {
            let owners = crate::authz::owners(&all_teams, c);
            if owner == "none" {
                u.principal.admin && owners.is_empty()
            } else {
                owners.iter().any(|t| t.id.to_string() == owner)
            }
        };
        rows.into_iter().filter(|c| wanted(c)).take(500).collect()
    };
    Ok(render(CertsPage {
        ctx: Ctx::new(&u, "certs"),
        certs,
        q: q.q.unwrap_or_default(),
        status: q.status.unwrap_or_default(),
        profile: q.profile.unwrap_or_default(),
        profiles: Profile::ALL,
        owner,
        teams,
        acme_account: q.acme_account,
    }))
}

#[derive(Deserialize, Default)]
struct NewCertForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    profile: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    common_name: String,
    #[serde(default)]
    sans: String,
    #[serde(default)]
    days: String,
    #[serde(default)]
    key_type: String,
    #[serde(default)]
    organization: String,
    #[serde(default)]
    csr: String,
    #[serde(default)]
    client_auth: Option<String>,
}

#[derive(Template)]
#[template(path = "web/cert_new.html")]
struct NewCertPage {
    ctx: Ctx,
    form: NewCertForm,
    error: Option<String>,
    profiles: Vec<Profile>,
    key_types: [KeyAlgorithm; 5],
    /// `(team, limits)` the user issues under; empty when unrestricted.
    limits: Vec<(String, String)>,
}

impl NewCertPage {
    fn new(u: &WebUser, form: NewCertForm, error: Option<String>) -> Self {
        NewCertPage {
            ctx: Ctx::new(u, "new"),
            form,
            error,
            profiles: u.principal.issuable_profiles(),
            key_types: KeyAlgorithm::ALL,
            limits: u.principal.issue_limits(),
        }
    }
}

#[derive(Deserialize)]
struct NewCertQuery {
    profile: Option<String>,
}

async fn new_cert_page(State(s): State<AppState>, u: WebUser, Query(q): Query<NewCertQuery>) -> WebResult {
    u.require(&s, Scope::Issue, "issue").await?;
    let form = NewCertForm {
        profile: q.profile.unwrap_or_else(|| "tls-server".into()),
        mode: "generate".into(),
        ..Default::default()
    };
    Ok(render(NewCertPage::new(&u, form, None)))
}

async fn new_cert(State(s): State<AppState>, u: WebUser, Form(f): Form<NewCertForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require(&s, Scope::Issue, "issue").await?;
    let result = async {
        let profile: Profile = f.profile.parse()?;
        let days = match f.days.trim() {
            "" => None,
            d => Some(d.parse::<u32>().map_err(|_| ServiceError::bad("validity must be a number of days"))?),
        };
        let key_type = match f.key_type.trim() {
            "" => None,
            k => Some(k.parse::<KeyAlgorithm>()?),
        };
        let params = IssueParams {
            profile,
            common_name: f.common_name.clone(),
            sans: vec![f.sans.clone()],
            days,
            key_type,
            client_auth: f.client_auth.is_some(),
            organization: Some(f.organization.clone()),
            ..Default::default()
        };
        let requested_by = format!("web:{}", u.name);
        let origin = u.origin(&requested_by);
        if f.mode == "csr" {
            if f.csr.trim().is_empty() {
                return Err(ServiceError::bad("paste a CSR or switch to 'Generate the key on the server'"));
            }
            Ok((s.issue_from_csr(f.csr.trim().as_bytes(), &params, origin).await?, None))
        } else {
            let r = s.issue_with_new_key(&params, origin).await?;
            Ok((r.row, r.key_pem))
        }
    }
    .await;
    match result {
        Ok((row, key)) => {
            if row.has_key() || key.is_none() {
                Ok(Redirect::to(&format!("/certs/{}?issued=1", row.serial)).into_response())
            } else {
                cert_detail(&s, &u, row, key, Some(("ok", "Certificate issued.".to_string()))).await
            }
        }
        Err(ServiceError::BadRequest(m)) => Ok(render(NewCertPage::new(&u, f, Some(m)))),
        // Refused by the user's teams: show why on the form (already audited).
        Err(ServiceError::Forbidden(m)) => {
            let mut r = render(NewCertPage::new(&u, f, Some(m)));
            *r.status_mut() = StatusCode::FORBIDDEN;
            Ok(r)
        }
        Err(e) => Err(u.err(e)),
    }
}

#[derive(Template)]
#[template(path = "web/cert.html")]
struct CertPage {
    ctx: Ctx,
    c: CertRow,
    sans: Vec<String>,
    eku: String,
    fresh_key: Option<String>,
    reasons: &'static [&'static str],
    history: Vec<audit::Event>,
    seen_on: Vec<crate::scanner::Endpoint>,
    can_keys: bool,
    can_revoke: bool,
    can_renew: bool,
    /// The managed signing key this certificate belongs to.
    signing_key: Option<String>,
}

#[derive(Deserialize, Default)]
struct CertQuery {
    issued: Option<String>,
    renewed: Option<String>,
    revoked: Option<String>,
}

async fn cert_detail(
    s: &AppState,
    u: &WebUser,
    c: CertRow,
    fresh_key: Option<String>,
    flash: Option<(&str, String)>,
) -> WebResult {
    // Non-admins don't see refusals about the certificate (outsiders probing it).
    let restrict = (!u.principal.admin).then(|| audit::Restrict::cert(&c.serial));
    let history = audit::list(
        &s.db,
        &audit::Filter { target: Some(c.serial.clone()), limit: 20, restrict, ..Default::default() },
    )
    .await?;
    let seen_on = crate::scanner::serving(&s.db, &c.sha256).await?;
    let eku = notario_core::inspect::parse_der(&c.der()).map(|i| i.ext_key_usage.join(", ")).unwrap_or_default();
    let mut ctx = Ctx::new(u, "certs");
    if let Some((k, m)) = flash {
        ctx = ctx.flash(k, m);
    }
    let signing_key =
        if c.exportable { None } else { db::signing_key_by_cert(&s.db, &c.serial).await?.map(|k| k.name) };
    let p = &u.principal;
    Ok(render(CertPage {
        signing_key,
        can_keys: p.allows_cert(Scope::Keys, &c),
        can_revoke: p.allows_cert(Scope::Revoke, &c),
        can_renew: p.allows_cert(Scope::Issue, &c),
        ctx,
        sans: c.sans_vec(),
        eku,
        c,
        fresh_key,
        reasons: notario_core::ca::REVOCATION_REASONS,
        history,
        seen_on,
    }))
}

async fn cert_page(
    State(s): State<AppState>,
    u: WebUser,
    Path(serial): Path<String>,
    Query(q): Query<CertQuery>,
) -> WebResult {
    let c = u.cert(&s, &serial, Scope::Read, "view").await?;
    let flash = if q.issued.is_some() {
        Some(("ok", "Certificate issued. Download the files below.".to_string()))
    } else if q.renewed.is_some() {
        Some((
            "ok",
            "Renewed: this is the new certificate. The old one stays valid until it expires or you revoke it."
                .to_string(),
        ))
    } else if q.revoked.is_some() {
        Some(("ok", "Certificate revoked and CRL updated.".to_string()))
    } else {
        None
    };
    cert_detail(&s, &u, c, None, flash).await
}

fn file_name(c: &CertRow) -> String {
    let base: String = c
        .common_name
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' { ch } else { '_' })
        .collect();
    if base.is_empty() { c.serial.clone() } else { base.trim_start_matches("*.").replace('*', "wildcard") }
}

fn attachment(name: &str, content_type: &str, body: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response()
}

async fn cert_download(
    State(s): State<AppState>,
    u: WebUser,
    Path((serial, file)): Path<(String, String)>,
) -> WebResult {
    let scope = if file == "key.pem" { Scope::Keys } else { Scope::Read };
    let c = u.cert(&s, &serial, scope, &format!("download {file} of")).await?;
    let name = file_name(&c);
    let pem = "application/x-pem-file";
    Ok(match file.as_str() {
        "cert.pem" => attachment(&format!("{name}.crt"), pem, c.pem.clone().into_bytes()),
        "chain.pem" => attachment("chain.crt", pem, s.intermediate_pem().as_bytes().to_vec()),
        "fullchain.pem" => attachment(&format!("{name}.fullchain.crt"), pem, s.fullchain_pem(&c).into_bytes()),
        "key.pem" => {
            let key = s.key_pem(&c).map_err(|e| u.err(e))?;
            audit_key_download(&s, &u.actor(), &c, "key.pem").await;
            attachment(&format!("{name}.key"), pem, key.into_bytes())
        }
        "bundle.zip" => {
            // Without the keys permission the bundle leaves the key out.
            let with_key = c.has_key() && u.principal.allows_cert(Scope::Keys, &c);
            let zip = bundle_zip(&s, &c, &name, with_key).map_err(|e| u.err(e))?;
            if with_key {
                audit_key_download(&s, &u.actor(), &c, "bundle.zip").await;
            }
            attachment(&format!("{name}.zip"), "application/zip", zip)
        }
        _ => return Err(u.err(ServiceError::not_found("unknown file"))),
    })
}

pub async fn audit_key_download(s: &AppState, actor: &Actor, c: &CertRow, file: &str) {
    let action = if file.ends_with(".pfx") || file == "pfx" { "pfx.download" } else { "key.download" };
    audit::record(&s.db, actor, action, Some(&c.serial), Outcome::Ok, json!({ "cn": c.common_name, "file": file }))
        .await;
}

fn bundle_zip(s: &AppState, c: &CertRow, name: &str, with_key: bool) -> Result<Vec<u8>, ServiceError> {
    use zip::write::SimpleFileOptions;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        let mut add = |n: String, data: &[u8], mode: u32| -> anyhow::Result<()> {
            z.start_file(format!("{name}/{n}"), opts.unix_permissions(mode))?;
            z.write_all(data)?;
            Ok(())
        };
        add(format!("{name}.crt"), c.pem.as_bytes(), 0o644)?;
        add(format!("{name}.fullchain.crt"), s.fullchain_pem(c).as_bytes(), 0o644)?;
        add("chain.crt".into(), s.intermediate_pem().as_bytes(), 0o644)?;
        add("root.crt".into(), s.root_pem.as_bytes(), 0o644)?;
        if with_key {
            add(format!("{name}.key"), s.key_pem(c)?.as_bytes(), 0o600)?;
        }
        z.finish().map_err(anyhow::Error::from)?;
    }
    Ok(buf.into_inner())
}

#[derive(Deserialize)]
struct PfxForm {
    csrf: String,
    password: String,
    legacy: Option<String>,
    include_root: Option<String>,
}

async fn cert_pfx(
    State(s): State<AppState>,
    u: WebUser,
    Path(serial): Path<String>,
    Form(f): Form<PfxForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let c = u.cert(&s, &serial, Scope::Keys, "download the PFX of").await?;
    if f.password.is_empty() {
        return Err(u.err(ServiceError::bad("a PFX password is required")));
    }
    let pfx = s.pfx(&c, &f.password, f.legacy.is_some(), f.include_root.is_some()).map_err(|e| u.err(e))?;
    audit_key_download(&s, &u.actor(), &c, "pfx").await;
    Ok(attachment(&format!("{}.pfx", file_name(&c)), "application/x-pkcs12", pfx))
}

#[derive(Deserialize)]
struct RevokeForm {
    csrf: String,
    reason: String,
    /// `datetime-local` (UTC), or empty.
    #[serde(default)]
    compromised_at: String,
}

async fn cert_revoke(
    State(s): State<AppState>,
    u: WebUser,
    Path(serial): Path<String>,
    Form(f): Form<RevokeForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let c = u.cert(&s, &serial, Scope::Revoke, "revoke").await?;
    let compromised_at = match f.compromised_at.trim() {
        "" => None,
        t => Some(
            crate::api::parse_time(t)
                .ok_or_else(|| u.err(ServiceError::bad("the compromise time is not a valid date and time")))?,
        ),
    };
    s.revoke(&c.serial, &f.reason, compromised_at, &u.actor()).await.map_err(|e| u.err(e))?;
    Ok(Redirect::to(&format!("/certs/{}?revoked=1", c.serial)).into_response())
}

async fn cert_renew(
    State(s): State<AppState>,
    u: WebUser,
    Path(serial): Path<String>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let c = u.cert(&s, &serial, Scope::Issue, "renew").await?;
    let by = format!("web:{}", u.name);
    let row = s.renew(&c.serial, None, u.origin(&by)).await.map_err(|e| u.err(e))?;
    Ok(Redirect::to(&format!("/certs/{}?renewed=1", row.serial)).into_response())
}

// ------------------------------------------------------------------ API tokens

/// The token creation form (also re-rendered with the user's input after an error).
#[derive(Default)]
struct TokenForm {
    name: String,
    /// Team id, or empty for a global token (admins only).
    team: String,
    scopes: Vec<String>,
    profiles: Vec<String>,
    names: String,
    max_days: String,
    expires: String,
    expires_date: String,
    /// Signing keys for the `sign` scope, comma- or space-separated.
    signing_keys: String,
}

impl TokenForm {
    fn defaults() -> Self {
        TokenForm { scopes: vec!["*".into()], expires: "never".into(), ..Default::default() }
    }
    fn has_scope(&self, s: &str) -> bool {
        self.scopes.iter().any(|x| x == s)
    }
    fn has_profile(&self, p: &str) -> bool {
        self.profiles.iter().any(|x| x == p)
    }
    fn spec(&self) -> Result<crate::scope::TokenSpec, String> {
        let expiry = if self.expires == "date" { self.expires_date.as_str() } else { self.expires.as_str() };
        let names: Vec<String> = self
            .names
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let max_days = match self.max_days.trim() {
            "" => None,
            d => Some(d.parse::<u32>().map_err(|_| "maximum validity must be a number of days".to_string())?),
        };
        crate::scope::TokenSpec {
            scopes: self.scopes.clone(),
            profiles: Some(self.profiles.clone()),
            name_patterns: Some(names),
            max_days,
            expires_at: crate::scope::parse_expiry(expiry, db::now())?,
            signing_keys: Some(
                self.signing_keys
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect(),
            ),
        }
        .validate()
    }
}

impl WebUser {
    /// Teams whose credentials (tokens, EAB keys, ACME accounts) this user manages:
    /// `None` = all, including global ones (admins).
    fn credential_teams(&self) -> Option<Vec<i64>> {
        (!self.principal.admin).then(|| self.principal.team_admin_of.clone())
    }

    /// Admins and team admins only.
    async fn require_credentials(&self, s: &AppState, what: &str) -> Result<(), WebError> {
        if self.principal.admin || !self.principal.team_admin_of.is_empty() {
            return Ok(());
        }
        Err(self.denied(s, ServiceError::forbidden("only administrators and team admins can do this"), what).await)
    }

    /// May manage a credential owned by `team` (`None` = global).
    fn manages_credential(&self, team: Option<i64>) -> bool {
        match team {
            None => self.principal.admin,
            Some(t) => self.principal.manages_team(t),
        }
    }

    /// `(id, name)` of the teams this user may create credentials for.
    async fn credential_team_choices(&self, s: &AppState) -> Result<Vec<(String, String)>, WebError> {
        Ok(db::list_teams(&s.db)
            .await?
            .into_iter()
            .filter(|t| self.principal.manages_team(t.id))
            .map(|t| (t.id.to_string(), t.name))
            .collect())
    }

    /// Resolve a team chosen in a form ("" = global): admins may pick global or any team,
    /// team admins one of their teams.
    async fn chosen_team(&self, s: &AppState, raw: &str) -> Result<Option<db::Team>, String> {
        match raw.trim() {
            "" if self.principal.admin => Ok(None),
            "" => Err("choose a team".into()),
            id => {
                let team = match id.parse::<i64>() {
                    Ok(id) => db::get_team(&s.db, id).await.map_err(|e| e.to_string())?,
                    Err(_) => None,
                };
                match team {
                    Some(t) if self.principal.manages_team(t.id) => Ok(Some(t)),
                    _ => Err("you can't create credentials for that team".into()),
                }
            }
        }
    }
}

#[derive(Template)]
#[template(path = "web/tokens.html")]
struct TokensPage {
    ctx: Ctx,
    tokens: Vec<db::ApiToken>,
    new_token: Option<(String, String, String)>,
    https_base: String,
    form: TokenForm,
    scopes: [crate::scope::Scope; 5],
    explicit_scopes: [crate::scope::Scope; 2],
    profiles: [Profile; 3],
    any_expired: bool,
    /// `(id, name)` of the teams the user can create tokens for.
    teams: Vec<(String, String)>,
}

async fn tokens_render(
    s: &AppState,
    u: &WebUser,
    ctx: Ctx,
    form: TokenForm,
    new_token: Option<(String, String, String)>,
) -> WebResult {
    let tokens = db::list_tokens(&s.db, u.credential_teams().as_deref()).await?;
    Ok(render(TokensPage {
        ctx,
        any_expired: tokens.iter().any(|t| t.is_expired()),
        tokens,
        new_token,
        https_base: s.cfg.https_base(),
        form,
        scopes: crate::scope::Scope::ALL,
        explicit_scopes: crate::scope::Scope::TOKEN_EXPLICIT,
        profiles: Profile::ALL,
        teams: u.credential_team_choices(s).await?,
    }))
}

async fn tokens_page(State(s): State<AppState>, u: WebUser) -> WebResult {
    u.require_credentials(&s, "manage API tokens").await?;
    let mut form = TokenForm::defaults();
    if !u.principal.admin {
        form.team = u.principal.team_admin_of.first().map(|t| t.to_string()).unwrap_or_default();
    }
    tokens_render(&s, &u, Ctx::new(&u, "tokens"), form, None).await
}

/// Create an API token; returns the plaintext token.
pub async fn new_api_token(
    s: &AppState,
    name: &str,
    spec: &crate::scope::TokenSpec,
    team_id: Option<i64>,
    created_by: &str,
) -> anyhow::Result<String> {
    let token = format!("notario_{}", random_token(32));
    db::create_token(&s.db, name, &sha256_hex(token.as_bytes()), &token[..12], spec, team_id, created_by).await?;
    Ok(token)
}

/// Audit detail for a new token.
pub fn token_detail(spec: &crate::scope::TokenSpec) -> serde_json::Value {
    json!({ "policy": spec.summary(), "expires": spec.expires_at.map(db::fmt_ts) })
}

/// Check a team token against its team: it may ask for no more than the team allows.
pub fn check_team_token(spec: &crate::scope::TokenSpec, team: &db::Team) -> Result<(), String> {
    spec.is_subset_of(&team.spec(&["*"]), &crate::scope::Scope::TOKEN)
        .map_err(|e| format!("a token of team {} can't have that: {e}", team.name))
}

// The form has repeated keys (checkboxes), which `Form` can't deserialize into a struct.
async fn create_token(State(s): State<AppState>, u: WebUser, body: axum::body::Bytes) -> WebResult {
    let mut form = TokenForm::default();
    let mut csrf = String::new();
    for (k, v) in url::form_urlencoded::parse(&body) {
        let v = v.into_owned();
        match k.as_ref() {
            "csrf" => csrf = v,
            "name" => form.name = v,
            "team" => form.team = v,
            "scope" => form.scopes.push(v),
            "profile" => form.profiles.push(v),
            "names" => form.names = v,
            "max_days" => form.max_days = v,
            "expires" => form.expires = v,
            "expires_date" => form.expires_date = v,
            "signing_keys" => form.signing_keys = v,
            _ => {}
        }
    }
    u.check_csrf(&csrf)?;
    u.require_credentials(&s, "manage API tokens").await?;
    let name = form.name.trim().to_string();
    let checked = async {
        if name.is_empty() {
            return Err("Token name is required.".to_string());
        }
        let team = u.chosen_team(&s, &form.team).await?;
        let spec = form.spec()?;
        if let Some(t) = &team {
            check_team_token(&spec, t)?;
        }
        crate::codesign::check_token_keys(&s, &spec, team.as_ref()).await?;
        Ok((team, spec))
    }
    .await;
    let (team, spec) = match checked {
        Ok(x) => x,
        Err(e) => return tokens_render(&s, &u, Ctx::new(&u, "tokens").flash("err", e), form, None).await,
    };
    let token = match new_api_token(&s, &name, &spec, team.as_ref().map(|t| t.id), &u.actor().who).await {
        Ok(t) => t,
        Err(e) => return tokens_render(&s, &u, Ctx::new(&u, "tokens").flash("err", e.to_string()), form, None).await,
    };
    let shown = match &team {
        Some(t) => format!("{}/{name}", t.name),
        None => name,
    };
    audit::record(&s.db, &u.actor(), "token.create", Some(&shown), Outcome::Ok, token_detail(&spec)).await;
    let mut summary = spec.summary();
    if let Some(t) = &team {
        summary = format!("{summary} · within team {} ({})", t.name, t.summary());
    }
    let mut next = TokenForm::defaults();
    next.team = form.team;
    tokens_render(&s, &u, Ctx::new(&u, "tokens"), next, Some((shown, token, summary))).await
}

async fn delete_expired_tokens(State(s): State<AppState>, u: WebUser, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_credentials(&s, "manage API tokens").await?;
    for name in db::delete_expired_tokens(&s.db, u.credential_teams().as_deref()).await? {
        audit::record(&s.db, &u.actor(), "token.delete", Some(&name), Outcome::Ok, json!({ "expired": true })).await;
    }
    Ok(Redirect::to("/tokens").into_response())
}

async fn delete_token(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_credentials(&s, "manage API tokens").await?;
    match db::get_token(&s.db, id).await? {
        Some(t) if u.manages_credential(t.team_id) => {
            db::delete_token(&s.db, id).await?;
            audit::record(&s.db, &u.actor(), "token.delete", Some(&t.display_name()), Outcome::Ok, json!({})).await;
        }
        Some(_) => return Err(u.err(ServiceError::not_found("no such token"))),
        None => {}
    }
    Ok(Redirect::to("/tokens").into_response())
}

// ------------------------------------------------------------------ audit log

const AUDIT_PAGE: i64 = 100;

#[derive(Deserialize, Default)]
struct AuditQuery {
    #[serde(default)]
    action: String,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    outcome: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    offset: i64,
}

impl AuditQuery {
    fn with_offset(&self, offset: i64) -> String {
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in [
            ("action", &self.action),
            ("actor", &self.actor),
            ("target", &self.target),
            ("outcome", &self.outcome),
            ("from", &self.from),
            ("to", &self.to),
        ] {
            if !v.is_empty() {
                q.append_pair(k, v);
            }
        }
        if offset > 0 {
            q.append_pair("offset", &offset.to_string());
        }
        q.finish()
    }
}

#[derive(Template)]
#[template(path = "web/audit.html")]
struct AuditPage {
    ctx: Ctx,
    q: AuditQuery,
    events: Vec<audit::Event>,
    prev: Option<String>,
    next: Option<String>,
    retention_days: u32,
    /// The last hash chain verification: when, intact, summary (administrators only).
    chain: Option<(String, bool, String)>,
}

async fn audit_page(State(s): State<AppState>, u: WebUser, Query(q): Query<AuditQuery>) -> WebResult {
    u.require(&s, Scope::Audit, "read the audit log").await?;
    let day = |d: &str| crate::api::parse_time(d).filter(|_| !d.trim().is_empty());
    let f = audit::Filter {
        action: Some(q.action.clone()),
        actor: Some(q.actor.clone()),
        target: Some(q.target.clone()),
        outcome: Some(q.outcome.clone()),
        since: day(&q.from),
        // "to" is inclusive: up to the end of that day.
        until: day(&q.to).map(|t| t + 86400),
        limit: AUDIT_PAGE + 1,
        offset: q.offset.max(0),
        restrict: audit::scope_for(&s, &u.principal).await?,
    };
    let mut events = audit::list(&s.db, &f).await?;
    let more = events.len() as i64 > AUDIT_PAGE;
    events.truncate(AUDIT_PAGE as usize);
    let offset = q.offset.max(0);
    let prev = (offset > 0).then(|| q.with_offset((offset - AUDIT_PAGE).max(0)));
    let next = more.then(|| q.with_offset(offset + AUDIT_PAGE));
    Ok(render(AuditPage {
        ctx: Ctx::new(&u, "audit"),
        q,
        events,
        prev,
        next,
        retention_days: s.cfg.audit.retention_days,
        chain: if u.principal.sees_everything(Scope::Audit) {
            crate::audit_chain::last_result(&s.db).await?.map(|(t, ok, d)| (db::fmt_ts(t), ok, d))
        } else {
            None
        },
    }))
}

// ------------------------------------------------------------------ endpoints

#[derive(Template)]
#[template(path = "web/endpoints.html")]
struct EndpointsPage {
    ctx: Ctx,
    endpoints: Vec<crate::scanner::Endpoint>,
    ok: usize,
    problems: usize,
    muted: usize,
    pending: usize,
    enabled: bool,
    interval_hours: u32,
    default_port: u16,
}

#[derive(Deserialize, Default)]
struct EndpointsQuery {
    scanning: Option<String>,
    added: Option<String>,
}

async fn endpoints_page(State(s): State<AppState>, u: WebUser, Query(q): Query<EndpointsQuery>) -> WebResult {
    let p = &u.principal;
    let endpoints: Vec<_> = crate::scanner::list(&s.db)
        .await?
        .into_iter()
        .filter(|e| p.name_allowed(Scope::Read, &e.host))
        .map(|mut e| {
            e.manageable = p.name_allowed(Scope::Issue, &e.host);
            e
        })
        .collect();
    let count = |f: &dyn Fn(&crate::scanner::Endpoint) -> bool| endpoints.iter().filter(|e| f(e)).count();
    let ok = count(&|e| !e.muted && e.status.as_deref() == Some("ok") && !e.is_problem());
    let problems = count(&|e| !e.muted && e.is_problem());
    let muted = count(&|e| e.muted);
    let pending = count(&|e| e.status.is_none());
    let mut ctx = Ctx::new(&u, "endpoints");
    if q.scanning.is_some() {
        ctx = ctx.flash("ok", "Scan started. Reload the page in a few seconds to see the results.");
    } else if q.added.is_some() {
        ctx = ctx.flash("ok", "Endpoint added and scanned.");
    }
    let sc = &s.cfg.scanner;
    Ok(render(EndpointsPage {
        ctx,
        endpoints,
        ok,
        problems,
        muted,
        pending,
        enabled: sc.enabled,
        interval_hours: sc.interval_hours,
        default_port: sc.default_port,
    }))
}

#[derive(Deserialize)]
struct EndpointForm {
    csrf: String,
    host: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    sni: String,
}

/// Load an endpoint the user may scan, mute or delete: its host must be within a team where
/// the user may issue, so teams can't make the scanner probe arbitrary hosts.
async fn manageable_endpoint(
    s: &AppState,
    u: &WebUser,
    id: i64,
    what: &str,
) -> Result<crate::scanner::Endpoint, WebError> {
    let e = crate::scanner::get(&s.db, id).await?;
    let p = &u.principal;
    match e {
        Some(e) if p.name_allowed(Scope::Issue, &e.host) => Ok(e),
        Some(e) if p.name_allowed(Scope::Read, &e.host) => Err(u
            .denied(s, ServiceError::forbidden(format!("your role does not allow you to {what} {}", e.label())), what)
            .await),
        _ => Err(u.err(ServiceError::not_found("no such endpoint"))),
    }
}

async fn add_endpoint(State(s): State<AppState>, u: WebUser, Form(f): Form<EndpointForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let host = crate::scanner::clean_host(&f.host).map_err(|e| u.err(ServiceError::bad(e)))?;
    for h in [f.host.trim(), f.sni.trim()].into_iter().filter(|h| !h.is_empty()) {
        let h = crate::scanner::clean_host(h).unwrap_or_default();
        if !u.principal.name_allowed(Scope::Issue, &h) {
            let e = ServiceError::forbidden(format!("{h} is outside the names your teams may manage"));
            return Err(u.denied(&s, e, "add endpoint").await);
        }
    }
    let port = match f.port.trim() {
        "" => 443,
        p => p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| u.err(ServiceError::bad("invalid port")))?,
    };
    let sni = match f.sni.trim() {
        "" => String::new(),
        n => crate::scanner::clean_host(n).map_err(|e| u.err(ServiceError::bad(format!("SNI: {e}"))))?,
    };
    let id = crate::scanner::add_manual(&s.db, &host, port, &sni).await?;
    let label = crate::scanner::get(&s.db, id).await?.map(|e| e.label()).unwrap_or_default();
    audit::record(&s.db, &u.actor(), "endpoint.add", Some(&label), Outcome::Ok, json!({ "sni": sni })).await;
    crate::scanner::run_one(&s, id).await?;
    Ok(Redirect::to("/endpoints?added=1").into_response())
}

async fn scan_all(State(s): State<AppState>, u: WebUser, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "scan all endpoints").await?;
    let st = s.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::scanner::run_all(&st).await {
            tracing::error!("endpoint scan failed: {e:#}");
        }
    });
    Ok(Redirect::to("/endpoints?scanning=1").into_response())
}

async fn scan_endpoint(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    manageable_endpoint(&s, &u, id, "scan").await?;
    crate::scanner::run_one(&s, id).await?.ok_or_else(|| u.err(ServiceError::not_found("no such endpoint")))?;
    Ok(Redirect::to("/endpoints").into_response())
}

#[derive(Deserialize)]
struct MuteForm {
    csrf: String,
    muted: String,
}

async fn mute_endpoint(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<MuteForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let e = manageable_endpoint(&s, &u, id, "mute").await?;
    let muted = f.muted == "1";
    crate::scanner::set_muted(&s.db, id, muted).await?;
    let action = if muted { "endpoint.mute" } else { "endpoint.unmute" };
    audit::record(&s.db, &u.actor(), action, Some(&e.label()), Outcome::Ok, json!({})).await;
    Ok(Redirect::to("/endpoints").into_response())
}

async fn delete_endpoint(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let e = manageable_endpoint(&s, &u, id, "delete").await?;
    if crate::scanner::delete_manual(&s.db, id).await? {
        audit::record(&s.db, &u.actor(), "endpoint.delete", Some(&e.label()), Outcome::Ok, json!({})).await;
    }
    Ok(Redirect::to("/endpoints").into_response())
}

// ------------------------------------------------------------------ ACME admin

#[derive(Template)]
#[template(path = "web/acme.html")]
struct AcmePage {
    ctx: Ctx,
    directory: String,
    enabled: bool,
    require_eab: bool,
    allowed: String,
    days: u32,
    eab: Vec<acme::EabKey>,
    accounts: Vec<acme::AccountSummary>,
    new_eab: Option<(String, String, String)>,
    /// `(id, name)` of the teams the user can create EAB keys for.
    teams: Vec<(String, String)>,
}

async fn acme_render(s: &AppState, u: &WebUser, ctx: Ctx, new_eab: Option<(String, String, String)>) -> WebResult {
    let a = &s.cfg.acme;
    let teams = u.credential_teams();
    Ok(render(AcmePage {
        ctx,
        directory: format!("{}/acme/directory", s.cfg.https_base()),
        enabled: a.enabled,
        require_eab: a.require_eab,
        allowed: if a.allowed_suffixes.is_empty() {
            "any DNS name".into()
        } else {
            a.allowed_suffixes.iter().map(|x| format!("*.{x}")).collect::<Vec<_>>().join(", ")
                + if a.allow_ip_identifiers { ", private IPs" } else { "" }
        },
        days: a.cert_days,
        eab: acme::list_eab(s, teams.as_deref()).await?,
        accounts: acme::list_accounts(s, teams.as_deref()).await?,
        new_eab,
        teams: u.credential_team_choices(s).await?,
    }))
}

async fn acme_page(State(s): State<AppState>, u: WebUser) -> WebResult {
    u.require_credentials(&s, "manage ACME").await?;
    acme_render(&s, &u, Ctx::new(&u, "acme"), None).await
}

#[derive(Deserialize)]
struct EabForm {
    csrf: String,
    label: String,
    #[serde(default)]
    team: String,
}

async fn create_eab(State(s): State<AppState>, u: WebUser, Form(f): Form<EabForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_credentials(&s, "manage ACME").await?;
    let label = f.label.trim().to_string();
    let team = match u.chosen_team(&s, &f.team).await {
        Ok(t) => t,
        Err(e) => return acme_render(&s, &u, Ctx::new(&u, "acme").flash("err", e), None).await,
    };
    let (kid, key) = acme::create_eab(&s, &label, team.as_ref().map(|t| t.id)).await?;
    let team_name = team.as_ref().map(|t| t.name.clone());
    audit::record(
        &s.db,
        &u.actor(),
        "eab.create",
        Some(&kid),
        Outcome::Ok,
        json!({ "label": label, "team": team_name }),
    )
    .await;
    let shown = match team_name {
        Some(t) => format!("{label} (team {t})"),
        None => label,
    };
    acme_render(&s, &u, Ctx::new(&u, "acme"), Some((shown, kid, key))).await
}

/// Record the deactivation of ACME accounts bound to a deleted EAB key or team.
pub async fn audit_deactivated(s: &AppState, actor: &Actor, ids: &[i64], why: serde_json::Value) {
    for id in ids {
        audit::record(&s.db, actor, "acme.account.deactivate", Some(&id.to_string()), Outcome::Ok, why.clone()).await;
    }
}

async fn delete_eab(
    State(s): State<AppState>,
    u: WebUser,
    Path(kid): Path<String>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_credentials(&s, "manage ACME").await?;
    match acme::get_eab(&s, &kid).await? {
        Some(k) if u.manages_credential(k.team_id) => {
            let ids = acme::delete_eab(&s, &kid).await?;
            audit::record(&s.db, &u.actor(), "eab.delete", Some(&kid), Outcome::Ok, json!({ "label": k.label })).await;
            audit_deactivated(&s, &u.actor(), &ids, json!({ "eab_deleted": kid })).await;
        }
        Some(_) => return Err(u.err(ServiceError::not_found("no such EAB key"))),
        None => {}
    }
    Ok(Redirect::to("/acme-admin").into_response())
}

async fn deactivate_account(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_credentials(&s, "manage ACME").await?;
    let acct = acme::list_accounts(&s, None).await?.into_iter().find(|a| a.id == id);
    match acct {
        Some(a) if u.manages_credential(a.team_id) => {
            acme::deactivate_account(&s, id).await?;
            audit::record(&s.db, &u.actor(), "acme.account.deactivate", Some(&id.to_string()), Outcome::Ok, json!({}))
                .await;
        }
        _ => return Err(u.err(ServiceError::not_found("no such ACME account"))),
    }
    Ok(Redirect::to("/acme-admin").into_response())
}

// ------------------------------------------------------------------ settings

#[derive(Template)]
#[template(path = "web/settings.html")]
struct SettingsPage {
    ctx: Ctx,
    data_dir: String,
    https_base: String,
    http_base: String,
    store_keys: bool,
    /// `(team id, team, role, limits)`.
    teams: Vec<(i64, String, String, String)>,
    mfa: mfa::MfaCard,
    cli_sessions: Vec<device::CliSessionRow>,
}

async fn settings(s: &AppState, u: &WebUser, ctx: Ctx) -> WebResult {
    let card = mfa::MfaCard::load(s, u).await?;
    settings_with(s, u, ctx, card).await
}

async fn settings_with(s: &AppState, u: &WebUser, ctx: Ctx, mfa: mfa::MfaCard) -> WebResult {
    Ok(render(SettingsPage {
        mfa,
        cli_sessions: device::CliSessionRow::load(s, u).await?,
        teams: u
            .memberships
            .iter()
            .map(|m| (m.team.id, m.team.name.clone(), m.role.clone(), m.team.summary()))
            .collect(),
        ctx,
        data_dir: s.data.root().display().to_string(),
        https_base: s.cfg.https_base(),
        http_base: s.cfg.http_base(),
        store_keys: s.cfg.store_private_keys,
    }))
}

async fn settings_page(State(s): State<AppState>, u: WebUser) -> WebResult {
    settings(&s, &u, Ctx::new(&u, "")).await
}

#[derive(Deserialize)]
struct PasswordForm {
    csrf: String,
    current: String,
    new: String,
}

async fn change_password(State(s): State<AppState>, u: WebUser, Form(f): Form<PasswordForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    if !verify_password(&f.current, &u.password_hash) {
        return settings(&s, &u, Ctx::new(&u, "").flash("err", "Current password is wrong.")).await;
    }
    if f.new.chars().count() < 10 {
        return settings(&s, &u, Ctx::new(&u, "").flash("err", "Use at least 10 characters.")).await;
    }
    db::upsert_user(&s.db, &u.name, &hash_password(&f.new)?).await?;
    db::delete_user_sessions(&s.db, u.id).await?;
    audit::record(&s.db, &u.actor(), "auth.password_change", Some(&u.name), Outcome::Ok, json!({})).await;
    let mut r = Redirect::to("/login").into_response();
    r.headers_mut().insert(header::SET_COOKIE, session_cookie("", 0));
    Ok(r)
}
