//! Two-factor login (TOTP) for local accounts: the second login step, and enrolment, recovery
//! codes and turning it off on the settings page. Single sign-on logins don't come here; the
//! identity provider does their MFA.

use super::{Ctx, LoginPage, WebResult, WebUser, cookie_value, open_session, render, settings_with};
use crate::audit::{self, Actor, Outcome};
use crate::crypto::{sha256_hex, verify_password};
use crate::db;
use crate::state::AppState;
use crate::totp;
use askama::Template;
use axum::Router;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MFA_COOKIE: &str = "notario_2fa";
/// How long the second step may take after the password.
const PENDING_TTL: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 10_000;
/// Wrong codes allowed per password entry.
const MAX_ATTEMPTS: u32 = 5;
/// Longest input worth looking at (a code or a recovery code with spaces).
const MAX_INPUT: usize = 64;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/login/2fa", get(second_step_page).post(second_step))
        .route("/settings/mfa/start", post(start))
        .route("/settings/mfa/confirm", post(confirm))
        .route("/settings/mfa/recovery", post(regenerate))
        .route("/settings/mfa/disable", post(disable))
}

// ------------------------------------------------------------------ pending logins

/// A login whose password was right and that waits for the second factor.
#[derive(Clone)]
struct Pending {
    user_id: i64,
    next: String,
    at: Instant,
    attempts: u32,
}

/// Logins between the password and the code, keyed by the SHA-256 of the cookie value. In
/// memory: a restart only means typing the password again.
#[derive(Default)]
pub struct PendingLogins {
    map: Mutex<HashMap<String, Pending>>,
}

impl PendingLogins {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pending>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new pending login; returns the cookie value, or None when too many are in progress.
    fn start(&self, user_id: i64, next: String) -> Option<String> {
        let mut m = self.lock();
        m.retain(|_, p| p.at.elapsed() < PENDING_TTL);
        if m.len() >= MAX_PENDING {
            return None;
        }
        let token = crate::crypto::random_token(32);
        m.insert(sha256_hex(token.as_bytes()), Pending { user_id, next, at: Instant::now(), attempts: 0 });
        Some(token)
    }

    fn get(&self, token: &str) -> Option<Pending> {
        let key = sha256_hex(token.as_bytes());
        let mut m = self.lock();
        match m.get(&key) {
            Some(p) if p.at.elapsed() < PENDING_TTL => Some(p.clone()),
            Some(_) => {
                m.remove(&key);
                None
            }
            None => None,
        }
    }

    fn finish(&self, token: &str) {
        self.lock().remove(&sha256_hex(token.as_bytes()));
    }

    /// Count a wrong code; false when that was the last allowed one (the login is dropped).
    fn wrong_code(&self, token: &str) -> bool {
        let key = sha256_hex(token.as_bytes());
        let mut m = self.lock();
        let Some(p) = m.get_mut(&key) else { return false };
        p.attempts += 1;
        if p.attempts >= MAX_ATTEMPTS {
            m.remove(&key);
            return false;
        }
        true
    }
}

fn mfa_cookie(value: &str, max_age: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{MFA_COOKIE}={value}; Path=/login/2fa; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}"
    ))
    .unwrap()
}

/// After a right password for a user with two-factor on: remember the login and ask for the
/// code. Neither a session nor the `auth.login` record exist until the code is right.
pub(super) fn begin(s: &AppState, user: &db::User, next: String) -> Response {
    let Some(token) = s.pending_2fa.start(user.id, next.clone()) else {
        let msg = "Too many logins in progress. Try again in a few minutes.".to_string();
        let mut r = render(LoginPage::new(s, Some(msg), next));
        *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        return r;
    };
    let mut r = Redirect::to("/login/2fa").into_response();
    r.headers_mut().append(header::SET_COOKIE, mfa_cookie(&token, PENDING_TTL.as_secs()));
    r
}

// ------------------------------------------------------------------ checking a factor

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Factor {
    Totp,
    Recovery,
}

impl Factor {
    fn as_str(self) -> &'static str {
        match self {
            Factor::Totp => "totp",
            Factor::Recovery => "recovery",
        }
    }
}

fn aad(user_id: i64) -> Vec<u8> {
    format!("totp:{user_id}").into_bytes()
}

/// Check a 6-digit code or a recovery code for a user with two-factor on. A right answer is
/// spent: the same code or recovery code never works twice.
async fn second_factor(s: &AppState, user_id: i64, input: &str) -> anyhow::Result<Option<Factor>> {
    if input.len() > MAX_INPUT {
        return Ok(None);
    }
    let Some(t) = db::totp_get(&s.db, user_id).await?.filter(|t| t.enabled_at.is_some()) else {
        return Ok(None);
    };
    if totp::looks_like_code(input) {
        let secret = s.vault.open_aad(&t.secret_enc, &aad(user_id))?;
        if let Some(step) = totp::verify(&secret, input, db::now(), t.last_step)
            && db::totp_use_step(&s.db, user_id, step).await?
        {
            return Ok(Some(Factor::Totp));
        }
        return Ok(None);
    }
    if let Some(code) = totp::normalize_recovery(input)
        && db::recovery_use(&s.db, user_id, &sha256_hex(code.as_bytes())).await?
    {
        return Ok(Some(Factor::Recovery));
    }
    Ok(None)
}

// ------------------------------------------------------------------ second login step

#[derive(Template)]
#[template(path = "web/login_2fa.html")]
struct SecondStepPage {
    ctx: Ctx,
    error: Option<String>,
}

fn second_step_render(error: Option<String>, status: StatusCode) -> Response {
    let mut r = render(SecondStepPage { ctx: Ctx::anon("login"), error });
    *r.status_mut() = status;
    r
}

/// Back to the password form, forgetting the pending login.
fn restart(s: &AppState, msg: &str) -> Response {
    let mut r = render(LoginPage::new(s, Some(msg.to_string()), "/".into()));
    *r.status_mut() = StatusCode::UNAUTHORIZED;
    r.headers_mut().append(header::SET_COOKIE, mfa_cookie("", 0));
    r
}

async fn second_step_page(State(s): State<AppState>, headers: HeaderMap) -> Response {
    match cookie_value(&headers, MFA_COOKIE).and_then(|t| s.pending_2fa.get(&t)) {
        Some(_) => second_step_render(None, StatusCode::OK),
        None => Redirect::to("/login").into_response(),
    }
}

#[derive(Deserialize)]
struct CodeForm {
    code: String,
}

async fn second_step(
    State(s): State<AppState>,
    crate::clientip::MaybeClientIp(ip): crate::clientip::MaybeClientIp,
    headers: HeaderMap,
    Form(f): Form<CodeForm>,
) -> WebResult {
    let expired = "This login expired. Enter your password again.";
    let Some(token) = cookie_value(&headers, MFA_COOKIE) else { return Ok(restart(&s, expired)) };
    let Some(p) = s.pending_2fa.get(&token) else { return Ok(restart(&s, expired)) };
    let user = match db::get_user(&s.db, p.user_id).await? {
        Some(u) if !u.disabled => u,
        _ => {
            s.pending_2fa.finish(&token);
            return Ok(restart(&s, "Wrong username or password."));
        }
    };
    let name = user.username.clone();
    if let Err(wait) = s.login_limiter.check(ip, &name) {
        audit::record(
            &s.db,
            &Actor::web(&name, ip),
            "auth.login",
            Some(&name),
            Outcome::Denied,
            json!({ "method": "password", "reason": "rate limited" }),
        )
        .await;
        let mut r = second_step_render(
            Some(format!("Too many failed logins. Try again in {wait} seconds.")),
            StatusCode::TOO_MANY_REQUESTS,
        );
        r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(wait));
        return Ok(r);
    }
    match second_factor(&s, user.id, f.code.trim()).await? {
        Some(factor) => {
            s.pending_2fa.finish(&token);
            s.login_limiter.succeeded(&name);
            let detail = json!({ "method": "password", "mfa": factor.as_str() });
            let mut r = open_session(&s, &user, ip, &p.next, detail, "totp").await?;
            r.headers_mut().append(header::SET_COOKIE, mfa_cookie("", 0));
            if factor == Factor::Recovery {
                let left = db::recovery_left(&s.db, user.id).await?;
                audit::record(
                    &s.db,
                    &Actor::web(&name, ip),
                    "mfa.recovery_used",
                    Some(&name),
                    Outcome::Ok,
                    json!({ "left": left }),
                )
                .await;
            }
            Ok(r)
        }
        None => {
            s.login_limiter.failed(ip, &name);
            audit::record(
                &s.db,
                &Actor::web(&name, ip),
                "auth.login",
                Some(&name),
                Outcome::Failed,
                json!({ "method": "password", "reason": "mfa" }),
            )
            .await;
            if !s.pending_2fa.wrong_code(&token) {
                return Ok(restart(&s, "Too many wrong codes. Enter your password again."));
            }
            Ok(second_step_render(Some("Wrong code.".into()), StatusCode::UNAUTHORIZED))
        }
    }
}

// ------------------------------------------------------------------ settings

/// What the two-factor card on the settings page shows.
#[derive(Default)]
pub struct MfaCard {
    /// The user has a password (two-factor protects password logins only).
    pub available: bool,
    pub enabled_since: Option<String>,
    pub recovery_left: i64,
    /// Enrolment in progress: the QR code (inline SVG) and the secret in base32.
    pub enrol: Option<(String, String)>,
    /// New recovery codes, shown once.
    pub new_codes: Vec<String>,
}

impl MfaCard {
    pub(super) async fn load(s: &AppState, u: &WebUser) -> anyhow::Result<Self> {
        let mut c = MfaCard { available: u.has_password(), ..Default::default() };
        if let Some(t) = db::totp_get(&s.db, u.id).await?
            && let Some(at) = t.enabled_at
        {
            c.enabled_since = Some(db::fmt_date(at));
            c.recovery_left = db::recovery_left(&s.db, u.id).await?;
        }
        Ok(c)
    }
}

fn enrol_view(s: &AppState, u: &WebUser, secret: &[u8]) -> anyhow::Result<(String, String)> {
    let issuer = format!("Notario ({})", s.cfg.hostname);
    let uri = totp::otpauth_uri(&issuer, &u.name, secret);
    Ok((totp::qr_svg(&uri)?, totp::secret_base32(secret)))
}

async fn page(s: &AppState, u: &WebUser, kind: &str, msg: &str, edit: impl FnOnce(&mut MfaCard)) -> WebResult {
    let mut card = MfaCard::load(s, u).await?;
    edit(&mut card);
    settings_with(s, u, Ctx::new(u, "").flash(kind, msg), card).await
}

fn new_codes() -> (Vec<String>, Vec<String>) {
    let codes = totp::new_recovery_codes();
    let hashes = codes.iter().map(|c| sha256_hex(totp::normalize_recovery(c).unwrap_or_default().as_bytes())).collect();
    (codes, hashes)
}

#[derive(Deserialize)]
struct StartForm {
    csrf: String,
    password: String,
}

async fn start(State(s): State<AppState>, u: WebUser, Form(f): Form<StartForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    if !u.has_password() {
        return page(&s, &u, "err", "Your account logs in through single sign-on; MFA is up to your provider.", |_| {})
            .await;
    }
    if !verify_password(&f.password, &u.password_hash) {
        return page(&s, &u, "err", "Password is wrong.", |_| {}).await;
    }
    let secret = totp::new_secret();
    let sealed = s.vault.seal_aad(&secret, &aad(u.id))?;
    if !db::totp_start(&s.db, u.id, &sealed).await? {
        return page(&s, &u, "err", "Two-factor login is already on.", |_| {}).await;
    }
    let view = enrol_view(&s, &u, &secret)?;
    page(&s, &u, "ok", "Scan the QR code with your authenticator app, then enter the code it shows.", |c| {
        c.enrol = Some(view)
    })
    .await
}

#[derive(Deserialize)]
struct ConfirmForm {
    csrf: String,
    code: String,
}

async fn confirm(State(s): State<AppState>, u: WebUser, Form(f): Form<ConfirmForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let Some(t) = db::totp_get(&s.db, u.id).await?.filter(|t| t.enabled_at.is_none()) else {
        return page(&s, &u, "err", "No setup in progress. Start again.", |_| {}).await;
    };
    let secret = s.vault.open_aad(&t.secret_enc, &aad(u.id))?;
    let step = (f.code.len() <= MAX_INPUT).then(|| totp::verify(&secret, &f.code, db::now(), t.last_step)).flatten();
    let Some(step) = step else {
        let view = enrol_view(&s, &u, &secret)?;
        let msg = "Wrong code. Check that the clock on your phone is right, and try the next code.";
        return page(&s, &u, "err", msg, |c| c.enrol = Some(view)).await;
    };
    let (codes, hashes) = new_codes();
    if !db::totp_enable(&s.db, u.id, step, &hashes).await? {
        return page(&s, &u, "err", "No setup in progress. Start again.", |_| {}).await;
    }
    db::set_session_auth(&s.db, &u.token_hash, "totp").await?;
    audit::record(&s.db, &u.actor(), "mfa.enroll", Some(&u.name), Outcome::Ok, json!({})).await;
    // Rebuild the user: this session now counts as two-factor (administrator rights).
    let u = u.refresh(&s).await.unwrap_or(u);
    page(&s, &u, "ok", "Two-factor login is on. Save the recovery codes below now.", |c| c.new_codes = codes).await
}

/// A code typed on the settings page, under the login rate limit: a stolen session must not
/// be a way to guess codes. `Err` is the message to show.
async fn settings_factor(s: &AppState, u: &WebUser, input: &str) -> anyhow::Result<Result<Factor, String>> {
    if let Err(wait) = s.login_limiter.check(u.ip, &u.name) {
        return Ok(Err(format!("Too many wrong codes. Try again in {wait} seconds.")));
    }
    match second_factor(s, u.id, input.trim()).await? {
        Some(f) => Ok(Ok(f)),
        None => {
            s.login_limiter.failed(u.ip, &u.name);
            Ok(Err("Wrong code.".into()))
        }
    }
}

async fn regenerate(State(s): State<AppState>, u: WebUser, Form(f): Form<ConfirmForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    if let Err(msg) = settings_factor(&s, &u, &f.code).await? {
        return page(&s, &u, "err", &msg, |_| {}).await;
    }
    let (codes, hashes) = new_codes();
    db::recovery_replace(&s.db, u.id, &hashes).await?;
    audit::record(&s.db, &u.actor(), "mfa.recovery_regenerate", Some(&u.name), Outcome::Ok, json!({})).await;
    page(&s, &u, "ok", "New recovery codes. The old ones no longer work.", |c| c.new_codes = codes).await
}

#[derive(Deserialize)]
struct DisableForm {
    csrf: String,
    password: String,
    code: String,
}

async fn disable(State(s): State<AppState>, u: WebUser, Form(f): Form<DisableForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    if !verify_password(&f.password, &u.password_hash) {
        return page(&s, &u, "err", "Password is wrong.", |_| {}).await;
    }
    if let Err(msg) = settings_factor(&s, &u, &f.code).await? {
        return page(&s, &u, "err", &msg, |_| {}).await;
    }
    db::totp_delete(&s.db, u.id).await?;
    db::downgrade_sessions(&s.db, u.id).await?;
    audit::record(&s.db, &u.actor(), "mfa.disable", Some(&u.name), Outcome::Ok, json!({})).await;
    let u = u.refresh(&s).await.unwrap_or(u);
    page(&s, &u, "ok", "Two-factor login is off.", |_| {}).await
}
