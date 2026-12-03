//! Single sign-on: `/login/oidc` starts a login at the OpenID Connect provider,
//! `/auth/callback` finishes it (protocol in oidc.rs).
//!
//! Accounts are matched on the provider's subject (`sub`), never on the username. The first
//! SSO login creates the account (without a usable password); if a local account already has
//! that name, the login is refused until an administrator links the two with
//! `notario-server user link-oidc`. `oidc.admin_group` decides the administrator flag at
//! every login; team memberships are managed in notario. Local passwords stay for
//! break-glass accounts.

use super::{LoginPage, NextQuery, WebResult, cookie_value, open_session, render, safe_next, urlencode};
use crate::audit::{self, Actor, Outcome};
use crate::config::OidcConfig;
use crate::db;
use crate::oidc::{self, Identity};
use crate::state::AppState;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::json;
use std::net::IpAddr;

/// Ties the callback to the browser that started the login.
const BINDING_COOKIE: &str = "notario_oidc";

pub fn router() -> Router<AppState> {
    Router::new().route("/login/oidc", get(start)).route("/auth/callback", get(callback))
}

fn binding_cookie(value: &str, max_age: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{BINDING_COOKIE}={value}; Path=/auth/callback; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}"
    ))
    .unwrap()
}

/// The login page again, with an error.
fn login_error(s: &AppState, status: StatusCode, msg: String, next: String) -> Response {
    let mut r = render(LoginPage::new(s, Some(msg), next));
    *r.status_mut() = status;
    r
}

fn sso_error(s: &AppState, e: &oidc::Error, next: String) -> Response {
    let status = match e {
        oidc::Error::Refused(_) => StatusCode::BAD_REQUEST,
        oidc::Error::Provider(_) => StatusCode::BAD_GATEWAY,
    };
    if let oidc::Error::Provider(m) = e {
        tracing::warn!("single sign-on: {m}");
    }
    login_error(s, status, format!("Single sign-on failed: {e}"), next)
}

/// `host[:port]` the browser used.
fn request_host<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<&'a str> {
    uri.authority().map(|a| a.as_str()).or_else(|| headers.get(header::HOST).and_then(|h| h.to_str().ok()))
}

async fn start(State(s): State<AppState>, uri: Uri, headers: HeaderMap, Query(q): Query<NextQuery>) -> Response {
    let Some(p) = &s.oidc else { return StatusCode::NOT_FOUND.into_response() };
    let next = safe_next(q.next.as_deref());
    // Cookies are per host: start on the host the provider will send the browser back to
    // (e.g. a visit to an alias name moves to the main one first).
    if let Ok(cb) = url::Url::parse(p.redirect_url()) {
        let canonical = match cb.port() {
            Some(port) => format!("{}:{port}", cb.host_str().unwrap_or_default()),
            None => cb.host_str().unwrap_or_default().to_string(),
        };
        if request_host(&uri, &headers).is_some_and(|h| !h.eq_ignore_ascii_case(&canonical)) {
            let origin = cb.origin().ascii_serialization();
            return Redirect::to(&format!("{origin}/login/oidc?next={}", urlencode(&next))).into_response();
        }
    }
    match p.start(next.clone()).await {
        Ok(started) => {
            let mut r = Redirect::to(&started.url).into_response();
            r.headers_mut().append(header::SET_COOKIE, binding_cookie(&started.binding, 600));
            r
        }
        Err(e) => sso_error(&s, &e, next),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(s): State<AppState>,
    crate::clientip::MaybeClientIp(ip): crate::clientip::MaybeClientIp,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> WebResult {
    let Some(p) = &s.oidc else { return Ok(StatusCode::NOT_FOUND.into_response()) };
    let fail = |r: Response| -> WebResult {
        let mut r = r;
        r.headers_mut().append(header::SET_COOKIE, binding_cookie("", 0));
        Ok(r)
    };
    if let Some(err) = q.error {
        // The provider refused (the user cancelled, or is not allowed to use this client).
        let err: String = err.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect();
        audit::record(
            &s.db,
            &Actor::web("-", ip),
            "auth.login",
            None,
            Outcome::Failed,
            json!({ "method": "oidc", "reason": format!("provider: {err}") }),
        )
        .await;
        return fail(login_error(
            &s,
            StatusCode::FORBIDDEN,
            format!("The sign-on provider refused: {err}."),
            "/".into(),
        ));
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return fail(login_error(&s, StatusCode::BAD_REQUEST, "Incomplete sign-on answer.".into(), "/".into()));
    };
    let binding = cookie_value(&headers, BINDING_COOKIE);
    let id = match p.finish(&state, &code, binding.as_deref()).await {
        Ok(id) => id,
        Err(e) => {
            audit::record(
                &s.db,
                &Actor::web("-", ip),
                "auth.login",
                None,
                Outcome::Failed,
                json!({ "method": "oidc", "reason": e.to_string() }),
            )
            .await;
            return fail(sso_error(&s, &e, "/".into()));
        }
    };
    match provision(&s.db, &s.cfg.oidc, &id, ip).await? {
        Ok(user) => {
            let mut r =
                open_session(&s, &user, ip, &id.next, json!({ "method": "oidc", "sub": id.sub }), "oidc").await?;
            r.headers_mut().append(header::SET_COOKIE, binding_cookie("", 0));
            Ok(r)
        }
        Err(refusal) => {
            let who = id.username.clone().unwrap_or_else(|| "-".into());
            audit::record(
                &s.db,
                &Actor::web(&who, ip),
                "auth.login",
                Some(&who),
                Outcome::Denied,
                json!({ "method": "oidc", "sub": id.sub, "reason": refusal.reason }),
            )
            .await;
            fail(login_error(&s, StatusCode::FORBIDDEN, refusal.message, "/".into()))
        }
    }
}

/// Why an authenticated SSO user may not log in.
#[derive(Debug)]
pub(super) struct Refusal {
    /// Shown to the user.
    message: String,
    /// Recorded in the audit log.
    reason: &'static str,
}

fn refuse(reason: &'static str, message: impl Into<String>) -> Refusal {
    Refusal { message: message.into(), reason }
}

/// Find or create the notario user for an SSO identity and apply the admin group.
/// The outer error is internal (database); the inner one a refusal to show.
pub(super) async fn provision(
    db: &db::Db,
    cfg: &OidcConfig,
    id: &Identity,
    ip: Option<IpAddr>,
) -> anyhow::Result<Result<db::User, Refusal>> {
    let admin = id.groups.iter().any(|g| g == &cfg.admin_group);
    if !admin && !id.groups.iter().any(|g| g == &cfg.user_group) {
        return Ok(Err(refuse(
            "not in group",
            format!("Your account is not allowed to use Notario (it needs the {} group).", cfg.user_group),
        )));
    }
    if let Some(u) = db::user_by_oidc_sub(db, &id.sub).await? {
        if u.disabled {
            return Ok(Err(refuse("disabled", "Your Notario account is disabled.")));
        }
        if u.is_admin != admin {
            if db::set_user_admin(db, u.id, admin).await? {
                audit::record(
                    db,
                    &Actor::web(&u.username, ip),
                    "user.admin",
                    Some(&u.username),
                    Outcome::Ok,
                    json!({ "admin": admin, "source": "oidc", "group": cfg.admin_group }),
                )
                .await;
            } else {
                tracing::warn!("{} left {} but is the last enabled administrator; kept", u.username, cfg.admin_group);
            }
        }
        return Ok(Ok(db::get_user(db, u.id).await?.unwrap_or(u)));
    }
    let Some(name) = id.username.as_deref() else {
        return Ok(Err(refuse("no username", "The sign-on provider did not send a username (preferred_username).")));
    };
    if let Err(e) = db::validate_username(name) {
        return Ok(Err(refuse("bad username", format!("Your username cannot be used in Notario: {e}."))));
    }
    if db::user_by_name(db, name).await?.is_some() {
        return Ok(Err(refuse(
            "name taken",
            format!(
                "A local Notario account named {name} already exists. An administrator can link it to your \
                 sign-on account on the server: notario-server user link-oidc {name} {}",
                id.sub
            ),
        )));
    }
    let uid = db::create_oidc_user(db, name, &id.sub, admin).await?;
    audit::record(
        db,
        &Actor::web(name, ip),
        "user.create",
        Some(name),
        Outcome::Ok,
        json!({ "admin": admin, "source": "oidc", "sub": id.sub }),
    )
    .await;
    let user = db::get_user(db, uid).await?.ok_or_else(|| anyhow::anyhow!("user {name} vanished"))?;
    Ok(Ok(user))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn mem_db() -> db::Db {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        pool
    }

    fn ident(sub: &str, name: &str, groups: &[&str]) -> Identity {
        Identity {
            sub: sub.into(),
            username: Some(name.into()),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            next: "/".into(),
        }
    }

    fn cfg() -> OidcConfig {
        OidcConfig { enabled: true, issuer: "https://auth.example.lan".into(), ..OidcConfig::default() }
    }

    async fn login(db: &db::Db, id: &Identity) -> Result<db::User, Refusal> {
        provision(db, &cfg(), id, None).await.unwrap()
    }

    #[tokio::test]
    async fn first_login_creates_a_user_without_password() {
        let db = mem_db().await;
        let u = login(&db, &ident("s-1", "sam", &["notario-users"])).await.unwrap();
        assert_eq!((u.username.as_str(), u.is_admin, u.oidc_sub.as_deref()), ("sam", false, Some("s-1")));
        assert!(!u.has_password());
        assert!(!crate::crypto::verify_password("", &u.password_hash));
        assert!(!crate::crypto::verify_password("!oidc", &u.password_hash));
        // Next login finds the same user by subject, even if the provider renamed them.
        let again = login(&db, &ident("s-1", "samuel", &["notario-users"])).await.unwrap();
        assert_eq!((again.id, again.username.as_str()), (u.id, "sam"));
    }

    #[tokio::test]
    async fn admin_flag_follows_the_group() {
        let db = mem_db().await;
        // Another admin exists, so sam can be demoted again.
        db::create_user(&db, "admin", "hash", true).await.unwrap();
        let u = login(&db, &ident("s-1", "sam", &["notario-admins"])).await.unwrap();
        assert!(u.is_admin);
        let u = login(&db, &ident("s-1", "sam", &["notario-users"])).await.unwrap();
        assert!(!u.is_admin);
        let u = login(&db, &ident("s-1", "sam", &["notario-admins", "other"])).await.unwrap();
        assert!(u.is_admin);
        // The local admin is never touched.
        assert!(db::user_by_name(&db, "admin").await.unwrap().unwrap().is_admin);
    }

    #[tokio::test]
    async fn the_last_admin_is_not_demoted_by_a_group_change() {
        let db = mem_db().await;
        let u = login(&db, &ident("s-1", "sam", &["notario-admins"])).await.unwrap();
        assert!(u.is_admin);
        let u = login(&db, &ident("s-1", "sam", &["notario-users"])).await.unwrap();
        assert!(u.is_admin, "sam is the only admin left");
    }

    #[tokio::test]
    async fn refusals() {
        let db = mem_db().await;
        let r = login(&db, &ident("s-1", "sam", &["other"])).await.unwrap_err();
        assert_eq!(r.reason, "not in group");
        assert!(db::user_by_name(&db, "sam").await.unwrap().is_none(), "no account for refused users");

        let mut nameless = ident("s-2", "x", &["notario-users"]);
        nameless.username = None;
        assert_eq!(login(&db, &nameless).await.unwrap_err().reason, "no username");
        assert_eq!(
            login(&db, &ident("s-3", "bad name!", &["notario-users"])).await.unwrap_err().reason,
            "bad username"
        );

        // A local account with the same name is never taken over.
        db::create_user(&db, "admin", "hash", true).await.unwrap();
        let r = login(&db, &ident("s-4", "admin", &["notario-admins"])).await.unwrap_err();
        assert_eq!(r.reason, "name taken");
        assert!(r.message.contains("link-oidc admin s-4"), "{}", r.message);
        // Once an administrator links them, the login works.
        let a = db::user_by_name(&db, "admin").await.unwrap().unwrap();
        db::set_oidc_sub(&db, a.id, Some("s-4")).await.unwrap();
        let u = login(&db, &ident("s-4", "admin", &["notario-admins"])).await.unwrap();
        assert_eq!(u.id, a.id);
        assert!(u.has_password(), "linking keeps the break-glass password");

        // Disabled in notario wins over the provider.
        let sam = login(&db, &ident("s-5", "sam", &["notario-users"])).await.unwrap();
        db::set_user_disabled(&db, sam.id, true).await.unwrap();
        assert_eq!(login(&db, &ident("s-5", "sam", &["notario-users"])).await.unwrap_err().reason, "disabled");
    }

    #[tokio::test]
    async fn a_subject_links_to_one_user_only() {
        let db = mem_db().await;
        let a = db::create_user(&db, "a", "hash", false).await.unwrap();
        let b = db::create_user(&db, "b", "hash", false).await.unwrap();
        db::set_oidc_sub(&db, a, Some("s-1")).await.unwrap();
        assert!(db::set_oidc_sub(&db, b, Some("s-1")).await.is_err());
        db::set_oidc_sub(&db, a, None).await.unwrap();
        db::set_oidc_sub(&db, b, Some("s-1")).await.unwrap();
    }
}
