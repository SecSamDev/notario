//! `/signing`: managed code-signing keys in the web UI. Administrators create and retire keys
//! and switch the approval requirement; team members see their team's keys. Everything goes
//! through [`crate::codesign`], like the CLI.

use super::{Ctx, WebResult, WebUser, render};
use crate::codesign::{self, Backend, CreateParams};
use crate::config::KeyBackend;
use crate::db::{self, SigningKeyRow};
use crate::error::ServiceError;
use crate::state::AppState;
use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use notario_core::KeyAlgorithm;
use serde::Deserialize;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/signing", get(page).post(create))
        .route("/signing/{name}", get(key_page))
        .route("/signing/{name}/approval", post(approval))
        .route("/signing/{name}/retire", post(retire))
}

/// A key as the list and the detail page show it.
pub struct KeyView {
    pub name: String,
    pub team: String,
    pub key_type: String,
    pub place: String,
    pub approval: bool,
    pub cert_serial: String,
    pub cert_subject: String,
    pub cert_expires: String,
    pub cert_status: String,
    pub created: String,
    pub created_by: String,
    pub retired: Option<String>,
}

async fn view(s: &AppState, k: &SigningKeyRow) -> KeyView {
    let cert = db::get_cert(&s.db, &k.cert_serial).await.ok().flatten();
    KeyView {
        name: k.name.clone(),
        team: k.team_name.clone().unwrap_or_else(|| "administrators only".into()),
        key_type: k.key_type.clone(),
        place: codesign::describe(k),
        approval: k.require_approval,
        cert_serial: k.cert_serial.clone(),
        cert_subject: cert.as_ref().map(|c| c.subject.clone()).unwrap_or_default(),
        cert_expires: cert.as_ref().map(|c| db::fmt_date(c.not_after)).unwrap_or_default(),
        cert_status: cert.as_ref().map(|c| c.status().as_str().to_string()).unwrap_or_default(),
        created: db::fmt_ts(k.created_at),
        created_by: k.created_by.clone(),
        retired: k.retired_at.map(db::fmt_ts),
    }
}

/// Keys this user may see: all for administrators, their teams' keys for members.
async fn visible(s: &AppState, u: &WebUser) -> Result<Vec<SigningKeyRow>, ServiceError> {
    if u.principal.admin {
        return Ok(db::list_signing_keys(&s.db, None).await?);
    }
    let teams: Vec<i64> = u.memberships.iter().map(|m| m.team.id).collect();
    Ok(db::list_signing_keys(&s.db, Some(&teams)).await?)
}

fn can_see(u: &WebUser, k: &SigningKeyRow) -> bool {
    u.principal.admin || k.team_id.is_some_and(|t| u.memberships.iter().any(|m| m.team.id == t))
}

#[derive(Deserialize, Default, Clone)]
pub struct CreateForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub team: String,
    #[serde(default)]
    pub cn: String,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub days: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub store: String,
    pub approval: Option<String>,
}

#[derive(Template)]
#[template(path = "web/signing.html")]
struct SigningPage {
    ctx: Ctx,
    keys: Vec<KeyView>,
    /// Administrators get the create form.
    teams: Vec<(String, String)>,
    form: CreateForm,
    org_default: String,
    /// The intermediate is on a token, so keys can go there too.
    token_available: bool,
}

async fn render_page(s: &AppState, u: &WebUser, ctx: Ctx, form: CreateForm) -> WebResult {
    let mut keys = Vec::new();
    for k in visible(s, u).await.map_err(|e| u.err(e))? {
        keys.push(view(s, &k).await);
    }
    let teams = if u.principal.admin {
        db::list_teams(&s.db).await?.into_iter().map(|t| (t.id.to_string(), t.name)).collect()
    } else {
        Vec::new()
    };
    Ok(render(SigningPage {
        ctx,
        keys,
        teams,
        form,
        org_default: s.ca.info().organization.clone().unwrap_or_default(),
        token_available: s.cfg.keys.intermediate.backend == KeyBackend::Pkcs11,
    }))
}

async fn page(State(s): State<AppState>, u: WebUser) -> WebResult {
    let ctx = Ctx::new(&u, "signing");
    let form = CreateForm { days: "730".into(), key_type: "rsa3072".into(), ..Default::default() };
    render_page(&s, &u, ctx, form).await
}

async fn create(State(s): State<AppState>, u: WebUser, Form(f): Form<CreateForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "create a signing key").await?;
    let fail = |msg: String, f: CreateForm| {
        let (s, u) = (s.clone(), u.clone());
        async move { render_page(&s, &u, Ctx::new(&u, "signing").flash("err", msg), f).await }
    };
    let days = match f.days.trim() {
        "" => 730,
        d => match d.parse::<u32>() {
            Ok(d) => d,
            Err(_) => return fail("Days must be a whole number.".into(), f).await,
        },
    };
    let key_type = match f.key_type.parse::<KeyAlgorithm>() {
        Ok(k) => k,
        Err(e) => return fail(e.to_string(), f).await,
    };
    let team_id = match f.team.trim() {
        "" => None,
        t => match t.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => return fail("Unknown team.".into(), f).await,
        },
    };
    let backend = if f.store == "token" {
        if s.cfg.keys.intermediate.backend != KeyBackend::Pkcs11 {
            return fail("The intermediate is not on a token, so there is no token to use.".into(), f).await;
        }
        Backend::Token(crate::config::KeyConfig { key_label: None, ..s.cfg.keys.intermediate.clone() })
    } else {
        Backend::File
    };
    let name = f.name.trim().to_string();
    let p = CreateParams {
        common_name: if f.cn.trim().is_empty() { name.clone() } else { f.cn.trim().to_string() },
        organization: Some(f.org.trim().to_string()).filter(|o| !o.is_empty()),
        name: name.clone(),
        team_id,
        days,
        key_type,
        backend,
        require_approval: f.approval.is_some(),
    };
    let requested_by = u.actor().who;
    match codesign::create(&s, p, u.origin(&requested_by)).await {
        Ok(k) => Ok(Redirect::to(&format!("/signing/{}", k.name)).into_response()),
        Err(e @ (ServiceError::BadRequest(_) | ServiceError::Forbidden(_) | ServiceError::NotFound(_))) => {
            fail(e.to_string(), f).await
        }
        Err(e) => Err(u.err(e)),
    }
}

#[derive(Template)]
#[template(path = "web/signing_key.html")]
struct KeyPage {
    ctx: Ctx,
    k: KeyView,
}

async fn load(s: &AppState, u: &WebUser, name: &str) -> Result<SigningKeyRow, super::WebError> {
    match db::signing_key_by_name(&s.db, name).await? {
        Some(k) if can_see(u, &k) => Ok(k),
        // Keys of other teams look like they don't exist.
        _ => Err(u.err(ServiceError::not_found(format!("no signing key named '{name}'")))),
    }
}

async fn key_page(State(s): State<AppState>, u: WebUser, Path(name): Path<String>) -> WebResult {
    let k = load(&s, &u, &name).await?;
    Ok(render(KeyPage { ctx: Ctx::new(&u, "signing"), k: view(&s, &k).await }))
}

#[derive(Deserialize)]
struct ApprovalForm {
    csrf: String,
    approval: Option<String>,
}

async fn approval(
    State(s): State<AppState>,
    u: WebUser,
    Path(name): Path<String>,
    Form(f): Form<ApprovalForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    load(&s, &u, &name).await?;
    u.require_admin(&s, "change a signing key").await?;
    let k = codesign::set_approval(&s, &name, f.approval.is_some(), &u.actor()).await.map_err(|e| u.err(e))?;
    let msg = if k.require_approval {
        "Signatures now need a second person's approval."
    } else {
        "Approval is no longer required."
    };
    Ok(render(KeyPage { ctx: Ctx::new(&u, "signing").flash("ok", msg), k: view(&s, &k).await }))
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn retire(State(s): State<AppState>, u: WebUser, Path(name): Path<String>, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    load(&s, &u, &name).await?;
    u.require_admin(&s, "retire a signing key").await?;
    let k = codesign::retire(&s, &name, &u.actor()).await.map_err(|e| u.err(e))?;
    let msg = "Retired: the key can no longer sign and its certificate is revoked.";
    Ok(render(KeyPage { ctx: Ctx::new(&u, "signing").flash("ok", msg), k: view(&s, &k).await }))
}
