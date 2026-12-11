//! `/external`: certificates from other CAs (see [`crate::external`]). Listed under Endpoints,
//! where most of them are found.

use super::{CsrfForm, Ctx, WebResult, WebUser, render};
use crate::audit::{self, Outcome};
use crate::error::ServiceError;
use crate::external::{self, ExternalCert};
use crate::scope::Scope;
use crate::state::AppState;
use askama::Template;
use axum::Form;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/external", get(page).post(import))
        .route("/external/{sha256}", get(detail))
        .route("/external/{sha256}/mute", post(mute))
        .route("/external/{sha256}/delete", post(remove))
}

#[derive(Template)]
#[template(path = "web/external.html")]
struct ExternalPage {
    ctx: Ctx,
    certs: Vec<ExternalCert>,
    expiring: usize,
    muted: usize,
}

#[derive(Deserialize, Default)]
struct PageQuery {
    imported: Option<String>,
    deleted: Option<String>,
}

async fn page(State(s): State<AppState>, u: WebUser, Query(q): Query<PageQuery>) -> WebResult {
    let p = &u.principal;
    let certs: Vec<ExternalCert> = external::list(&s.db)
        .await?
        .into_iter()
        .filter(|x| x.visible_to(p, Scope::Read))
        .map(|mut x| {
            x.manageable = x.manageable_by(p);
            x
        })
        .collect();
    let expiring = certs.iter().filter(|x| !x.muted && x.status() != "valid").count();
    let muted = certs.iter().filter(|x| x.muted).count();
    let mut ctx = Ctx::new(&u, "endpoints");
    if q.imported.is_some() {
        ctx = ctx.flash("ok", "Certificate imported. Its expiry is now tracked.");
    } else if q.deleted.is_some() {
        ctx = ctx.flash("ok", "Certificate removed from the inventory.");
    }
    Ok(render(ExternalPage { ctx, certs, expiring, muted }))
}

#[derive(Template)]
#[template(path = "web/external_cert.html")]
struct DetailPage {
    ctx: Ctx,
    x: ExternalCert,
    names: Vec<String>,
    endpoints: Vec<(String, i64)>,
}

/// A certificate the user may see; others look like they don't exist.
async fn visible(s: &AppState, u: &WebUser, sha256: &str) -> Result<ExternalCert, super::WebError> {
    match external::get(&s.db, sha256).await? {
        Some(mut x) if x.visible_to(&u.principal, Scope::Read) => {
            x.manageable = x.manageable_by(&u.principal);
            Ok(x)
        }
        _ => Err(u.err(ServiceError::not_found("no such external certificate"))),
    }
}

async fn manageable(s: &AppState, u: &WebUser, sha256: &str, what: &str) -> Result<ExternalCert, super::WebError> {
    let x = visible(s, u, sha256).await?;
    if !x.manageable {
        let e = ServiceError::forbidden(format!("you may not {what}: some of its names are outside your teams' names"));
        return Err(u.denied(s, e, what).await);
    }
    Ok(x)
}

async fn detail(State(s): State<AppState>, u: WebUser, Path(sha256): Path<String>) -> WebResult {
    let x = visible(&s, &u, &sha256).await?;
    let endpoints = external::endpoints_of(&s.db, &x.sha256).await?;
    let names = x.names();
    Ok(render(DetailPage { ctx: Ctx::new(&u, "endpoints"), x, names, endpoints }))
}

#[derive(Deserialize)]
struct ImportForm {
    csrf: String,
    pem: String,
    #[serde(default)]
    note: String,
}

async fn import(State(s): State<AppState>, u: WebUser, Form(f): Form<ImportForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let der = external::parse_pem(&f.pem).map_err(|e| u.err(ServiceError::bad(e)))?;
    let note = external::clean_note(&f.note).map_err(|e| u.err(ServiceError::bad(e)))?;
    let info = notario_core::inspect::parse_der(&der)
        .map_err(|e| u.err(ServiceError::bad(format!("not a certificate: {e}"))))?;
    let names = if info.sans.is_empty() { vec![info.common_name.clone()] } else { info.sans.clone() };
    let p = &u.principal;
    if !(p.sees_everything(Scope::Issue)
        || (!names.is_empty() && names.iter().all(|n| p.name_allowed(Scope::Issue, n))))
    {
        let e = ServiceError::forbidden("some of its names are outside the names your teams may manage");
        return Err(u.denied(&s, e, "import an external certificate").await);
    }
    let (row, new) = external::upsert(&s.db, &der, "import", &u.actor().who)
        .await
        .map_err(|e| u.err(ServiceError::bad(format!("{e:#}"))))?;
    if note.is_some() {
        external::set_note(&s.db, &row.sha256, note.as_deref()).await?;
    }
    audit::record(
        &s.db,
        &u.actor(),
        "external.import",
        Some(&row.sha256),
        Outcome::Ok,
        json!({ "subject": row.subject, "issuer": row.issuer, "new": new }),
    )
    .await;
    Ok(Redirect::to("/external?imported=1").into_response())
}

#[derive(Deserialize)]
struct MuteForm {
    csrf: String,
    muted: String,
}

async fn mute(State(s): State<AppState>, u: WebUser, Path(sha256): Path<String>, Form(f): Form<MuteForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let x = manageable(&s, &u, &sha256, "mute an external certificate").await?;
    let muted = f.muted == "1";
    external::set_muted(&s.db, &x.sha256, muted).await?;
    let action = if muted { "external.mute" } else { "external.unmute" };
    audit::record(&s.db, &u.actor(), action, Some(&x.sha256), Outcome::Ok, json!({ "subject": x.subject })).await;
    Ok(Redirect::to(&format!("/external/{}", x.sha256)).into_response())
}

async fn remove(
    State(s): State<AppState>,
    u: WebUser,
    Path(sha256): Path<String>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let x = manageable(&s, &u, &sha256, "delete an external certificate").await?;
    external::delete(&s.db, &x.sha256).await?;
    audit::record(&s.db, &u.actor(), "external.delete", Some(&x.sha256), Outcome::Ok, json!({ "subject": x.subject }))
        .await;
    Ok(Redirect::to("/external?deleted=1").into_response())
}
