//! Certificates from other CAs (see [`crate::external`]).

use super::{ApiCaller, rfc3339};
use crate::audit::{self, Outcome};
use crate::error::{ServiceError, ServiceResult};
use crate::external::{self, ExternalCert};
use crate::scope::Scope;
use crate::state::AppState;
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/external", get(list).post(import))
        .route("/external/{sha256}", get(show).delete(remove))
        .route("/external/{sha256}/mute", post(mute))
}

fn to_json(x: &ExternalCert) -> Value {
    json!({
        "sha256": x.sha256,
        "subject": x.subject,
        "issuer": x.issuer,
        "serial": x.serial,
        "names": x.names(),
        "not_before": rfc3339(x.not_before),
        "not_after": rfc3339(x.not_after),
        "days_left": x.days_left(),
        "status": x.status(),
        "source": x.source,
        "muted": x.muted,
        "note": x.note,
        "added_by": x.added_by,
        "first_seen": rfc3339(x.first_seen),
        "last_seen": rfc3339(x.last_seen),
    })
}

#[derive(Deserialize, Default)]
struct ListQuery {
    /// Only certificates expiring within this many days (expired ones included).
    expiring: Option<i64>,
}

async fn list(State(s): State<AppState>, c: ApiCaller, Query(q): Query<ListQuery>) -> ServiceResult<Json<Vec<Value>>> {
    c.require(&s, Scope::Read, "external certificates").await?;
    Ok(Json(
        external::list(&s.db)
            .await?
            .iter()
            .filter(|x| x.visible_to(&c.principal, Scope::Read))
            .filter(|x| q.expiring.is_none_or(|d| x.days_left() <= d))
            .map(to_json)
            .collect(),
    ))
}

/// A certificate the caller may see; others look like they don't exist.
async fn visible(s: &AppState, c: &ApiCaller, sha256: &str) -> ServiceResult<ExternalCert> {
    match external::get(&s.db, sha256).await? {
        Some(x) if x.visible_to(&c.principal, Scope::Read) => Ok(x),
        _ => Err(ServiceError::not_found("no such external certificate")),
    }
}

/// A certificate the caller may mute or delete.
async fn manageable(s: &AppState, c: &ApiCaller, sha256: &str, what: &str) -> ServiceResult<ExternalCert> {
    c.require(s, Scope::Issue, what).await?;
    let x = visible(s, c, sha256).await?;
    if !x.manageable_by(&c.principal) {
        let e = ServiceError::forbidden(format!("{what}: some of its names are outside the names you may manage"));
        return Err(c.denied(s, e, what).await);
    }
    Ok(x)
}

async fn show(State(s): State<AppState>, c: ApiCaller, Path(sha256): Path<String>) -> ServiceResult<Json<Value>> {
    c.require(&s, Scope::Read, "external certificates").await?;
    let x = visible(&s, &c, &sha256).await?;
    let mut j = to_json(&x);
    j["pem"] = json!(x.pem());
    j["endpoints"] = external::endpoints_of(&s.db, &x.sha256)
        .await?
        .into_iter()
        .map(|(e, t)| json!({ "endpoint": e, "last_seen": rfc3339(t) }))
        .collect();
    Ok(Json(j))
}

#[derive(Deserialize)]
struct ImportBody {
    pem: String,
    #[serde(default)]
    note: String,
}

async fn import(
    State(s): State<AppState>,
    c: ApiCaller,
    Json(b): Json<ImportBody>,
) -> ServiceResult<(StatusCode, Json<Value>)> {
    c.require(&s, Scope::Issue, "import an external certificate").await?;
    let der = external::parse_pem(&b.pem).map_err(ServiceError::bad)?;
    let note = external::clean_note(&b.note).map_err(ServiceError::bad)?;
    // Check the names before storing anything, so nobody fills the inventory with
    // certificates they couldn't see afterwards.
    let info =
        notario_core::inspect::parse_der(&der).map_err(|e| ServiceError::bad(format!("not a certificate: {e}")))?;
    let names = if info.sans.is_empty() { vec![info.common_name.clone()] } else { info.sans.clone() };
    let allowed = c.principal.sees_everything(Scope::Issue)
        || (!names.is_empty() && names.iter().all(|n| c.principal.name_allowed(Scope::Issue, n)));
    if !allowed {
        let e = ServiceError::forbidden("some of its names are outside the names you may manage");
        return Err(c.denied(&s, e, "import an external certificate").await);
    }
    let (row, new) = external::upsert(&s.db, &der, "import", &c.actor().who)
        .await
        .map_err(|e| ServiceError::bad(format!("{e:#}")))?;
    if note.is_some() {
        external::set_note(&s.db, &row.sha256, note.as_deref()).await?;
    }
    let row = external::get(&s.db, &row.sha256).await?.unwrap_or(row);
    audit::record(
        &s.db,
        &c.actor(),
        "external.import",
        Some(&row.sha256),
        Outcome::Ok,
        json!({ "subject": row.subject, "issuer": row.issuer, "new": new }),
    )
    .await;
    Ok((if new { StatusCode::CREATED } else { StatusCode::OK }, Json(to_json(&row))))
}

#[derive(Deserialize)]
struct MuteBody {
    muted: bool,
}

async fn mute(
    State(s): State<AppState>,
    c: ApiCaller,
    Path(sha256): Path<String>,
    Json(b): Json<MuteBody>,
) -> ServiceResult<Json<Value>> {
    let x = manageable(&s, &c, &sha256, "mute an external certificate").await?;
    external::set_muted(&s.db, &x.sha256, b.muted).await?;
    let action = if b.muted { "external.mute" } else { "external.unmute" };
    audit::record(&s.db, &c.actor(), action, Some(&x.sha256), Outcome::Ok, json!({ "subject": x.subject })).await;
    Ok(Json(to_json(&ExternalCert { muted: b.muted, ..x })))
}

async fn remove(State(s): State<AppState>, c: ApiCaller, Path(sha256): Path<String>) -> ServiceResult<StatusCode> {
    let x = manageable(&s, &c, &sha256, "delete an external certificate").await?;
    external::delete(&s.db, &x.sha256).await?;
    audit::record(&s.db, &c.actor(), "external.delete", Some(&x.sha256), Outcome::Ok, json!({ "subject": x.subject }))
        .await;
    Ok(StatusCode::NO_CONTENT)
}
