//! SSH certificate endpoints (see [`crate::ssh`]).

use super::{ApiCaller, Credential};
use crate::db;
use crate::error::{ServiceError, ServiceResult};
use crate::ssh;
use crate::state::AppState;
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ssh/user", post(user))
        .route("/ssh/host", post(host))
        .route("/ssh/certs", get(list))
        .route("/ssh/certs/{serial}", get(show))
        .route("/ssh/certs/{serial}/revoke", post(revoke))
}

impl ApiCaller {
    /// The user behind a command-line session; `None` for API tokens.
    pub fn user_id(&self) -> Option<i64> {
        match self.credential {
            Credential::Session { user_id, .. } => Some(user_id),
            Credential::Token { .. } => None,
        }
    }
}

#[derive(Deserialize)]
struct UserBody {
    public_key: String,
    #[serde(default)]
    principals: Option<Vec<String>>,
    #[serde(default)]
    hours: Option<u32>,
}

async fn user(State(s): State<AppState>, c: ApiCaller, Json(b): Json<UserBody>) -> ServiceResult<Response> {
    let Some(uid) = c.user_id() else {
        let e = ServiceError::forbidden("SSH user certificates are for people: run `notario login --web`");
        return Err(c.denied(&s, e, "ssh user certificate").await);
    };
    let u = db::get_user(&s.db, uid).await?.ok_or_else(|| ServiceError::Unauthorized("user not found".into()))?;
    let row = ssh::issue_user(&s, &c.actor(), &c.principal, &u, &b.public_key, b.principals, b.hours).await?;
    Ok((StatusCode::CREATED, Json(ssh::cert_json(&row))).into_response())
}

#[derive(Deserialize)]
struct HostBody {
    public_key: String,
    names: Vec<String>,
    #[serde(default)]
    days: Option<u32>,
}

async fn host(State(s): State<AppState>, c: ApiCaller, Json(b): Json<HostBody>) -> ServiceResult<Response> {
    let row = ssh::issue_host(&s, &c.actor(), &c.principal, &b.public_key, &b.names, b.days).await?;
    Ok((StatusCode::CREATED, Json(ssh::cert_json(&row))).into_response())
}

#[derive(Deserialize, Default)]
struct ListQuery {
    /// user | host
    kind: Option<String>,
    /// Only the caller's own user certificates.
    #[serde(default)]
    mine: bool,
    limit: Option<i64>,
}

async fn list(State(s): State<AppState>, c: ApiCaller, Query(q): Query<ListQuery>) -> ServiceResult<Json<Vec<Value>>> {
    let kind = q.kind.as_deref().filter(|k| !k.is_empty());
    if kind.is_some_and(|k| k != "user" && k != "host") {
        return Err(ServiceError::bad("kind must be user or host"));
    }
    let limit = q.limit.unwrap_or(200).clamp(1, 5000) as usize;
    let uid = c.user_id();
    let owner = if q.mine { Some(uid.unwrap_or(-1)) } else { None };
    let rows = db::list_ssh_certs(&s.db, kind, owner, 100_000).await?;
    Ok(Json(rows.iter().filter(|r| ssh::visible(&c.principal, uid, r)).take(limit).map(ssh::cert_json).collect()))
}

fn parse_serial(serial: &str) -> ServiceResult<i64> {
    serial
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| ServiceError::not_found(format!("no SSH certificate with serial {serial}")))
}

async fn show(State(s): State<AppState>, c: ApiCaller, Path(serial): Path<String>) -> ServiceResult<Json<Value>> {
    let serial = parse_serial(&serial)?;
    let row = ssh::get_visible(&s, &c.actor(), &c.principal, c.user_id(), serial, "ssh show").await?;
    Ok(Json(ssh::cert_json(&row)))
}

async fn revoke(State(s): State<AppState>, c: ApiCaller, Path(serial): Path<String>) -> ServiceResult<Json<Value>> {
    let serial = parse_serial(&serial)?;
    let row = ssh::revoke(&s, &c.actor(), &c.principal, c.user_id(), serial).await?;
    Ok(Json(json!({ "revoked": true, "certificate": ssh::cert_json(&row) })))
}
