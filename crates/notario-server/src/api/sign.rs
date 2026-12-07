//! Signing API: sign a digest with a managed code-signing key (see [`crate::codesign`]).

use super::{ApiCaller, Credential};
use crate::codesign::{self, Caller, SignInput, SignOutcome};
use crate::error::{ServiceError, ServiceResult};
use crate::state::AppState;
use axum::Json;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::{Value, json};

/// A sign request is a few hundred bytes; anything bigger is not one.
const MAX_BODY: usize = 8 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/sign", post(sign).layer(DefaultBodyLimit::max(MAX_BODY)))
        .route("/sign/keys", get(keys))
        .route("/sign/keys/{name}/cert", get(key_cert))
        .route("/sign/requests", get(requests))
        .route("/sign/{id}", get(show))
        .route("/sign/{id}/approve", post(approve).layer(DefaultBodyLimit::max(MAX_BODY)))
        .route("/sign/{id}/deny", post(deny).layer(DefaultBodyLimit::max(MAX_BODY)))
}

impl ApiCaller {
    /// The person behind the call: the session's user, or the user who made the token.
    fn person(&self) -> Option<String> {
        match &self.credential {
            Credential::Session { .. } => Some(self.name.clone()),
            Credential::Token { creator, .. } => creator.clone(),
        }
    }
}

fn key_json(k: &crate::db::SigningKeyRow, c: &crate::db::CertRow) -> Value {
    json!({
        "name": k.name,
        "team": k.team_name,
        "key_type": k.key_type,
        "digest_algs": codesign::key_algs(k).iter().map(|a| a.as_str()).collect::<Vec<_>>(),
        "require_approval": k.require_approval,
        "certificate": c.serial,
        "subject": c.subject,
        "not_after": crate::db::fmt_ts(c.not_after),
        "retired": k.retired_at.is_some(),
    })
}

async fn keys(State(s): State<AppState>, c: ApiCaller) -> ServiceResult<Json<Vec<Value>>> {
    c.require(&s, crate::scope::Scope::Sign, "list signing keys").await?;
    let keys = codesign::usable_keys(&s, &c.principal).await?;
    Ok(Json(keys.iter().map(|(k, cert)| key_json(k, cert)).collect()))
}

#[derive(Deserialize, Default)]
struct CertQuery {
    /// pem (default) or der.
    format: Option<String>,
    /// Also return the intermediate (PEM only).
    #[serde(default)]
    chain: bool,
}

/// The key's current certificate, for signtool `/dg` (`/f leaf.cer`).
async fn key_cert(
    State(s): State<AppState>,
    c: ApiCaller,
    Path(name): Path<String>,
    Query(q): Query<CertQuery>,
) -> ServiceResult<Response> {
    c.require(&s, crate::scope::Scope::Sign, "signing key certificate").await?;
    let k = codesign::visible_key(&s, &c.principal, &name).await?;
    let cert = codesign::certificate(&s, &k).await?;
    match q.format.as_deref().unwrap_or("pem") {
        "der" => Ok(([(header::CONTENT_TYPE, "application/pkix-cert")], cert.der()).into_response()),
        "pem" => {
            let mut body = cert.pem.clone();
            if q.chain {
                body.push_str(s.intermediate_pem());
            }
            Ok(([(header::CONTENT_TYPE, "application/x-pem-file")], body).into_response())
        }
        other => Err(ServiceError::bad(format!("unknown format '{other}' (pem, der)"))),
    }
}

#[derive(Deserialize)]
struct SignBody {
    key: String,
    #[serde(default = "default_alg")]
    digest_alg: String,
    digest: String,
    file_name: String,
    #[serde(default)]
    reason: String,
}

fn default_alg() -> String {
    "sha256".into()
}

async fn sign(State(s): State<AppState>, c: ApiCaller, Json(b): Json<SignBody>) -> ServiceResult<Response> {
    let actor = c.actor();
    let person = c.person();
    let caller = Caller { principal: &c.principal, actor: &actor, person: person.as_deref() };
    let input =
        SignInput { key: b.key, digest_alg: b.digest_alg, digest: b.digest, file_name: b.file_name, reason: b.reason };
    match codesign::sign(&s, &caller, input).await? {
        SignOutcome::Signed { signature, key } => Ok(Json(json!({
            "status": "signed",
            "key": key.name,
            "certificate": key.cert_serial,
            "signature": B64.encode(signature),
        }))
        .into_response()),
        SignOutcome::Pending(r) => {
            let mut body = codesign::request_json(&r);
            body["request_id"] = json!(r.id);
            Ok((StatusCode::ACCEPTED, Json(body)).into_response())
        }
    }
}

async fn show(State(s): State<AppState>, c: ApiCaller, Path(id): Path<String>) -> ServiceResult<Json<Value>> {
    let r = codesign::request(&s, &c.principal, &c.actor(), &id).await?;
    Ok(Json(codesign::request_json(&r)))
}

#[derive(Deserialize, Default)]
struct RequestsQuery {
    key: Option<String>,
    /// Every status, not only pending (the most recent first).
    #[serde(default)]
    all: bool,
    limit: Option<i64>,
}

/// Requests the caller may decide (people only).
async fn requests(
    State(s): State<AppState>,
    c: ApiCaller,
    Query(q): Query<RequestsQuery>,
) -> ServiceResult<Json<Vec<Value>>> {
    let key = match q.key.as_deref().filter(|k| !k.is_empty()) {
        Some(k) => Some(codesign::visible_key(&s, &c.principal, k).await?),
        None => None,
    };
    let rows = codesign::requests_for(&s, &c.principal, key.as_ref(), !q.all, q.limit.unwrap_or(100)).await?;
    Ok(Json(rows.iter().map(codesign::request_json).collect()))
}

#[derive(Deserialize, Default)]
struct DecideBody {
    #[serde(default)]
    note: String,
}

async fn approve(
    State(s): State<AppState>,
    c: ApiCaller,
    Path(id): Path<String>,
    body: Option<Json<DecideBody>>,
) -> ServiceResult<Json<Value>> {
    let note = body.map(|b| b.0.note).unwrap_or_default();
    let r = codesign::decide(&s, &c.principal, &c.actor(), &id, true, &note).await?;
    Ok(Json(codesign::request_json(&r)))
}

async fn deny(
    State(s): State<AppState>,
    c: ApiCaller,
    Path(id): Path<String>,
    body: Option<Json<DecideBody>>,
) -> ServiceResult<Json<Value>> {
    let note = body.map(|b| b.0.note).unwrap_or_default();
    let r = codesign::decide(&s, &c.principal, &c.actor(), &id, false, &note).await?;
    Ok(Json(codesign::request_json(&r)))
}
