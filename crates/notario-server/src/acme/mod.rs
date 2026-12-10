//! ACME server (RFC 8555) with External Account Binding, http-01 and dns-01.

pub mod jws;
mod validate;

use crate::audit::{self, Actor, Outcome};
use crate::authz::Principal;
use crate::clientip::MaybeClientIp;
use crate::crypto::random_token;
use crate::db::{self, now};
use crate::scope::Scope;
use crate::signer::Origin;
use crate::state::AppState;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use jws::{FlattenedJws, b64d};
use notario_core::names::{San, validate_dns_name};
use notario_core::{LeafRequest, Profile, Subject};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const NONCE_TTL: Duration = Duration::from_secs(3600);
const ORDER_TTL_SECS: i64 = 7 * 86400;

pub struct AcmeState {
    nonces: Mutex<HashMap<String, Instant>>,
    validator: validate::Validator,
}

impl AcmeState {
    pub fn new(cfg: &crate::config::AcmeConfig) -> anyhow::Result<Self> {
        Ok(AcmeState { nonces: Mutex::new(HashMap::new()), validator: validate::Validator::new(cfg)? })
    }

    fn new_nonce(&self) -> String {
        let n = random_token(16);
        let mut map = self.nonces.lock().unwrap();
        if map.len() > 10_000 {
            map.retain(|_, t| t.elapsed() < NONCE_TTL);
        }
        map.insert(n.clone(), Instant::now());
        n
    }

    fn consume_nonce(&self, n: &str) -> bool {
        matches!(self.nonces.lock().unwrap().remove(n), Some(t) if t.elapsed() < NONCE_TTL)
    }
}

// ------------------------------------------------------------------ errors

#[derive(Debug)]
pub struct AcmeError {
    status: StatusCode,
    kind: &'static str,
    detail: String,
}

impl AcmeError {
    fn new(status: StatusCode, kind: &'static str, detail: impl Into<String>) -> Self {
        AcmeError { status, kind, detail: detail.into() }
    }
    fn malformed(d: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "malformed", d)
    }
    fn unauthorized(d: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "unauthorized", d)
    }
    fn not_found(d: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "malformed", d)
    }
    fn internal(e: impl std::fmt::Display) -> Self {
        tracing::error!("ACME internal error: {e}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "serverInternal", e.to_string())
    }
}

impl From<sqlx::Error> for AcmeError {
    fn from(e: sqlx::Error) -> Self {
        AcmeError::internal(e)
    }
}

impl From<crate::error::ServiceError> for AcmeError {
    fn from(e: crate::error::ServiceError) -> Self {
        match e {
            crate::error::ServiceError::BadRequest(m) => AcmeError::new(StatusCode::BAD_REQUEST, "badCSR", m),
            other => AcmeError::internal(other),
        }
    }
}

impl IntoResponse for AcmeError {
    fn into_response(self) -> Response {
        crate::metrics::inc("notario_acme_errors_total", &[("type", self.kind)]);
        let body = json!({
            "type": format!("urn:ietf:params:acme:error:{}", self.kind),
            "detail": self.detail,
            "status": self.status.as_u16(),
        });
        (self.status, [(header::CONTENT_TYPE, "application/problem+json")], body.to_string()).into_response()
    }
}

type AResult<T> = Result<T, AcmeError>;

// ------------------------------------------------------------------ routing

pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/directory", get(directory))
        .route("/new-nonce", get(new_nonce).head(new_nonce))
        .route("/new-account", post(new_account))
        .route("/acct/{id}", post(account))
        .route("/acct/{id}/orders", post(account_orders))
        .route("/new-order", post(new_order))
        .route("/order/{id}", post(get_order))
        .route("/order/{id}/finalize", post(finalize))
        .route("/authz/{id}", post(authz))
        .route("/chall/{id}", post(challenge))
        .route("/cert/{serial}", post(certificate))
        .route("/revoke-cert", post(revoke_cert))
        .route("/key-change", post(key_change))
        .layer(middleware::from_fn_with_state(state, acme_headers))
}

/// Every ACME response carries a fresh nonce, the directory link and no-store.
async fn acme_headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&state.acme.new_nonce()) {
        h.insert("Replay-Nonce", v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("<{}>;rel=\"index\"", url(&state, "directory"))) {
        h.append(header::LINK, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn url(state: &AppState, path: &str) -> String {
    format!("{}/acme/{path}", state.cfg.https_base())
}

async fn directory(State(state): State<AppState>) -> Response {
    let mut meta = json!({
        "website": format!("{}/", state.cfg.https_base()),
        "externalAccountRequired": state.cfg.acme.require_eab,
    });
    if !state.cfg.acme.allowed_suffixes.is_empty() {
        meta["caaIdentities"] = json!([state.cfg.hostname]);
    }
    axum::Json(json!({
        "newNonce": url(&state, "new-nonce"),
        "newAccount": url(&state, "new-account"),
        "newOrder": url(&state, "new-order"),
        "revokeCert": url(&state, "revoke-cert"),
        "keyChange": url(&state, "key-change"),
        "meta": meta,
    }))
    .into_response()
}

async fn new_nonce(method: Method) -> StatusCode {
    if method == Method::HEAD { StatusCode::OK } else { StatusCode::NO_CONTENT }
}

// ------------------------------------------------------------------ JWS authentication

#[derive(Debug, Clone, sqlx::FromRow)]
struct Account {
    id: i64,
    thumbprint: String,
    jwk: String,
    contact: String,
    status: String,
    /// Team of the EAB key it registered with; `None` = global account.
    team_id: Option<i64>,
    /// Label of the EAB key it registered with, if any.
    eab_label: Option<String>,
}

/// Columns of [`Account`]; use with `FROM acme_accounts a` + [`ACCOUNT_JOIN`].
const ACCOUNT_COLS: &str = "a.id, a.thumbprint, a.jwk, a.contact, a.status, a.team_id, k.label AS eab_label";
const ACCOUNT_JOIN: &str = "FROM acme_accounts a LEFT JOIN acme_eab_keys k ON k.kid = a.eab_kid";

/// What a team account may do, or `None` for a global account (only `[acme]` limits apply).
/// A team that no longer exists fails closed.
async fn account_principal(state: &AppState, acct: &Account) -> AResult<Option<Principal>> {
    let Some(team_id) = acct.team_id else { return Ok(None) };
    let team = db::get_team(&state.db, team_id)
        .await
        .map_err(AcmeError::internal)?
        .ok_or_else(|| AcmeError::unauthorized("the team of this account no longer exists"))?;
    Ok(Some(Principal::from_acme(acct.id, &team)))
}

impl Account {
    /// Human-readable name for "requested by" and the audit log, e.g. `acme:opnsense#3`:
    /// the EAB key label, else the first contact address, else `account`.
    fn display_name(&self) -> String {
        let contact = || {
            serde_json::from_str::<Vec<String>>(&self.contact)
                .ok()?
                .into_iter()
                .map(|c| c.trim_start_matches("mailto:").to_string())
                .find(|c| !c.is_empty())
        };
        let name = self.eab_label.clone().filter(|l| !l.is_empty()).or_else(contact);
        format!("acme:{}#{}", name.as_deref().unwrap_or("account"), self.id)
    }
    fn jwk(&self) -> Value {
        serde_json::from_str(&self.jwk).unwrap_or(Value::Null)
    }
    fn to_json(&self, state: &AppState) -> Value {
        json!({
            "status": self.status,
            "contact": serde_json::from_str::<Value>(&self.contact).unwrap_or(json!([])),
            "orders": url(state, &format!("acct/{}/orders", self.id)),
        })
    }
}

enum KeyMode {
    /// Request must carry `jwk` (newAccount).
    Jwk,
    /// Request must carry `kid` of an existing, valid account.
    Kid,
    /// Either (revokeCert).
    Either,
}

struct Authed {
    jws: FlattenedJws,
    protected: jws::Protected,
    payload: Vec<u8>,
    account: Option<Account>,
    jwk: Option<Value>,
}

impl Authed {
    fn payload_json<T: for<'de> Deserialize<'de>>(&self) -> AResult<T> {
        serde_json::from_slice(&self.payload).map_err(|e| AcmeError::malformed(format!("invalid payload: {e}")))
    }
    fn is_post_as_get(&self) -> bool {
        self.payload.is_empty()
    }
    fn account(&self) -> &Account {
        self.account.as_ref().expect("Kid mode guarantees an account")
    }
}

async fn authenticate(state: &AppState, headers: &HeaderMap, uri: &Uri, body: &[u8], mode: KeyMode) -> AResult<Authed> {
    if !state.cfg.acme.enabled {
        return Err(AcmeError::new(StatusCode::FORBIDDEN, "unauthorized", "ACME is disabled on this server"));
    }
    if let Some(ct) = headers.get(header::CONTENT_TYPE)
        && !ct.to_str().unwrap_or("").starts_with("application/jose+json")
    {
        return Err(AcmeError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "malformed",
            "Content-Type must be application/jose+json",
        ));
    }
    let jws = FlattenedJws::parse(body).map_err(AcmeError::malformed)?;
    let protected = jws.protected().map_err(AcmeError::malformed)?;
    let nonce = protected
        .nonce
        .as_deref()
        .ok_or_else(|| AcmeError::new(StatusCode::BAD_REQUEST, "badNonce", "missing nonce"))?;
    if !state.acme.consume_nonce(nonce) {
        return Err(AcmeError::new(StatusCode::BAD_REQUEST, "badNonce", "invalid or expired nonce"));
    }
    let signed_path = url::Url::parse(&protected.url)
        .map_err(|_| AcmeError::new(StatusCode::UNAUTHORIZED, "unauthorized", "invalid url in JWS header"))?;
    if signed_path.path() != uri.path() {
        return Err(AcmeError::unauthorized(format!(
            "JWS url {} does not match request path {}",
            protected.url,
            uri.path()
        )));
    }
    let payload = jws.payload_bytes().map_err(AcmeError::malformed)?;
    let sig = jws.signature_bytes().map_err(AcmeError::malformed)?;

    let (jwk, account) = match (&protected.jwk, &protected.kid) {
        (Some(_), Some(_)) => return Err(AcmeError::malformed("JWS must not contain both jwk and kid")),
        (Some(jwk), None) if matches!(mode, KeyMode::Jwk | KeyMode::Either) => (jwk.clone(), None),
        (None, Some(kid)) if matches!(mode, KeyMode::Kid | KeyMode::Either) => {
            let id: i64 = kid
                .rsplit('/')
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| AcmeError::new(StatusCode::BAD_REQUEST, "accountDoesNotExist", "invalid kid"))?;
            let acct = sqlx::query_as::<_, Account>(sqlx::AssertSqlSafe(format!(
                "SELECT {ACCOUNT_COLS} {ACCOUNT_JOIN} WHERE a.id = ?"
            )))
            .bind(id)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| AcmeError::new(StatusCode::BAD_REQUEST, "accountDoesNotExist", "unknown account"))?;
            if acct.status != "valid" {
                return Err(AcmeError::unauthorized("account is deactivated"));
            }
            (acct.jwk(), Some(acct))
        }
        (Some(_), None) => return Err(AcmeError::malformed("this resource requires kid, not jwk")),
        (None, Some(_)) => return Err(AcmeError::malformed("this resource requires jwk, not kid")),
        (None, None) => return Err(AcmeError::malformed("JWS needs jwk or kid")),
    };
    jws::verify(&protected.alg, &jwk, &jws.signing_input(), &sig)
        .map_err(|e| AcmeError::new(StatusCode::BAD_REQUEST, "badSignatureAlgorithm", e))?;
    let jwk_opt = if protected.jwk.is_some() { Some(jwk) } else { None };
    Ok(Authed { jws, protected, payload, account, jwk: jwk_opt })
}

fn created(location: String, body: Value) -> Response {
    (StatusCode::CREATED, [(header::LOCATION, location)], axum::Json(body)).into_response()
}

fn ok_with_location(location: String, body: Value) -> Response {
    (StatusCode::OK, [(header::LOCATION, location)], axum::Json(body)).into_response()
}

// ------------------------------------------------------------------ accounts

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct NewAccountReq {
    #[serde(default)]
    contact: Vec<String>,
    #[serde(default)]
    terms_of_service_agreed: bool,
    #[serde(default)]
    only_return_existing: bool,
    #[serde(default)]
    external_account_binding: Option<Value>,
}

async fn new_account(
    State(state): State<AppState>,
    MaybeClientIp(ip): MaybeClientIp,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Jwk).await?;
    let req: NewAccountReq = a.payload_json()?;
    let _ = req.terms_of_service_agreed;
    let jwk = a.jwk.clone().unwrap();
    let thumb = jws::thumbprint(&jwk).map_err(AcmeError::malformed)?;
    if let Some(existing) = sqlx::query_as::<_, Account>(sqlx::AssertSqlSafe(format!(
        "SELECT {ACCOUNT_COLS} {ACCOUNT_JOIN} WHERE a.thumbprint = ?"
    )))
    .bind(&thumb)
    .fetch_optional(&state.db)
    .await?
    {
        return Ok(ok_with_location(url(&state, &format!("acct/{}", existing.id)), existing.to_json(&state)));
    }
    if req.only_return_existing {
        return Err(AcmeError::new(StatusCode::BAD_REQUEST, "accountDoesNotExist", "no account for this key"));
    }
    let (eab_kid, team_id, eab_label) = match &req.external_account_binding {
        Some(eab) => {
            let (kid, team, label) = verify_eab(&state, eab, &jwk, &a.protected.url).await?;
            (Some(kid), team, Some(label))
        }
        None if state.cfg.acme.require_eab => {
            return Err(AcmeError::new(
                StatusCode::UNAUTHORIZED,
                "externalAccountRequired",
                "this CA requires External Account Binding; create an EAB key in the web UI (ACME page)",
            ));
        }
        None => (None, None, None),
    };
    for c in &req.contact {
        if !c.starts_with("mailto:") {
            return Err(AcmeError::new(
                StatusCode::BAD_REQUEST,
                "unsupportedContact",
                format!("unsupported contact {c}"),
            ));
        }
    }
    let id: (i64,) = sqlx::query_as(
        "INSERT INTO acme_accounts (thumbprint, jwk, contact, status, eab_kid, created_at, team_id) VALUES (?, ?, ?, 'valid', ?, ?, ?) RETURNING id",
    )
    .bind(&thumb)
    .bind(jwk.to_string())
    .bind(serde_json::to_string(&req.contact).unwrap())
    .bind(&eab_kid)
    .bind(now())
    .bind(team_id)
    .fetch_one(&state.db)
    .await?;
    let acct = Account {
        id: id.0,
        thumbprint: thumb,
        jwk: jwk.to_string(),
        contact: serde_json::to_string(&req.contact).unwrap(),
        status: "valid".into(),
        team_id,
        eab_label,
    };
    audit::record(
        &state.db,
        &Actor::acme(&acct.display_name(), ip),
        "acme.account.register",
        Some(&id.0.to_string()),
        Outcome::Ok,
        json!({ "eab": eab_kid, "contact": req.contact, "team_id": team_id }),
    )
    .await;
    Ok(created(url(&state, &format!("acct/{}", acct.id)), acct.to_json(&state)))
}

/// Check an External Account Binding; returns the key id, the key's team and its label.
async fn verify_eab(
    state: &AppState,
    eab: &Value,
    account_jwk: &Value,
    outer_url: &str,
) -> AResult<(String, Option<i64>, String)> {
    let inner: FlattenedJws = serde_json::from_value(eab.clone())
        .map_err(|e| AcmeError::malformed(format!("invalid externalAccountBinding: {e}")))?;
    let ph = inner.protected().map_err(AcmeError::malformed)?;
    if ph.alg != "HS256" && ph.alg != "HS384" && ph.alg != "HS512" {
        return Err(AcmeError::malformed("EAB must use an HMAC algorithm"));
    }
    if ph.nonce.is_some() || ph.url != outer_url {
        return Err(AcmeError::malformed("EAB header must not contain a nonce and must use the newAccount URL"));
    }
    let kid = ph.kid.clone().ok_or_else(|| AcmeError::malformed("EAB without kid"))?;
    let row: Option<(String, Option<i64>, String)> =
        sqlx::query_as("SELECT hmac_key, team_id, label FROM acme_eab_keys WHERE kid = ?")
            .bind(&kid)
            .fetch_optional(&state.db)
            .await?;
    let (hmac_b64, team_id, label) =
        row.ok_or_else(|| AcmeError::unauthorized(format!("unknown EAB key id '{kid}'")))?;
    let key = b64d(&hmac_b64).map_err(AcmeError::internal)?;
    let sig = inner.signature_bytes().map_err(AcmeError::malformed)?;
    let alg = match ph.alg.as_str() {
        "HS384" => aws_lc_rs::hmac::HMAC_SHA384,
        "HS512" => aws_lc_rs::hmac::HMAC_SHA512,
        _ => aws_lc_rs::hmac::HMAC_SHA256,
    };
    if aws_lc_rs::hmac::verify(&aws_lc_rs::hmac::Key::new(alg, &key), &inner.signing_input(), &sig).is_err() {
        return Err(AcmeError::unauthorized("EAB signature is invalid (wrong HMAC key?)"));
    }
    let bound: Value = serde_json::from_slice(&inner.payload_bytes().map_err(AcmeError::malformed)?)
        .map_err(|_| AcmeError::malformed("EAB payload is not a JWK"))?;
    if jws::thumbprint(&bound).ok() != jws::thumbprint(account_jwk).ok() {
        return Err(AcmeError::unauthorized("EAB payload does not match the account key"));
    }
    sqlx::query("UPDATE acme_eab_keys SET last_used_at = ? WHERE kid = ?")
        .bind(now())
        .bind(&kid)
        .execute(&state.db)
        .await?;
    Ok((kid, team_id, label))
}

#[derive(Deserialize)]
struct AccountUpdate {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    contact: Option<Vec<String>>,
}

async fn account(
    State(state): State<AppState>,
    MaybeClientIp(ip): MaybeClientIp,
    Path(id): Path<i64>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    let mut acct = a.account().clone();
    if acct.id != id {
        return Err(AcmeError::unauthorized("account mismatch"));
    }
    if !a.is_post_as_get() {
        let upd: AccountUpdate = a.payload_json()?;
        if let Some(c) = upd.contact {
            acct.contact = serde_json::to_string(&c).unwrap();
            sqlx::query("UPDATE acme_accounts SET contact = ? WHERE id = ?")
                .bind(&acct.contact)
                .bind(id)
                .execute(&state.db)
                .await?;
        }
        if upd.status.as_deref() == Some("deactivated") {
            acct.status = "deactivated".into();
            sqlx::query("UPDATE acme_accounts SET status = 'deactivated' WHERE id = ?")
                .bind(id)
                .execute(&state.db)
                .await?;
            audit::record(
                &state.db,
                &Actor::acme(&acct.display_name(), ip),
                "acme.account.deactivate",
                Some(&id.to_string()),
                Outcome::Ok,
                json!({}),
            )
            .await;
        }
    }
    Ok(ok_with_location(url(&state, &format!("acct/{id}")), acct.to_json(&state)))
}

async fn account_orders(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    if a.account().id != id {
        return Err(AcmeError::unauthorized("account mismatch"));
    }
    let ids: Vec<(String,)> = sqlx::query_as("SELECT id FROM acme_orders WHERE account_id = ? AND status IN ('pending','ready','processing') ORDER BY created_at DESC LIMIT 200")
        .bind(id)
        .fetch_all(&state.db)
        .await?;
    let urls: Vec<String> = ids.into_iter().map(|(o,)| url(&state, &format!("order/{o}"))).collect();
    Ok(axum::Json(json!({ "orders": urls })).into_response())
}

#[derive(Deserialize)]
struct KeyChangeInner {
    account: String,
    #[serde(rename = "oldKey")]
    old_key: Value,
}

async fn key_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    let acct = a.account().clone();
    let inner: FlattenedJws =
        serde_json::from_slice(&a.payload).map_err(|_| AcmeError::malformed("keyChange payload must be a JWS"))?;
    let ph = inner.protected().map_err(AcmeError::malformed)?;
    let new_jwk = ph.jwk.clone().ok_or_else(|| AcmeError::malformed("inner JWS needs jwk"))?;
    if ph.url != a.protected.url || ph.nonce.is_some() {
        return Err(AcmeError::malformed("inner JWS url must match and must not carry a nonce"));
    }
    jws::verify(&ph.alg, &new_jwk, &inner.signing_input(), &inner.signature_bytes().map_err(AcmeError::malformed)?)
        .map_err(|e| AcmeError::new(StatusCode::BAD_REQUEST, "badSignatureAlgorithm", e))?;
    let p: KeyChangeInner = serde_json::from_slice(&inner.payload_bytes().map_err(AcmeError::malformed)?)
        .map_err(|e| AcmeError::malformed(e.to_string()))?;
    if Some(p.account.as_str()) != a.protected.kid.as_deref() {
        return Err(AcmeError::unauthorized("inner account does not match kid"));
    }
    if jws::thumbprint(&p.old_key).ok().as_deref() != Some(acct.thumbprint.as_str()) {
        return Err(AcmeError::unauthorized("oldKey does not match the account key"));
    }
    let new_thumb = jws::thumbprint(&new_jwk).map_err(AcmeError::malformed)?;
    if let Some((other,)) = sqlx::query_as::<_, (i64,)>("SELECT id FROM acme_accounts WHERE thumbprint = ?")
        .bind(&new_thumb)
        .fetch_optional(&state.db)
        .await?
    {
        return Ok((
            StatusCode::CONFLICT,
            [(header::LOCATION, url(&state, &format!("acct/{other}")))],
            "key already in use",
        )
            .into_response());
    }
    sqlx::query("UPDATE acme_accounts SET jwk = ?, thumbprint = ? WHERE id = ?")
        .bind(new_jwk.to_string())
        .bind(&new_thumb)
        .bind(acct.id)
        .execute(&state.db)
        .await?;
    let acct = Account { jwk: new_jwk.to_string(), thumbprint: new_thumb, ..acct };
    Ok(axum::Json(acct.to_json(&state)).into_response())
}

// ------------------------------------------------------------------ orders

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Identifier {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct OrderRow {
    id: String,
    account_id: i64,
    status: String,
    identifiers: String,
    expires: i64,
    error: Option<String>,
    cert_serial: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct AuthzRow {
    id: String,
    order_id: String,
    id_type: String,
    id_value: String,
    wildcard: bool,
    status: String,
    expires: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct ChallRow {
    id: String,
    authz_id: String,
    #[sqlx(rename = "type")]
    kind: String,
    token: String,
    status: String,
    validated_at: Option<i64>,
    error: Option<String>,
}

fn rfc3339(t: i64) -> String {
    db::ts(t).format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

fn check_identifier(state: &AppState, id: &Identifier) -> AResult<Identifier> {
    let reject = |d: String| AcmeError::new(StatusCode::BAD_REQUEST, "rejectedIdentifier", d);
    match id.kind.as_str() {
        "dns" => {
            let v = id.value.trim().trim_end_matches('.').to_ascii_lowercase();
            validate_dns_name(&v).map_err(|e| reject(e.to_string()))?;
            let base = v.strip_prefix("*.").unwrap_or(&v);
            let allowed = &state.cfg.acme.allowed_suffixes;
            if !allowed.is_empty() {
                let ok = allowed.iter().any(|s| {
                    let s = s.trim_start_matches('.').to_ascii_lowercase();
                    base == s || base.ends_with(&format!(".{s}"))
                });
                if !ok {
                    return Err(reject(format!("{v} is not under an allowed suffix ({})", allowed.join(", "))));
                }
            }
            Ok(Identifier { kind: "dns".into(), value: v })
        }
        "ip" => {
            if !state.cfg.acme.allow_ip_identifiers {
                return Err(AcmeError::new(
                    StatusCode::BAD_REQUEST,
                    "unsupportedIdentifier",
                    "IP identifiers are disabled",
                ));
            }
            let ip: IpAddr = id.value.trim().parse().map_err(|_| reject(format!("invalid IP {}", id.value)))?;
            if !is_private_ip(&ip) {
                return Err(reject(format!("{ip} is not a private address")));
            }
            Ok(Identifier { kind: "ip".into(), value: ip.to_string() })
        }
        other => {
            Err(AcmeError::new(StatusCode::BAD_REQUEST, "unsupportedIdentifier", format!("identifier type {other}")))
        }
    }
}

#[derive(Deserialize)]
struct NewOrderReq {
    identifiers: Vec<Identifier>,
}

async fn new_order(
    State(state): State<AppState>,
    MaybeClientIp(ip): MaybeClientIp,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    let req: NewOrderReq = a.payload_json()?;
    if req.identifiers.is_empty() || req.identifiers.len() > 100 {
        return Err(AcmeError::malformed("an order needs 1-100 identifiers"));
    }
    let team = account_principal(&state, a.account()).await?;
    let mut ids: Vec<Identifier> = Vec::new();
    for i in &req.identifiers {
        // `[acme]` limits stay the outer bound; a team account is also held to its team.
        let c = check_identifier(&state, i)?;
        if let Some(p) = &team {
            let refused = if !p.issuable_profiles().contains(&Profile::TlsServer) {
                Some("the account's team may not issue TLS server certificates".to_string())
            } else if !p.name_allowed(Scope::Issue, &c.value) {
                Some(format!("{} is outside the names of the account's team", c.value))
            } else {
                None
            };
            if let Some(reason) = refused {
                audit::record(
                    &state.db,
                    &Actor::acme(&a.account().display_name(), ip),
                    p.deny_action(),
                    Some(&a.account().id.to_string()),
                    Outcome::Denied,
                    json!({ "reason": reason, "request": "newOrder" }),
                )
                .await;
                return Err(AcmeError::new(StatusCode::BAD_REQUEST, "rejectedIdentifier", reason));
            }
        }
        if !ids.contains(&c) {
            ids.push(c);
        }
    }
    let order_id = random_token(16);
    let expires = now() + ORDER_TTL_SECS;
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO acme_orders (id, account_id, status, identifiers, expires, created_at) VALUES (?, ?, 'pending', ?, ?, ?)")
        .bind(&order_id)
        .bind(a.account().id)
        .bind(serde_json::to_string(&ids).unwrap())
        .bind(expires)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    for id in &ids {
        let authz_id = random_token(16);
        let wildcard = id.value.starts_with("*.");
        let value = id.value.trim_start_matches("*.").to_string();
        sqlx::query("INSERT INTO acme_authzs (id, order_id, id_type, id_value, wildcard, status, expires) VALUES (?, ?, ?, ?, ?, 'pending', ?)")
            .bind(&authz_id)
            .bind(&order_id)
            .bind(&id.kind)
            .bind(&value)
            .bind(wildcard)
            .bind(expires)
            .execute(&mut *tx)
            .await?;
        let mut types = vec![];
        if !wildcard {
            types.push("http-01");
        }
        if id.kind == "dns" {
            types.push("dns-01");
        }
        for t in types {
            sqlx::query(
                "INSERT INTO acme_challenges (id, authz_id, type, token, status) VALUES (?, ?, ?, ?, 'pending')",
            )
            .bind(random_token(16))
            .bind(&authz_id)
            .bind(t)
            .bind(random_token(32))
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    tracing::info!(account = a.account().id, order = %order_id, identifiers = ?ids.iter().map(|i| &i.value).collect::<Vec<_>>(), "ACME order created");
    let order = load_order(&state, &order_id).await?;
    Ok(created(url(&state, &format!("order/{order_id}")), order_json(&state, &order).await?))
}

async fn load_order(state: &AppState, id: &str) -> AResult<OrderRow> {
    let o = sqlx::query_as::<_, OrderRow>(
        "SELECT id, account_id, status, identifiers, expires, error, cert_serial FROM acme_orders WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AcmeError::not_found("no such order"))?;
    // Lazily expire.
    if o.expires < now() && matches!(o.status.as_str(), "pending" | "ready") {
        sqlx::query("UPDATE acme_orders SET status = 'invalid', error = ? WHERE id = ?")
            .bind(json!({"type": "urn:ietf:params:acme:error:malformed", "detail": "order expired"}).to_string())
            .bind(id)
            .execute(&state.db)
            .await?;
        return Ok(OrderRow { status: "invalid".into(), ..o });
    }
    Ok(o)
}

async fn order_authzs(state: &AppState, order_id: &str) -> AResult<Vec<AuthzRow>> {
    Ok(sqlx::query_as::<_, AuthzRow>("SELECT id, order_id, id_type, id_value, wildcard, status, expires FROM acme_authzs WHERE order_id = ? ORDER BY rowid")
        .bind(order_id)
        .fetch_all(&state.db)
        .await?)
}

async fn order_json(state: &AppState, o: &OrderRow) -> AResult<Value> {
    let authzs = order_authzs(state, &o.id).await?;
    let mut v = json!({
        "status": o.status,
        "expires": rfc3339(o.expires),
        "identifiers": serde_json::from_str::<Value>(&o.identifiers).unwrap_or(json!([])),
        "authorizations": authzs.iter().map(|a| url(state, &format!("authz/{}", a.id))).collect::<Vec<_>>(),
        "finalize": url(state, &format!("order/{}/finalize", o.id)),
    });
    if let Some(s) = &o.cert_serial {
        v["certificate"] = json!(url(state, &format!("cert/{s}")));
    }
    if let Some(e) = &o.error {
        v["error"] = serde_json::from_str(e).unwrap_or(Value::Null);
    }
    Ok(v)
}

/// Recompute an order's status from its authorizations.
async fn update_order_status(state: &AppState, order_id: &str) -> AResult<()> {
    let authzs = order_authzs(state, order_id).await?;
    let status = if authzs.iter().any(|a| a.status == "invalid" || a.status == "deactivated" || a.status == "revoked") {
        "invalid"
    } else if authzs.iter().all(|a| a.status == "valid") {
        "ready"
    } else {
        return Ok(());
    };
    sqlx::query("UPDATE acme_orders SET status = ? WHERE id = ? AND status = 'pending'")
        .bind(status)
        .bind(order_id)
        .execute(&state.db)
        .await?;
    Ok(())
}

fn owns(a: &Authed, o: &OrderRow) -> AResult<()> {
    if a.account().id != o.account_id {
        return Err(AcmeError::unauthorized("this order belongs to another account"));
    }
    Ok(())
}

async fn get_order(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    let o = load_order(&state, &id).await?;
    owns(&a, &o)?;
    Ok(axum::Json(order_json(&state, &o).await?).into_response())
}

#[derive(Deserialize)]
struct FinalizeReq {
    csr: String,
}

async fn finalize(
    State(state): State<AppState>,
    MaybeClientIp(ip): MaybeClientIp,
    Path(id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    let o = load_order(&state, &id).await?;
    owns(&a, &o)?;
    if o.status != "ready" {
        return Err(AcmeError::new(
            StatusCode::FORBIDDEN,
            "orderNotReady",
            format!("order is {}, not ready", o.status),
        ));
    }
    let req: FinalizeReq = a.payload_json()?;
    let der = b64d(&req.csr).map_err(|_| AcmeError::new(StatusCode::BAD_REQUEST, "badCSR", "CSR is not base64url"))?;
    let csr = notario_core::csr::parse_csr_der(&der)
        .map_err(|e| AcmeError::new(StatusCode::BAD_REQUEST, "badCSR", e.to_string()))?;
    let ids: Vec<Identifier> = serde_json::from_str(&o.identifiers).unwrap_or_default();
    let mut wanted: Vec<String> = ids.iter().map(|i| i.value.clone()).collect();
    wanted.sort();
    let mut requested: Vec<String> = csr.sans.iter().map(San::value).collect();
    let cn = csr.subject.common_name.trim().to_ascii_lowercase();
    if !cn.is_empty() {
        let cn_norm = cn.parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or(cn.clone());
        if !wanted.contains(&cn_norm) {
            return Err(AcmeError::new(
                StatusCode::BAD_REQUEST,
                "badCSR",
                format!("CSR common name {cn} is not in the order"),
            ));
        }
        if !requested.contains(&cn_norm) {
            requested.push(cn_norm);
        }
    }
    requested.sort();
    requested.dedup();
    if requested != wanted {
        return Err(AcmeError::new(
            StatusCode::BAD_REQUEST,
            "badCSR",
            format!("CSR names {requested:?} do not match the order {wanted:?}"),
        ));
    }
    sqlx::query("UPDATE acme_orders SET status = 'processing' WHERE id = ? AND status = 'ready'")
        .bind(&id)
        .execute(&state.db)
        .await?;
    let team = account_principal(&state, a.account()).await?;
    let mut days = state.cfg.acme.cert_days.clamp(1, Profile::TlsServer.max_days());
    // ACME clients can't choose a validity: cap it to the team's limit instead of refusing.
    if let Some(max) = team.as_ref().and_then(Principal::issue_max_days) {
        days = days.min(max);
    }
    let lr = LeafRequest {
        profile: Profile::TlsServer,
        subject: Subject::cn(if cn.is_empty() { ids[0].value.clone() } else { cn }),
        sans: ids
            .iter()
            .map(|i| San::parse(&i.value))
            .collect::<Result<_, _>>()
            .map_err(|e| AcmeError::new(StatusCode::BAD_REQUEST, "badCSR", e.to_string()))?,
        days,
        client_auth: false,
    };
    let requested_by = a.account().display_name();
    let row = match state
        .issue_for_spki(
            &lr,
            &csr.spki_der,
            Origin {
                source: "acme",
                requested_by: &requested_by,
                acme_account_id: Some(a.account().id),
                ip,
                policy: team.as_ref(),
            },
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            sqlx::query("UPDATE acme_orders SET status = 'invalid', error = ? WHERE id = ?")
                .bind(json!({"type": "urn:ietf:params:acme:error:badCSR", "detail": e.to_string()}).to_string())
                .bind(&id)
                .execute(&state.db)
                .await?;
            return Err(e.into());
        }
    };
    sqlx::query("UPDATE acme_orders SET status = 'valid', cert_serial = ? WHERE id = ?")
        .bind(&row.serial)
        .bind(&id)
        .execute(&state.db)
        .await?;
    let o = load_order(&state, &id).await?;
    Ok(ok_with_location(url(&state, &format!("order/{id}")), order_json(&state, &o).await?))
}

// ------------------------------------------------------------------ authorizations & challenges

async fn load_authz(state: &AppState, id: &str) -> AResult<(AuthzRow, OrderRow)> {
    let az = sqlx::query_as::<_, AuthzRow>(
        "SELECT id, order_id, id_type, id_value, wildcard, status, expires FROM acme_authzs WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AcmeError::not_found("no such authorization"))?;
    let o = load_order(state, &az.order_id).await?;
    Ok((az, o))
}

async fn authz_challenges(state: &AppState, authz_id: &str) -> AResult<Vec<ChallRow>> {
    Ok(sqlx::query_as::<_, ChallRow>("SELECT id, authz_id, type, token, status, validated_at, error FROM acme_challenges WHERE authz_id = ? ORDER BY rowid")
        .bind(authz_id)
        .fetch_all(&state.db)
        .await?)
}

fn chall_json(state: &AppState, c: &ChallRow) -> Value {
    let mut v = json!({
        "type": c.kind,
        "url": url(state, &format!("chall/{}", c.id)),
        "status": c.status,
        "token": c.token,
    });
    if let Some(t) = c.validated_at {
        v["validated"] = json!(rfc3339(t));
    }
    if let Some(e) = &c.error {
        v["error"] = serde_json::from_str(e).unwrap_or(Value::Null);
    }
    v
}

async fn authz_json(state: &AppState, az: &AuthzRow) -> AResult<Value> {
    let challs = authz_challenges(state, &az.id).await?;
    let status = if az.status == "pending" && az.expires < now() { "expired" } else { az.status.as_str() };
    let mut v = json!({
        "identifier": { "type": az.id_type, "value": az.id_value },
        "status": status,
        "expires": rfc3339(az.expires),
        "challenges": challs.iter().map(|c| chall_json(state, c)).collect::<Vec<_>>(),
    });
    if az.wildcard {
        v["wildcard"] = json!(true);
    }
    Ok(v)
}

async fn authz(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    let (mut az, o) = load_authz(&state, &id).await?;
    owns(&a, &o)?;
    if !a.is_post_as_get() {
        #[derive(Deserialize)]
        struct Deact {
            status: String,
        }
        let d: Deact = a.payload_json()?;
        if d.status == "deactivated" {
            sqlx::query("UPDATE acme_authzs SET status = 'deactivated' WHERE id = ?")
                .bind(&id)
                .execute(&state.db)
                .await?;
            az.status = "deactivated".into();
            update_order_status(&state, &o.id).await?;
        }
    }
    Ok(axum::Json(authz_json(&state, &az).await?).into_response())
}

async fn challenge(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    let mut c = sqlx::query_as::<_, ChallRow>(
        "SELECT id, authz_id, type, token, status, validated_at, error FROM acme_challenges WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AcmeError::not_found("no such challenge"))?;
    let (az, o) = load_authz(&state, &c.authz_id).await?;
    owns(&a, &o)?;
    // A non-empty payload ("{}") asks us to validate; POST-as-GET just fetches.
    if !a.is_post_as_get() && c.status == "pending" && az.status == "pending" {
        sqlx::query("UPDATE acme_challenges SET status = 'processing' WHERE id = ?")
            .bind(&id)
            .execute(&state.db)
            .await?;
        c.status = "processing".into();
        let key_auth = format!("{}.{}", c.token, a.account().thumbprint);
        tokio::spawn(run_validation(state.clone(), c.clone(), az.clone(), key_auth));
    }
    let link = format!("<{}>;rel=\"up\"", url(&state, &format!("authz/{}", az.id)));
    Ok(([(header::LINK, link)], axum::Json(chall_json(&state, &c))).into_response())
}

async fn run_validation(state: AppState, c: ChallRow, az: AuthzRow, key_auth: String) {
    let attempts = if c.kind == "dns-01" { 6 } else { 3 };
    let mut last_err = String::new();
    for attempt in 0..attempts {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let r = match c.kind.as_str() {
            "http-01" => state.acme.validator.http01(&az.id_type, &az.id_value, &c.token, &key_auth).await,
            "dns-01" => state.acme.validator.dns01(&az.id_value, &key_auth).await,
            other => Err(format!("unsupported challenge type {other}")),
        };
        match r {
            Ok(()) => {
                last_err.clear();
                break;
            }
            Err(e) => {
                tracing::debug!(challenge = %c.id, attempt, "validation failed: {e}");
                last_err = e;
            }
        }
    }
    let res: Result<(), sqlx::Error> = async {
        if last_err.is_empty() {
            sqlx::query("UPDATE acme_challenges SET status = 'valid', validated_at = ? WHERE id = ?")
                .bind(now())
                .bind(&c.id)
                .execute(&state.db)
                .await?;
            sqlx::query("UPDATE acme_authzs SET status = 'valid' WHERE id = ?").bind(&az.id).execute(&state.db).await?;
            tracing::info!(identifier = %az.id_value, kind = %c.kind, "ACME challenge valid");
        } else {
            let kind = if c.kind == "dns-01" { "dns" } else { "connection" };
            let err = json!({"type": format!("urn:ietf:params:acme:error:{kind}"), "detail": last_err, "status": 400})
                .to_string();
            sqlx::query("UPDATE acme_challenges SET status = 'invalid', error = ? WHERE id = ?")
                .bind(&err)
                .bind(&c.id)
                .execute(&state.db)
                .await?;
            sqlx::query("UPDATE acme_authzs SET status = 'invalid' WHERE id = ?")
                .bind(&az.id)
                .execute(&state.db)
                .await?;
            tracing::warn!(identifier = %az.id_value, kind = %c.kind, "ACME challenge failed: {last_err}");
        }
        Ok(())
    }
    .await;
    if let Err(e) = res {
        tracing::error!("recording validation result: {e}");
    }
    if let Err(e) = update_order_status(&state, &az.order_id).await {
        tracing::error!("updating order status: {e:?}");
    }
}

// ------------------------------------------------------------------ certificates

async fn certificate(
    State(state): State<AppState>,
    Path(serial): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Kid).await?;
    let row = db::get_cert(&state.db, &serial)
        .await
        .map_err(AcmeError::internal)?
        .ok_or_else(|| AcmeError::not_found("no such certificate"))?;
    if row.acme_account_id != Some(a.account().id) {
        return Err(AcmeError::unauthorized("certificate belongs to another account"));
    }
    Ok(([(header::CONTENT_TYPE, "application/pem-certificate-chain")], state.fullchain_pem(&row)).into_response())
}

#[derive(Deserialize)]
struct RevokeReq {
    certificate: String,
    #[serde(default)]
    reason: Option<u8>,
}

async fn revoke_cert(
    State(state): State<AppState>,
    MaybeClientIp(ip): MaybeClientIp,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> AResult<Response> {
    let a = authenticate(&state, &headers, &uri, &body, KeyMode::Either).await?;
    let req: RevokeReq = a.payload_json()?;
    let der = b64d(&req.certificate).map_err(|_| AcmeError::malformed("certificate is not base64url"))?;
    let info = notario_core::inspect::parse_der(&der).map_err(|e| AcmeError::malformed(e.to_string()))?;
    let row = db::get_cert(&state.db, &info.serial)
        .await
        .map_err(AcmeError::internal)?
        .ok_or_else(|| AcmeError::not_found("certificate was not issued by this CA"))?;
    if row.der() != der {
        return Err(AcmeError::not_found("certificate was not issued by this CA"));
    }
    let authorized = match (&a.account, &a.jwk) {
        (Some(acct), _) => row.acme_account_id == Some(acct.id),
        (None, Some(jwk)) => jws::jwk_matches_cert(jwk, &der),
        _ => false,
    };
    if !authorized {
        return Err(AcmeError::unauthorized("not authorized to revoke this certificate"));
    }
    if row.revoked_at.is_some() {
        return Err(AcmeError::new(StatusCode::BAD_REQUEST, "alreadyRevoked", "certificate is already revoked"));
    }
    let reason = match req.reason.unwrap_or(0) {
        0 => "unspecified",
        1 => "key-compromise",
        3 => "affiliation-changed",
        4 => "superseded",
        5 => "cessation-of-operation",
        9 => "privilege-withdrawn",
        r => {
            return Err(AcmeError::new(
                StatusCode::BAD_REQUEST,
                "badRevocationReason",
                format!("reason {r} not allowed"),
            ));
        }
    };
    let actor = match &a.account {
        Some(acct) => Actor::acme(&acct.display_name(), ip),
        None => Actor::new("acme-certificate-key", ip),
    };
    state.revoke(&row.serial, reason, None, &actor).await?;
    let _ = &a.jws;
    Ok(StatusCode::OK.into_response())
}

// ------------------------------------------------------------------ EAB management (used by the web UI)

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct EabKey {
    pub kid: String,
    pub label: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub team_id: Option<i64>,
    pub team_name: Option<String>,
}

/// `NULL` (no filter) or a JSON array of team ids.
fn team_filter(teams: Option<&[i64]>) -> Option<String> {
    teams.map(|t| serde_json::to_string(t).unwrap_or_else(|_| "[]".into()))
}

/// Create an EAB key. Accounts registered with a team's key are limited to that team.
pub async fn create_eab(state: &AppState, label: &str, team_id: Option<i64>) -> anyhow::Result<(String, String)> {
    let kid = format!("notario-{}", random_token(9));
    let key = random_token(32);
    sqlx::query("INSERT INTO acme_eab_keys (kid, hmac_key, label, created_at, team_id) VALUES (?, ?, ?, ?, ?)")
        .bind(&kid)
        .bind(&key)
        .bind(label)
        .bind(now())
        .bind(team_id)
        .execute(&state.db)
        .await?;
    Ok((kid, key))
}

/// EAB keys, all of them or only those of some teams.
pub async fn list_eab(state: &AppState, teams: Option<&[i64]>) -> anyhow::Result<Vec<EabKey>> {
    Ok(sqlx::query_as::<_, EabKey>(
        "SELECT k.kid, k.label, k.created_at, k.last_used_at, k.team_id, t.name AS team_name
         FROM acme_eab_keys k LEFT JOIN teams t ON t.id = k.team_id
         WHERE ?1 IS NULL OR k.team_id IN (SELECT value FROM json_each(?1)) ORDER BY k.created_at DESC",
    )
    .bind(team_filter(teams))
    .fetch_all(&state.db)
    .await?)
}

pub async fn get_eab(state: &AppState, kid: &str) -> anyhow::Result<Option<EabKey>> {
    Ok(list_eab(state, None).await?.into_iter().find(|k| k.kid == kid))
}

/// Delete an EAB key and deactivate the accounts registered with it, in one transaction.
/// Returns the deactivated account ids.
pub async fn delete_eab(state: &AppState, kid: &str) -> anyhow::Result<Vec<i64>> {
    let mut tx = state.db.begin().await?;
    let ids: Vec<(i64,)> = sqlx::query_as(
        "UPDATE acme_accounts SET status = 'deactivated' WHERE eab_kid = ? AND status = 'valid' RETURNING id",
    )
    .bind(kid)
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM acme_eab_keys WHERE kid = ?").bind(kid).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(ids.into_iter().map(|i| i.0).collect())
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct AccountSummary {
    pub id: i64,
    pub contact: String,
    pub status: String,
    pub eab_kid: Option<String>,
    pub eab_label: Option<String>,
    pub created_at: i64,
    pub orders: i64,
    pub certs: i64,
    pub team_id: Option<i64>,
    pub team_name: Option<String>,
}

/// ACME accounts, all of them or only those of some teams.
pub async fn list_accounts(state: &AppState, teams: Option<&[i64]>) -> anyhow::Result<Vec<AccountSummary>> {
    Ok(sqlx::query_as::<_, AccountSummary>(
        "SELECT a.id, a.contact, a.status, a.eab_kid, k.label AS eab_label, a.created_at, a.team_id, t.name AS team_name,
            (SELECT COUNT(*) FROM acme_orders o WHERE o.account_id = a.id) AS orders,
            (SELECT COUNT(*) FROM certificates c WHERE c.acme_account_id = a.id) AS certs
         FROM acme_accounts a LEFT JOIN teams t ON t.id = a.team_id LEFT JOIN acme_eab_keys k ON k.kid = a.eab_kid
         WHERE ?1 IS NULL OR a.team_id IN (SELECT value FROM json_each(?1)) ORDER BY a.created_at DESC",
    )
    .bind(team_filter(teams))
    .fetch_all(&state.db)
    .await?)
}

pub async fn deactivate_account(state: &AppState, id: i64) -> anyhow::Result<()> {
    sqlx::query("UPDATE acme_accounts SET status = 'deactivated' WHERE id = ?").bind(id).execute(&state.db).await?;
    Ok(())
}

/// Delete expired, unfinished orders and their authorizations/challenges.
pub async fn cleanup(state: &AppState) -> anyhow::Result<()> {
    let cutoff = now() - 7 * 86400;
    sqlx::query("DELETE FROM acme_challenges WHERE authz_id IN (SELECT a.id FROM acme_authzs a JOIN acme_orders o ON o.id = a.order_id WHERE o.expires < ? AND o.status != 'valid')")
        .bind(cutoff)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM acme_authzs WHERE order_id IN (SELECT id FROM acme_orders WHERE expires < ? AND status != 'valid')").bind(cutoff).execute(&state.db).await?;
    sqlx::query("DELETE FROM acme_orders WHERE expires < ? AND status != 'valid'")
        .bind(cutoff)
        .execute(&state.db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Account;

    fn acct(label: Option<&str>, contact: &str) -> Account {
        Account {
            id: 3,
            thumbprint: String::new(),
            jwk: String::new(),
            contact: contact.into(),
            status: "valid".into(),
            team_id: None,
            eab_label: label.map(Into::into),
        }
    }

    #[test]
    fn display_name_prefers_label_then_contact() {
        assert_eq!(acct(Some("opnsense"), r#"["mailto:a@b.lan"]"#).display_name(), "acme:opnsense#3");
        assert_eq!(acct(None, r#"["mailto:a@b.lan"]"#).display_name(), "acme:a@b.lan#3");
        assert_eq!(acct(Some(""), "[]").display_name(), "acme:account#3");
        assert_eq!(acct(None, "not json").display_name(), "acme:account#3");
    }
}
