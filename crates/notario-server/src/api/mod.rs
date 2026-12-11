//! REST API v1 (bearer-token authenticated).

use crate::audit::{self, Actor, Outcome};
use crate::authz::Principal;
use crate::crypto::sha256_hex;
use crate::db::{self, CertFilter, CertRow};
use crate::error::{ServiceError, ServiceResult};
use crate::scope::{Scope, TokenSpec};
use crate::signer::{IssueParams, Origin};
use crate::state::AppState;
use axum::Json;
use axum::Router;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ca", get(ca_info))
        .route("/certificates", get(list).post(issue))
        .route("/certificates/{serial}", get(show))
        .route("/certificates/{serial}/pfx", post(pfx))
        .route("/certificates/{serial}/revoke", post(revoke))
        .route("/certificates/{serial}/renew", post(renew))
        .route("/certificates/{serial}/{file}", get(file))
        .route("/audit", get(audit_list))
        .route("/token", get(whoami))
        .route("/endpoints", get(endpoints))
        .route("/logout", post(logout))
        .merge(device::router())
        .merge(external::router())
        .merge(ssh::router())
        .merge(sign::router())
}

mod device;
mod external;
mod sign;
mod ssh;

/// Prefix of command-line session tokens (`notario login --web`); API tokens are
/// `notario_<random>`.
pub const CLI_TOKEN_PREFIX: &str = "notario_cli_";

/// What authenticated an API call.
pub enum Credential {
    /// An API token, with its own spec (reported by whoami), its team (team tokens only) and
    /// the user who made it (`None` when made on the server's command line).
    Token { spec: TokenSpec, team: Option<Box<db::Team>>, creator: Option<String> },
    /// A command-line session acting as a user.
    Session {
        id: i64,
        user_id: i64,
        expires_at: i64,
        /// `(team, role)` of each membership.
        teams: Vec<(String, String)>,
        /// An administrator whose rights wait for a second factor.
        needs_mfa: bool,
    },
}

/// Authenticated API caller.
pub struct ApiCaller {
    /// Token name (`team/name` for team tokens), or the user name for sessions.
    pub name: String,
    pub ip: Option<IpAddr>,
    pub principal: Principal,
    pub credential: Credential,
}

impl ApiCaller {
    pub fn actor(&self) -> Actor {
        match self.credential {
            Credential::Token { .. } => Actor::token(&self.name, self.ip),
            Credential::Session { .. } => Actor::cli_user(&self.name, self.ip),
        }
    }
    /// `token:<name>` or `cli:<user>`, as recorded in `requested_by`.
    fn requested_by(&self) -> String {
        self.actor().who
    }
    fn origin<'a>(&'a self, requested_by: &'a str) -> Origin<'a> {
        Origin { source: "api", requested_by, acme_account_id: None, ip: self.ip, policy: Some(&self.principal) }
    }

    pub(crate) async fn denied(&self, s: &AppState, e: ServiceError, what: &str) -> ServiceError {
        self.denied_on(s, e, what, &self.name.clone()).await
    }

    async fn denied_on(&self, s: &AppState, e: ServiceError, what: &str, target: &str) -> ServiceError {
        audit::record(
            &s.db,
            &self.actor(),
            self.principal.deny_action(),
            Some(target),
            Outcome::Denied,
            json!({ "reason": e.to_string(), "request": what }),
        )
        .await;
        e
    }

    /// Require a scope; a refusal is audited.
    pub async fn require(&self, s: &AppState, scope: Scope, what: &str) -> ServiceResult<()> {
        match self.principal.require(scope) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.denied(s, e, what).await),
        }
    }

    /// Load a certificate this token may act on with `scope`. Certificates outside its
    /// constraints look like they don't exist, so names can't be probed.
    pub async fn cert(&self, s: &AppState, serial: &str, scope: Scope, what: &str) -> ServiceResult<CertRow> {
        let row = s.get_cert(serial).await?;
        if self.principal.allows_cert(scope, &row) {
            return Ok(row);
        }
        if self.principal.allows_cert(Scope::Read, &row) {
            let e = ServiceError::forbidden(format!(
                "not allowed to {what} certificate {} (no '{}' scope for its names)",
                row.serial,
                scope.as_str()
            ));
            return Err(self.denied(s, e, what).await);
        }
        // Recorded against the certificate: team-scoped audit views must not reveal that it
        // exists either.
        let e = ServiceError::not_found(format!("no certificate with serial {serial}"));
        let reason = ServiceError::forbidden("certificate is outside the token's constraints");
        let _ = self.denied_on(s, reason, what, &row.serial).await;
        Err(e)
    }
}

impl FromRequestParts<AppState> for ApiCaller {
    type Rejection = ServiceError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let auth = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .map(str::trim)
            .ok_or_else(|| ServiceError::Unauthorized("missing 'Authorization: Bearer <token>' header".into()))?;
        let ip = crate::clientip::ClientIp::of(parts);
        let hash = sha256_hex(auth.as_bytes());
        if auth.starts_with(CLI_TOKEN_PREFIX)
            && let Some(c) = db::use_cli_session(&state.db, &hash).await?
        {
            let (principal, memberships, needs_mfa) = crate::web::user_principal(state, &c.user, &c.auth).await?;
            return Ok(ApiCaller {
                name: c.user.username.clone(),
                ip,
                principal,
                credential: Credential::Session {
                    id: c.id,
                    user_id: c.user.id,
                    expires_at: c.expires_at,
                    teams: memberships.into_iter().map(|m| (m.team.name, m.role)).collect(),
                    needs_mfa,
                },
            });
        }
        match db::use_token(&state.db, &hash).await? {
            Some(t) if t.is_expired() => {
                let name = t.display_name();
                audit::record(
                    &state.db,
                    &Actor::token(&name, ip),
                    "token.denied",
                    Some(&name),
                    Outcome::Denied,
                    json!({ "reason": "token expired" }),
                )
                .await;
                Err(ServiceError::Unauthorized(format!("API token '{name}' has expired")))
            }
            Some(t) => {
                let name = t.display_name();
                let team = match t.team_id {
                    None => None,
                    // Fail closed if the team vanished (CASCADE should have removed the token).
                    Some(id) => Some(
                        db::get_team(&state.db, id)
                            .await?
                            .ok_or_else(|| ServiceError::Unauthorized(format!("API token '{name}' has no team")))?,
                    ),
                };
                let spec = t.spec();
                Ok(ApiCaller {
                    principal: Principal::from_token(&name, spec.clone(), team.as_ref()),
                    credential: Credential::Token {
                        spec,
                        team: team.map(Box::new),
                        creator: crate::codesign::token_person(t.created_by.as_deref()),
                    },
                    name,
                    ip,
                })
            }
            // Expired, revoked, or the user was disabled: all end the session for good.
            None if auth.starts_with(CLI_TOKEN_PREFIX) => Err(ServiceError::Unauthorized(
                "command-line session expired or revoked: run `notario login --web`".into(),
            )),
            None => {
                let client = ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into());
                tracing::warn!(%client, "API call with unknown token");
                Err(ServiceError::Unauthorized("invalid API token".into()))
            }
        }
    }
}

#[derive(Serialize)]
pub struct CertJson {
    pub serial: String,
    pub profile: String,
    pub status: &'static str,
    pub common_name: String,
    pub sans: Vec<String>,
    pub subject: String,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub sha256: String,
    pub key_type: String,
    pub source: String,
    pub requested_by: String,
    pub has_key: bool,
    /// False for a managed signing key's certificate: its key is never downloadable.
    pub exportable: bool,
    pub renewed_from: Option<String>,
    pub revoked_at: Option<String>,
    pub revocation_reason: Option<String>,
}

pub(crate) fn rfc3339(t: i64) -> String {
    db::ts(t).format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

impl From<&CertRow> for CertJson {
    fn from(c: &CertRow) -> Self {
        CertJson {
            serial: c.serial.clone(),
            profile: c.profile.clone(),
            status: c.status().as_str(),
            common_name: c.common_name.clone(),
            sans: c.sans_vec(),
            subject: c.subject.clone(),
            not_before: rfc3339(c.not_before),
            not_after: rfc3339(c.not_after),
            days_left: c.days_left(),
            sha256: c.sha256.clone(),
            key_type: c.key_type.clone(),
            source: c.source.clone(),
            requested_by: c.requested_by.clone(),
            has_key: c.has_key(),
            exportable: c.exportable,
            renewed_from: c.renewed_from.clone(),
            revoked_at: c.revoked_at.map(rfc3339),
            revocation_reason: c.revocation_reason.clone(),
        }
    }
}

fn issue_response(s: &AppState, row: &CertRow, key_pem: Option<String>) -> Value {
    let mut v = json!({
        "certificate": CertJson::from(row),
        "certificate_pem": row.pem,
        "chain_pem": s.intermediate_pem(),
        "fullchain_pem": s.fullchain_pem(row),
        "root_pem": s.root_pem,
    });
    if let Some(k) = key_pem {
        v["private_key"] = json!(k);
    }
    v
}

async fn ca_info(State(s): State<AppState>, _c: ApiCaller) -> ServiceResult<Json<Value>> {
    let root = notario_core::inspect::parse_der(&s.root_der)?;
    let int = s.ca.info();
    Ok(Json(json!({
        "root": { "subject": root.subject, "not_after": rfc3339(root.not_after.unix_timestamp()), "sha256": root.sha256, "pem": s.root_pem },
        "intermediate": { "subject": int.subject, "not_after": rfc3339(int.not_after.unix_timestamp()), "sha256": int.sha256, "pem": s.intermediate_pem() },
        "urls": {
            "root": format!("{}/ca/root.crt", s.cfg.http_base()),
            "intermediate": format!("{}/ca/intermediate.crt", s.cfg.http_base()),
            "crl": format!("{}/crl/intermediate.crl", s.cfg.http_base()),
            "acme_directory": format!("{}/acme/directory", s.cfg.https_base()),
            // Plain HTTP: signtool refuses https:// timestamp URLs.
            "tsa": s.tsa.as_ref().map(|_| format!("{}/tsa", s.cfg.http_base())),
            // Plain HTTP too: OCSP clients fetch it while checking a TLS chain.
            "ocsp": s.ocsp.as_ref().map(|_| format!("{}/ocsp", s.cfg.http_base())),
        },
    })))
}

#[derive(Deserialize)]
struct IssueBody {
    #[serde(flatten)]
    params: IssueParams,
    #[serde(default)]
    csr: Option<String>,
}

async fn issue(State(s): State<AppState>, c: ApiCaller, Json(body): Json<IssueBody>) -> ServiceResult<Response> {
    c.require(&s, Scope::Issue, "issue").await?;
    let by = c.requested_by();
    let origin = c.origin(&by);
    let (row, key) = match body.csr.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(csr) => (s.issue_from_csr(csr.as_bytes(), &body.params, origin).await?, None),
        None => {
            let r = s.issue_with_new_key(&body.params, origin).await?;
            (r.row, r.key_pem)
        }
    };
    Ok((StatusCode::CREATED, Json(issue_response(&s, &row, key))).into_response())
}

#[derive(Deserialize, Default)]
struct ListQuery {
    q: Option<String>,
    status: Option<String>,
    profile: Option<String>,
    limit: Option<i64>,
}

async fn list(
    State(s): State<AppState>,
    c: ApiCaller,
    Query(q): Query<ListQuery>,
) -> ServiceResult<Json<Vec<CertJson>>> {
    c.require(&s, Scope::Read, "list").await?;
    let limit = q.limit.unwrap_or(500);
    let constrained = !c.principal.sees_everything(Scope::Read);
    let rows = db::list_certs(
        &s.db,
        &CertFilter {
            query: q.q,
            status: q.status,
            profile: q.profile,
            // Constrained tokens filter afterwards, so look further.
            limit: if constrained { 10_000 } else { limit },
            include_self: false,
            acme_account: None,
        },
    )
    .await?;
    Ok(Json(
        rows.iter()
            .filter(|r| c.principal.allows_cert(Scope::Read, r))
            .take(limit.max(0) as usize)
            .map(CertJson::from)
            .collect(),
    ))
}

async fn show(State(s): State<AppState>, c: ApiCaller, Path(serial): Path<String>) -> ServiceResult<Json<Value>> {
    c.require(&s, Scope::Read, "show").await?;
    let row = c.cert(&s, &serial, Scope::Read, "show").await?;
    let mut v = serde_json::to_value(CertJson::from(&row)).map_err(anyhow::Error::from)?;
    v["certificate_pem"] = json!(row.pem);
    Ok(Json(v))
}

async fn file(
    State(s): State<AppState>,
    c: ApiCaller,
    Path((serial, file)): Path<(String, String)>,
) -> ServiceResult<Response> {
    let scope = if file == "key.pem" { Scope::Keys } else { Scope::Read };
    c.require(&s, scope, &file).await?;
    let row = c.cert(&s, &serial, scope, &file).await?;
    let body = match file.as_str() {
        "cert.pem" => row.pem.clone(),
        "chain.pem" => s.intermediate_pem().to_string(),
        "fullchain.pem" => s.fullchain_pem(&row),
        "key.pem" => {
            let key = s.key_pem(&row)?;
            crate::web::audit_key_download(&s, &c.actor(), &row, "key.pem").await;
            key
        }
        _ => {
            return Err(ServiceError::not_found(format!(
                "unknown file '{file}' (cert.pem, chain.pem, fullchain.pem, key.pem)"
            )));
        }
    };
    Ok(([(header::CONTENT_TYPE, "application/x-pem-file"), (header::CACHE_CONTROL, "no-store")], body).into_response())
}

#[derive(Deserialize)]
struct PfxBody {
    password: String,
    #[serde(default)]
    legacy: bool,
    #[serde(default = "yes")]
    include_root: bool,
}
fn yes() -> bool {
    true
}

async fn pfx(
    State(s): State<AppState>,
    c: ApiCaller,
    Path(serial): Path<String>,
    Json(b): Json<PfxBody>,
) -> ServiceResult<Response> {
    c.require(&s, Scope::Keys, "pfx").await?;
    if b.password.is_empty() {
        return Err(ServiceError::bad("password is required"));
    }
    let row = c.cert(&s, &serial, Scope::Keys, "pfx").await?;
    let bytes = s.pfx(&row, &b.password, b.legacy, b.include_root)?;
    crate::web::audit_key_download(&s, &c.actor(), &row, "pfx").await;
    Ok(([(header::CONTENT_TYPE, "application/x-pkcs12")], bytes).into_response())
}

#[derive(Deserialize, Default)]
struct RevokeBody {
    #[serde(default)]
    reason: String,
    /// When the key was compromised (RFC 3339), with the key-compromise reason.
    #[serde(default)]
    compromised_at: Option<String>,
}

async fn revoke(
    State(s): State<AppState>,
    c: ApiCaller,
    Path(serial): Path<String>,
    body: Option<Json<RevokeBody>>,
) -> ServiceResult<StatusCode> {
    c.require(&s, Scope::Revoke, "revoke").await?;
    let row = c.cert(&s, &serial, Scope::Revoke, "revoke").await?;
    let body = body.map(|b| b.0).unwrap_or_default();
    let compromised_at = match body.compromised_at.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        None => None,
        Some(t) => Some(parse_time(t).ok_or_else(|| {
            ServiceError::bad("compromised_at must be a time such as 2026-12-01T08:00:00Z, 2026-12-01 or 2d (ago)")
        })?),
    };
    s.revoke(&row.serial, &body.reason, compromised_at, &c.actor()).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct RenewBody {
    #[serde(default)]
    days: Option<u32>,
}

async fn renew(
    State(s): State<AppState>,
    c: ApiCaller,
    Path(serial): Path<String>,
    body: Option<Json<RenewBody>>,
) -> ServiceResult<Response> {
    c.require(&s, Scope::Issue, "renew").await?;
    let old = c.cert(&s, &serial, Scope::Issue, "renew").await?;
    let days = body.and_then(|b| b.0.days);
    let by = c.requested_by();
    let row = s.renew(&old.serial, days, c.origin(&by)).await?;
    // The renewed certificate reuses the stored key: only hand it out with the keys scope.
    let key = if row.has_key() && c.principal.allows_cert(Scope::Keys, &row) { Some(s.key_pem(&row)?) } else { None };
    Ok((StatusCode::CREATED, Json(issue_response(&s, &row, key))).into_response())
}

#[derive(Deserialize, Default)]
struct AuditQuery {
    action: Option<String>,
    actor: Option<String>,
    target: Option<String>,
    outcome: Option<String>,
    /// RFC 3339 timestamp, unix seconds, or a relative age such as `7d` / `12h`.
    since: Option<String>,
    until: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// Parse `2026-01-31T00:00:00Z`, `2026-01-31T08:30` (UTC, as a browser's `datetime-local` sends
/// it), `2026-01-31`, `1767225600`, or an age like `7d`, `12h`, `30m`.
pub fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(n);
    }
    if let Some(unit) = s.chars().last().filter(|c| "smhdw".contains(*c)) {
        let n: i64 = s[..s.len() - 1].parse().ok()?;
        let mul = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            _ => 7 * 86400,
        };
        return Some(db::now() - n * mul);
    }
    if let Ok(t) = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339) {
        return Some(t.unix_timestamp());
    }
    let local = time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]");
    if let Ok(t) = time::PrimitiveDateTime::parse(s, &local) {
        return Some(t.assume_utc().unix_timestamp());
    }
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    time::Date::parse(s, &fmt).ok().map(|d| d.midnight().assume_utc().unix_timestamp())
}

#[derive(Serialize)]
struct AuditJson {
    id: i64,
    time: String,
    actor: String,
    client_ip: Option<String>,
    action: String,
    target: Option<String>,
    outcome: String,
    detail: Value,
}

async fn audit_list(
    State(s): State<AppState>,
    c: ApiCaller,
    Query(q): Query<AuditQuery>,
) -> ServiceResult<Json<Vec<AuditJson>>> {
    c.require(&s, Scope::Audit, "audit").await?;
    let parse = |v: &Option<String>, what: &str| -> ServiceResult<Option<i64>> {
        match v.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            None => Ok(None),
            Some(v) => parse_time(v).map(Some).ok_or_else(|| {
                ServiceError::bad(format!("invalid '{what}': use RFC 3339, YYYY-MM-DD, unix seconds or 7d/12h"))
            }),
        }
    };
    let f = audit::Filter {
        action: q.action,
        actor: q.actor,
        target: q.target,
        outcome: q.outcome,
        since: parse(&q.since, "since")?,
        until: parse(&q.until, "until")?,
        limit: q.limit.unwrap_or(200),
        offset: q.offset.unwrap_or(0),
        restrict: audit::scope_for(&s, &c.principal).await?,
    };
    let rows = audit::list(&s.db, &f).await?;
    Ok(Json(
        rows.into_iter()
            .map(|e| AuditJson {
                id: e.id,
                time: rfc3339(e.ts),
                actor: e.actor,
                client_ip: e.client_ip,
                action: e.action,
                target: e.target,
                outcome: e.outcome,
                detail: e.detail.as_deref().and_then(|d| serde_json::from_str(d).ok()).unwrap_or(Value::Null),
            })
            .collect(),
    ))
}

/// The calling token's own scopes and constraints, and its team's for team tokens (both
/// apply).
async fn whoami(c: ApiCaller) -> Json<Value> {
    let (spec, team) = match &c.credential {
        Credential::Token { spec, team, .. } => (spec, team),
        Credential::Session { expires_at, teams, needs_mfa, .. } => {
            return Json(json!({
                "kind": "session",
                "name": c.name,
                "user": c.name,
                "admin": c.principal.admin,
                "needs_mfa": needs_mfa,
                "teams": teams.iter().map(|(t, r)| json!({ "team": t, "role": r })).collect::<Vec<_>>(),
                "expires_at": rfc3339(*expires_at),
                "summary": if c.principal.admin {
                    "administrator".to_string()
                } else if teams.is_empty() {
                    "no team memberships".to_string()
                } else {
                    teams.iter().map(|(t, r)| format!("{r} in {t}")).collect::<Vec<_>>().join(", ")
                },
            }));
        }
    };
    Json(json!({
        "kind": "token",
        "name": c.name,
        "scopes": spec.scopes,
        "profiles": spec.profiles,
        "name_patterns": spec.name_patterns,
        "max_days": spec.max_days,
        "expires_at": spec.expires_at.map(rfc3339),
        "summary": spec.summary(),
        "team": team.as_ref().map(|t| &t.name),
        "team_policy": team.as_ref().map(|t| {
            let ts = t.spec(&["*"]);
            json!({
                "profiles": ts.profiles,
                "name_patterns": ts.name_patterns,
                "max_days": ts.max_days,
                "summary": t.summary(),
            })
        }),
    }))
}

/// End the calling command-line session (`notario logout`).
async fn logout(State(s): State<AppState>, c: ApiCaller) -> ServiceResult<Json<Value>> {
    let Credential::Session { id, user_id, .. } = c.credential else {
        return Err(ServiceError::bad(
            "this is an API token, not a command-line session; delete it in the web UI under Tokens",
        ));
    };
    db::delete_cli_session(&s.db, user_id, id).await?;
    audit::record(&s.db, &c.actor(), "auth.logout", Some(&c.name), Outcome::Ok, json!({ "session": "cli" })).await;
    Ok(Json(json!({ "logged_out": true })))
}

#[derive(Deserialize, Default)]
struct EndpointsQuery {
    /// Only endpoints that need attention (not muted).
    #[serde(default)]
    problems: bool,
}

/// Endpoints checked by the scanner and what they serve.
async fn endpoints(
    State(s): State<AppState>,
    c: ApiCaller,
    Query(q): Query<EndpointsQuery>,
) -> ServiceResult<Json<Vec<Value>>> {
    c.require(&s, Scope::Read, "endpoints").await?;
    let rows = crate::scanner::list(&s.db).await?;
    Ok(Json(
        rows.into_iter()
            .filter(|e| c.principal.name_allowed(Scope::Read, &e.host))
            .filter(|e| !q.problems || (!e.muted && e.is_problem()))
            .map(|e| {
                json!({
                    "id": e.id,
                    "endpoint": e.label(),
                    "host": e.host,
                    "port": e.port,
                    "sni": (!e.sni.is_empty()).then_some(&e.sni),
                    "source": e.source,
                    "muted": e.muted,
                    "status": e.status,
                    "detail": e.detail,
                    "needs_attention": !e.muted && e.is_problem(),
                    "chain_complete": e.chain_complete,
                    "tls_version": e.tls_version,
                    "kx_group": e.kx_group,
                    "post_quantum": e.kx_group.as_ref().map(|_| e.is_post_quantum()),
                    "ocsp_stapled": e.ocsp_stapled,
                    "serial": e.observed_serial,
                    "subject": e.observed_subject,
                    "issuer": e.observed_issuer,
                    "not_after": e.observed_not_after.map(rfc3339),
                    "last_scan": e.last_scan_at.map(rfc3339),
                    "last_change": e.last_change_at.map(rfc3339),
                })
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_time;

    #[test]
    fn parse_time_forms() {
        assert_eq!(parse_time("2026-01-02T03:04:05Z"), Some(1_767_323_045));
        assert_eq!(parse_time("2026-01-02T03:04"), Some(1_767_323_040), "datetime-local, read as UTC");
        assert_eq!(parse_time("2026-01-02"), Some(1_767_312_000));
        assert_eq!(parse_time("1767312000"), Some(1_767_312_000));
        let two_days = parse_time("2d").unwrap();
        assert!((crate::db::now() - 2 * 86400 - two_days).abs() <= 2);
        assert_eq!(parse_time(""), None);
        assert_eq!(parse_time("yesterday"), None);
    }
}
