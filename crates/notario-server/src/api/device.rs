//! Device-flow endpoints for `notario login --web` (see [`crate::device`]). Both are
//! unauthenticated: the device code is the secret, and only the approval in the browser
//! needs a login.

use super::CLI_TOKEN_PREFIX;
use crate::audit::{self, Actor, Outcome};
use crate::clientip::MaybeClientIp;
use crate::crypto::{random_token, sha256_hex};
use crate::db;
use crate::device::{self as flow, Poll, Request};
use crate::error::ServiceResult;
use crate::state::AppState;
use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::json;

pub fn router() -> Router<AppState> {
    Router::new().route("/device", post(start)).route("/device/token", post(token))
}

#[derive(Deserialize, Default)]
struct StartBody {
    /// The client's host name, shown on the approval page as reported by the client.
    #[serde(default)]
    client: Option<String>,
    /// Requested session lifetime; capped by `auth.cli_session_hours`.
    #[serde(default)]
    hours: Option<u32>,
}

/// Printable, at most [`flow::MAX_CLIENT`] characters, never empty.
fn clean_client(c: Option<&str>) -> String {
    let c: String = c.unwrap_or("").chars().filter(|c| !c.is_control()).take(flow::MAX_CLIENT).collect();
    match c.trim() {
        "" => "unknown".into(),
        c => c.into(),
    }
}

/// An RFC 8628 / RFC 6749 §5.2 error answer.
fn oauth_error(status: StatusCode, code: &str, description: &str) -> Response {
    (status, Json(json!({ "error": code, "error_description": description }))).into_response()
}

async fn start(
    State(s): State<AppState>,
    MaybeClientIp(ip): MaybeClientIp,
    body: Option<Json<StartBody>>,
) -> ServiceResult<Response> {
    let b = body.map(|b| b.0).unwrap_or_default();
    let max = s.cfg.auth.cli_session_hours;
    let hours = b.hours.unwrap_or(max).clamp(1, max);
    let client = clean_client(b.client.as_deref());
    let Ok(started) = s.device.start(Request { client: client.clone(), ip, hours }) else {
        return Ok(oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            "too many command-line logins are waiting for approval; try again in a few minutes",
        ));
    };
    tracing::info!(client = %client, ip = ?ip, "command-line login waiting for approval");
    let uri = format!("{}/device", s.cfg.https_base());
    Ok(Json(json!({
        "device_code": started.device_code,
        "user_code": started.user_code,
        "verification_uri": uri,
        "verification_uri_complete": format!("{uri}?code={}", started.user_code),
        "expires_in": flow::CODE_TTL.as_secs(),
        "interval": flow::INTERVAL,
        "hours": hours,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct TokenBody {
    device_code: String,
}

async fn token(
    State(s): State<AppState>,
    MaybeClientIp(ip): MaybeClientIp,
    Json(b): Json<TokenBody>,
) -> ServiceResult<Response> {
    let bad = |code: &str, description: &str| Ok(oauth_error(StatusCode::BAD_REQUEST, code, description));
    match s.device.poll(&b.device_code) {
        Poll::Pending => bad("authorization_pending", "waiting for approval in the browser"),
        Poll::SlowDown => bad("slow_down", "polling too fast; wait longer between requests"),
        Poll::Denied => bad("access_denied", "the login was denied in the browser"),
        Poll::Expired => bad("expired_token", "the code expired or was already used; run the login again"),
        Poll::Approved { user_id, auth, req } => {
            let Some(user) = db::get_user(&s.db, user_id).await?.filter(|u| !u.disabled) else {
                return bad("access_denied", "the approving user no longer exists or is disabled");
            };
            let token = format!("{CLI_TOKEN_PREFIX}{}", random_token(32));
            let ttl = i64::from(req.hours) * 3600;
            let from = req.ip.map(|i| i.to_string());
            db::create_cli_session(
                &s.db,
                &sha256_hex(token.as_bytes()),
                user.id,
                ttl,
                &auth,
                &req.client,
                from.as_deref(),
            )
            .await?;
            audit::record(
                &s.db,
                &Actor::cli_user(&user.username, ip),
                "auth.login",
                Some(&user.username),
                Outcome::Ok,
                json!({ "method": "device", "client": req.client, "requested_from": from, "hours": req.hours, "auth": auth }),
            )
            .await;
            Ok(Json(json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": ttl,
                "user": user.username,
            }))
            .into_response())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::clean_client;

    #[test]
    fn client_names() {
        assert_eq!(clean_client(None), "unknown");
        assert_eq!(clean_client(Some(" \n ")), "unknown");
        assert_eq!(clean_client(Some("lap\u{1b}[31mtop")), "lap[31mtop");
        assert_eq!(clean_client(Some(&"x".repeat(500))).len(), 64);
    }
}
