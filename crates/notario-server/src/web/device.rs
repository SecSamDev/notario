//! `/device`: approve a command-line login (`notario login --web`) in the browser, and the
//! command-line sessions list in Settings. The flow itself is in [`crate::device`].

use super::{Ctx, WebResult, WebUser, render, settings};
use crate::audit::{self, Outcome};
use crate::db;
use crate::device::{Info, Refused};
use crate::error::ServiceError;
use crate::state::AppState;
use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/device", get(page).post(lookup))
        .route("/device/approve", post(approve))
        .route("/device/deny", post(deny))
        .route("/settings/cli-sessions/{id}/revoke", post(revoke))
}

/// What the page shows.
enum Step {
    /// Type the code from the terminal.
    Enter,
    /// Check the request, then approve or deny.
    Confirm,
    /// Decided.
    Done { approved: bool },
}

#[derive(Template)]
#[template(path = "web/device.html")]
struct DevicePage {
    ctx: Ctx,
    step: Step,
    /// The code as typed (Enter) or `XXXX-XXXX` (Confirm, Done).
    code: String,
    error: Option<String>,
    client: String,
    requested_from: String,
    /// Whether the request came from the address this page is used from.
    same_ip: bool,
    hours: u32,
    expires_min: u64,
}

impl DevicePage {
    fn new(u: &WebUser, step: Step, code: String) -> Self {
        DevicePage {
            ctx: Ctx::new(u, ""),
            step,
            code,
            error: None,
            client: String::new(),
            requested_from: String::new(),
            same_ip: false,
            hours: 0,
            expires_min: 0,
        }
    }

    fn with_info(u: &WebUser, step: Step, i: Info) -> Self {
        DevicePage {
            client: i.req.client,
            requested_from: i.req.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".into()),
            same_ip: i.req.ip.is_some() && i.req.ip == u.ip,
            hours: i.req.hours,
            expires_min: i.expires_in.div_ceil(60),
            ..DevicePage::new(u, step, i.user_code)
        }
    }

    fn error(mut self, e: impl Into<String>) -> Self {
        self.error = Some(e.into());
        self
    }
}

fn refused_message(r: &Refused) -> String {
    match r {
        Refused::Locked(wait) => format!("Too many wrong codes. Try again in {} minutes.", wait.div_ceil(60)),
        Refused::Unknown | Refused::Busy => {
            "No login is waiting for this code. Check it against the terminal; codes expire after 10 minutes \
             and work once."
                .into()
        }
    }
}

/// Render the entry step again with an error (and the matching status).
fn refused(u: &WebUser, code: String, r: Refused) -> WebResult {
    let status = match r {
        Refused::Locked(_) => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::NOT_FOUND,
    };
    let mut resp = render(DevicePage::new(u, Step::Enter, code).error(refused_message(&r)));
    *resp.status_mut() = status;
    Ok(resp)
}

#[derive(Deserialize)]
struct CodeQuery {
    code: Option<String>,
}

async fn page(u: WebUser, Query(q): Query<CodeQuery>) -> WebResult {
    let code: String = q.code.unwrap_or_default().chars().take(32).collect();
    Ok(render(DevicePage::new(&u, Step::Enter, code)))
}

#[derive(Deserialize)]
struct CodeForm {
    csrf: String,
    code: String,
}

async fn lookup(State(s): State<AppState>, u: WebUser, Form(f): Form<CodeForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let typed: String = f.code.chars().take(32).collect();
    match s.device.lookup(u.id, &f.code) {
        Ok(info) => Ok(render(DevicePage::with_info(&u, Step::Confirm, info))),
        Err(r) => refused(&u, typed, r),
    }
}

async fn approve(State(s): State<AppState>, u: WebUser, Form(f): Form<CodeForm>) -> WebResult {
    decide(s, u, f, true).await
}

async fn deny(State(s): State<AppState>, u: WebUser, Form(f): Form<CodeForm>) -> WebResult {
    decide(s, u, f, false).await
}

async fn decide(s: AppState, u: WebUser, f: CodeForm, approved: bool) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let typed: String = f.code.chars().take(32).collect();
    let info = match s.device.decide(u.id, &f.code, approved.then_some(u.auth.as_str())) {
        Ok(i) => i,
        Err(r) => return refused(&u, typed, r),
    };
    audit::record(
        &s.db,
        &u.actor(),
        if approved { "device.approve" } else { "device.deny" },
        Some(&u.name),
        Outcome::Ok,
        json!({
            "client": info.req.client,
            "requested_from": info.req.ip.map(|i| i.to_string()),
            "hours": info.req.hours,
        }),
    )
    .await;
    Ok(render(DevicePage::with_info(&u, Step::Done { approved }, info)))
}

// ------------------------------------------------------------------ Settings

/// A command-line session as the Settings page lists it.
pub struct CliSessionRow {
    pub id: i64,
    pub client: String,
    pub ip: String,
    pub auth: String,
    pub created: String,
    pub last_used: String,
    pub expires: String,
}

impl CliSessionRow {
    pub async fn load(s: &AppState, u: &WebUser) -> anyhow::Result<Vec<CliSessionRow>> {
        Ok(db::list_cli_sessions(&s.db, u.id)
            .await?
            .into_iter()
            .map(|c| CliSessionRow {
                id: c.id,
                client: c.client.unwrap_or_else(|| "unknown".into()),
                ip: c.ip.unwrap_or_else(|| "-".into()),
                auth: c.auth,
                created: c.created_at.map(db::fmt_ts).unwrap_or_default(),
                last_used: c.last_used_at.map(db::fmt_ts).unwrap_or_else(|| "never".into()),
                expires: db::fmt_ts(c.expires_at),
            })
            .collect())
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn revoke(State(s): State<AppState>, u: WebUser, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    if !db::delete_cli_session(&s.db, u.id, id).await? {
        return Err(u.err(ServiceError::not_found("no such command-line session (it may have expired)")));
    }
    audit::record(&s.db, &u.actor(), "auth.cli_revoke", Some(&u.name), Outcome::Ok, json!({ "session": id })).await;
    settings(&s, &u, Ctx::new(&u, "").flash("ok", "Command-line session ended.")).await
}
