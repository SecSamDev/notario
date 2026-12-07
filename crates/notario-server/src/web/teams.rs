//! Teams: global admins create teams and set their names, profiles and validity; team
//! admins manage members and roles; everyone else in a team can read it.

use super::{CsrfForm, Ctx, WebError, WebResult, WebUser, render};
use crate::audit::{self, Outcome};
use crate::authz::Role;
use crate::db;
use crate::error::ServiceError;
use crate::scope::TokenSpec;
use crate::state::AppState;
use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use notario_core::Profile;
use serde::Deserialize;
use serde_json::json;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/teams", get(teams_page).post(create_team))
        .route("/teams/{id}", get(team_page).post(update_team))
        .route("/teams/{id}/delete", post(delete_team))
        .route("/teams/{id}/members", post(set_member))
        .route("/teams/{id}/members/{user_id}/remove", post(remove_member))
        .route("/teams/{id}/notify", post(set_notify))
        .route("/teams/{id}/notify/test", post(test_notify))
}

/// The team policy form (also re-rendered with the input after an error). It has repeated
/// keys (profile checkboxes), which `Form` can't deserialize into a struct.
#[derive(Default)]
pub struct TeamForm {
    pub csrf: String,
    pub name: String,
    pub description: String,
    pub names: String,
    pub profiles: Vec<String>,
    pub max_days: String,
    /// SSH principals, comma or space separated.
    pub ssh_principals: String,
}

impl TeamForm {
    fn parse(body: &[u8]) -> Self {
        let mut f = TeamForm::default();
        for (k, v) in url::form_urlencoded::parse(body) {
            let v = v.into_owned();
            match k.as_ref() {
                "csrf" => f.csrf = v,
                "name" => f.name = v,
                "description" => f.description = v,
                "names" => f.names = v,
                "profile" => f.profiles.push(v),
                "max_days" => f.max_days = v,
                "ssh_principals" => f.ssh_principals = v,
                _ => {}
            }
        }
        f
    }

    fn from_team(t: &db::Team) -> Self {
        let spec = t.spec(&["*"]);
        TeamForm {
            csrf: String::new(),
            name: t.name.clone(),
            description: t.description.clone(),
            names: t.patterns().join("\n"),
            profiles: spec.profiles.unwrap_or_default(),
            max_days: spec.max_days.map(|d| d.to_string()).unwrap_or_default(),
            ssh_principals: t.ssh_principals().join(", "),
        }
    }

    /// The validated SSH principals.
    fn ssh(&self) -> Result<Vec<String>, String> {
        let list: Vec<&str> = self.ssh_principals.split(|c: char| c == ',' || c.is_whitespace()).collect();
        db::validate_ssh_principals(&list)
    }

    pub fn has_profile(&self, p: &str) -> bool {
        self.profiles.iter().any(|x| x == p)
    }

    /// The validated team policy.
    fn spec(&self) -> Result<TokenSpec, String> {
        let names = self
            .names
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let max_days = match self.max_days.trim() {
            "" => None,
            d => Some(d.parse::<u32>().map_err(|_| "maximum validity must be a number of days".to_string())?),
        };
        TokenSpec {
            signing_keys: None,
            scopes: vec![],
            profiles: Some(self.profiles.clone()),
            name_patterns: Some(names),
            max_days,
            expires_at: None,
        }
        .validate_team()
    }
}

// ------------------------------------------------------------------ list

#[derive(Template)]
#[template(path = "web/teams.html")]
struct TeamsPage {
    ctx: Ctx,
    /// `(team, the viewer's role or "")`.
    teams: Vec<(db::Team, String)>,
    form: TeamForm,
    profiles: [Profile; 3],
    roles: [Role; 3],
}

async fn teams_render(s: &AppState, u: &WebUser, ctx: Ctx, form: TeamForm) -> WebResult {
    let teams = db::list_teams(&s.db)
        .await?
        .into_iter()
        .filter_map(|t| {
            let role = u.memberships.iter().find(|m| m.team.id == t.id).map(|m| m.role.clone());
            (u.principal.admin || role.is_some()).then(|| (t, role.unwrap_or_default()))
        })
        .collect();
    Ok(render(TeamsPage { ctx, teams, form, profiles: Profile::ALL, roles: Role::ALL }))
}

async fn teams_page(State(s): State<AppState>, u: WebUser) -> WebResult {
    teams_render(&s, &u, Ctx::new(&u, "teams"), TeamForm::default()).await
}

async fn create_team(State(s): State<AppState>, u: WebUser, body: axum::body::Bytes) -> WebResult {
    let f = TeamForm::parse(&body);
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "create teams").await?;
    let name = f.name.trim().to_string();
    let (spec, ssh) = match db::validate_team_name(&name).and_then(|_| Ok((f.spec()?, f.ssh()?))) {
        Ok(v) => v,
        Err(e) => return teams_render(&s, &u, Ctx::new(&u, "teams").flash("err", e), f).await,
    };
    let id = match db::create_team(&s.db, &name, f.description.trim(), &spec).await {
        Ok(id) => id,
        Err(e) => return teams_render(&s, &u, Ctx::new(&u, "teams").flash("err", e.to_string()), f).await,
    };
    db::set_team_ssh_principals(&s.db, id, &ssh).await?;
    let detail = json!({ "policy": spec.limits(), "ssh_principals": ssh });
    audit::record(&s.db, &u.actor(), "team.create", Some(&name), Outcome::Ok, detail).await;
    Ok(Redirect::to(&format!("/teams/{id}?created=1")).into_response())
}

// ------------------------------------------------------------------ one team

#[derive(Template)]
#[template(path = "web/team.html")]
struct TeamPage {
    ctx: Ctx,
    team: db::Team,
    members: Vec<db::Member>,
    /// The viewer's role in this team ("" for global admins who aren't members).
    my_role: String,
    can_manage: bool,
    form: TeamForm,
    profiles: [Profile; 3],
    roles: [Role; 3],
    notify: db::TeamNotify,
    kinds: [&'static str; 3],
    /// Daily digests are switched on in config.toml.
    notify_enabled: bool,
    smtp_configured: bool,
    webhook_hosts: String,
}

/// Load a team the user may see: admins see every team, others only their own.
async fn visible_team(s: &AppState, u: &WebUser, id: i64) -> Result<db::Team, WebError> {
    match db::get_team(&s.db, id).await? {
        Some(t) if u.principal.admin || u.memberships.iter().any(|m| m.team.id == id) => Ok(t),
        _ => Err(u.err(ServiceError::not_found("no such team"))),
    }
}

async fn team_render(s: &AppState, u: &WebUser, team: db::Team, ctx: Ctx, form: Option<TeamForm>) -> WebResult {
    let members = db::team_members(&s.db, team.id).await?;
    let my_role = u.memberships.iter().find(|m| m.team.id == team.id).map(|m| m.role.clone()).unwrap_or_default();
    let n = &s.cfg.notify;
    Ok(render(TeamPage {
        notify: db::team_notify(&s.db, team.id).await?,
        kinds: crate::config::WEBHOOK_KINDS,
        notify_enabled: n.enabled,
        smtp_configured: n.smtp.is_some(),
        webhook_hosts: n.webhook_allowed_hosts.join(", "),
        ctx,
        can_manage: u.principal.manages_team(team.id),
        form: form.unwrap_or_else(|| TeamForm::from_team(&team)),
        team,
        members,
        my_role,
        profiles: Profile::ALL,
        roles: Role::ALL,
    }))
}

#[derive(Deserialize, Default)]
struct TeamQuery {
    created: Option<String>,
}

async fn team_page(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    axum::extract::Query(q): axum::extract::Query<TeamQuery>,
) -> WebResult {
    let team = visible_team(&s, &u, id).await?;
    let mut ctx = Ctx::new(&u, "teams");
    if q.created.is_some() {
        ctx = ctx.flash("ok", "Team created. Add members below.");
    }
    team_render(&s, &u, team, ctx, None).await
}

async fn update_team(State(s): State<AppState>, u: WebUser, Path(id): Path<i64>, body: axum::body::Bytes) -> WebResult {
    let f = TeamForm::parse(&body);
    u.check_csrf(&f.csrf)?;
    let team = visible_team(&s, &u, id).await?;
    // Only global admins change what a team may do: team admins can't widen their own scope.
    u.require_admin(&s, "change a team's names, profiles or validity").await?;
    let (spec, ssh) = match f.spec().and_then(|spec| Ok((spec, f.ssh()?))) {
        Ok(v) => v,
        Err(e) => return team_render(&s, &u, team, Ctx::new(&u, "teams").flash("err", e), Some(f)).await,
    };
    db::update_team(&s.db, id, f.description.trim(), &spec).await?;
    db::set_team_ssh_principals(&s.db, id, &ssh).await?;
    let mut detail = json!({ "before": team.summary(), "policy": spec.limits() });
    if ssh != team.ssh_principals() {
        detail["ssh_principals"] = json!({ "before": team.ssh_principals(), "after": ssh });
    }
    audit::record(&s.db, &u.actor(), "team.update", Some(&team.name), Outcome::Ok, detail).await;
    let team = visible_team(&s, &u, id).await?;
    team_render(&s, &u, team, Ctx::new(&u, "teams").flash("ok", "Team updated."), None).await
}

async fn delete_team(State(s): State<AppState>, u: WebUser, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "delete teams").await?;
    if let Some((name, accounts)) = db::delete_team(&s.db, id).await? {
        audit::record(&s.db, &u.actor(), "team.delete", Some(&name), Outcome::Ok, json!({})).await;
        super::audit_deactivated(&s, &u.actor(), &accounts, json!({ "team_deleted": name })).await;
    }
    Ok(Redirect::to("/teams").into_response())
}

/// Require the right to manage this team's members.
async fn managed_team(s: &AppState, u: &WebUser, id: i64) -> Result<db::Team, WebError> {
    let team = visible_team(s, u, id).await?;
    if !u.principal.manages_team(id) {
        let e = ServiceError::forbidden(format!("only admins of team {} can manage its members", team.name));
        return Err(u.denied(s, e, "manage team members").await);
    }
    Ok(team)
}

#[derive(Deserialize)]
struct MemberForm {
    csrf: String,
    username: String,
    role: String,
}

async fn set_member(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<MemberForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let team = managed_team(&s, &u, id).await?;
    let flash = |m: String| Ctx::new(&u, "teams").flash("err", m);
    let role = match f.role.parse::<Role>() {
        Ok(r) => r,
        Err(e) => return team_render(&s, &u, team, flash(e), None).await,
    };
    let Some(user) = db::user_by_name(&s.db, f.username.trim()).await? else {
        let msg = format!("No user named '{}'. An administrator creates users under Users.", f.username.trim());
        return team_render(&s, &u, team, flash(msg), None).await;
    };
    let prev = db::set_member(&s.db, id, user.id, role.as_str()).await?;
    let (action, detail) = match prev {
        None => ("team.member.add", json!({ "user": user.username, "role": role.as_str() })),
        Some(p) => ("team.member.update", json!({ "user": user.username, "role": role.as_str(), "previous": p })),
    };
    audit::record(&s.db, &u.actor(), action, Some(&team.name), Outcome::Ok, detail).await;
    Ok(Redirect::to(&format!("/teams/{id}")).into_response())
}

async fn remove_member(
    State(s): State<AppState>,
    u: WebUser,
    Path((id, user_id)): Path<(i64, i64)>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let team = managed_team(&s, &u, id).await?;
    let name = db::get_user(&s.db, user_id).await?.map(|x| x.username).unwrap_or_else(|| user_id.to_string());
    if db::remove_member(&s.db, id, user_id).await? {
        audit::record(&s.db, &u.actor(), "team.member.remove", Some(&team.name), Outcome::Ok, json!({ "user": name }))
            .await;
    }
    Ok(Redirect::to(&format!("/teams/{id}")).into_response())
}

// ------------------------------------------------------------------ notifications

#[derive(Deserialize)]
struct NotifyForm {
    csrf: String,
    #[serde(default)]
    emails: String,
    #[serde(default)]
    webhook_url: String,
    #[serde(default)]
    webhook_kind: String,
    #[serde(default)]
    endpoints: Option<String>,
}

async fn set_notify(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<NotifyForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let team = managed_team(&s, &u, id).await?;
    let emails: Vec<String> = f
        .emails
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(String::from)
        .collect();
    let webhook = Some(f.webhook_url.trim()).filter(|w| !w.is_empty());
    let kind = if f.webhook_kind.is_empty() { "json" } else { f.webhook_kind.as_str() };
    let endpoints = f.endpoints.is_some();
    if let Err(e) = crate::notify::configure_team(&s, &team, &emails, webhook, kind, endpoints).await {
        return team_render(&s, &u, team, Ctx::new(&u, "teams").flash("err", e), None).await;
    }
    let detail = json!({ "emails": emails, "webhook": webhook.is_some(), "kind": kind, "endpoints": endpoints });
    audit::record(&s.db, &u.actor(), "team.notify", Some(&team.name), Outcome::Ok, detail).await;
    team_render(&s, &u, team, Ctx::new(&u, "teams").flash("ok", "Notification settings saved."), None).await
}

async fn test_notify(State(s): State<AppState>, u: WebUser, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    let team = managed_team(&s, &u, id).await?;
    let (kind, msg) = match crate::notify::send_test(&s, Some(&team), &u.actor()).await {
        Err(e) => ("err", e.to_string()),
        Ok(results) => {
            let failed: Vec<String> =
                results.iter().filter_map(|(ch, r)| r.as_ref().err().map(|e| format!("{ch}: {e}"))).collect();
            if failed.is_empty() {
                ("ok", format!("Test sent: {}.", results.iter().map(|r| r.0.as_str()).collect::<Vec<_>>().join("; ")))
            } else {
                ("err", format!("Test failed: {}", failed.join("; ")))
            }
        }
    };
    team_render(&s, &u, team, Ctx::new(&u, "teams").flash(kind, msg), None).await
}
