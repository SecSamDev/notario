//! User administration (global admins only).

use super::{CsrfForm, Ctx, WebResult, WebUser, render};
use crate::audit::{self, Outcome};
use crate::crypto::{hash_password, random_token};
use crate::db;
use crate::error::ServiceError;
use crate::state::AppState;
use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/users", get(users_page).post(create_user))
        .route("/admin/users/{id}/disable", post(disable_user))
        .route("/admin/users/{id}/enable", post(enable_user))
        .route("/admin/users/{id}/admin", post(set_admin))
        .route("/admin/users/{id}/password", post(reset_password))
        .route("/admin/users/{id}/mfa-reset", post(reset_mfa))
}

/// A user and the teams they belong to.
pub struct UserRow {
    pub user: db::User,
    pub teams: String,
    /// Two-factor login is on.
    pub mfa: bool,
}

#[derive(Template)]
#[template(path = "web/users.html")]
struct UsersPage {
    ctx: Ctx,
    users: Vec<UserRow>,
    /// `(user, password)` of a new account or a reset, shown once.
    new_password: Option<(String, String)>,
}

async fn users_render(s: &AppState, ctx: Ctx, new_password: Option<(String, String)>) -> WebResult {
    let mut users = Vec::new();
    let mfa = db::totp_user_ids(&s.db).await?;
    for user in db::list_users(&s.db).await? {
        let teams = db::memberships(&s.db, user.id)
            .await?
            .iter()
            .map(|m| format!("{} ({})", m.team.name, m.role))
            .collect::<Vec<_>>()
            .join(", ");
        users.push(UserRow { mfa: mfa.contains(&user.id), user, teams });
    }
    Ok(render(UsersPage { ctx, users, new_password }))
}

async fn users_page(State(s): State<AppState>, u: WebUser) -> WebResult {
    u.require_admin(&s, "manage users").await?;
    users_render(&s, Ctx::new(&u, "users"), None).await
}

#[derive(Deserialize)]
struct NewUserForm {
    csrf: String,
    username: String,
    #[serde(default)]
    admin: Option<String>,
}

async fn create_user(State(s): State<AppState>, u: WebUser, Form(f): Form<NewUserForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "manage users").await?;
    let name = f.username.trim();
    if let Err(e) = db::validate_username(name) {
        return users_render(&s, Ctx::new(&u, "users").flash("err", e), None).await;
    }
    let password = random_token(15);
    let admin = f.admin.is_some();
    if let Err(e) = db::create_user(&s.db, name, &hash_password(&password)?, admin).await {
        return users_render(&s, Ctx::new(&u, "users").flash("err", e.to_string()), None).await;
    }
    audit::record(&s.db, &u.actor(), "user.create", Some(name), Outcome::Ok, json!({ "admin": admin })).await;
    let msg = format!("User {name} created. Add them to a team so they can see certificates.");
    users_render(&s, Ctx::new(&u, "users").flash("ok", msg), Some((name.to_string(), password))).await
}

async fn target(s: &AppState, u: &WebUser, id: i64) -> Result<db::User, super::WebError> {
    db::get_user(&s.db, id).await?.ok_or_else(|| u.err(ServiceError::not_found("no such user")))
}

async fn disable_user(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "manage users").await?;
    let t = target(&s, &u, id).await?;
    if !db::set_user_disabled(&s.db, id, true).await? {
        let msg = format!("{} is the last enabled administrator and cannot be disabled.", t.username);
        return users_render(&s, Ctx::new(&u, "users").flash("err", msg), None).await;
    }
    audit::record(&s.db, &u.actor(), "user.disable", Some(&t.username), Outcome::Ok, json!({})).await;
    Ok(Redirect::to("/admin/users").into_response())
}

async fn enable_user(State(s): State<AppState>, u: WebUser, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "manage users").await?;
    let t = target(&s, &u, id).await?;
    db::set_user_disabled(&s.db, id, false).await?;
    audit::record(&s.db, &u.actor(), "user.enable", Some(&t.username), Outcome::Ok, json!({})).await;
    Ok(Redirect::to("/admin/users").into_response())
}

#[derive(Deserialize)]
struct AdminForm {
    csrf: String,
    admin: String,
}

async fn set_admin(State(s): State<AppState>, u: WebUser, Path(id): Path<i64>, Form(f): Form<AdminForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "manage users").await?;
    let t = target(&s, &u, id).await?;
    let admin = f.admin == "1";
    if !db::set_user_admin(&s.db, id, admin).await? {
        let msg = format!("{} is the last enabled administrator and must stay one.", t.username);
        return users_render(&s, Ctx::new(&u, "users").flash("err", msg), None).await;
    }
    audit::record(&s.db, &u.actor(), "user.admin", Some(&t.username), Outcome::Ok, json!({ "admin": admin })).await;
    Ok(Redirect::to("/admin/users").into_response())
}

async fn reset_password(
    State(s): State<AppState>,
    u: WebUser,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "manage users").await?;
    let t = target(&s, &u, id).await?;
    let password = random_token(15);
    db::upsert_user(&s.db, &t.username, &hash_password(&password)?).await?;
    db::delete_user_sessions(&s.db, id).await?;
    audit::record(&s.db, &u.actor(), "user.password_reset", Some(&t.username), Outcome::Ok, json!({})).await;
    let msg = format!("New password for {}. Their sessions were ended.", t.username);
    users_render(&s, Ctx::new(&u, "users").flash("ok", msg), Some((t.username, password))).await
}

/// Break-glass for a user who lost their phone and recovery codes.
async fn reset_mfa(State(s): State<AppState>, u: WebUser, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    u.check_csrf(&f.csrf)?;
    u.require_admin(&s, "manage users").await?;
    let t = target(&s, &u, id).await?;
    if !db::totp_delete(&s.db, id).await? {
        let msg = format!("{} has no two-factor login.", t.username);
        return users_render(&s, Ctx::new(&u, "users").flash("err", msg), None).await;
    }
    db::delete_user_sessions(&s.db, id).await?;
    audit::record(&s.db, &u.actor(), "mfa.reset", Some(&t.username), Outcome::Ok, json!({})).await;
    let msg = format!("Two-factor login is off for {}. Their sessions were ended.", t.username);
    users_render(&s, Ctx::new(&u, "users").flash("ok", msg), None).await
}
