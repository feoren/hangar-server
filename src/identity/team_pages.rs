//! Browser pages of the teams: `/teams` (list, create) and `/teams/{team}` (members, roles,
//! invitations, leaving). They only show and pass on; every rule is checked by the services in
//! `teams.rs`, the same ones the app uses. Deleting a team stays on `/account`.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use super::auth::{
    browser_user, form_user, identity, sign_in_page, User, LICENSE_PAGE, TEAMS_PAGE,
};
use super::pages::{csrf_token, hidden, message_to, page, t, view, Ui};
use super::teams::{self, can_manage, Invited, MemberView, TeamDetail, MAX_INVITES_PER_REQUEST};
use super::{ApiError, ApiResult, Identity};
use crate::http::AppState;
use crate::mail::i18n::{fill, Strings};
use crate::mail::templates::escape;
use crate::ticket::Role;
use crate::util::{is_id, now_s, utc_date};

fn role_name(s: &Strings, role: Role) -> &'static str {
    match role {
        Role::Owner => s.page_role_owner,
        Role::Admin => s.page_role_admin,
        Role::Member => s.page_role_member,
    }
}

/// Role a person may give, lowest first.
fn grantable(actor: Role) -> Vec<Role> {
    [Role::Member, Role::Admin]
        .into_iter()
        .filter(|role| can_manage(actor, *role))
        .collect()
}

fn options(s: &Strings, roles: &[Role], chosen: Role) -> String {
    roles
        .iter()
        .map(|role| {
            format!(
                r#"<option value="{}"{}>{}</option>"#,
                role.as_str(),
                if *role == chosen { " selected" } else { "" },
                escape(role_name(s, *role))
            )
        })
        .collect()
}

/// What a redirect after a form reports; unknown values show nothing.
#[derive(Debug, Deserialize)]
pub struct Done {
    done: Option<String>,
}

impl Done {
    fn notice(&self, s: &Strings) -> String {
        let text = match self.done.as_deref() {
            Some("created") => s.page_team_created,
            Some("role") => s.page_role_saved,
            Some("removed") => s.page_member_removed,
            Some("left") => s.page_team_left,
            Some("withdrawn") => s.page_invitation_withdrawn,
            _ => return String::new(),
        };
        format!(r#"<p class="ok" role="status">{}</p>"#, escape(text))
    }
}

/// An error of a service as a page with the way back.
fn refused(
    ui: Ui<'_>,
    s: &Strings,
    title: &str,
    error: ApiError,
    invalid: &str,
    back: &str,
) -> Response {
    let text = match error.status {
        StatusCode::BAD_REQUEST => invalid,
        StatusCode::FORBIDDEN => s.page_not_allowed,
        StatusCode::NOT_FOUND => s.page_link_invalid,
        StatusCode::TOO_MANY_REQUESTS => s.page_too_many,
        _ => return error.into_response(),
    };
    message_to(ui, title, text, "error", error.status, (back, s.page_back))
}

/// The form did not come from our own page, or the session has ended.
fn stale(ui: Ui<'_>, s: &Strings) -> Response {
    let back = (TEAMS_PAGE, s.page_back);
    message_to(
        ui,
        s.page_teams_title,
        s.page_link_invalid,
        "error",
        StatusCode::FORBIDDEN,
        back,
    )
}

fn team_path(team: &str) -> String {
    format!("{TEAMS_PAGE}/{team}")
}

// ---------------------------------------------------------------------------------------------
// /teams

pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(done): Query<Done>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = view(&headers, &identity.config);
    let user = match browser_user(identity, &headers).await {
        Ok(Some(user)) => user,
        Ok(None) => return sign_in_page(identity, ui, s.page_teams_title, TEAMS_PAGE),
        Err(error) => return error.into_response(),
    };
    let teams: Result<Vec<(String, String, String)>, sqlx::Error> = sqlx::query_as(
        "SELECT t.id, t.name, m.role FROM team_members m JOIN teams t ON t.id = m.team_id WHERE m.user_id = ? ORDER BY t.name, t.id",
    )
    .bind(&user.id)
    .fetch_all(&identity.db)
    .await;
    let teams = match teams {
        Ok(teams) => teams,
        Err(error) => return ApiError::from(error).into_response(),
    };
    let mut body = format!("<h1>{}</h1>{}", escape(s.page_teams_title), done.notice(s));
    if teams.is_empty() {
        body.push_str(&format!("<p>{}</p>", escape(s.page_teams_empty)));
    } else {
        body.push_str(r#"<ul class="devices teams">"#);
        for (id, name, role) in &teams {
            let role = Role::parse(role).map_or("", |role| role_name(s, role));
            body.push_str(&format!(
                r#"<li><div class="grow"><a href="{}">{}</a></div><span class="badge plain">{}</span></li>"#,
                escape(&team_path(id)),
                escape(name),
                escape(role)
            ));
        }
        body.push_str("</ul>");
    }
    body.push_str(&format!(
        r#"<h2>{title}</h2><form method="post" action="{TEAMS_PAGE}">{csrf}<label for="name">{label}</label><input id="name" name="name" required maxlength="80" autocomplete="off"><button type="submit">{button}</button></form>"#,
        title = escape(s.page_team_new),
        csrf = hidden("csrf", &csrf_token(&identity.config, &user.session_id)),
        label = escape(s.page_team_name),
        button = escape(s.page_team_create),
    ));
    page(
        ui.signed_in(&user, TEAMS_PAGE),
        s.page_teams_title,
        &body,
        StatusCode::OK,
    )
}

#[derive(Debug, Deserialize)]
pub struct CreateForm {
    csrf: Option<String>,
    #[serde(default)]
    name: String,
}

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateForm>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = t(&headers, &identity.config);
    let Some(user) = form_user(identity, &headers, form.csrf.as_deref()).await else {
        return stale(ui, s);
    };
    match teams::create(identity, &user, &form.name).await {
        Ok(id) => Redirect::to(&format!("{}?done=created", team_path(&id))).into_response(),
        Err(error) => refused(
            ui.signed_in(&user, TEAMS_PAGE),
            s,
            s.page_team_new,
            error,
            s.page_team_name_invalid,
            TEAMS_PAGE,
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// /teams/{team}

pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(team): Path<String>,
    Query(done): Query<Done>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = view(&headers, &identity.config);
    let user = match browser_user(identity, &headers).await {
        Ok(Some(user)) => user,
        // The sign-in leads to the list: the address of a team is not put into a mail.
        Ok(None) => return sign_in_page(identity, ui, s.page_teams_title, TEAMS_PAGE),
        Err(error) => return error.into_response(),
    };
    let ui = ui.signed_in(&user, TEAMS_PAGE);
    match teams::detail(identity, &user, &team).await {
        Ok(found) => {
            let body = team_body(identity, s, &user, &team, &found, &done.notice(s));
            page(ui, &found.name, &body, StatusCode::OK)
        }
        Err(error) => refused(
            ui,
            s,
            s.page_teams_title,
            error,
            s.page_link_invalid,
            TEAMS_PAGE,
        ),
    }
}

fn team_body(
    identity: &Identity,
    s: &Strings,
    user: &User,
    team: &str,
    found: &TeamDetail,
    notice: &str,
) -> String {
    let csrf = hidden("csrf", &csrf_token(&identity.config, &user.session_id));
    let action = escape(&team_path(team));
    let manages = found.role.rank() >= Role::Admin.rank();
    let mut body = format!("<h1>{}</h1>{notice}", escape(&found.name));
    if manages {
        let seats = escape(&fill(
            s.page_team_seats,
            &[
                ("used", &found.seats.used.to_string()),
                ("limit", &found.seats.limit.to_string()),
            ],
        ));
        // The seats come from the owner's license; nobody else can change it.
        let license = if found.role == Role::Owner {
            format!(
                r#" · <a href="{LICENSE_PAGE}">{}</a>"#,
                escape(s.nav_license)
            )
        } else {
            String::new()
        };
        body.push_str(&format!(r#"<p class="muted">{seats}{license}</p>"#));
    }
    body.push_str(&format!(
        r#"<h2>{}</h2><ul class="devices">"#,
        escape(s.page_team_members)
    ));
    for (n, member) in found.members.iter().enumerate() {
        body.push_str(&member_row(s, user, found.role, member, n, &csrf, &action));
    }
    body.push_str("</ul>");

    if manages {
        if !found.invitations.is_empty() {
            body.push_str(&format!(
                r#"<h2>{}</h2><ul class="devices">"#,
                escape(s.page_invitations_title)
            ));
            let now = now_s();
            for invitation in &found.invitations {
                let until = if invitation.expires_at <= now {
                    s.page_expired.to_owned()
                } else {
                    fill(
                        s.page_valid_until,
                        &[("date", &utc_date(invitation.expires_at))],
                    )
                };
                let email = escape(&invitation.email);
                let controls = if can_manage(found.role, invitation.role) {
                    format!(
                        r#"<form class="row" method="post" action="{action}/invitations">{csrf}{id}<button class="secondary" name="action" value="resend" type="submit" aria-label="{resend}: {email}">{resend}</button><button class="secondary" name="action" value="withdraw" type="submit" aria-label="{withdraw}: {email}">{withdraw}</button></form>"#,
                        id = hidden("invitation", &invitation.id),
                        resend = escape(s.page_invitation_resend),
                        withdraw = escape(s.page_invitation_withdraw),
                    )
                } else {
                    String::new()
                };
                body.push_str(&format!(
                    r#"<li><div class="grow"><p><strong>{email}</strong></p><p class="muted">{} · {}</p></div>{controls}</li>"#,
                    escape(role_name(s, invitation.role)),
                    escape(&until),
                ));
            }
            body.push_str("</ul>");
        }
        body.push_str(&format!(
            r#"<h2>{title}</h2><form method="post" action="{action}/invite">{csrf}<label for="emails">{emails}</label><textarea id="emails" name="emails" required maxlength="6000" autocapitalize="off" spellcheck="false" dir="ltr"></textarea><label for="invite-role">{role}</label><select id="invite-role" name="role">{options}</select><button type="submit">{button}</button></form>"#,
            title = escape(s.page_invite_title),
            emails = escape(s.page_invite_emails),
            role = escape(s.page_role_label),
            options = options(s, &grantable(found.role), Role::Member),
            button = escape(s.page_invite_send),
        ));
    }
    if found.role != Role::Owner {
        body.push_str(&format!(
            r#"<details class="more"><summary>{leave}</summary><p>{note}</p><form method="post" action="{action}/members">{csrf}{me}<button class="secondary" name="action" value="remove" type="submit">{leave}</button></form></details>"#,
            leave = escape(s.page_team_leave),
            note = escape(s.page_team_leave_note),
            me = hidden("user", &user.id),
        ));
    }
    body
}

fn member_row(
    s: &Strings,
    user: &User,
    actor: Role,
    member: &MemberView,
    n: usize,
    csrf: &str,
    action: &str,
) -> String {
    let email = escape(&member.email);
    let you = if member.id == user.id {
        format!(
            r#" <span class="badge plain">{}</span>"#,
            escape(s.page_you)
        )
    } else {
        String::new()
    };
    let mut row = format!(
        r#"<li><div class="grow"><p><strong>{email}</strong>{you}</p><p class="muted">{}</p></div>"#,
        escape(role_name(s, member.role))
    );
    if can_manage(actor, member.role) {
        let target = hidden("user", &member.id);
        let roles = grantable(actor);
        // With a single role to give there is nothing to choose.
        if roles.len() > 1 {
            row.push_str(&format!(
                r#"<form class="row" method="post" action="{action}/members">{csrf}{target}<select id="role-{n}" name="role" aria-label="{label}: {email}">{options}</select><button class="secondary" name="action" value="role" type="submit" aria-label="{save}: {email}">{save}</button></form>"#,
                label = escape(s.page_role_label),
                options = options(s, &roles, member.role),
                save = escape(s.page_role_save),
            ));
        }
        row.push_str(&format!(
            r#"<details><summary aria-label="{remove}: {email}">{remove}</summary><p>{note}</p><form method="post" action="{action}/members">{csrf}{target}<button class="secondary" name="action" value="remove" type="submit" aria-label="{remove}: {email}">{remove}</button></form></details>"#,
            remove = escape(s.page_member_remove),
            note = escape(s.page_member_remove_note),
        ));
    }
    row.push_str("</li>");
    row
}

#[derive(Debug, Deserialize)]
pub struct MemberForm {
    csrf: Option<String>,
    #[serde(default)]
    action: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    role: String,
}

pub async fn member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(team): Path<String>,
    Form(form): Form<MemberForm>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = t(&headers, &identity.config);
    let Some(user) = form_user(identity, &headers, form.csrf.as_deref()).await else {
        return stale(ui, s);
    };
    let ui = ui.signed_in(&user, TEAMS_PAGE);
    let result = async {
        checked(&team)?;
        match form.action.as_str() {
            "role" => {
                teams::change_role(identity, &user, &team, &form.user, &form.role).await?;
                Ok(format!("{}?done=role", team_path(&team)))
            }
            "remove" => {
                teams::remove(identity, &user, &team, &form.user).await?;
                Ok(if form.user == user.id {
                    format!("{TEAMS_PAGE}?done=left")
                } else {
                    format!("{}?done=removed", team_path(&team))
                })
            }
            _ => Err(ApiError::INVALID),
        }
    };
    finish(ui, s, &team, result.await)
}

#[derive(Debug, Deserialize)]
pub struct InvitationForm {
    csrf: Option<String>,
    #[serde(default)]
    action: String,
    #[serde(default)]
    invitation: String,
}

pub async fn invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(team): Path<String>,
    Form(form): Form<InvitationForm>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = t(&headers, &identity.config);
    let Some(user) = form_user(identity, &headers, form.csrf.as_deref()).await else {
        return stale(ui, s);
    };
    let ui = ui.signed_in(&user, TEAMS_PAGE);
    let result = async {
        checked(&team)?;
        match form.action.as_str() {
            "resend" => {
                let sent =
                    teams::resend_invitation(identity, &user, &team, &form.invitation).await?;
                Ok(Err(vec![sent]))
            }
            "withdraw" => {
                teams::revoke_invitation(identity, &user, &team, &form.invitation).await?;
                Ok(Ok(format!("{}?done=withdrawn", team_path(&team))))
            }
            _ => Err(ApiError::INVALID),
        }
    };
    match result.await {
        Ok(Err(sent)) => invited_page(ui, s, &team, &sent),
        Ok(Ok(target)) => finish(ui, s, &team, Ok(target)),
        Err(error) => finish(ui, s, &team, Err(error)),
    }
}

/// Only an ID as the server makes them goes on into paths and redirects.
fn checked(team: &str) -> ApiResult<()> {
    if is_id(team, 64) {
        Ok(())
    } else {
        Err(ApiError::NOT_FOUND)
    }
}

fn finish(ui: Ui<'_>, s: &Strings, team: &str, result: ApiResult<String>) -> Response {
    match result {
        Ok(target) => Redirect::to(&target).into_response(),
        Err(error) => {
            let back = if error.status == StatusCode::NOT_FOUND {
                TEAMS_PAGE.to_owned()
            } else {
                team_path(team)
            };
            refused(ui, s, s.page_teams_title, error, s.page_link_invalid, &back)
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct InviteForm {
    csrf: Option<String>,
    #[serde(default)]
    emails: String,
    #[serde(default)]
    role: String,
}

pub async fn invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(team): Path<String>,
    Form(form): Form<InviteForm>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = t(&headers, &identity.config);
    let Some(user) = form_user(identity, &headers, form.csrf.as_deref()).await else {
        return stale(ui, s);
    };
    let ui = ui.signed_in(&user, TEAMS_PAGE);
    // One per line; pasted lists often use commas or semicolons.
    let emails: Vec<String> = form
        .emails
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .filter(|part| !part.is_empty())
        .take(MAX_INVITES_PER_REQUEST + 1)
        .map(str::to_owned)
        .collect();
    let result = async {
        checked(&team)?;
        teams::invite_people(identity, &user, &team, &emails, &form.role, ui.lang).await
    };
    match result.await {
        Ok(invited) => invited_page(ui, s, &team, &invited),
        Err(error) if error.status == StatusCode::NOT_FOUND => finish(ui, s, &team, Err(error)),
        Err(error) => refused(
            ui,
            s,
            s.page_invite_title,
            error,
            &fill(
                s.page_invite_invalid,
                &[("max", &MAX_INVITES_PER_REQUEST.to_string())],
            ),
            &team_path(&team),
        ),
    }
}

/// Outcome per address. Shown right away instead of after a redirect: without mail the links
/// appear here and nowhere else.
fn invited_page(ui: Ui<'_>, s: &Strings, team: &str, invited: &[Invited]) -> Response {
    let mut body = format!(
        r#"<h1>{}</h1><ul class="devices">"#,
        escape(s.page_invite_title)
    );
    for one in invited {
        let (class, text, link) = match (&one.sent, one.status) {
            (Some(sent), _) => match &sent.link {
                Some(link) => (
                    "muted",
                    s.page_invite_link,
                    format!(r#"<p class="address" dir="ltr">{}</p>"#, escape(link)),
                ),
                None => ("ok", s.page_invite_sent, String::new()),
            },
            (None, "member") => ("muted", s.page_invite_member, String::new()),
            (None, _) => ("error", s.page_license_required, String::new()),
        };
        body.push_str(&format!(
            r#"<li><div class="grow"><p><strong>{}</strong></p><p class="{class}">{}</p>{link}</div></li>"#,
            escape(&one.email),
            escape(text),
        ));
    }
    body.push_str(&format!(
        r#"</ul><p><a class="button secondary" href="{}">{}</a></p>"#,
        escape(&team_path(team)),
        escape(s.page_back)
    ));
    page(ui, s.page_invite_title, &body, StatusCode::OK)
}
