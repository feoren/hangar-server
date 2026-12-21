//! Browser page `/account`: download everything stored about the signed-in account, delete own
//! teams and delete the account (GDPR Art. 15, 17 and 20 in self-hosting).
//!
//! An account that owns a team with other members cannot be deleted: the signed membership log
//! of the app knows no change of owner, so the team would be left without anyone who can manage
//! it. The owner deletes such a team first. Teams with nobody else in them go with the account.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;
use serde_json::{json, Value};

use super::auth::{browser_user, identity, sign_in_page, User, ACCOUNT_PAGE, DEVICES_PAGE};
use super::pages::{self, csrf_ok, csrf_token, hidden, message, page, same_origin, t};
use super::{teams, to_the_end, ApiError, ApiResult, Identity};
use crate::db::begin_write;
use crate::http::AppState;
use crate::mail::i18n::{fill, Strings};
use crate::mail::templates::escape;
use crate::util::{is_id, normalize_email, now_s};

// ---------------------------------------------------------------------------------------------
// Services

/// The address whose invitations belong to the account. `None` while the account is unproven:
/// whoever opened the link may not be the person behind the address, so only invitations the
/// account accepted itself are its own.
fn invited_address(user: &User, unproven: i64) -> Option<&str> {
    (unproven == 0).then_some(user.email.as_str())
}

/// Everything the database holds about the account, as one JSON document. Times are Unix
/// seconds. Left out: hashes of tokens and links, and the sealed content of blobs and log
/// entries, which belongs to the team and which only the app can read.
pub async fn export(identity: &Identity, user: &User) -> ApiResult<Value> {
    // One read transaction, so the parts of the document fit together.
    let mut tx = identity.db.begin().await?;
    let (created, unproven): (i64, i64) =
        sqlx::query_as("SELECT created_at, unproven FROM users WHERE id = ?")
            .bind(&user.id)
            .fetch_one(&mut *tx)
            .await?;
    type SessionRow = (
        String,
        String,
        String,
        Option<String>,
        i64,
        i64,
        i64,
        Option<i64>,
    );
    let sessions: Vec<SessionRow> = sqlx::query_as(
        "SELECT id, kind, label, platform, created_at, last_used_at, expires_at, revoked_at \
         FROM auth_sessions WHERE user_id = ? ORDER BY created_at, id",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    let teams: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT t.id, t.name, m.role, m.joined_at FROM team_members m JOIN teams t ON t.id = m.team_id \
         WHERE m.user_id = ? ORDER BY m.joined_at, t.id",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    type InvitationRow = (
        String,
        String,
        String,
        i64,
        i64,
        Option<i64>,
        Option<i64>,
        bool,
        bool,
    );
    let invitations: Vec<InvitationRow> = sqlx::query_as(
        "SELECT t.name, i.email, i.role, i.created_at, i.expires_at, i.accepted_at, i.revoked_at, \
         i.email IS ?1 OR i.accepted_by IS ?2, i.invited_by IS ?2 \
         FROM invitations i JOIN teams t ON t.id = i.team_id \
         WHERE i.email = ?1 OR i.accepted_by = ?2 OR i.invited_by = ?2 ORDER BY i.created_at, i.id",
    )
    .bind(invited_address(user, unproven))
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    let license: Option<(String, String, i64)> =
        sqlx::query_as("SELECT lid, document, uploaded_at FROM licenses WHERE user_id = ?")
            .bind(&user.id)
            .fetch_optional(&mut *tx)
            .await?;
    let mails: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT team_id, kind, sent_at FROM mail_throttle WHERE user_id = ? ORDER BY sent_at",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    let connections: Vec<(String, String, i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT team_id, role, first_seen / 1000, last_seen / 1000, removed_at / 1000 \
         FROM relay_members WHERE member = ? ORDER BY first_seen, team_id",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    let devices: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT device, created_at / 1000, last_seen / 1000 FROM relay_devices \
         WHERE member = ? ORDER BY created_at, device",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    let keys: Vec<(String, String, String, String, i64)> = sqlx::query_as(
        "SELECT team_id, device, sign_key, kem_key, keys_at / 1000 FROM relay_device_keys \
         WHERE member = ? ORDER BY keys_at, team_id, device",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    let blobs: Vec<(String, String, String, i64, String, i64)> = sqlx::query_as(
        "SELECT id, team_id, kind, size, device, created_at / 1000 FROM relay_blobs \
         WHERE member = ? ORDER BY created_at, id",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let (received, sent): (Vec<_>, Vec<_>) = (
        invitations.iter().filter(|i| i.7).collect(),
        invitations.iter().filter(|i| i.8).collect(),
    );
    let invitation = |i: &&InvitationRow| json!({ "team": i.0, "email": i.1, "role": i.2, "createdAt": i.3, "expiresAt": i.4, "acceptedAt": i.5, "revokedAt": i.6 });
    Ok(json!({
        "format": "hangar-server-account-1",
        "exportedAt": now_s(),
        "account": { "id": user.id, "email": user.email, "language": user.lang, "createdAt": created, "proven": unproven == 0 },
        "sessions": sessions.into_iter().map(|(id, kind, label, platform, created, used, expires, revoked)| json!({
            "id": id, "kind": kind, "label": label, "platform": platform, "createdAt": created,
            "lastUsedAt": used, "expiresAt": expires, "revokedAt": revoked,
        })).collect::<Vec<_>>(),
        "teams": teams.into_iter().map(|(id, name, role, joined)| json!({
            "id": id, "name": name, "role": role, "joinedAt": joined,
        })).collect::<Vec<_>>(),
        "invitationsReceived": received.iter().map(invitation).collect::<Vec<_>>(),
        "invitationsSent": sent.iter().map(invitation).collect::<Vec<_>>(),
        "license": license.map(|(id, document, uploaded)| json!({
            "id": id, "document": document, "uploadedAt": uploaded,
        })),
        "notificationMails": mails.into_iter().map(|(team, kind, sent)| json!({
            "team": team, "kind": kind, "lastSentAt": sent,
        })).collect::<Vec<_>>(),
        "relay": {
            "teams": connections.into_iter().map(|(team, role, first, last, removed)| json!({
                "team": team, "role": role, "firstSeenAt": first, "lastSeenAt": last, "removedAt": removed,
            })).collect::<Vec<_>>(),
            "devices": devices.into_iter().map(|(device, created, last)| json!({
                "device": device, "createdAt": created, "lastSeenAt": last,
            })).collect::<Vec<_>>(),
            "deviceKeys": keys.into_iter().map(|(team, device, sign, kem, at)| json!({
                "team": team, "device": device, "signKey": sign, "kemKey": kem, "registeredAt": at,
            })).collect::<Vec<_>>(),
            "encryptedItems": blobs.into_iter().map(|(id, team, kind, size, device, created)| json!({
                "id": id, "team": team, "kind": kind, "bytes": size, "device": device, "createdAt": created,
            })).collect::<Vec<_>>(),
        },
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletion {
    Done,
    /// The account owns a team with other members; nothing was changed.
    OwnsSharedTeam,
}

/// Deletes the account with everything that names it: sessions and tokens, license, device
/// codes, memberships (`ON DELETE CASCADE`), its teams without other members, sign-in links and
/// invitations to its address. Open invitations it sent are withdrawn. The check for other
/// members and the deletion share one write transaction, so nobody can join in between.
pub async fn delete_account(identity: &Identity, user: &User) -> ApiResult<Deletion> {
    let mut tx = begin_write(&identity.db).await?;
    let shared: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM teams t JOIN team_members m ON m.team_id = t.id \
         WHERE t.owner_id = ?1 AND m.user_id <> ?1 LIMIT 1",
    )
    .bind(&user.id)
    .fetch_optional(&mut *tx)
    .await?;
    if shared.is_some() {
        return Ok(Deletion::OwnsSharedTeam);
    }
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT m.team_id FROM team_members m JOIN teams t ON t.id = m.team_id \
         WHERE m.user_id = ?1 AND t.owner_id <> ?1",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;
    let own: Vec<String> = sqlx::query_scalar("DELETE FROM teams WHERE owner_id = ? RETURNING id")
        .bind(&user.id)
        .fetch_all(&mut *tx)
        .await?;
    let unproven: i64 = sqlx::query_scalar("SELECT unproven FROM users WHERE id = ?")
        .bind(&user.id)
        .fetch_one(&mut *tx)
        .await?;
    for team in &left {
        teams::withdraw_invitations_by(&mut tx, team, &user.id).await?;
    }
    sqlx::query("DELETE FROM invitations WHERE email = ? OR accepted_by = ?")
        .bind(invited_address(user, unproven))
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM magic_links WHERE email = ?")
        .bind(&user.email)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    let (relay, id) = (identity.relay().cloned(), user.id.clone());
    to_the_end(async move {
        tx.commit().await?;
        tracing::info!(teams = own.len(), "account deleted");
        // The account is gone from here on. A failure in one team must not keep the person
        // connected in the others.
        if let Some(relay) = relay {
            for team in &own {
                if let Err(error) = relay.close_team(team).await {
                    tracing::error!(%error, "relay data of a deleted team not removed");
                }
            }
            for team in &left {
                if let Err(error) = relay.remove_member(team, &id).await {
                    tracing::error!(%error, "deleted account not removed from a team in the relay");
                }
            }
            if let Err(error) = crate::relay::store::forget_devices(&relay.db, &id).await {
                tracing::error!(%error, "devices of a deleted account not removed");
            }
        }
        Ok(Deletion::Done)
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Handlers (browser)

#[derive(Debug, Deserialize)]
pub struct AccountQuery {
    deleted: Option<String>,
}

pub async fn account_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AccountQuery>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (lang, s) = t(&headers, &identity.config);
    let user = match browser_user(identity, &headers).await {
        Ok(Some(user)) => user,
        Ok(None) => return sign_in_page(identity, lang, s.page_account_title, ACCOUNT_PAGE),
        Err(error) => return error.into_response(),
    };
    let teams: Result<Vec<(String, String, i64)>, sqlx::Error> = sqlx::query_as(
        "SELECT t.id, t.name, (SELECT COUNT(*) FROM team_members m WHERE m.team_id = t.id) \
         FROM teams t WHERE t.owner_id = ? ORDER BY t.name, t.id",
    )
    .bind(&user.id)
    .fetch_all(&identity.db)
    .await;
    let teams = match teams {
        Ok(teams) => teams,
        Err(error) => return ApiError::from(error).into_response(),
    };
    let csrf = hidden("csrf", &csrf_token(&identity.config, &user.session_id));
    let mut body = format!("<h1>{}</h1>", escape(s.page_account_title));
    if query.deleted.is_some() {
        body.push_str(&format!(
            r#"<p class="ok" role="status">{}</p>"#,
            escape(s.page_team_deleted)
        ));
    }
    body.push_str(&format!(
        r#"<p class="muted">{signed_in}</p><p><a href="{DEVICES_PAGE}">{devices}</a></p><p>{intro}</p><form method="get" action="{ACCOUNT_PAGE}/export"><button class="secondary" type="submit">{button}</button></form>"#,
        signed_in = escape(&fill(s.page_signed_in, &[("email", &user.email)])),
        devices = escape(s.page_devices_title),
        intro = escape(s.page_export_intro),
        button = escape(s.page_export_button),
    ));
    let shared = teams.iter().any(|(_, _, members)| *members > 1);
    if !teams.is_empty() {
        body.push_str(&format!(
            r#"<h2>{}</h2><p>{}</p>"#,
            escape(s.page_team_delete),
            escape(s.page_team_delete_intro)
        ));
        for (n, (id, name, members)) in teams.iter().enumerate() {
            body.push_str(&format!(
                r#"<form method="post" action="{ACCOUNT_PAGE}/teams/delete">{csrf}{team}<p><strong>{name}</strong> ({members})</p>{confirm}<button class="secondary" type="submit" aria-label="{button}: {name}">{button}</button></form>"#,
                team = hidden("team", id),
                name = escape(name),
                confirm = confirm_field(s, &format!("team-{n}"), name),
                button = escape(s.page_team_delete),
            ));
        }
    }
    body.push_str(&format!(
        r#"<h2>{}</h2><p>{}</p>"#,
        escape(s.page_account_delete),
        escape(s.page_account_delete_intro)
    ));
    if shared {
        body.push_str(&format!(
            r#"<p class="error">{}</p>"#,
            escape(s.page_account_delete_blocked)
        ));
    } else {
        body.push_str(&format!(
            r#"<form method="post" action="{ACCOUNT_PAGE}/delete">{csrf}{confirm}<button type="submit">{button}</button></form>"#,
            confirm = confirm_field(s, "account", &user.email),
            button = escape(s.page_account_delete),
        ));
    }
    page(lang, s.page_account_title, &body, StatusCode::OK)
}

/// Text field in which the person repeats `value` before something is deleted.
fn confirm_field(s: &Strings, id: &str, value: &str) -> String {
    format!(
        r#"<label for="{id}">{label}</label><input id="{id}" name="confirm" required maxlength="254" autocomplete="off" autocapitalize="off" spellcheck="false">"#,
        label = escape(&fill(s.page_delete_confirm, &[("value", value)])),
    )
}

/// `GET /account/export`: the document of [`export`] as a file.
pub async fn account_export(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (lang, s) = t(&headers, &identity.config);
    let user = match browser_user(identity, &headers).await {
        Ok(Some(user)) => user,
        Ok(None) => return sign_in_page(identity, lang, s.page_account_title, ACCOUNT_PAGE),
        Err(error) => return error.into_response(),
    };
    let document = match export(identity, &user).await {
        Ok(document) => document,
        Err(error) => return error.into_response(),
    };
    let Ok(text) = serde_json::to_string_pretty(&document) else {
        return ApiError::INTERNAL.into_response();
    };
    tracing::info!("account data exported");
    let headers = [
        (header::CONTENT_TYPE, "application/json; charset=utf-8"),
        (
            header::CONTENT_DISPOSITION,
            r#"attachment; filename="hangar-account.json""#,
        ),
        (header::CACHE_CONTROL, "no-store"),
    ]
    .map(|(name, value)| (name, HeaderValue::from_static(value)));
    (headers, text).into_response()
}

#[derive(Debug, Deserialize)]
pub struct DeleteForm {
    csrf: Option<String>,
    /// Only for `/account/teams/delete`.
    team: Option<String>,
    confirm: Option<String>,
}

/// The signed-in person, if the form comes from our own page.
async fn form_user(identity: &Identity, headers: &HeaderMap, form: &DeleteForm) -> Option<User> {
    let user = browser_user(identity, headers).await.ok().flatten()?;
    (same_origin(headers, &identity.config)
        && csrf_ok(&identity.config, &user.session_id, form.csrf.as_deref()))
    .then_some(user)
}

/// `POST /account/teams/delete`: deletes one of the person's own teams for everyone.
pub async fn team_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<DeleteForm>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (lang, s) = t(&headers, &identity.config);
    let refuse =
        |text: &str, status: StatusCode| message(lang, s.page_team_delete, text, "error", status);
    let Some(user) = form_user(identity, &headers, &form).await else {
        return refuse(s.page_link_invalid, StatusCode::FORBIDDEN);
    };
    let Some(team) = form.team.as_deref().filter(|id| is_id(id, 64)) else {
        return refuse(s.page_link_invalid, StatusCode::NOT_FOUND);
    };
    let name: Result<Option<String>, sqlx::Error> =
        sqlx::query_scalar("SELECT name FROM teams WHERE id = ? AND owner_id = ?")
            .bind(team)
            .bind(&user.id)
            .fetch_optional(&identity.db)
            .await;
    match name {
        Ok(Some(name)) if form.confirm.as_deref().map(str::trim) == Some(name.as_str()) => {}
        Ok(Some(_)) => return refuse(s.page_delete_mismatch, StatusCode::BAD_REQUEST),
        Ok(None) => return refuse(s.page_link_invalid, StatusCode::NOT_FOUND),
        Err(error) => return ApiError::from(error).into_response(),
    }
    match teams::delete_owned(identity, team, &user.id).await {
        Ok(()) => Redirect::to(&format!("{ACCOUNT_PAGE}?deleted=1")).into_response(),
        Err(error) => error.into_response(),
    }
}

/// `POST /account/delete`: deletes the account and signs this browser out.
pub async fn account_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<DeleteForm>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (lang, s) = t(&headers, &identity.config);
    let answer = |text: &str, class: &str, status: StatusCode| {
        message(lang, s.page_account_delete, text, class, status)
    };
    let Some(user) = form_user(identity, &headers, &form).await else {
        return answer(s.page_link_invalid, "error", StatusCode::FORBIDDEN);
    };
    if form.confirm.as_deref().and_then(normalize_email).as_ref() != Some(&user.email) {
        return answer(s.page_delete_mismatch, "error", StatusCode::BAD_REQUEST);
    }
    match delete_account(identity, &user).await {
        Ok(Deletion::Done) => {
            let mut response = answer(s.page_account_deleted, "ok", StatusCode::OK);
            response.headers_mut().insert(
                header::SET_COOKIE,
                pages::session_cookie(&identity.config, "", 0),
            );
            response
        }
        Ok(Deletion::OwnsSharedTeam) => {
            answer(s.page_account_delete_blocked, "error", StatusCode::CONFLICT)
        }
        Err(error) => error.into_response(),
    }
}
