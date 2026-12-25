//! Browser page `/account/devices` (the app links to it as `<origin>/account/devices`):
//! view and disconnect the connected devices of the signed-in account. Disconnecting ends the whole
//! device session immediately (all tokens); the app there has to sign in again. Running
//! live connections end at the latest with the next ticket (valid for at most 60 s).

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use super::auth::{self, browser_user, identity, sign_in_page, DEVICES_PAGE};
use super::pages::{ago, csrf_ok, csrf_token, hidden, message_to, page, same_origin, t, view};
use super::ApiError;
use crate::http::AppState;
use crate::mail::i18n::fill;
use crate::mail::templates::escape;
use crate::util::{is_id, now_s};

#[derive(Debug, Deserialize)]
pub struct DevicesQuery {
    revoked: Option<String>,
}

/// From here on the list marks a device as unused; its session ends after 30 days without use.
const UNUSED_AFTER_S: i64 = 14 * 86_400;

/// A plain icon per operating system (`platform` as the app sent it).
fn system_icon(platform: Option<&str>) -> &'static str {
    let platform = platform.unwrap_or_default().to_ascii_lowercase();
    if platform.starts_with("win") {
        r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M3 3h8.5v8.5H3zM12.5 3H21v8.5h-8.5zM3 12.5h8.5V21H3zM12.5 12.5H21V21h-8.5z"/></svg>"#
    } else if platform.starts_with("mac") || platform.starts_with("darwin") {
        r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="2" d="M9 9V6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3z"/></svg>"#
    } else if platform.starts_with("linux") {
        r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M4 4h16a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1zM7 9l3 3-3 3M13 15h4"/></svg>"#
    } else {
        r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M4 5h16a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1zM9 20h6M12 16v4"/></svg>"#
    }
}

/// id, label, platform, created_at, last_used_at
type DeviceRow = (String, String, Option<String>, i64, i64);

pub async fn devices_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<DevicesQuery>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = view(&headers, &identity.config);
    let Ok(Some(user)) = browser_user(identity, &headers).await else {
        return sign_in_page(identity, ui, s.page_devices_title, DEVICES_PAGE);
    };
    let ui = ui.signed_in(&user, DEVICES_PAGE);
    let rows: Result<Vec<DeviceRow>, sqlx::Error> = sqlx::query_as(
        "SELECT id, label, platform, created_at, last_used_at FROM auth_sessions \
         WHERE user_id = ? AND kind = 'app' AND revoked_at IS NULL AND expires_at > ? \
         ORDER BY last_used_at DESC LIMIT 100",
    )
    .bind(&user.id)
    .bind(now_s())
    .fetch_all(&identity.db)
    .await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(error) => return ApiError::from(error).into_response(),
    };
    let csrf = hidden("csrf", &csrf_token(&identity.config, &user.session_id));
    let mut body = format!("<h1>{}</h1>", escape(s.page_devices_title));
    if query.revoked.is_some() {
        body.push_str(&format!(
            r#"<p class="ok" role="status">{}</p>"#,
            escape(s.page_devices_revoked)
        ));
    }
    if rows.is_empty() {
        body.push_str(&format!(
            r#"<p class="muted">{}</p>"#,
            escape(s.page_devices_empty)
        ));
    } else {
        body.push_str(r#"<ul class="devices">"#);
        let now = now_s();
        for (id, label, platform, created, used) in rows {
            let icon = system_icon(platform.as_deref());
            let name = match platform {
                Some(platform) => format!("{label} ({platform})"),
                None => label,
            };
            let meta = fill(
                &escape(s.page_devices_meta),
                &[
                    ("created", &ago(s, created, now)),
                    ("used", &ago(s, used, now)),
                ],
            );
            let unused = if now - used >= UNUSED_AFTER_S {
                format!(
                    r#" <span class="badge">{}</span>"#,
                    escape(s.page_devices_unused)
                )
            } else {
                String::new()
            };
            body.push_str(&format!(
                r#"<li>{icon}<div class="grow"><p><strong>{name}</strong>{unused}</p><p class="muted">{meta}</p></div><form method="post" action="{DEVICES_PAGE}">{csrf}{session}<button class="secondary" type="submit" aria-label="{button}: {name}">{button}</button></form></li>"#,
                name = escape(&name),
                session = hidden("session", &id),
                button = escape(s.page_devices_revoke),
            ));
        }
        body.push_str(&format!(
            r#"</ul><p class="muted">{}</p>"#,
            escape(s.page_devices_tip)
        ));
    }
    body.push_str(&format!(
        r#"<p class="muted">{}</p>"#,
        escape(&fill(s.page_signed_in, &[("email", &user.email)]))
    ));
    page(ui, s.page_devices_title, &body, StatusCode::OK)
}

/// Revokes one of the user's own, still open app sessions; `false` for foreign, unknown,
/// already revoked sessions and browser sessions.
async fn revoke_app_session(
    identity: &super::Identity,
    user_id: &str,
    session: &str,
) -> Result<bool, sqlx::Error> {
    let app: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM auth_sessions WHERE id = ? AND user_id = ? AND kind = 'app' AND revoked_at IS NULL",
    )
    .bind(session)
    .bind(user_id)
    .fetch_optional(&identity.db)
    .await?;
    match app {
        Some(_) => auth::revoke(&identity.db, user_id, session).await,
        None => Ok(false),
    }
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    csrf: Option<String>,
    /// Missing or unusable: treated like an unknown session (404), no raw axum response.
    session: Option<String>,
}

/// POST: disconnect one of the user's own devices (app sessions only, never the browser session),
/// then back to the list (Post/Redirect/Get).
pub async fn devices_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = t(&headers, &identity.config);
    let user = browser_user(identity, &headers).await.ok().flatten();
    let Some(user) = user.filter(|u| {
        same_origin(&headers, &identity.config)
            && csrf_ok(&identity.config, &u.session_id, form.csrf.as_deref())
    }) else {
        return message_to(
            ui,
            s.page_devices_title,
            s.page_link_invalid,
            "error",
            StatusCode::FORBIDDEN,
            (DEVICES_PAGE, s.page_back),
        );
    };
    let done = match form.session.as_deref().filter(|id| is_id(id, 64)) {
        Some(session) => revoke_app_session(identity, &user.id, session).await,
        None => Ok(false),
    };
    match done {
        Ok(true) => {
            tracing::info!("device disconnected in browser");
            Redirect::to(&format!("{DEVICES_PAGE}?revoked=1")).into_response()
        }
        Ok(false) => message_to(
            ui,
            s.page_devices_title,
            s.page_link_invalid,
            "error",
            StatusCode::NOT_FOUND,
            (DEVICES_PAGE, s.page_back),
        ),
        Err(error) => ApiError::from(error).into_response(),
    }
}
