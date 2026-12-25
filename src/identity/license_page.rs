//! Browser page `/account/license`: seats and end of the account's license, storing it from the
//! downloaded file or as text, and removing it.

use axum::extract::multipart::{Multipart, MultipartRejection};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use super::auth::{browser_user, form_user, identity, sign_in_page, ACCOUNT_PAGE, LICENSE_PAGE};
use super::pages::{csrf_token, hidden, message_to, page, t, view};
use super::{teams, ApiError};
use crate::http::AppState;
use crate::license::MAX_LICENSE_LEN;
use crate::mail::i18n::{fill, Strings};
use crate::mail::templates::escape;
use crate::util::{now_s, utc_date};

const WEBSITE: &str = "https://hangar.feoren.com/";

#[derive(Debug, Deserialize)]
pub struct Done {
    done: Option<String>,
}

pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<Done>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = view(&headers, &identity.config);
    let user = match browser_user(identity, &headers).await {
        Ok(Some(user)) => user,
        Ok(None) => return sign_in_page(identity, ui, s.page_license_title, LICENSE_PAGE),
        Err(error) => return error.into_response(),
    };
    let found = async {
        Ok::<_, ApiError>((
            teams::own_license(identity, &user).await?,
            teams::account_seats(identity, &user).await?,
        ))
    };
    let (license, seats) = match found.await {
        Ok(found) => found,
        Err(error) => return error.into_response(),
    };
    let mut body = format!("<h1>{}</h1>", escape(s.page_license_title));
    let notice = match query.done.as_deref() {
        Some("saved") => s.page_license_saved,
        Some("removed") => s.page_license_removed,
        _ => "",
    };
    if !notice.is_empty() {
        body.push_str(&format!(
            r#"<p class="ok" role="status">{}</p>"#,
            escape(notice)
        ));
    }
    match &license {
        None => body.push_str(&format!("<p>{}</p>", escape(s.page_license_none))),
        Some(license) if license.active(now_s()) => body.push_str(&format!(
            "<p><strong>{}</strong> · {}</p>",
            escape(&fill(
                s.page_team_seats,
                &[
                    ("used", &seats.used.to_string()),
                    ("limit", &seats.limit.to_string())
                ]
            )),
            escape(&fill(
                s.page_valid_until,
                &[("date", &utc_date(license.exp))]
            )),
        )),
        Some(_) => body.push_str(&format!(
            r#"<p class="error">{}</p>"#,
            escape(s.page_license_lapsed)
        )),
    }
    let csrf = hidden("csrf", &csrf_token(&identity.config, &user.session_id));
    body.push_str(&format!(
        r#"<p><a href="{WEBSITE}" rel="noopener">{get}</a></p><form method="post" action="{LICENSE_PAGE}" enctype="multipart/form-data">{csrf}<label for="file">{file}</label><input id="file" type="file" name="file"><label for="text">{text}</label><textarea id="text" name="text" maxlength="{MAX_LICENSE_LEN}" autocapitalize="off" autocomplete="off" spellcheck="false" dir="ltr"></textarea><button type="submit">{save}</button></form>"#,
        get = escape(s.page_license_get),
        file = escape(s.page_license_file),
        text = escape(s.page_license_text),
        save = escape(s.page_license_save),
    ));
    if license.is_some() {
        body.push_str(&format!(
            r#"<details class="more"><summary>{remove}</summary><p>{note}</p><form method="post" action="{LICENSE_PAGE}/remove">{csrf}<button class="secondary" type="submit">{remove}</button></form></details>"#,
            remove = escape(s.page_license_remove),
            note = escape(s.page_license_remove_note),
        ));
    }
    page(
        ui.signed_in(&user, ACCOUNT_PAGE),
        s.page_license_title,
        &body,
        StatusCode::OK,
    )
}

#[derive(Default)]
struct Upload {
    csrf: Option<String>,
    file: String,
    text: String,
}

/// Reads the three fields; the size of the whole form is limited by the server's body limit.
async fn read(mut form: Multipart) -> Option<Upload> {
    let mut upload = Upload::default();
    while let Some(field) = form.next_field().await.ok()? {
        let name = field.name().unwrap_or_default().to_owned();
        let bytes = field.bytes().await.ok()?;
        // Something else than text cannot be a license; it is refused as one.
        let value = String::from_utf8(bytes.to_vec()).unwrap_or_else(|_| "?".into());
        match name.as_str() {
            "csrf" => upload.csrf = Some(value),
            "file" => upload.file = value,
            "text" => upload.text = value,
            _ => {}
        }
    }
    Some(upload)
}

pub async fn store(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Multipart, MultipartRejection>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = t(&headers, &identity.config);
    let refuse = |ui, text: &str, status| {
        let back = (LICENSE_PAGE, s.page_back);
        message_to(ui, s.page_license_title, text, "error", status, back)
    };
    // Without a session nothing of the body is read.
    if !matches!(browser_user(identity, &headers).await, Ok(Some(_))) {
        return refuse(ui, s.page_link_invalid, StatusCode::FORBIDDEN);
    }
    let upload = match form {
        Ok(form) => read(form).await,
        Err(_) => None,
    };
    let Some(upload) = upload else {
        return refuse(ui, s.page_license_invalid, StatusCode::BAD_REQUEST);
    };
    let Some(user) = form_user(identity, &headers, upload.csrf.as_deref()).await else {
        return refuse(ui, s.page_link_invalid, StatusCode::FORBIDDEN);
    };
    let document = if upload.file.trim().is_empty() {
        &upload.text
    } else {
        &upload.file
    };
    match teams::put_license(identity, &user, document).await {
        Ok(_) => Redirect::to(&format!("{LICENSE_PAGE}?done=saved")).into_response(),
        Err(error) => match reason(s, error, &user.email) {
            Some(text) => refuse(ui.signed_in(&user, ACCOUNT_PAGE), &text, error.status),
            None => error.into_response(),
        },
    }
}

fn reason(s: &Strings, error: ApiError, email: &str) -> Option<String> {
    Some(match error.code {
        "invalid_license" | "no_license_keys" => s.page_license_invalid.to_owned(),
        "license_expired" => s.page_license_lapsed.to_owned(),
        "license_email_mismatch" => fill(s.page_license_email, &[("email", email)]),
        "license_in_use" => s.page_license_in_use.to_owned(),
        "license_outdated" => s.page_license_outdated.to_owned(),
        "rate_limited" => s.page_too_many.to_owned(),
        _ => return None,
    })
}

#[derive(Debug, Deserialize)]
pub struct RemoveForm {
    csrf: Option<String>,
}

pub async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let (ui, s) = t(&headers, &identity.config);
    let Some(user) = form_user(identity, &headers, form.csrf.as_deref()).await else {
        let back = (LICENSE_PAGE, s.page_back);
        return message_to(
            ui,
            s.page_license_title,
            s.page_link_invalid,
            "error",
            StatusCode::FORBIDDEN,
            back,
        );
    };
    match teams::drop_license(identity, &user).await {
        Ok(()) => Redirect::to(&format!("{LICENSE_PAGE}?done=removed")).into_response(),
        Err(error) => error.into_response(),
    }
}
