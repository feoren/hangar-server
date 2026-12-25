//! Browser page `/status` for the people who run the server (`ADMIN_EMAILS`). Counts only: no
//! names, addresses or team contents.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::auth::{browser_user, identity, sign_in_page, STATUS_PAGE, TEAMS_PAGE};
use super::pages::{ago, message_to, page, view};
use super::ApiError;
use crate::backup;
use crate::http::AppState;
use crate::mail::i18n::{fill, Strings};
use crate::mail::templates::escape;
use crate::ops;
use crate::util::now_s;

/// Database including its `-wal` file, and the automatic backups, in bytes.
fn sizes(config: &crate::config::Config) -> (u64, u64) {
    let of = |name: String| std::fs::metadata(config.data_dir.join(name)).map_or(0, |m| m.len());
    let database = of(backup::DATABASE.to_owned()) + of(format!("{}-wal", backup::DATABASE));
    (database, backup::size_of(&config.backup_dir))
}

/// `12.3 MB`; numbers and units read the same in every language of the pages.
fn megabytes(bytes: u64) -> String {
    let tenths = bytes.saturating_add(50_000) / 100_000;
    format!("{}.{} MB", tenths / 10, tenths % 10)
}

pub async fn show(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Ok(identity) = identity(&state) else {
        return ApiError::NOT_FOUND.into_response();
    };
    let config = &identity.config;
    let (ui, s) = view(&headers, config);
    let user = match browser_user(identity, &headers).await {
        Ok(Some(user)) => user,
        Ok(None) => return sign_in_page(identity, ui, s.page_status_title, STATUS_PAGE),
        Err(error) => return error.into_response(),
    };
    let ui = ui.signed_in(&user, STATUS_PAGE);
    if !user.operator {
        return message_to(
            ui,
            s.page_status_title,
            s.page_status_only,
            "error",
            StatusCode::FORBIDDEN,
            (TEAMS_PAGE, s.page_back),
        );
    }
    let counts: Result<(i64, i64), sqlx::Error> =
        sqlx::query_as("SELECT (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM teams)")
            .fetch_one(&identity.db)
            .await;
    let (accounts, teams) = match counts {
        Ok(counts) => counts,
        Err(error) => return ApiError::from(error).into_response(),
    };
    let on_disk = {
        let config = config.clone();
        tokio::task::spawn_blocking(move || {
            let last = backup::latest(&config.backup_dir, now_s());
            (sizes(&config), last)
        })
        .await
    };
    let Ok(((database, backups), last)) = on_disk else {
        return ApiError::INTERNAL.into_response();
    };

    let now = now_s();
    let mut rows = String::new();
    let mut row = |label: &str, value: &str| {
        rows.push_str(&format!("<dt>{}</dt><dd>{value}</dd>", escape(label)));
    };
    row(s.status_version, &version(&state, s));
    row(s.status_started, &ago(s, state.ops.started, now));
    row(s.status_backup, &last_backup(&state, s, last, now));
    row(s.status_database, &megabytes(database));
    row(s.status_backups_size, &megabytes(backups));
    row(
        s.status_connections,
        &escape(&fill(
            s.status_of,
            &[
                ("n", &state.relay.connection_count().to_string()),
                ("limit", &config.max_connections.to_string()),
            ],
        )),
    );
    row(s.status_accounts, &accounts.to_string());
    row(s.nav_teams, &teams.to_string());
    row(
        s.status_mail,
        &escape(if identity.mailer.enabled() {
            s.status_on
        } else {
            s.status_off
        }),
    );
    let body = format!(
        r#"<h1>{}</h1><dl>{rows}</dl><p class="muted">{}</p>"#,
        escape(s.page_status_title),
        escape(s.status_doctor)
    );
    page(ui, s.page_status_title, &body, StatusCode::OK)
}

fn version(state: &AppState, s: &Strings) -> String {
    let current = crate::version::VERSION;
    let note = if !state.config.update_check {
        String::new()
    } else {
        match state.ops.latest() {
            None => escape(s.status_unknown),
            Some(latest) if ops::is_newer(&latest, current) => format!(
                r#"<strong>{}</strong> · <a href="{}" rel="noopener">{}</a>"#,
                escape(&fill(s.status_update, &[("version", &latest)])),
                ops::LATEST_RELEASE_URL,
                escape(s.status_changes)
            ),
            Some(_) => escape(s.status_current),
        }
    };
    if note.is_empty() {
        current.to_owned()
    } else {
        format!("{current}<br>{note}")
    }
}

fn last_backup(state: &AppState, s: &Strings, last: Option<i64>, now: i64) -> String {
    let mut text = match last {
        Some(time) => ago(s, time, now),
        None if state.config.backup_interval_h == 0 => return escape(s.status_off),
        None => escape(s.status_backup_none),
    };
    if state.ops.backup_failed() {
        text.push_str(&format!(
            r#"<p class="error">{}</p>"#,
            escape(s.status_backup_failed)
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::megabytes;

    #[test]
    fn sizes_are_rounded_to_a_tenth() {
        assert_eq!(megabytes(0), "0.0 MB");
        assert_eq!(megabytes(1_250_000), "1.3 MB");
        assert_eq!(megabytes(98_765_432), "98.8 MB");
    }
}
