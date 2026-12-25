//! `doctor`: checks an installation from the inside and names what to do. Changes nothing (a test
//! file in the data directory is removed at once) and works beside the running server.

use std::path::Path;
use std::time::Duration;

use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection, SqliteConnection};

use crate::backup;
use crate::config::{self, Config, IdentityMode, MailTransport};
use crate::ops;
use crate::util::{now_s, utc_date, utc_minute};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub level: Level,
    pub text: String,
    /// What to do about it.
    pub hint: Option<String>,
}

#[derive(Debug, Default)]
pub struct Report(pub Vec<Check>);

impl Report {
    fn ok(&mut self, text: impl Into<String>) {
        self.push(Level::Ok, text, None);
    }
    fn warn(&mut self, text: impl Into<String>, hint: impl Into<String>) {
        self.push(Level::Warn, text, Some(hint.into()));
    }
    fn error(&mut self, text: impl Into<String>, hint: impl Into<String>) {
        self.push(Level::Error, text, Some(hint.into()));
    }
    fn push(&mut self, level: Level, text: impl Into<String>, hint: Option<String>) {
        self.0.push(Check {
            level,
            text: text.into(),
            hint,
        });
    }
    pub fn failed(&self) -> bool {
        self.0.iter().any(|c| c.level == Level::Error)
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for check in &self.0 {
            let mark = match check.level {
                Level::Ok => "ok     ",
                Level::Warn => "warning",
                Level::Error => "ERROR  ",
            };
            writeln!(f, "{mark} {}", check.text)?;
            if let Some(hint) = &check.hint {
                writeln!(f, "        -> {hint}")?;
            }
        }
        Ok(())
    }
}

/// `release_url`: where to look for the newest version.
pub async fn run(config: &Config, release_url: &str) -> Report {
    let mut report = Report::default();
    report.ok(format!(
        "configuration is valid, version {}",
        crate::version::VERSION
    ));
    data_dir(config, &mut report);
    database(config, &mut report).await;
    backups(config, &mut report);
    address(config, &mut report).await;
    mail(config, &mut report).await;
    if let Some(warning) = config::memory_warning(config.max_connections, config::memory_limit()) {
        report.warn("memory", warning);
    }
    if config.identity == IdentityMode::Local {
        if config.admin_emails.is_empty() {
            report.warn(
                "nobody can open the status page",
                "set ADMIN_EMAILS to your own address to see /status in the browser",
            );
        }
        if config.update_check {
            newest_version(release_url, &mut report).await;
        }
    }
    report
}

fn data_dir(config: &Config, report: &mut Report) {
    let probe = config
        .data_dir
        .join(format!("doctor-{}.tmp", crate::util::random_id()));
    let written = std::fs::write(&probe, b"test");
    let _ = std::fs::remove_file(&probe);
    match written {
        Ok(()) => report.ok(format!("{} is writable", config.data_dir.display())),
        Err(error) => report.error(
            format!("{} is not writable: {error}", config.data_dir.display()),
            "give the directory to the server's user (in the Docker image: chown -R 65532:65532)",
        ),
    }
}

async fn database(config: &Config, report: &mut Report) {
    let path = config.data_dir.join(backup::DATABASE);
    if !path.is_file() {
        report.warn(
            "there is no database yet",
            "it is created when the server starts for the first time; otherwise check DATA_DIR",
        );
        return;
    }
    let opened = async {
        let mut connection = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(false)
            .pragma("temp_store", "MEMORY")
            .busy_timeout(Duration::from_secs(5))
            .connect()
            .await?;
        let state: String = sqlx::query_scalar("PRAGMA quick_check(1)")
            .fetch_one(&mut connection)
            .await?;
        Ok::<_, sqlx::Error>((connection, state))
    };
    match opened.await {
        Ok((mut connection, state)) if state == "ok" => {
            report.ok("the database is intact");
            if config.identity == IdentityMode::Local {
                if let Err(error) = licenses(config, &mut connection, report).await {
                    report.warn(
                        format!("the licenses could not be read: {error}"),
                        "start the server of this version once, it updates the database",
                    );
                }
            }
            let _ = connection.close().await;
        }
        Ok((_, state)) => report.error(
            format!("the database is damaged: {state}"),
            "stop the server and restore a backup: hangar-server restore <backup>",
        ),
        Err(error) => report.error(
            format!("the database cannot be read: {error}"),
            "check its permissions; if it is damaged, restore a backup",
        ),
    }
}

/// Owners of teams need an active license to let new people join.
async fn licenses(
    config: &Config,
    connection: &mut SqliteConnection,
    report: &mut Report,
) -> Result<(), sqlx::Error> {
    let owners: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT u.email, l.document FROM users u LEFT JOIN licenses l ON l.user_id = u.id WHERE EXISTS (SELECT 1 FROM teams t WHERE t.owner_id = u.id) ORDER BY u.email",
    )
    .fetch_all(&mut *connection)
    .await?;
    let now = now_s();
    let hint = "download the license from the account on hangar.feoren.com and store it on /account/license";
    for (email, document) in owners {
        let claims = document.map(|document| {
            crate::license::verify(&document, &config.license_keys, &config.license_revoked)
        });
        match claims {
            None => report.warn(
                format!("{email} owns a team but has no license: nobody can join"),
                hint,
            ),
            Some(Err(error)) => {
                report.error(format!("license of {email} is not valid: {error}"), hint);
            }
            Some(Ok(claims)) if !claims.active(now) => report.error(
                format!(
                    "license of {email} is not active, end: {}",
                    utc_date(claims.exp)
                ),
                hint,
            ),
            Some(Ok(claims)) if claims.exp - now < 30 * 86_400 => report.warn(
                format!("license of {email} expires on {}", utc_date(claims.exp)),
                "renew it in time; members keep access, but nobody new can join",
            ),
            Some(Ok(claims)) => report.ok(format!(
                "license of {email}: {} seats until {}",
                claims.seats,
                utc_date(claims.exp)
            )),
        }
    }
    Ok(())
}

fn backups(config: &Config, report: &mut Report) {
    if config.backup_interval_h == 0 {
        if config.identity == IdentityMode::Local {
            report.warn(
                "automatic backups are off",
                "set BACKUP_INTERVAL_HOURS=24, or run hangar-server backup on a schedule",
            );
        }
        return;
    }
    match backup::latest(&config.backup_dir, now_s()) {
        None => report.warn(
            format!("no automatic backup in {} yet", config.backup_dir.display()),
            "the first one is made about a minute after the server starts",
        ),
        Some(time) => {
            let text = format!("last automatic backup: {}", utc_minute(time));
            let late = i64::try_from(config.backup_interval_h.saturating_mul(2 * 3600))
                .unwrap_or(i64::MAX);
            if now_s() - time > late {
                report.error(text, "the server's log names the reason");
            } else {
                report.ok(text);
            }
        }
    }
    if config.backup_dir.starts_with(&config.data_dir) {
        report.warn(
            "the backups are on the same disk as the data",
            "copy them elsewhere regularly, or set BACKUP_DIR to another disk",
        );
    }
}

/// Domain, HTTPS and WebSocket the way an app reaches them.
async fn address(config: &Config, report: &mut Report) {
    let url = &config.public_url;
    if let Some(warning) = config::plain_http_warning(url) {
        report.warn(format!("{url} is not encrypted"), warning);
    }
    let client = match ops::http_client() {
        Ok(client) => client,
        Err(error) => return report.error(error, "this is a fault of the server program"),
    };
    let health = client.get(format!("{url}/health")).send().await;
    let response = match health {
        Ok(response) => response,
        Err(error) => {
            let hint = if error.is_timeout() || error.is_connect() {
                "check the DNS record of the domain, the reverse proxy and its certificate, and the ports 80 and 443. If the apps connect fine, only this machine cannot reach its own public address"
            } else {
                "check the reverse proxy and its certificate"
            };
            return report.error(
                format!("{url} does not answer: {}", reason(&error.without_url())),
                hint,
            );
        }
    };
    let status = response.status();
    // Whatever answers there is not trusted to be small.
    let ours = response.content_length().is_none_or(|n| n < 4096)
        && response
            .chunk_text()
            .await
            .is_some_and(|body| body.contains(r#""version""#));
    if !status.is_success() || !ours {
        return report.error(
            format!("{url}/health answers {status}, but not like this server"),
            "the reverse proxy must pass every path on to this server; check its target and that the server runs",
        );
    }
    report.ok(format!("{url} reaches the server"));

    let live = client
        .get(format!("{url}/v1/live"))
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "aGFuZ2FyLWRvY3Rvci0wMQ==")
        .send()
        .await;
    match live {
        Ok(response) if response.status().as_u16() == 101 => {
            report.ok("WebSocket connections work");
        }
        Ok(response) => report.error(
            format!("WebSocket connections fail ({})", response.status()),
            "the reverse proxy must pass on the headers Upgrade and Connection for /v1/live",
        ),
        Err(error) => report.error(
            format!("WebSocket connections fail: {}", error.without_url()),
            "the reverse proxy must pass on the headers Upgrade and Connection for /v1/live",
        ),
    }
    if config.is_https() && !config.trust_proxy {
        report.warn(
            "TRUST_PROXY is off although the address is https",
            "behind a reverse proxy set TRUST_PROXY=true, otherwise all people share one rate limit",
        );
    }
}

/// The innermost cause: "error sending request" alone helps nobody.
fn reason(error: &dyn std::error::Error) -> String {
    let mut cause = error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

trait ChunkText {
    async fn chunk_text(self) -> Option<String>;
}

impl ChunkText for reqwest::Response {
    /// The first piece of the body, at most 4 KiB.
    async fn chunk_text(mut self) -> Option<String> {
        let chunk = self.chunk().await.ok()??;
        Some(String::from_utf8_lossy(&chunk[..chunk.len().min(4096)]).into_owned())
    }
}

async fn mail(config: &Config, report: &mut Report) {
    match config.mail_transport {
        MailTransport::None if config.identity == IdentityMode::Local => report.warn(
            "the server sends no mail",
            "sign-in links then come from hangar-server login-link <email>; for mail set MAIL_TRANSPORT=smtp",
        ),
        MailTransport::None => {}
        MailTransport::Log => report.warn(
            format!("mails are only written to {}", Path::new(&config.data_dir).join("mail").display()),
            "MAIL_TRANSPORT=log is for development; use smtp",
        ),
        MailTransport::Smtp => match crate::mail::check_connection(config).await {
            Ok(()) => report.ok("the mail server accepts the sign-in; to see a mail arrive: hangar-server test-mail <address>"),
            Err(error) => report.error(
                format!("the mail server cannot be used: {error}"),
                "check SMTP_HOST, SMTP_PORT, SMTP_TLS (587 = starttls, 465 = smtps), SMTP_USERNAME and SMTP_PASSWORD",
            ),
        },
    }
}

async fn newest_version(url: &str, report: &mut Report) {
    match ops::latest_release(url).await {
        Ok(latest) if ops::is_newer(&latest, crate::version::VERSION) => report.warn(
            format!("version {latest} is available"),
            "see docs/operations.md, \"Updates\"",
        ),
        Ok(_) => report.ok("this is the newest version"),
        Err(error) => report.warn(
            format!("could not look for a new version: {error}"),
            "without access to github.com set UPDATE_CHECK=false",
        ),
    }
}
