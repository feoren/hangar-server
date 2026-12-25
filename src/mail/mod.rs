//! Mail delivery: SMTP via lettre with TLS (mandatory STARTTLS or SMTPS), `log` writes `.eml`
//! to `DATA_DIR/mail/`, `none` sends nothing. Delivery happens outside the request via an
//! in-memory queue with limited retries, so the response time does not reveal whether a mail
//! was produced. A restart loses unsent mails (links can be requested again, invitations
//! resent).

pub mod i18n;
pub mod templates;

use std::path::PathBuf;
use std::time::Duration;

use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use tokio::sync::{mpsc, watch};

use crate::config::{Config, MailTransport, SmtpTls};
use templates::{render, MailKind};

const QUEUE: usize = 1000;
const ATTEMPTS: u32 = 3;

struct Job {
    to: Mailbox,
    message: templates::Rendered,
}

#[derive(Clone)]
pub struct Mailer {
    tx: Option<mpsc::Sender<Job>>,
    server_host: String,
}

enum Transport {
    Smtp(AsyncSmtpTransport<Tokio1Executor>),
    Log(PathBuf),
}

impl Transport {
    /// `None` without mail delivery.
    fn open(config: &Config) -> Result<Option<Transport>, String> {
        let smtp = match config.mail_transport {
            MailTransport::None => return Ok(None),
            MailTransport::Log => {
                let dir = config.data_dir.join("mail");
                std::fs::create_dir_all(&dir).map_err(|e| format!("mail directory: {e}"))?;
                return Ok(Some(Transport::Log(dir)));
            }
            MailTransport::Smtp => config.smtp.as_ref().ok_or("SMTP_HOST is missing")?,
        };
        let builder = match smtp.tls {
            SmtpTls::Smtps => AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host),
            SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host),
        }
        .map_err(|e| format!("SMTP: {e}"))?;
        let mut builder = builder
            .port(smtp.port)
            .timeout(Some(Duration::from_secs(20)));
        if !smtp.username.is_empty() {
            builder = builder.credentials(Credentials::new(
                smtp.username.clone(),
                smtp.password.clone(),
            ));
        }
        Ok(Some(Transport::Smtp(builder.build())))
    }

    async fn send(&self, message: &Message) -> Result<(), String> {
        match self {
            Transport::Smtp(smtp) => smtp
                .send(message.clone())
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Transport::Log(dir) => {
                let name = format!("{}-{}.eml", crate::util::now_ms(), crate::util::random_id());
                tokio::fs::write(dir.join(name), message.formatted())
                    .await
                    .map_err(|e| e.to_string())
            }
        }
    }
}

fn server_host(config: &Config) -> String {
    config
        .public_url
        .split("://")
        .nth(1)
        .unwrap_or(&config.public_url)
        .to_owned()
}

fn sender(config: &Config) -> Result<Mailbox, String> {
    config
        .mail_from
        .parse()
        .map_err(|e| format!("MAIL_FROM: {e}"))
}

/// Sends one test mail right away, without queue and retries, and returns the server's error.
pub async fn send_test(config: &Config, to: &str) -> Result<(), String> {
    let transport = Transport::open(config)?
        .ok_or("this server sends no mail; set MAIL_TRANSPORT=smtp and the SMTP_ settings")?;
    let to = crate::util::normalize_email(to)
        .and_then(|to| to.parse().ok())
        .ok_or("not a valid email address")?;
    let message = render(&MailKind::Test, &config.default_lang, &server_host(config));
    let message =
        build(&sender(config)?, &Job { to, message }).map_err(|e| format!("mail: {e}"))?;
    transport.send(&message).await
}

/// Connects and signs in to the SMTP server without sending anything.
pub async fn check_connection(config: &Config) -> Result<(), String> {
    match Transport::open(config)? {
        Some(Transport::Smtp(smtp)) => match smtp.test_connection().await {
            Ok(true) => Ok(()),
            Ok(false) => Err("the server refused the connection".into()),
            Err(error) => Err(error.to_string()),
        },
        _ => Ok(()),
    }
}

impl Mailer {
    /// Starts delivery. Without mail (`none`) the mailer stays silent.
    pub fn start(config: &Config, mut shutdown: watch::Receiver<bool>) -> Result<Mailer, String> {
        let server_host = server_host(config);
        let Some(transport) = Transport::open(config)? else {
            return Ok(Mailer {
                tx: None,
                server_host,
            });
        };
        let from = sender(config)?;
        let (tx, mut rx) = mpsc::channel::<Job>(QUEUE);
        tokio::spawn(async move {
            loop {
                let job = tokio::select! {
                    job = rx.recv() => match job { Some(job) => job, None => break },
                    _ = shutdown.changed() => break,
                };
                deliver(&transport, &from, job).await;
            }
        });
        Ok(Mailer {
            tx: Some(tx),
            server_host,
        })
    }

    pub fn enabled(&self) -> bool {
        self.tx.is_some()
    }

    /// Enqueues a mail. `false`: no delivery configured or queue full.
    pub fn send(&self, to: &str, lang: &str, kind: MailKind) -> bool {
        let Some(tx) = &self.tx else { return false };
        let Ok(to) = to.parse::<Mailbox>() else {
            tracing::warn!("recipient address not usable");
            return false;
        };
        let message = render(&kind, lang, &self.server_host);
        tx.try_send(Job { to, message }).is_ok()
    }
}

fn build(from: &Mailbox, job: &Job) -> Result<Message, lettre::error::Error> {
    Message::builder()
        .from(from.clone())
        .to(job.to.clone())
        .subject(job.message.subject.clone())
        .multipart(MultiPart::alternative_plain_html(
            job.message.text.clone(),
            job.message.html.clone(),
        ))
}

async fn deliver(transport: &Transport, from: &Mailbox, job: Job) {
    let message = match build(from, &job) {
        Ok(message) => message,
        Err(error) => {
            tracing::error!(%error, "mail could not be built");
            return;
        }
    };
    for attempt in 1..=ATTEMPTS {
        match transport.send(&message).await {
            Ok(()) => {
                tracing::info!("mail sent");
                return;
            }
            Err(error) => {
                tracing::warn!(attempt, %error, "mail delivery failed");
                tokio::time::sleep(Duration::from_secs(5 * u64::from(attempt * attempt))).await;
            }
        }
    }
    tracing::error!("mail discarded after {ATTEMPTS} attempts");
}
