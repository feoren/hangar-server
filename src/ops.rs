//! What the server does on its own besides serving: automatic backups and the daily look for a
//! new version. The page `/status` and the command `doctor` show the results.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;

use crate::backup;
use crate::config::{Config, IdentityMode};
use crate::util::now_s;

/// Answers with a redirect to the newest release, `.../releases/tag/vX.Y.Z`.
pub const LATEST_RELEASE_URL: &str = "https://github.com/feoren/hangar-team-server/releases/latest";

const TICK: Duration = Duration::from_secs(300);
const FIRST_TICK: Duration = Duration::from_secs(60);
const BACKUP_RETRY_S: i64 = 3600;
const UPDATE_INTERVAL_S: i64 = 86_400;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct Ops {
    pub started: i64,
    latest: Mutex<Option<String>>,
    backup_failed: AtomicBool,
}

impl Default for Ops {
    fn default() -> Self {
        Ops {
            started: now_s(),
            latest: Mutex::new(None),
            backup_failed: AtomicBool::new(false),
        }
    }
}

impl Ops {
    /// The newest published version, once a check succeeded.
    pub fn latest(&self) -> Option<String> {
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set_latest(&self, version: String) {
        *self.latest.lock().unwrap_or_else(PoisonError::into_inner) = Some(version);
    }

    /// Whether the last automatic backup failed.
    pub fn backup_failed(&self) -> bool {
        self.backup_failed.load(Ordering::Relaxed)
    }

    pub fn set_backup_failed(&self, failed: bool) {
        self.backup_failed.store(failed, Ordering::Relaxed);
    }

    /// Starts the tasks the configuration asks for.
    pub fn spawn(self: &Arc<Self>, config: &Arc<Config>, shutdown: &watch::Receiver<bool>) {
        if config.backup_interval_h > 0 {
            let (ops, config) = (self.clone(), config.clone());
            tokio::spawn(until(shutdown.clone(), async move {
                ops.backups(&config).await;
            }));
        }
        if config.update_check && config.identity == IdentityMode::Local {
            let ops = self.clone();
            tokio::spawn(until(shutdown.clone(), async move {
                ops.updates(LATEST_RELEASE_URL).await;
            }));
        }
    }

    async fn backups(&self, config: &Config) {
        let mut not_before = 0;
        tokio::time::sleep(FIRST_TICK).await;
        loop {
            let now = now_s();
            if now >= not_before {
                match backup::automatic(config, now).await {
                    Ok(None) => {}
                    Ok(Some(path)) => {
                        self.set_backup_failed(false);
                        tracing::info!(path = %path.display(), "automatic backup complete");
                    }
                    Err(error) => {
                        self.set_backup_failed(true);
                        not_before = now + BACKUP_RETRY_S;
                        tracing::error!(%error, "automatic backup failed, next try in an hour");
                    }
                }
            }
            tokio::time::sleep(TICK).await;
        }
    }

    async fn updates(&self, url: &str) {
        let mut next = 0;
        tokio::time::sleep(FIRST_TICK).await;
        loop {
            // Checked against the clock, so a machine that slept does not wait another day.
            if now_s() >= next {
                next = now_s() + UPDATE_INTERVAL_S;
                match latest_release(url).await {
                    Ok(latest) => {
                        if is_newer(&latest, crate::version::VERSION)
                            && self.latest().as_deref() != Some(latest.as_str())
                        {
                            tracing::info!(version = %latest, "a new version is available");
                        }
                        self.set_latest(latest);
                    }
                    // Not a fault of this server: it may have no way out to the internet.
                    Err(error) => tracing::debug!(%error, "looking for a new version failed"),
                }
            }
            tokio::time::sleep(TICK).await;
        }
    }
}

async fn until(
    mut shutdown: watch::Receiver<bool>,
    work: impl std::future::Future<Output = ()> + Send,
) {
    tokio::select! {
        () = work => {}
        _ = shutdown.changed() => {}
    }
}

/// HTTP client for requests this server makes on its own: no redirects, short deadline, and
/// nothing about the server in the user agent.
pub fn http_client() -> Result<reqwest::Client, String> {
    crate::tls::install_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .user_agent("hangar-server")
        .build()
        .map_err(|e| e.to_string())
}

/// Reads the newest version from the redirect at `url`. The target is never opened, and only
/// digits and dots of it are kept.
pub async fn latest_release(url: &str) -> Result<String, String> {
    let response = http_client()?
        .get(url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    response
        .headers()
        .get("location")
        .and_then(|l| l.to_str().ok())
        .and_then(version_of_tag)
        .ok_or_else(|| format!("unexpected answer ({})", response.status()))
}

fn version_of_tag(location: &str) -> Option<String> {
    let (_, tag) = location.rsplit_once("/tag/v")?;
    // A build number may arrive as `-N` or `+N` (`%2B`); it does not count here.
    let version = tag.split(['-', '+', '%']).next()?;
    numbers(version).map(|_| version.to_owned())
}

/// The three numbers of `X.Y.Z`, ignoring a build number behind them.
fn numbers(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split(['-', '+']).next()?.split('.');
    let mut next = || {
        let part = parts.next()?;
        (part.len() <= 6 && part.bytes().all(|b| b.is_ascii_digit())).then(|| part.parse().ok())?
    };
    let found = [next()?, next()?, next()?];
    parts.next().is_none().then_some(found)
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    match (numbers(latest), numbers(current)) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert!(is_newer("0.10.0", "0.9.0-106"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.9.0", "0.9.0-106"));
        assert!(!is_newer("0.8.9", "0.9.0"));
        assert!(!is_newer("latest", "0.9.0"));
    }

    #[test]
    fn only_a_plain_version_is_taken_from_the_redirect() {
        let base = "https://github.com/feoren/hangar-team-server/releases/tag/";
        for (tag, version) in [
            ("v0.9.0", Some("0.9.0")),
            ("v0.10.0-106", Some("0.10.0")),
            ("v0.10.0%2B106", Some("0.10.0")),
            ("v0.10", None),
            ("v0.10.0<script>", None),
            ("v", None),
            ("0.9.0", None),
        ] {
            assert_eq!(
                version_of_tag(&format!("{base}{tag}")).as_deref(),
                version,
                "{tag}"
            );
        }
    }

    #[tokio::test]
    async fn reads_the_redirect_without_following_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/latest", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            let _ = stream.read(&mut buffer).await;
            // Nothing listens there: following it would fail.
            let answer = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/tag/v1.2.3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(answer.as_bytes()).await.unwrap();
        });
        assert_eq!(latest_release(&url).await.unwrap(), "1.2.3");
    }
}
