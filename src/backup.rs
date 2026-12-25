//! `backup <directory>`: a consistent copy of the data directory while the server runs.
//!
//! The copy holds the database and, when self-hosting, the ticket signing key, under the same
//! names as in `DATA_DIR`; `restore.rs` puts it back. The server also makes such copies on its own
//! ([`automatic`]).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};

pub(crate) const DATABASE: &str = "hangar-team.db";
pub(crate) const TICKET_KEY: &str = "ticket-signing.key";

/// Copies the data of `data_dir` into the new directory `target` and returns the names of the
/// files in it. The directory above `target` must exist (a missing one is usually a disk that
/// is not mounted). `target` appears only once the copy is complete and checked; until then the
/// files are in `<target>.partial`, which a failure removes again.
pub async fn run(data_dir: &Path, target: &Path) -> Result<Vec<&'static str>, String> {
    let source = data_dir.join(DATABASE);
    if !source.is_file() {
        return Err(format!(
            "{}: no database there (check DATA_DIR)",
            source.display()
        ));
    }
    if std::fs::symlink_metadata(target).is_ok() {
        return Err(format!(
            "{} already exists; give a new directory for every backup",
            target.display()
        ));
    }
    let partial = partial_path(target)?;
    create_private_dir(&partial).map_err(|e| {
        let hint = match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                " (another backup is running, or one was interrupted: then delete it)"
            }
            std::io::ErrorKind::NotFound => " (the directory above it must exist)",
            _ => "",
        };
        format!("{}: {e}{hint}", partial.display())
    })?;
    let result = match fill(data_dir, &source, &partial).await {
        Ok(files) => std::fs::rename(&partial, target)
            .and_then(|()| sync_dir(target.parent()))
            .map(|()| files)
            .map_err(|e| format!("{}: {e}", target.display())),
        Err(error) => Err(error),
    };
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&partial);
    }
    result
}

async fn fill(data_dir: &Path, source: &Path, partial: &Path) -> Result<Vec<&'static str>, String> {
    let copy = partial.join(DATABASE);
    // SQLite writes into an existing empty file; created here, it is private from the start.
    create_private_file(&copy).map_err(|e| format!("{}: {e}", copy.display()))?;
    copy_database(source, &copy)
        .await
        .map_err(|e| format!("copying the database: {e}"))?;
    check_database(&copy).await?;
    // Opened for writing: Windows syncs only such handles.
    OpenOptions::new()
        .write(true)
        .open(&copy)
        .and_then(|file| file.sync_all())
        .map_err(|e| format!("{}: {e}", copy.display()))?;
    let mut files = vec![DATABASE];

    let key = data_dir.join(TICKET_KEY);
    match std::fs::read(&key) {
        Ok(bytes) => {
            let path = partial.join(TICKET_KEY);
            create_private_file(&path)
                .and_then(|mut file| file.write_all(&bytes).and_then(|()| file.sync_all()))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            files.push(TICKET_KEY);
        }
        // The official service has none.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", key.display())),
    }
    sync_dir(Some(partial)).map_err(|e| format!("{}: {e}", partial.display()))?;
    Ok(files)
}

/// Names of automatic backups; only directories named exactly like this are ever deleted.
const AUTO_PREFIX: &str = "auto-";

/// The automatic backups in `dir` with their time, oldest first.
pub fn list(dir: &Path) -> Vec<(i64, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<(i64, PathBuf)> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|entry| {
            let name = entry.file_name();
            let time = crate::util::parse_utc_stamp(name.to_str()?.strip_prefix(AUTO_PREFIX)?)?;
            Some((time, entry.path()))
        })
        .collect();
    found.sort();
    found
}

/// Time of the newest automatic backup. One from the future (the clock was wrong) says nothing
/// about when the last one was made.
pub fn latest(dir: &Path, now: i64) -> Option<i64> {
    let times = list(dir).into_iter().map(|(time, _)| time);
    times.filter(|time| *time <= now).max()
}

/// Names the server a BACKUP_DIR belongs to.
const OWNER_FILE: &str = ".hangar-server";

/// Two servers in one BACKUP_DIR would take each other's backups for their own: skip theirs and
/// delete the other's. The first one leaves its address there, any other one gets an error.
fn claim(dir: &Path, public_url: &str) -> Result<(), String> {
    let path = dir.join(OWNER_FILE);
    match create_private_file(&path) {
        Ok(mut file) => {
            return file
                .write_all(public_url.as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()));
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(format!(
                "{}: {e} (BACKUP_DIR must exist and be writable)",
                path.display()
            ));
        }
    }
    let owner = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if owner.trim() == public_url {
        return Ok(());
    }
    Err(format!(
        "{} holds the backups of {}; give every server its own BACKUP_DIR, or delete {} if this \
         server has replaced that one",
        dir.display(),
        owner.trim(),
        path.display()
    ))
}

/// Makes the automatic backup if it is due and removes the oldest ones beyond `backup_keep`.
/// Returns the new directory, or `None` if there is a recent one.
pub async fn automatic(
    config: &crate::config::Config,
    now: i64,
) -> Result<Option<PathBuf>, String> {
    let dir = &config.backup_dir;
    let interval = i64::try_from(config.backup_interval_h.saturating_mul(3600)).unwrap_or(i64::MAX);
    // Only our own directory is created: a missing BACKUP_DIR is usually a disk that is not
    // mounted.
    if *dir != config.data_dir.join(crate::config::DEFAULT_BACKUP_DIR) {
        claim(dir, &config.public_url)?;
    } else if !dir.exists() {
        create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    if latest(dir, now).is_some_and(|time| now - time < interval) {
        return Ok(None);
    }
    remove_interrupted(dir);
    let target = dir.join(format!("{AUTO_PREFIX}{}", crate::util::utc_stamp(now)));
    run(&config.data_dir, &target).await?;
    let mut old: Vec<PathBuf> = list(dir)
        .into_iter()
        // Those from the future would take the places of the real ones.
        .filter(|(time, path)| *time <= now && *path != target)
        .map(|(_, path)| path)
        .collect();
    let keep = config.backup_keep.saturating_sub(1);
    old.truncate(old.len().saturating_sub(keep));
    for path in old {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => tracing::info!(path = %path.display(), "old automatic backup removed"),
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "old automatic backup not removed");
            }
        }
    }
    Ok(Some(target))
}

/// Half-finished automatic backups of a server that was stopped meanwhile.
fn remove_interrupted(dir: &Path) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let ours = name
            .to_str()
            .and_then(|n| n.strip_prefix(AUTO_PREFIX)?.strip_suffix(".partial"))
            .and_then(crate::util::parse_utc_stamp)
            .is_some();
        if ours {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Bytes of the files in `dir`, one level of directories deep (the layout of [`list`]).
pub fn size_of(dir: &Path) -> u64 {
    let files = |dir: &Path| -> u64 {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.metadata().ok())
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .sum()
    };
    list(dir).iter().map(|(_, path)| files(path)).sum()
}

/// `VACUUM INTO` reads in one transaction, so the copy is one state of the database including
/// what is still in the `-wal` file, and the server keeps writing meanwhile. Opened without
/// `db::connect`: a backup must not migrate the database it saves.
async fn copy_database(source: &Path, copy: &Path) -> Result<(), sqlx::Error> {
    let mut connection = SqliteConnectOptions::new()
        .filename(source)
        .create_if_missing(false)
        .pragma("temp_store", "MEMORY")
        .busy_timeout(Duration::from_secs(5))
        .connect()
        .await?;
    let path = copy.to_str().ok_or_else(|| {
        sqlx::Error::Configuration("the path of the backup is not valid UTF-8".into())
    })?;
    let copied = sqlx::query("VACUUM INTO ?")
        .bind(path)
        .execute(&mut connection)
        .await;
    connection.close().await?;
    copied.map(|_| ())
}

async fn check_database(copy: &Path) -> Result<(), String> {
    let check = async {
        let mut connection = SqliteConnectOptions::new()
            .filename(copy)
            .read_only(true)
            .pragma("temp_store", "MEMORY")
            .connect()
            .await?;
        let answer: String = sqlx::query_scalar("PRAGMA quick_check(1)")
            .fetch_one(&mut connection)
            .await?;
        connection.close().await?;
        Ok::<_, sqlx::Error>(answer)
    };
    match check.await {
        Ok(answer) if answer == "ok" => Ok(()),
        Ok(answer) => Err(format!("the copy is damaged: {answer}")),
        Err(e) => Err(format!("checking the copy: {e}")),
    }
}

fn partial_path(target: &Path) -> Result<PathBuf, String> {
    let mut name = target
        .file_name()
        .ok_or_else(|| format!("{}: not a name for a new directory", target.display()))?
        .to_os_string();
    name.push(".partial");
    Ok(target.with_file_name(name))
}

/// Readable for the owner only: the copy contains addresses and the signing key.
pub(crate) fn create_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

pub(crate) fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Makes new names in a directory durable; Windows offers no such call.
pub(crate) fn sync_dir(path: Option<&Path>) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(path) = path {
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
