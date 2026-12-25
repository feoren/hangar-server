//! `restore <backup>`: puts a backup in place of the current data while the server is stopped.
//!
//! The backup is copied and checked first; what it replaces stays in
//! `DATA_DIR/before-restore-<time>`. The new database appears under its name in one step, so an
//! interruption leaves either the old state or the new one, never an empty server.

use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection, SqliteConnection};

use crate::backup::{create_private_dir, create_private_file, sync_dir, DATABASE, TICKET_KEY};

const STAGING: &str = "restore.partial";

#[derive(Debug, PartialEq, Eq)]
pub struct Restored {
    /// Where the replaced data is; `None` if there was none.
    pub previous: Option<PathBuf>,
    /// The backup held no ticket key; the current one (if any) stays.
    pub key_kept: bool,
}

pub async fn run(data_dir: &Path, source: &Path, now: i64) -> Result<Restored, String> {
    if !source.join(DATABASE).is_file() {
        return Err(format!(
            "{}: no backup there (it must contain {DATABASE})",
            source.display()
        ));
    }
    let same = |a: &Path, b: &Path| match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same(source, data_dir) {
        return Err("this is the data directory itself, not a backup".into());
    }
    refuse_while_running(&data_dir.join(DATABASE)).await?;

    let staging = data_dir.join(STAGING);
    // Left by an interrupted restore; it only ever holds copies.
    if staging.exists() {
        std::fs::remove_dir_all(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;
    }
    create_private_dir(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;
    let result = replace(data_dir, source, &staging, now).await;
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// A running server holds a connection, and then the database cannot leave WAL mode. Success also
/// writes everything from the `-wal` file into the database.
async fn refuse_while_running(database: &Path) -> Result<(), String> {
    if !database.is_file() {
        return Ok(());
    }
    let left_wal = async {
        let mut connection = SqliteConnectOptions::new()
            .filename(database)
            .create_if_missing(false)
            .busy_timeout(Duration::from_secs(1))
            .connect()
            .await?;
        let mode = leave_wal(&mut connection).await;
        connection.close().await?;
        mode
    };
    match left_wal.await {
        Ok(()) => Ok(()),
        Err(error) if is_busy(&error) => {
            Err("the server is still running; stop it first, then restore".into())
        }
        // A damaged database is a reason to restore, not a reason to refuse.
        Err(error) => {
            eprintln!("note: the current database cannot be read ({error}); it is kept as it is");
            Ok(())
        }
    }
}

async fn leave_wal(connection: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    sqlx::query("PRAGMA journal_mode = DELETE")
        .execute(&mut *connection)
        .await
        .map(|_| ())
}

fn is_busy(error: &sqlx::Error) -> bool {
    // The lower byte is the primary code: 5 = SQLITE_BUSY, 6 = SQLITE_LOCKED.
    error
        .as_database_error()
        .and_then(|e| e.code())
        .and_then(|code| code.parse::<i32>().ok())
        .is_some_and(|code| matches!(code & 0xff, 5 | 6))
}

async fn replace(
    data_dir: &Path,
    source: &Path,
    staging: &Path,
    now: i64,
) -> Result<Restored, String> {
    let copy = staging.join(DATABASE);
    copy_private(&source.join(DATABASE), &copy)?;
    // A backup made by copying files may bring the last changes in a `-wal` file.
    let wal = format!("{DATABASE}-wal");
    if source.join(&wal).is_file() {
        copy_private(&source.join(&wal), &staging.join(&wal))?;
    }
    check(&copy).await?;
    let has_key = source.join(TICKET_KEY).is_file();
    if has_key {
        copy_private(&source.join(TICKET_KEY), &staging.join(TICKET_KEY))?;
    }

    // Again: the copy took a while, and a service manager may have started the server meanwhile.
    refuse_while_running(&data_dir.join(DATABASE)).await?;
    let previous = keep_current(data_dir, now)?;
    if data_dir.join(&wal).exists() {
        return Err("the server was started during the restore; stop it and restore again".into());
    }
    let put = |name: &str| {
        let target = data_dir.join(name);
        std::fs::rename(staging.join(name), &target)
            .map_err(|e| format!("{}: {e}", target.display()))
    };
    if has_key {
        put(TICKET_KEY)?;
    }
    put(DATABASE)?;
    sync_dir(Some(data_dir)).map_err(|e| format!("{}: {e}", data_dir.display()))?;
    Ok(Restored {
        previous,
        key_kept: !has_key,
    })
}

/// Whole, a database of this server, and not from a newer version.
async fn check(copy: &Path) -> Result<(), String> {
    let read = async {
        let mut connection = SqliteConnectOptions::new()
            .filename(copy)
            .create_if_missing(false)
            .pragma("temp_store", "MEMORY")
            .connect()
            .await?;
        leave_wal(&mut connection).await?;
        let state: String = sqlx::query_scalar("PRAGMA quick_check(1)")
            .fetch_one(&mut connection)
            .await?;
        let version: Option<i64> = if state == "ok" {
            sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations")
                .fetch_one(&mut connection)
                .await?
        } else {
            None
        };
        connection.close().await?;
        Ok::<_, sqlx::Error>((state, version))
    };
    let (state, version) = read
        .await
        .map_err(|e| format!("the backup is not a usable database of this server: {e}"))?;
    if state != "ok" {
        return Err(format!("the backup is damaged: {state}"));
    }
    match version {
        None => Err("the backup is not a database of this server".into()),
        Some(version) if version > crate::db::newest_migration() => Err(
            "the backup comes from a newer version of the server; install that version first"
                .into(),
        ),
        Some(_) => Ok(()),
    }
}

/// Keeps the current files under `before-restore-<time>`. The database stays in its place as well
/// until the new one takes it over.
fn keep_current(data_dir: &Path, now: i64) -> Result<Option<PathBuf>, String> {
    let names = [
        DATABASE.to_owned(),
        TICKET_KEY.to_owned(),
        format!("{DATABASE}-wal"),
        format!("{DATABASE}-shm"),
    ];
    if !names.iter().any(|name| data_dir.join(name).exists()) {
        return Ok(None);
    }
    let kept = data_dir.join(format!("before-restore-{}", crate::util::utc_stamp(now)));
    create_private_dir(&kept).map_err(|e| format!("{}: {e}", kept.display()))?;
    for name in &names {
        let (from, to) = (data_dir.join(name), kept.join(name));
        if !from.exists() {
            continue;
        }
        let beside = name.ends_with("-wal") || name.ends_with("-shm");
        if beside {
            // They belong to the old database only and would damage the new one.
            std::fs::rename(&from, &to).map_err(|e| format!("{}: {e}", from.display()))?;
        } else if std::fs::hard_link(&from, &to).is_err() {
            copy_private(&from, &to)?;
        }
    }
    sync_dir(Some(&kept)).map_err(|e| format!("{}: {e}", kept.display()))?;
    Ok(Some(kept))
}

fn copy_private(from: &Path, to: &Path) -> Result<(), String> {
    let mut source = std::fs::File::open(from).map_err(|e| format!("{}: {e}", from.display()))?;
    create_private_file(to)
        .and_then(|mut file| {
            std::io::copy(&mut source, &mut file)?;
            file.sync_all()
        })
        .map_err(|e| format!("{}: {e}", to.display()))
}
