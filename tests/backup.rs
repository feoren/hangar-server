//! `hangar-server backup <directory>` through the real binary, next to a running server.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::*;
use hangar_server::config::{Config, IdentityMode};
use hangar_server::util::random_id;

/// Only `DATA_DIR` is set: the command needs no other configuration.
fn backup(data_dir: &Path, args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hangar-server"))
        .arg("backup")
        .args(args)
        .current_dir(std::env::temp_dir())
        .env_remove("PUBLIC_URL")
        .env_remove("IDENTITY")
        .env("DATA_DIR", data_dir)
        .output()
        .unwrap()
}

fn new_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hangar-backup-{}", random_id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test]
async fn a_backup_of_a_running_server_starts_as_a_data_directory() {
    let config = Config::for_tests(IdentityMode::Local, Default::default());
    let s = start(config.clone()).await;
    let db = &s.server.state.relay.db;
    let team = hangar_server::identity::teams::cli_create_team(db, "en", "anna@example.org", "Dev")
        .await
        .unwrap();
    // An open write transaction of the server neither blocks the backup nor gets into it.
    let mut open = hangar_server::db::begin_write(db).await.unwrap();
    sqlx::query("UPDATE teams SET name = 'uncommitted'")
        .execute(&mut *open)
        .await
        .unwrap();

    let parent = new_dir();
    let target = parent.join("first");
    let output = backup(&config.data_dir, &[&target]);
    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().last(), target.to_str());
    assert_eq!(entries(&parent), ["first"], "nothing partial is left");
    assert_eq!(entries(&target), ["hangar-team.db", "ticket-signing.key"]);
    assert_eq!(
        std::fs::read(target.join("ticket-signing.key")).unwrap(),
        std::fs::read(config.data_dir.join("ticket-signing.key")).unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&target), 0o700);
        for name in entries(&target) {
            assert_eq!(mode(&target.join(&name)), 0o600, "{name}");
        }
    }
    open.rollback().await.unwrap();

    let mut restored = Config::for_tests(IdentityMode::Local, Default::default());
    restored.data_dir = target.clone();
    restored.database_url = format!("sqlite://{}", target.join("hangar-team.db").display());
    let r = start(restored).await;
    let teams = hangar_server::identity::teams::cli_teams(&r.server.state.relay.db)
        .await
        .unwrap();
    assert_eq!(teams.len(), 1);
    assert_eq!((&teams[0].id, teams[0].name.as_str()), (&team, "Dev"));
}

#[tokio::test]
async fn the_official_service_has_no_key_to_copy() {
    let config = Config::for_tests(IdentityMode::Official, website_keys());
    let _s = start(config.clone()).await;
    let target = new_dir().join("official");
    let output = backup(&config.data_dir, &[&target]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(entries(&target), ["hangar-team.db"]);
}

#[tokio::test]
async fn an_existing_target_stays_untouched() {
    let config = Config::for_tests(IdentityMode::Official, website_keys());
    let _s = start(config.clone()).await;
    let target = new_dir();
    std::fs::write(target.join("hangar-team.db"), "older backup").unwrap();
    let output = backup(&config.data_dir, &[&target]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("already exists"));
    assert_eq!(
        std::fs::read_to_string(target.join("hangar-team.db")).unwrap(),
        "older backup"
    );
}

#[test]
fn mistakes_leave_nothing_behind() {
    let data = new_dir();
    let parent = new_dir();

    let output = backup(&data, &[]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("usage: backup"));

    // No database: neither a backup nor a new empty database.
    let output = backup(&data, &[&parent.join("b")]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("no database"));
    assert!(entries(&data).is_empty());

    // A damaged database fails the backup instead of producing one.
    std::fs::write(data.join("hangar-team.db"), [b'x'; 4096]).unwrap();
    let output = backup(&data, &[&parent.join("b")]);
    assert!(!output.status.success());
    assert!(entries(&parent).is_empty());

    // The directory above the target is missing, e.g. a disk that is not mounted.
    let output = backup(&data, &[&parent.join("missing").join("b")]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("must exist"));
    assert!(entries(&parent).is_empty());
}
