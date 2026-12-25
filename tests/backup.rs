//! `backup`, `restore`, `doctor` and `test-mail` through the real binary, and the automatic
//! backups.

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

// ---------------------------------------------------------------------------------------------
// Automatic backups

const DAY: i64 = 86_400;

#[tokio::test]
async fn automatic_backups_are_made_when_due_and_old_ones_go() {
    let mut config = Config::for_tests(IdentityMode::Local, Default::default());
    config.backup_interval_h = 24;
    config.backup_keep = 2;
    let _s = start(config.clone()).await;
    let dir = config.data_dir.join("backups");
    let start = 1_794_225_600;

    let first = hangar_server::backup::automatic(&config, start)
        .await
        .unwrap()
        .expect("due");
    assert_eq!(first, dir.join("auto-20261109-120000"));
    assert_eq!(entries(&first), ["hangar-team.db", "ticket-signing.key"]);
    assert_eq!(
        hangar_server::backup::automatic(&config, start + DAY - 1).await,
        Ok(None),
        "a restart does not repeat it"
    );

    // Not ours, or not finished.
    std::fs::create_dir(dir.join("auto-old")).unwrap();
    std::fs::create_dir(dir.join("mine")).unwrap();
    std::fs::create_dir(dir.join("auto-20261109-130000.partial")).unwrap();
    for n in 1..=3 {
        hangar_server::backup::automatic(&config, start + n * DAY)
            .await
            .unwrap()
            .expect("due");
    }
    assert_eq!(
        entries(&dir),
        [
            "auto-20261111-120000",
            "auto-20261112-120000",
            "auto-old",
            "mine"
        ]
    );

    // A backup dated in the future (the clock was wrong) does not hold up the next one, and the
    // new one is never what gets deleted.
    std::fs::create_dir(dir.join("auto-20991231-000000")).unwrap();
    let made = hangar_server::backup::automatic(&config, start + 4 * DAY)
        .await
        .unwrap()
        .expect("due");
    assert!(made.is_dir());
    assert_eq!(
        entries(&dir),
        [
            "auto-20261112-120000",
            "auto-20261113-120000",
            "auto-20991231-000000",
            "auto-old",
            "mine"
        ]
    );
    assert_eq!(
        hangar_server::backup::latest(&dir, start + 9 * DAY),
        Some(start + 4 * DAY)
    );
}

#[tokio::test]
async fn two_servers_do_not_share_a_backup_directory() {
    let shared = new_dir();
    let mut configs = Vec::new();
    for url in ["https://a.example", "https://b.example"] {
        let mut config = Config::for_tests(IdentityMode::Local, Default::default());
        config.backup_interval_h = 24;
        config.backup_dir = shared.clone();
        let _s = start(config.clone()).await;
        config.public_url = url.into();
        configs.push(config);
    }
    let now = 1_794_225_600;
    let first = hangar_server::backup::automatic(&configs[0], now).await;
    assert!(first.unwrap().is_some());
    let error = hangar_server::backup::automatic(&configs[1], now + 9 * DAY)
        .await
        .unwrap_err();
    assert!(error.contains("https://a.example"), "{error}");
    let again = hangar_server::backup::automatic(&configs[0], now + DAY).await;
    assert!(again.unwrap().is_some());
}

#[tokio::test]
async fn a_missing_backup_disk_is_an_error() {
    let mut config = Config::for_tests(IdentityMode::Local, Default::default());
    config.backup_interval_h = 24;
    config.backup_dir = new_dir().join("not-mounted");
    let _s = start(config.clone()).await;
    let error = hangar_server::backup::automatic(&config, 1_794_225_600)
        .await
        .unwrap_err();
    assert!(error.contains("must exist"), "{error}");
    assert!(!config.backup_dir.exists());
}

// ---------------------------------------------------------------------------------------------
// restore

fn restore(data_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hangar-server"))
        .arg("restore")
        .args(args)
        .current_dir(std::env::temp_dir())
        .env_remove("PUBLIC_URL")
        .env_remove("BACKUP_DIR")
        .env("DATA_DIR", data_dir)
        .output()
        .unwrap()
}

async fn team_names(data_dir: &Path) -> Vec<String> {
    let url = format!("sqlite://{}", data_dir.join("hangar-team.db").display());
    let db = hangar_server::db::connect(&url).await.unwrap();
    let names = sqlx::query_scalar("SELECT name FROM teams ORDER BY name")
        .fetch_all(&db)
        .await
        .unwrap();
    db.close().await;
    names
}

async fn add_team(data_dir: &Path, name: &str) {
    let url = format!("sqlite://{}", data_dir.join("hangar-team.db").display());
    let db = hangar_server::db::connect(&url).await.unwrap();
    hangar_server::identity::teams::cli_create_team(&db, "en", "anna@example.org", name)
        .await
        .unwrap();
    db.close().await;
}

#[tokio::test]
async fn a_restore_brings_back_the_backup_and_keeps_what_it_replaces() {
    let data = new_dir();
    add_team(&data, "before").await;
    std::fs::write(data.join("ticket-signing.key"), "a".repeat(64)).unwrap();
    std::fs::create_dir(data.join("backups")).unwrap();
    let name = "auto-20261109-120000";
    assert!(backup(&data, &[&data.join("backups").join(name)])
        .status
        .success());
    add_team(&data, "later").await;
    std::fs::write(data.join("ticket-signing.key"), "b".repeat(64)).unwrap();

    // Without an argument: the list.
    let output = restore(&data, &[]);
    assert!(!output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), name);

    let output = restore(&data, &[name]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(team_names(&data).await, ["before"]);
    let key = |dir: &Path| std::fs::read_to_string(dir.join("ticket-signing.key")).unwrap();
    assert_eq!(key(&data), "a".repeat(64));

    let kept = entries(&data)
        .into_iter()
        .find(|n| n.starts_with("before-restore-"))
        .unwrap();
    let kept = data.join(kept);
    assert_eq!(team_names(&kept).await, ["before", "later"]);
    assert_eq!(key(&kept), "b".repeat(64));
    assert!(!data.join("restore.partial").exists());
}

#[tokio::test]
async fn a_restore_waits_for_the_server_to_stop() {
    let config = Config::for_tests(IdentityMode::Local, Default::default());
    let _s = start(config.clone()).await;
    let target = new_dir().join("b");
    assert!(backup(&config.data_dir, &[&target]).status.success());
    let before = entries(&config.data_dir);
    let output = restore(&config.data_dir, &[target.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("still running"),
        "{}",
        stderr(&output)
    );
    assert_eq!(entries(&config.data_dir), before);
}

#[tokio::test]
async fn a_restore_refuses_what_is_no_usable_backup() {
    let data = new_dir();
    add_team(&data, "current").await;
    let before = entries(&data);

    let damaged = new_dir();
    std::fs::write(damaged.join("hangar-team.db"), [b'x'; 4096]).unwrap();
    let newer = new_dir();
    add_team(&newer, "newer").await;
    let url = format!("sqlite://{}", newer.join("hangar-team.db").display());
    let db = hangar_server::db::connect(&url).await.unwrap();
    sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (9999, 'x', 1, x'00', 0)")
        .execute(&db)
        .await
        .unwrap();
    db.close().await;
    for (source, expected) in [
        (new_dir(), "no backup there"),
        (data.clone(), "data directory itself"),
        (damaged, "not a usable database"),
        (newer, "newer version"),
    ] {
        let output = restore(&data, &[source.to_str().unwrap()]);
        assert!(!output.status.success());
        assert!(stderr(&output).contains(expected), "{}", stderr(&output));
    }
    assert_eq!(entries(&data), before, "nothing changed");
    assert_eq!(team_names(&data).await, ["current"]);
}

#[tokio::test]
async fn a_restore_replaces_a_damaged_database_and_fills_an_empty_server() {
    let origin = new_dir();
    add_team(&origin, "saved").await;
    let source = new_dir().join("b");
    assert!(backup(&origin, &[&source]).status.success());

    let empty = new_dir();
    let output = restore(&empty, &[source.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(entries(&empty), ["hangar-team.db"]);
    assert_eq!(team_names(&empty).await, ["saved"]);

    let broken = new_dir();
    std::fs::write(broken.join("hangar-team.db"), [b'x'; 4096]).unwrap();
    std::fs::write(broken.join("hangar-team.db-wal"), "old").unwrap();
    let output = restore(&broken, &[source.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!broken.join("hangar-team.db-wal").exists());
    assert_eq!(team_names(&broken).await, ["saved"]);
}

// ---------------------------------------------------------------------------------------------
// doctor, test-mail

#[tokio::test]
async fn the_doctor_finds_a_healthy_server_and_names_what_is_missing() {
    use hangar_server::doctor::{run, Level};
    let config = Config::for_tests(IdentityMode::Local, Default::default());
    let s = start(config.clone()).await;
    let db = &s.server.state.relay.db;
    hangar_server::identity::teams::cli_create_team(db, "en", "anna@example.org", "Dev")
        .await
        .unwrap();
    let mut config = config;
    config.public_url = format!("http://{}", s.addr);
    let report = run(&config, "http://127.0.0.1:1/").await;
    assert!(!report.failed(), "{report}");
    let text = report.to_string();
    for expected in [
        "reaches the server",
        "WebSocket connections work",
        "the database is intact",
        "anna@example.org owns a team but has no license",
        "automatic backups are off",
        "ADMIN_EMAILS",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!entries(&config.data_dir)
        .iter()
        .any(|n| n.ends_with(".tmp")));

    config.public_url = "http://127.0.0.1:1".into();
    let report = run(&config, "http://127.0.0.1:1/").await;
    assert!(report
        .0
        .iter()
        .any(|c| c.level == Level::Error && c.text.contains("does not answer")));
}

#[tokio::test]
async fn a_test_mail_is_sent_right_away() {
    use hangar_server::config::MailTransport;
    let mut config = Config::for_tests(IdentityMode::Local, Default::default());
    std::fs::create_dir_all(&config.data_dir).unwrap();
    let error = hangar_server::mail::send_test(&config, "anna@example.org")
        .await
        .unwrap_err();
    assert!(error.contains("MAIL_TRANSPORT"), "{error}");
    config.mail_transport = MailTransport::Log;
    hangar_server::mail::send_test(&config, "anna@example.org")
        .await
        .unwrap();
    let mail = config.data_dir.join("mail");
    let name = entries(&mail).pop().unwrap();
    let text = std::fs::read_to_string(mail.join(name)).unwrap();
    assert!(text.contains("Subject: Test mail from Hangar"), "{text}");
    assert!(hangar_server::mail::send_test(&config, "nonsense")
        .await
        .is_err());
}
