//! The built-in admin's first password (ADR-0016). A new database creates
//! `thewatcher` with a password it is given, never with the published default.
//! The server keeps that password in `initial-admin-password.txt` beside the
//! config until it is changed. A sign-in with it must replace it, and replacing
//! it deletes the file. `--init-config` writes the file for a new install.

mod support;

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use support::api::{ApiFixture, GLOBAL_TENANT_ID, HttpReply, Level};
use support::captured_log::CapturedLog;
use support::server_runner::make_in_memory_server_config;
use support::{INITIAL_ADMIN_PASSWORD, initial_admin_password};
use thewatcher_server::cli;
use thewatcher_server::config::ServerConfig;
use thewatcher_server::initial_password;
use thewatcher_server::server::Server;
use thewatcher_server::sodium;
use thewatcher_server::store::{DEFAULT_ADMIN_PASSWORD, INITIAL_ADMIN_PASSWORD_HASH_SETTING, Store, make_store};

const NEW_PASSWORD: &str = "chosen-at-first-sign-in";

fn admin_hash(store: &dyn Store) -> String {
    store
        .get_user_by_login("thewatcher")
        .expect("read the built-in admin")
        .expect("the built-in admin exists")
        .password_hash
}

fn sign_in(fx: &ApiFixture, body: &Value) -> HttpReply {
    fx.client
        .post_json("/api/login", &[], &body.to_string())
        .expect("the server answers")
}

fn initial_sign_in(fx: &ApiFixture, new_password: Option<&str>) -> HttpReply {
    let mut body = json!({ "login": "thewatcher", "password": INITIAL_ADMIN_PASSWORD });
    if let Some(new_password) = new_password {
        body["new_password"] = json!(new_password);
    }
    sign_in(fx, &body)
}

fn read_trimmed(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .trim()
        .to_string()
}

/// Six groups of four characters, from lower-case letters and digits without
/// the look-alikes `l`, `o`, `0` and `1`.
fn looks_generated(password: &str) -> bool {
    let groups: Vec<&str> = password.split('-').collect();
    groups.len() == 6
        && groups
            .iter()
            .all(|group| group.len() == 4 && group.chars().all(|c| "abcdefghijkmnpqrstuvwxyz23456789".contains(c)))
}

/// A file-backed SQLite database in `dir` that a test can open again.
fn database_in(dir: &Path) -> String {
    dir.join("thewatcher.db").to_string_lossy().into_owned()
}

fn server_config_with_database(db_path: &str) -> ServerConfig {
    ServerConfig {
        db_path: db_path.to_string(),
        ..make_in_memory_server_config()
    }
}

/// Opens a database whose admin must already exist: asking for a password
/// would mean the account was missing.
fn reopen(db_path: &str) -> std::sync::Arc<dyn Store> {
    make_store("sqlite", db_path, &|| {
        panic!("the built-in admin should exist, so no first password is needed")
    })
    .expect("reopen the database")
}

// ── The store ────────────────────────────────────────────────────────────────

#[test]
fn given_a_new_database_when_the_store_opens_then_the_admin_gets_the_password_it_is_given_and_its_hash_is_recorded() {
    // GIVEN a new database and a source for the admin's first password
    let source = || Ok("given-at-bootstrap".to_string());

    // WHEN the store opens it
    let store = make_store("sqlite", ":memory:", &source).expect("open the store");

    // THEN the admin has that password, not the published one, and its hash is recorded
    let hash = admin_hash(&*store);
    assert!(sodium::verify_password(&hash, "given-at-bootstrap"));
    assert!(!sodium::verify_password(&hash, DEFAULT_ADMIN_PASSWORD));
    assert_eq!(
        store.get_setting(INITIAL_ADMIN_PASSWORD_HASH_SETTING, "").unwrap(),
        hash
    );
}

#[test]
fn given_a_database_that_has_its_admin_when_the_store_opens_again_then_no_password_is_asked_for() {
    // GIVEN a database whose admin already exists
    let dir = tempfile::tempdir().expect("scratch directory");
    let db_path = database_in(dir.path());
    drop(make_store("sqlite", &db_path, &|| Ok("first".to_string())).expect("create the database"));

    // WHEN the store opens it again
    let asked = Cell::new(0);
    let store = make_store("sqlite", &db_path, &|| {
        asked.set(asked.get() + 1);
        Ok("second".to_string())
    })
    .expect("reopen the database");

    // THEN no password is asked for and the admin keeps its own
    assert_eq!(asked.get(), 0);
    assert!(sodium::verify_password(&admin_hash(&*store), "first"));
}

#[test]
fn given_no_password_can_be_had_when_a_new_database_opens_then_it_fails_and_no_admin_is_left_behind() {
    // GIVEN a new database and a source that cannot give a password
    let dir = tempfile::tempdir().expect("scratch directory");
    let db_path = database_in(dir.path());

    // WHEN the store opens it
    let failed = make_store("sqlite", &db_path, &|| Err(anyhow::anyhow!("no password today"))).map(|_| ());

    // THEN opening fails with that reason, and the next open creates the admin whole
    let error = failed.expect_err("opening must fail without a password");
    assert!(format!("{error:#}").contains("no password today"), "{error:#}");
    let store = make_store("sqlite", &db_path, &|| Ok("later".to_string())).expect("open the database");
    assert!(sodium::verify_password(&admin_hash(&*store), "later"));
}

#[test]
fn given_a_source_that_gives_the_published_password_when_a_new_database_opens_then_it_fails_and_no_admin_is_created() {
    // GIVEN a new database and a source that gives the published default password
    let dir = tempfile::tempdir().expect("scratch directory");
    let db_path = database_in(dir.path());

    // WHEN the store opens it
    let failed = make_store("sqlite", &db_path, &|| Ok(DEFAULT_ADMIN_PASSWORD.to_string())).map(|_| ());

    // THEN opening fails, and the next open asks for a password again
    let error = failed.expect_err("a new database must not get the published password");
    assert!(format!("{error:#}").contains("published"), "{error:#}");
    let store = make_store("sqlite", &db_path, &|| Ok("later".to_string())).expect("open the database");
    assert!(sodium::verify_password(&admin_hash(&*store), "later"));
}

// ── Signing in ───────────────────────────────────────────────────────────────

#[test]
fn given_a_new_server_when_the_admin_signs_in_with_its_initial_password_then_no_session_is_opened_and_a_new_password_is_required()
 {
    // GIVEN a new server, whose admin has the password its database was created with
    let fx = ApiFixture::new();

    // WHEN the admin signs in with it
    let reply = initial_sign_in(&fx, None);

    // THEN no session is opened and the reply asks for a new password
    assert_eq!(reply.status, 403, "{}", reply.text());
    assert_eq!(reply.json()["password_change_required"], json!(true));
    assert_eq!(
        reply.json()["error"],
        json!("the initial password must be changed: sign in again with new_password")
    );
    assert!(!reply.has_header("Set-Cookie"));
}

#[test]
fn given_a_new_server_when_someone_signs_in_as_the_admin_with_the_published_password_then_it_fails_like_a_wrong_one() {
    // GIVEN a new server
    let fx = ApiFixture::new();

    // WHEN someone signs in as the admin with the published default password, choosing a new one
    let reply = sign_in(
        &fx,
        &json!({ "login": "thewatcher", "password": DEFAULT_ADMIN_PASSWORD, "new_password": "taken-over-by-someone" }),
    );

    // THEN it fails like a wrong password and the admin keeps its own
    assert_eq!(reply.status, 401, "{}", reply.text());
    assert!(sodium::verify_password(&admin_hash(&*fx.store), INITIAL_ADMIN_PASSWORD));
}

#[test]
fn given_the_initial_password_when_the_admin_signs_in_with_a_new_one_then_it_signs_in_and_only_the_new_one_works_afterwards()
 {
    // GIVEN a new server
    let fx = ApiFixture::new();

    // WHEN the admin signs in with its initial password and a new one
    let reply = initial_sign_in(&fx, Some(NEW_PASSWORD));

    // THEN it is signed in, the new password signs in without a change, and the initial one fails
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert!(!reply.session_cookie().is_empty());
    let again = sign_in(&fx, &json!({ "login": "thewatcher", "password": NEW_PASSWORD }));
    assert_eq!(again.status, 200, "{}", again.text());
    assert_eq!(initial_sign_in(&fx, None).status, 401);
}

#[test]
fn given_the_initial_password_when_the_new_one_is_the_same_then_it_is_refused_and_nothing_changes() {
    // GIVEN a new server
    let fx = ApiFixture::new();

    // WHEN the admin signs in and gives the initial password as the new one
    let reply = initial_sign_in(&fx, Some(INITIAL_ADMIN_PASSWORD));

    // THEN it is refused without a session, and the change is still required
    assert_eq!(reply.status, 400, "{}", reply.text());
    assert_eq!(
        reply.json()["error"],
        json!("new_password must differ from the current password")
    );
    assert!(!reply.has_header("Set-Cookie"));
    assert_eq!(initial_sign_in(&fx, None).status, 403);
}

#[test]
fn given_another_account_with_the_same_password_when_it_signs_in_then_it_gets_a_session_without_a_change() {
    // GIVEN a new server and an account given the same password as the admin's initial one
    let fx = ApiFixture::new();
    let hash = sodium::hash_password(INITIAL_ADMIN_PASSWORD).unwrap();
    fx.store
        .create_user(GLOBAL_TENANT_ID, "dana@x.test", &hash, Level::Viewer)
        .unwrap()
        .unwrap();

    // WHEN that account signs in with it
    let reply = sign_in(
        &fx,
        &json!({ "login": "dana@x.test", "password": INITIAL_ADMIN_PASSWORD }),
    );

    // THEN it is signed in: only the admin's own recorded hash asks for a change
    assert_eq!(reply.status, 200, "{}", reply.text());
}

/// A server over a new in-memory database whose admin's first password is
/// kept in `file`, as the real server keeps it beside its config.
fn server_with_password_file(file: &Path) -> ApiFixture {
    fs::write(file, format!("{INITIAL_ADMIN_PASSWORD}\n")).expect("write the password file");
    let store = make_store("sqlite", ":memory:", &initial_admin_password).expect("open the store");
    let path = file.to_path_buf();
    ApiFixture::with_store(store, move |api| api.set_initial_password_file(path))
}

#[test]
fn given_a_password_file_when_the_initial_password_is_replaced_at_sign_in_then_the_file_is_deleted() {
    // GIVEN a new server that keeps its admin's first password in a file
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join(initial_password::FILE_NAME);
    let fx = server_with_password_file(&file);
    let log = CapturedLog::new();

    // WHEN the admin replaces that password at sign-in
    let reply = initial_sign_in(&fx, Some(NEW_PASSWORD));

    // THEN the file is gone, and the log says so without either password
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert!(!file.exists(), "the password file is still there");
    log.settle();
    let text = log.read();
    assert!(text.contains(&format!("Deleted {}", file.display())), "{text}");
    assert!(
        !text.contains(INITIAL_ADMIN_PASSWORD) && !text.contains(NEW_PASSWORD),
        "{text}"
    );
}

#[test]
fn given_a_password_file_when_a_sign_in_does_not_replace_the_password_then_the_file_is_kept() {
    // GIVEN a new server that keeps its admin's first password in a file
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join(initial_password::FILE_NAME);
    let fx = server_with_password_file(&file);

    // WHEN the admin signs in without a new password, with a wrong one, and with the same one again
    let without = initial_sign_in(&fx, None);
    let wrong = sign_in(
        &fx,
        &json!({ "login": "thewatcher", "password": "wrong", "new_password": NEW_PASSWORD }),
    );
    let same = initial_sign_in(&fx, Some(INITIAL_ADMIN_PASSWORD));

    // THEN none of them replaces it, and the file is kept
    assert_eq!((without.status, wrong.status, same.status), (403, 401, 400));
    assert_eq!(read_trimmed(&file), INITIAL_ADMIN_PASSWORD);
}

// ── Starting the server ──────────────────────────────────────────────────────

#[test]
fn given_no_password_file_when_a_new_server_is_created_then_it_writes_one_beside_the_config_with_the_admins_password() {
    // GIVEN a config directory with neither a password file nor a database
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join(initial_password::FILE_NAME);
    let db_path = database_in(dir.path());
    let log = CapturedLog::new();

    // WHEN the server is created
    let server = Server::new(server_config_with_database(&db_path), &file).expect("construct the server");
    drop(server);

    // THEN the file holds a generated password that is the admin's, recorded as its first one,
    // and the log names the file but not the password
    let password = read_trimmed(&file);
    assert!(
        looks_generated(&password),
        "the file does not hold a generated password"
    );
    let store = reopen(&db_path);
    let hash = admin_hash(&*store);
    assert!(sodium::verify_password(&hash, &password));
    assert_eq!(
        store.get_setting(INITIAL_ADMIN_PASSWORD_HASH_SETTING, "").unwrap(),
        hash
    );
    log.settle();
    let text = log.read();
    assert!(text.contains(&file.display().to_string()), "{text}");
    assert!(!text.contains(&password), "{text}");
}

#[test]
fn given_a_password_file_when_a_new_server_is_created_then_the_admin_gets_that_password_and_the_file_stays() {
    // GIVEN a password file written at install and no database yet
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join(initial_password::FILE_NAME);
    fs::write(&file, "written-at-install\n").expect("write the password file");
    let db_path = database_in(dir.path());

    // WHEN the server is created
    drop(Server::new(server_config_with_database(&db_path), &file).expect("construct the server"));

    // THEN the admin has that password and the file is kept until it is changed
    assert!(sodium::verify_password(
        &admin_hash(&*reopen(&db_path)),
        "written-at-install"
    ));
    assert_eq!(read_trimmed(&file), "written-at-install");
}

#[test]
fn given_the_admin_still_has_its_initial_password_when_the_server_is_created_again_then_the_file_stays() {
    // GIVEN a server that created its admin from the password file
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join(initial_password::FILE_NAME);
    let db_path = database_in(dir.path());
    drop(Server::new(server_config_with_database(&db_path), &file).expect("construct the server"));
    let password = read_trimmed(&file);

    // WHEN the server is created again
    drop(Server::new(server_config_with_database(&db_path), &file).expect("construct the server again"));

    // THEN the file still holds the admin's password
    assert_eq!(read_trimmed(&file), password);
}

#[test]
fn given_the_admin_changed_its_initial_password_when_the_server_is_created_then_the_file_is_deleted_and_the_hash_forgotten()
 {
    // GIVEN a database whose admin was created from the password file and has since changed its password
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join(initial_password::FILE_NAME);
    let db_path = database_in(dir.path());
    drop(Server::new(server_config_with_database(&db_path), &file).expect("construct the server"));
    {
        let store = reopen(&db_path);
        let admin = store.get_user_by_login("thewatcher").unwrap().unwrap();
        let hash = sodium::hash_password(NEW_PASSWORD).unwrap();
        store.update_user_password(admin.user_id, &hash).unwrap();
    }
    let log = CapturedLog::new();

    // WHEN the server is created again
    drop(Server::new(server_config_with_database(&db_path), &file).expect("construct the server again"));

    // THEN the file is deleted, the recorded hash is forgotten, and the log says why
    assert!(!file.exists(), "the password file is still there");
    let store = reopen(&db_path);
    assert_eq!(store.get_setting(INITIAL_ADMIN_PASSWORD_HASH_SETTING, "").unwrap(), "");
    log.settle();
    let text = log.read();
    assert!(text.contains(&format!("Deleted {}", file.display())), "{text}");
}

#[test]
fn given_a_password_file_that_is_not_the_admins_password_when_the_server_is_created_then_it_is_deleted() {
    // GIVEN a database whose admin exists and a password file holding some other password
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join(initial_password::FILE_NAME);
    let db_path = database_in(dir.path());
    drop(make_store("sqlite", &db_path, &|| Ok("the-real-one".to_string())).expect("create the database"));
    fs::write(&file, "written-for-another-database\n").expect("write the password file");

    // WHEN the server is created
    drop(Server::new(server_config_with_database(&db_path), &file).expect("construct the server"));

    // THEN the file is deleted, because it does not hold the admin's password
    assert!(!file.exists(), "the password file is still there");
    assert!(sodium::verify_password(&admin_hash(&*reopen(&db_path)), "the-real-one"));
}

#[test]
fn given_an_empty_password_file_when_a_new_server_is_created_then_it_refuses_to_start_and_creates_no_admin() {
    // GIVEN an empty password file and no database
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join(initial_password::FILE_NAME);
    fs::write(&file, "\n").expect("write the password file");
    let db_path = database_in(dir.path());

    // WHEN the server is created
    let result = Server::new(server_config_with_database(&db_path), &file).map(|_| ());

    // THEN it refuses, naming the file, and no admin was created
    let error = result.expect_err("an empty password file must stop the start");
    assert!(format!("{error:#}").contains(&file.display().to_string()), "{error:#}");
    let asked = Cell::new(false);
    drop(
        make_store("sqlite", &db_path, &|| {
            asked.set(true);
            Ok("later".to_string())
        })
        .expect("open the database"),
    );
    assert!(
        asked.get(),
        "the admin was created although the password file was empty"
    );
}

// ── --init-config ────────────────────────────────────────────────────────────

fn config_and_password_file(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("TheWatcherServer.conf"), dir.join(initial_password::FILE_NAME))
}

#[test]
fn given_no_config_when_init_config_runs_then_it_writes_a_new_password_beside_it_and_names_the_file_but_not_the_password()
 {
    // GIVEN a directory with no config and no database
    let dir = tempfile::tempdir().expect("scratch directory");
    let (config, file) = config_and_password_file(dir.path());

    // WHEN --init-config runs
    let output = cli::init_config(&config, None).expect("init-config");

    // THEN a generated password is written beside the config, and the output names the file only
    let password = read_trimmed(&file);
    assert!(
        looks_generated(&password),
        "the file does not hold a generated password"
    );
    assert!(output.contains(&file.display().to_string()), "{output}");
    assert!(!output.contains(&password), "the output holds the password");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode {mode:o}");
    }
}

#[test]
fn given_the_database_exists_when_init_config_creates_the_config_then_no_password_is_written() {
    // GIVEN no config, but a database at the path the new config will name
    let dir = tempfile::tempdir().expect("scratch directory");
    let (config, file) = config_and_password_file(dir.path());
    let data = dir.path().join("data");
    fs::create_dir(&data).unwrap();
    let db_path = data.join("thewatcher.db");
    drop(make_store("sqlite", &db_path.to_string_lossy(), &|| Ok("kept".to_string())).unwrap());

    // WHEN --init-config creates the config
    let output = cli::init_config(&config, Some(&db_path.to_string_lossy())).expect("init-config");

    // THEN no password is written, and the output says the database keeps its accounts' passwords
    assert!(
        !file.exists(),
        "a password was written for a database that has its accounts"
    );
    assert!(
        output.contains(&format!("The database {} already exists", db_path.display())),
        "{output}"
    );
}

#[test]
fn given_a_directory_at_the_database_path_when_init_config_runs_then_it_is_refused_and_nothing_is_written() {
    // GIVEN no config, and a directory where the new config's database would be
    let dir = tempfile::tempdir().expect("scratch directory");
    let (config, file) = config_and_password_file(dir.path());
    let db_path = dir.path().join("thewatcher.db");
    fs::create_dir(&db_path).unwrap();

    // WHEN --init-config is pointed at it
    let error =
        cli::init_config(&config, Some(&db_path.to_string_lossy())).expect_err("a directory can hold no database");

    // THEN it is refused with a reason naming the path, and neither a config nor a password is written
    assert!(
        error.message().contains(&db_path.display().to_string()),
        "{}",
        error.message()
    );
    assert!(!config.exists(), "a config was written for a database that cannot open");
    assert!(!file.exists(), "a password was written");
}

#[test]
fn given_a_temp_file_left_by_a_password_write_that_died_when_the_server_starts_then_it_is_deleted() {
    // GIVEN the password file's directory holding a temp file an hour old: a
    // write of a first password that stopped before it was renamed into place
    let dir = tempfile::tempdir().expect("scratch directory");
    let (_config, file) = config_and_password_file(dir.path());
    let orphan = dir
        .path()
        .join(format!("{}.tmp.00000000deadbeef", initial_password::FILE_NAME));
    fs::write(&orphan, "abcdefghijkmnpqrstuvwxyz\n").unwrap();
    let handle = fs::File::options().write(true).open(&orphan).unwrap();
    handle
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
    drop(handle);
    let store = make_store("sqlite", ":memory:", &initial_admin_password).expect("open store");

    // WHEN the server reconciles the file at start
    initial_password::reconcile(&*store, &file).expect("reconcile");

    // THEN the temp file is gone
    assert!(!orphan.exists(), "the half-written password file was left");
}

#[test]
fn given_the_first_password_cannot_be_written_when_init_config_runs_then_no_config_is_left_and_a_rerun_writes_both() {
    // GIVEN no config, and a directory where the first password file goes, so
    // that writing the password fails
    let dir = tempfile::tempdir().expect("scratch directory");
    let (config, file) = config_and_password_file(dir.path());
    fs::create_dir(&file).unwrap();

    // WHEN --init-config runs
    let error = cli::init_config(&config, None).expect_err("the password cannot be written");

    // THEN it fails without leaving a config behind: a config alone would make
    // the next install skip --init-config, and no password would be shown
    assert!(
        error.message().contains(&file.display().to_string()),
        "{}",
        error.message()
    );
    assert!(!config.exists(), "a config was left without a first password");

    // AND once the obstacle is gone, a second run writes the config and the password
    fs::remove_dir(&file).unwrap();
    let output = cli::init_config(&config, None).expect("the second run succeeds");
    assert!(config.is_file());
    assert!(file.is_file());
    assert!(output.contains(&file.display().to_string()), "{output}");
}

#[test]
fn given_an_empty_file_at_the_database_path_when_init_config_creates_the_config_then_a_password_is_written() {
    // GIVEN no config, and an empty file where the database will be: SQLite makes a new
    // database in it, whose admin needs a first password like any other
    let dir = tempfile::tempdir().expect("scratch directory");
    let (config, file) = config_and_password_file(dir.path());
    let db_path = dir.path().join("thewatcher.db");
    fs::write(&db_path, b"").unwrap();

    // WHEN --init-config creates the config
    let output = cli::init_config(&config, Some(&db_path.to_string_lossy())).expect("init-config");

    // THEN a password is written beside it, as for no database at all
    assert!(
        looks_generated(&read_trimmed(&file)),
        "the file does not hold a generated password"
    );
    assert!(output.contains(&file.display().to_string()), "{output}");
}

#[test]
fn given_a_config_when_init_config_runs_again_then_the_password_file_is_left_alone() {
    // GIVEN an installed config and its password file
    let dir = tempfile::tempdir().expect("scratch directory");
    let (config, file) = config_and_password_file(dir.path());
    cli::init_config(&config, None).expect("first init-config");
    let password = read_trimmed(&file);

    // WHEN --init-config runs again, as on every upgrade
    let output = cli::init_config(&config, None).expect("second init-config");

    // THEN the password file is unchanged and nothing names it
    assert_eq!(read_trimmed(&file), password);
    assert!(!output.contains(initial_password::FILE_NAME), "{output}");
}

#[test]
fn given_a_password_file_from_before_and_no_database_when_init_config_creates_the_config_then_a_new_password_replaces_it()
 {
    // GIVEN a password file left by an earlier install, but no config and no database
    let dir = tempfile::tempdir().expect("scratch directory");
    let (config, file) = config_and_password_file(dir.path());
    fs::write(&file, "left-from-before\n").expect("write the old password file");

    // WHEN --init-config creates the config
    cli::init_config(&config, None).expect("init-config");

    // THEN the file holds a new generated password
    let password = read_trimmed(&file);
    assert_ne!(password, "left-from-before");
    assert!(
        looks_generated(&password),
        "the file does not hold a generated password"
    );
}
