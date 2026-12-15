//! PostgreSQL-specific store behaviour: the fresh schema and the refusal of an
//! earlier release's, reconnection, locking and multi-node use (port of `server_tests/store_postgres_test.cpp`).
//! The shared Store contract is run against PostgreSQL by the backend-generic
//! store suite.
//!
//! Each test gets its own throwaway schema (`support::postgres`), so the tests
//! are isolated, order-independent and safe to re-run on a used database. They
//! skip, with a note on stderr, when `THEWATCHER_POSTGRES_TEST_DSN` is unset or
//! no server answers (and fail instead when `THEWATCHER_REQUIRE_POSTGRES=1`).
#![cfg(feature = "postgres")]

mod support;

use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Barrier, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use support::postgres::{TestSchema, query_scalar, run_sql};
use thewatcher_server::access::{BUILT_IN_ADMIN_LOGIN, GLOBAL_TENANT_ID, GLOBAL_TENANT_NAME, Level};
use thewatcher_server::session_token::hash_session_token;
use thewatcher_server::store::postgres::PostgresStore;
use thewatcher_server::store::postgres::raii::Connection;
use thewatcher_server::store::{
    AgentConfigUpdate, AgentRecord, AlertCursor, AlertQuery, AlertRecord, Backend, EARLIER_DATABASE, GroupRecord,
    LAST_ADMIN, LogMatchRecord, MetricsRow, NEWER_SCHEMA, OLDER_SCHEMA, PasswordChangeStatus, PendingWrite,
    SCHEMA_VERSION, SCHEMA_VERSION_SETTING, SessionRecord, Store, StoreError, Synchronized, TENANT_IN_USE, WallClock,
};

/// A PostgreSQL test needs a schema of its own; without a server it skips.
macro_rules! schema_or_skip {
    () => {
        match TestSchema::create() {
            Some(schema) => schema,
            None => return,
        }
    };
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const FAR_FUTURE_MS: i64 = 4_000_000_000_000;

fn open(schema: &TestSchema) -> PostgresStore {
    PostgresStore::connect(&schema.dsn(), &crate::support::initial_admin_password)
        .unwrap_or_else(|error| panic!("opening the store failed: {error}"))
}

/// A store shared between threads, with the pid of its backend (read before
/// another thread starts using the connection).
fn open_shared(schema: &TestSchema) -> (Arc<Synchronized<PostgresStore>>, i32) {
    let store = open(schema);
    let pid = store.backend_pid();
    (Arc::new(Synchronized::new(store)), pid)
}

/// A conninfo value in single quotes, with backslash and quote escaped as libpq
/// expects in keyword/value form.
fn quote_conninfo_value(value: &str) -> String {
    let mut quoted = String::from("'");
    for c in value.chars() {
        if c == '\\' || c == '\'' {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('\'');
    quoted
}

/// Every setting a conninfo string (keyword/value or URI form) names, in order,
/// parsed by libpq itself. `None` when libpq cannot parse it.
fn conninfo_settings(dsn: &str) -> Option<Vec<(String, String)>> {
    let dsn = CString::new(dsn).ok()?;
    let mut error: *mut std::ffi::c_char = ptr::null_mut();
    // SAFETY: `dsn` is NUL-terminated and `error` is a valid out-pointer.
    let parsed = unsafe { pq_sys::PQconninfoParse(dsn.as_ptr(), &raw mut error) };
    if !error.is_null() {
        // SAFETY: libpq allocated the message; it is released exactly once.
        unsafe { pq_sys::PQfreemem(error.cast()) };
    }
    if parsed.is_null() {
        return None;
    }
    let mut settings = Vec::new();
    let mut option = parsed;
    loop {
        // SAFETY: `option` walks the array libpq returned, which ends with an
        // entry whose keyword is null; nothing past that entry is read.
        let entry = unsafe { &*option };
        if entry.keyword.is_null() {
            break;
        }
        if !entry.val.is_null() {
            // SAFETY: keyword and val are NUL-terminated strings owned by `parsed`.
            let (keyword, value) = unsafe { (CStr::from_ptr(entry.keyword), CStr::from_ptr(entry.val)) };
            settings.push((
                keyword.to_string_lossy().into_owned(),
                value.to_string_lossy().into_owned(),
            ));
        }
        // SAFETY: the entry just read is not the terminator, so the next one exists.
        option = unsafe { option.add(1) };
    }
    // SAFETY: `parsed` came from PQconninfoParse and is freed exactly once.
    unsafe { pq_sys::PQconninfoFree(parsed) };
    Some(settings)
}

/// Returns `dsn` with `extra` added to its server `options` (after any it
/// already has). libpq parses the DSN, so keyword/value and URI forms both
/// work; the result is always keyword/value. Fails if libpq cannot parse the DSN.
fn dsn_with_server_options(dsn: &str, extra: &str) -> Result<String, String> {
    let settings = conninfo_settings(dsn).ok_or_else(|| "test DSN does not parse".to_string())?;
    let mut options = extra.to_string();
    let mut result = String::new();
    // Only settings the DSN names have a value; libpq fills in no defaults.
    for (keyword, value) in settings {
        if keyword == "options" {
            if !value.is_empty() {
                options = format!("{value} {extra}");
            }
            continue;
        }
        result += &format!("{keyword}={} ", quote_conninfo_value(&value));
    }
    Ok(format!("{result}options={}", quote_conninfo_value(&options)))
}

/// A name that is unique across runs: a per-process counter plus the clock.
fn unique_suffix() -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{nanos}-{}", COUNTER.fetch_add(1, Ordering::Relaxed))
}

fn fixed_clock(ms: i64) -> impl Fn() -> i64 + Sync {
    move || ms
}

/// A clock that reads `first` once and `later` on every read after that, so a
/// store that reads the clock only once never sees `later`.
fn clock_reaching(first: i64, later: i64) -> impl Fn() -> i64 + Sync {
    let read_before = AtomicBool::new(false);
    move || {
        if read_before.swap(true, Ordering::SeqCst) {
            later
        } else {
            first
        }
    }
}

fn make_agent(id: &str) -> AgentRecord {
    AgentRecord {
        agent_id: id.to_string(),
        hostname: format!("host-{id}"),
        platform: "linux".to_string(),
        curve_public_key_z85: "A".repeat(40),
        collection_interval: 30,
        process_limit: 50,
        first_seen: 1000,
        last_seen: 1000,
        ..AgentRecord::default()
    }
}

fn heartbeat_alert(agent_id: &str) -> AlertRecord {
    AlertRecord {
        agent_id: agent_id.to_string(),
        indicator: "Heartbeat".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        created_at: 2000,
        ..AlertRecord::default()
    }
}

fn make_session(user_id: i64, token: &str, expires_at: i64) -> SessionRecord {
    SessionRecord {
        token: token.to_string(),
        user_id,
        created_at: 1,
        expires_at,
        ..SessionRecord::default()
    }
}

/// A viewer of the global tenant on a plain store (the user ids the tests
/// below need are the store's own).
fn add_user(store: &mut PostgresStore, login: &str, password_hash: &str) -> i64 {
    store
        .create_user(GLOBAL_TENANT_ID, login, password_hash, Level::Viewer)
        .unwrap()
        .expect("a free login")
}

/// As [`add_user`], on a store shared between threads.
fn add_shared_user(store: &dyn Store, login: &str, password_hash: &str) -> i64 {
    store
        .create_user(GLOBAL_TENANT_ID, login, password_hash, Level::Viewer)
        .unwrap()
        .expect("a free login")
}

/// A tenant of a plain store, with a unique name.
fn add_tenant(store: &mut PostgresStore) -> i64 {
    store
        .create_tenant(&format!("tenant-{}", unique_suffix()), 1)
        .unwrap()
        .expect("a free tenant name")
}

/// The id of the tenant's group of `level`.
fn group_of(store: &mut PostgresStore, tenant_id: i64, level: Level) -> i64 {
    store
        .list_groups(tenant_id)
        .unwrap()
        .into_iter()
        .find(|group| group.level == level)
        .expect("every tenant has a group of each level")
        .group_id
}

fn hashed(token: &str) -> String {
    hash_session_token(token).unwrap_or_else(|error| panic!("hashing failed: {error}"))
}

/// A side connection that runs raw SQL. Closing it rolls back anything still
/// open, so a failed assertion cannot leave a row lock behind that blocks the
/// worker thread.
fn side_connection(schema: &TestSchema) -> Connection {
    Connection::open(&schema.dsn()).unwrap_or_else(|error| panic!("side connection failed: {error}"))
}

fn run(conn: &mut Connection, sql: &str) {
    if let Err(error) = conn.exec("side", sql) {
        panic!("side statement failed: {error}");
    }
}

/// Runs one call on its own thread and always joins it on drop, so a hung call
/// under test fails the checks instead of hanging the harness at a join in a
/// destructor. Declare it before any connection holding the lock it waits on,
/// so that connection is closed first and the call can finish.
struct BackgroundCall<T> {
    receiver: Option<Receiver<T>>,
    handle: Option<JoinHandle<()>>,
    finished: Option<T>,
}

impl<T: Send + 'static> BackgroundCall<T> {
    fn new() -> Self {
        Self {
            receiver: None,
            handle: None,
            finished: None,
        }
    }

    fn start(&mut self, call: impl FnOnce() -> T + Send + 'static) {
        let (sender, receiver) = mpsc::channel();
        self.receiver = Some(receiver);
        self.handle = Some(thread::spawn(move || {
            let _ = sender.send(call());
        }));
    }

    /// True while the call has not returned yet.
    fn running(&mut self) -> bool {
        if self.finished.is_none()
            && let Some(Ok(value)) = self.receiver.as_ref().map(Receiver::try_recv)
        {
            self.finished = Some(value);
        }
        self.finished.is_none()
    }

    fn get(&mut self) -> T {
        if let Some(value) = self.finished.take() {
            return value;
        }
        match self.receiver.as_ref().map(Receiver::recv) {
            Some(Ok(value)) => value,
            _ => panic!("the background call ended without a result"),
        }
    }
}

impl<T> Drop for BackgroundCall<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Polls (bounded) until the backend `waiter_pid` (the store connection the
/// call under test runs on) is waiting on a lock that the fixture connection
/// `holder_pid` holds, using a third connection. A lock wait anywhere else in
/// the database does not count. Returns false if that pair never appeared, so a
/// call that finished without blocking on the fixture's lock fails the overlap
/// case.
fn wait_until_blocked_by(observer: &mut Connection, waiter_pid: i32, holder_pid: i32) -> bool {
    let sql = format!("SELECT {holder_pid} = ANY(pg_blocking_pids({waiter_pid}))");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if observer.exec("observer", &sql).is_ok_and(|res| res.text(0, 0) == "t") {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Reads the user's session tokens straight from the table through a side
/// connection, so the test sees what is on disk rather than what the store
/// hands back.
fn stored_session_tokens(dsn: &str, user_id: i64) -> Vec<String> {
    let mut side = Connection::open(dsn).unwrap_or_else(|error| panic!("side connection failed: {error}"));
    let sql = format!("SELECT token FROM sessions WHERE user_id={user_id} ORDER BY token");
    let res = side
        .exec("stored_session_tokens", &sql)
        .unwrap_or_else(|error| panic!("{error}"));
    (0..res.rows()).map(|row| res.text(row, 0)).collect()
}

// ── Connecting ───────────────────────────────────────────────────────────────

#[test]
fn given_a_dsn_pointing_at_a_closed_port_when_a_store_is_opened_then_it_fails_instead_of_returning_a_half_usable_store()
{
    // GIVEN a DSN that points at a closed port
    let dsn = "host=127.0.0.1 port=1 dbname=none user=none connect_timeout=2";

    // WHEN a PostgresStore is constructed
    let store = PostgresStore::connect(dsn, &crate::support::initial_admin_password);

    // THEN it fails instead of returning a half-usable store
    assert!(store.is_err());
}

// ── The fresh schema ─────────────────────────────────────────────────────────

#[test]
fn given_a_schema_an_earlier_release_made_when_a_store_is_opened_then_it_is_refused_and_nothing_is_created() {
    let schema = schema_or_skip!();
    // GIVEN a schema with the users and agents tables of an earlier release and no tenants
    let n = schema.name();
    run_sql(&format!(
        "CREATE TABLE {n}.users (user_id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL UNIQUE, \
         password_hash TEXT NOT NULL, role TEXT NOT NULL)"
    ))
    .unwrap();
    run_sql(&format!("CREATE TABLE {n}.agents (agent_id TEXT PRIMARY KEY)")).unwrap();
    run_sql(&format!(
        "INSERT INTO {n}.users(username,password_hash,role) VALUES('thewatcher','hash','global_admin')"
    ))
    .unwrap();

    // WHEN a store is opened on it
    let error = match PostgresStore::connect(&schema.dsn(), &crate::support::initial_admin_password) {
        Ok(_) => panic!("an earlier release's schema must be refused"),
        Err(error) => error.to_string(),
    };

    // THEN it is refused with the message that says what to do (ADR-0023)
    assert_eq!(error, EARLIER_DATABASE);
    // AND nothing was created beside the old tables, and the old rows are as they were
    for table in ["tenants", "groups", "user_groups", "sessions", "server_settings"] {
        assert_eq!(
            query_scalar(&format!(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='{n}' AND table_name='{table}'"
            )),
            "0",
            "table {table}"
        );
    }
    assert_eq!(query_scalar(&format!("SELECT count(*) FROM {n}.users")), "1");
}

#[test]
fn given_a_schema_an_earlier_build_of_this_release_made_when_a_store_is_opened_then_it_is_refused_and_nothing_is_created()
 {
    let schema = schema_or_skip!();
    // GIVEN a schema with tenants and settings but no schema version, as the
    // first multi-tenant builds made it
    let n = schema.name();
    run_sql(&format!(
        "CREATE TABLE {n}.tenants (tenant_id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL UNIQUE, \
         is_global BOOLEAN NOT NULL, suspended BOOLEAN NOT NULL, created_at BIGINT NOT NULL)"
    ))
    .unwrap();
    run_sql(&format!(
        "CREATE TABLE {n}.server_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    ))
    .unwrap();
    run_sql(&format!(
        "INSERT INTO {n}.tenants(name,is_global,suspended,created_at) VALUES('Global',TRUE,FALSE,0)"
    ))
    .unwrap();

    // WHEN a store is opened on it
    let error = match PostgresStore::connect(&schema.dsn(), &crate::support::initial_admin_password) {
        Ok(_) => panic!("a schema without a version must be refused"),
        Err(error) => error.to_string(),
    };

    // THEN it is refused with the message that says what to do
    assert_eq!(error, OLDER_SCHEMA);
    // AND nothing was created beside its tables, and no version was written
    for table in ["groups", "users", "sessions", "agents"] {
        assert_eq!(
            query_scalar(&format!(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='{n}' AND table_name='{table}'"
            )),
            "0",
            "table {table}"
        );
    }
    assert_eq!(
        query_scalar(&format!(
            "SELECT count(*) FROM {n}.server_settings WHERE key='{SCHEMA_VERSION_SETTING}'"
        )),
        "0"
    );
}

#[test]
fn given_a_schema_a_newer_release_made_when_a_store_is_opened_then_it_is_refused() {
    let schema = schema_or_skip!();
    // GIVEN a schema whose version is newer than this build's
    drop(PostgresStore::connect(&schema.dsn(), &crate::support::initial_admin_password).expect("create the schema"));
    let n = schema.name();
    let newer = SCHEMA_VERSION + 1;
    run_sql(&format!(
        "UPDATE {n}.server_settings SET value='{newer}' WHERE key='{SCHEMA_VERSION_SETTING}'"
    ))
    .unwrap();

    // WHEN a store is opened on it
    let error = match PostgresStore::connect(&schema.dsn(), &crate::support::initial_admin_password) {
        Ok(_) => panic!("a newer release's schema must be refused"),
        Err(error) => error.to_string(),
    };

    // THEN it is refused, and the newer version is left as it was
    assert_eq!(error, NEWER_SCHEMA);
    assert_eq!(
        query_scalar(&format!(
            "SELECT value FROM {n}.server_settings WHERE key='{SCHEMA_VERSION_SETTING}'"
        )),
        newer.to_string()
    );
}

#[test]
fn given_a_schema_with_only_an_earlier_agents_table_when_a_store_is_opened_then_it_is_refused() {
    let schema = schema_or_skip!();
    // GIVEN a schema with the agents table of an earlier release only
    run_sql(&format!(
        "CREATE TABLE {}.agents (agent_id TEXT PRIMARY KEY)",
        schema.name()
    ))
    .unwrap();

    // WHEN a store is opened on it
    let result = PostgresStore::connect(&schema.dsn(), &crate::support::initial_admin_password);

    // THEN it is refused
    assert!(result.is_err());
}

#[test]
fn given_an_empty_schema_when_a_store_is_opened_then_it_holds_the_global_tenant_its_groups_and_the_built_in_admin() {
    let schema = schema_or_skip!();
    // GIVEN an empty schema
    // WHEN a store is opened on it
    let mut store = open(&schema);

    // THEN there is the global tenant with its three groups, and the built-in admin in the admin group
    let tenants = store.list_tenants().unwrap();
    assert_eq!(tenants.len(), 1);
    assert_eq!(tenants[0].tenant_id, GLOBAL_TENANT_ID);
    assert_eq!(tenants[0].name, GLOBAL_TENANT_NAME);
    assert!(tenants[0].is_global);
    let admin = store
        .get_user_by_login(BUILT_IN_ADMIN_LOGIN)
        .unwrap()
        .expect("the built-in admin");
    assert!(admin.built_in);
    assert_eq!(admin.level, Level::Admin);
    let admins = group_of(&mut store, GLOBAL_TENANT_ID, Level::Admin);
    assert_eq!(store.get_user_groups(admin.user_id).unwrap(), vec![admins]);
    assert_eq!(
        query_scalar(&format!(
            "SELECT count(*) FROM {}.server_settings WHERE key='initial_admin_password_hash'",
            schema.name()
        )),
        "1"
    );
}

#[test]
fn given_a_bootstrapped_database_when_tenants_are_created_then_their_ids_follow_the_global_tenants_even_after_a_reopen()
{
    let schema = schema_or_skip!();
    // GIVEN a bootstrapped database (the global tenant took its id 1 by hand)
    let mut store = open(&schema);

    // WHEN a tenant is created, the store reopened, and another tenant created
    let first = store.create_tenant("First", 1).unwrap().expect("a free name");
    drop(store);
    let mut reopened = open(&schema);
    let second = reopened.create_tenant("Second", 1).unwrap().expect("a free name");

    // THEN neither is handed the global tenant's id, and they differ
    assert_ne!(first, GLOBAL_TENANT_ID);
    assert_ne!(second, GLOBAL_TENANT_ID);
    assert_ne!(first, second);
    assert_eq!(reopened.list_tenants().unwrap().len(), 3);
}

#[test]
fn given_a_store_already_opened_when_it_is_opened_again_then_the_schema_creation_is_idempotent_and_the_bootstrap_kept()
{
    let schema = schema_or_skip!();
    // GIVEN a schema a store has created
    let mut first = open(&schema);
    let admin = first
        .get_user_by_login(BUILT_IN_ADMIN_LOGIN)
        .unwrap()
        .expect("the built-in admin");
    first.upsert_agent(&make_agent("schema-agent")).unwrap();

    // WHEN it is opened again (the second open re-runs every CREATE ... IF NOT EXISTS)
    let mut second = PostgresStore::connect(&schema.dsn(), &crate::support::initial_admin_password)
        .expect("the second open succeeds");

    // THEN the data and the same built-in admin are there, and no second tenant or admin was made
    assert!(second.get_agent("schema-agent").unwrap().is_some());
    let again = second
        .get_user_by_login(BUILT_IN_ADMIN_LOGIN)
        .unwrap()
        .expect("the built-in admin");
    assert_eq!(again.user_id, admin.user_id);
    assert_eq!(again.password_hash, admin.password_hash);
    assert_eq!(second.list_tenants().unwrap().len(), 1);
}

#[test]
fn given_a_private_search_path_when_the_store_is_opened_then_the_tables_are_in_the_private_schema() {
    let schema = schema_or_skip!();
    // GIVEN a DSN whose search_path is a private schema
    // WHEN the store is opened and an agent stored
    let mut first = open(&schema);
    first.upsert_agent(&make_agent("schema-agent")).unwrap();

    // THEN the tables are in the private schema
    assert_eq!(
        query_scalar(&format!(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema='{}' AND table_name='agents'",
            schema.name()
        )),
        "1"
    );
    assert_eq!(
        query_scalar(&format!("SELECT count(*) FROM {}.agents", schema.name())),
        "1"
    );
}

#[test]
fn given_a_freshly_created_store_when_the_indexes_are_listed_then_the_hot_path_indexes_exist() {
    let schema = schema_or_skip!();
    // GIVEN a freshly created store
    let _store = open(&schema);

    // WHEN the indexes of its schema are listed
    // THEN the indexes for pruning, alert lookups, group cascades, tenants and sessions exist
    for index in [
        "idx_metrics_ts",
        "idx_alerts_agent_indicator",
        "idx_user_groups_group",
        "idx_users_tenant",
        "idx_agents_tenant",
        "idx_sessions_expires",
        "idx_sessions_user",
    ] {
        assert_eq!(
            query_scalar(&format!(
                "SELECT count(*) FROM pg_indexes WHERE schemaname='{}' AND indexname='{index}'",
                schema.name()
            )),
            "1",
            "index {index}"
        );
    }
}

#[test]
fn given_an_empty_schema_when_four_nodes_start_at_once_then_none_fails_and_there_is_one_global_tenant_and_admin() {
    let schema = schema_or_skip!();
    // GIVEN an empty schema and four nodes starting together
    let go = Barrier::new(4);
    let errors: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let dsn = schema.dsn();

    // WHEN each node opens a store on the same schema at the same moment
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                go.wait();
                if let Err(error) = PostgresStore::connect(&dsn, &crate::support::initial_admin_password) {
                    errors
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(error.to_string());
                }
            });
        }
    });

    // THEN no node fails and there is exactly one global tenant, its three groups and one built-in admin
    let errors = errors.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner());
    assert!(errors.is_empty(), "first node error: {errors:?}");
    let n = schema.name();
    assert_eq!(query_scalar(&format!("SELECT count(*) FROM {n}.tenants")), "1");
    assert_eq!(query_scalar(&format!("SELECT count(*) FROM {n}.groups")), "3");
    assert_eq!(
        query_scalar(&format!(
            "SELECT count(*) FROM {n}.users WHERE login='{BUILT_IN_ADMIN_LOGIN}'"
        )),
        "1"
    );
    assert_eq!(query_scalar(&format!("SELECT count(*) FROM {n}.user_groups")), "1");
}

// ── Reconnecting ─────────────────────────────────────────────────────────────

/// Terminates every backend that belongs to the store tagged `application`, as
/// a pgBouncer restart or a failover would, and waits until they are gone so
/// the next statement cannot slip in before the server has acted on it.
fn kill_connections(application: &str) {
    run_sql(&format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='{application}' \
         AND pid<>pg_backend_pid()"
    ))
    .unwrap();
    for _ in 0..100 {
        if query_scalar(&format!(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name='{application}'"
        )) == "0"
        {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("the backend tagged {application} did not terminate");
}

/// Cuts the store's connection once, at the moment the store is about to send
/// the first statement that starts with `sql_prefix`: that is, while the call
/// is in flight (and, for a transaction, after BEGIN and earlier statements).
/// Returns a counter of how many times it fired.
fn cut_connection_at(store: &mut PostgresStore, application: &str, sql_prefix: &str) -> Arc<AtomicUsize> {
    let fired = Arc::new(AtomicUsize::new(0));
    let (counter, application, sql_prefix) = (Arc::clone(&fired), application.to_string(), sql_prefix.to_string());
    store.set_statement_hook(Box::new(move |sql: &str| {
        if sql.starts_with(&sql_prefix) && counter.fetch_add(1, Ordering::SeqCst) == 0 {
            kill_connections(&application);
        }
    }));
    fired
}

#[test]
fn given_a_connection_cut_while_a_write_is_in_flight_when_the_write_is_made_then_it_fails_is_not_repeated_and_the_next_call_recovers()
 {
    let schema = schema_or_skip!();
    // GIVEN a store whose connection is cut while a write is in flight
    let application = format!("tw_write_{}", schema.name());
    let mut store = PostgresStore::connect(
        &schema.dsn_for_application(&application),
        &crate::support::initial_admin_password,
    )
    .unwrap();
    let fired = cut_connection_at(&mut store, &application, "INSERT INTO server_settings");

    // WHEN the write is made
    // THEN it fails and is not repeated, then the next calls reconnect by themselves
    // (the one injected fault is consumed by this first call)
    assert!(matches!(
        store.set_setting("reconnect", "lost"),
        Err(StoreError::Failed(_))
    ));
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert_eq!(store.get_setting("reconnect", "absent").unwrap(), "absent"); // the lost write was not applied
    store.set_setting("reconnect", "second").unwrap();
    assert_eq!(store.get_setting("reconnect", "absent").unwrap(), "second");
}

#[test]
fn given_a_connection_cut_while_a_read_is_in_flight_when_the_setting_is_read_then_the_caller_sees_the_stored_value() {
    let schema = schema_or_skip!();
    // GIVEN a store with a setting, whose connection is cut while a read is in flight
    let application = format!("tw_read_{}", schema.name());
    let mut store = PostgresStore::connect(
        &schema.dsn_for_application(&application),
        &crate::support::initial_admin_password,
    )
    .unwrap();
    store.set_setting("reconnect", "kept").unwrap();
    let fired = cut_connection_at(&mut store, &application, "SELECT value FROM server_settings");

    // WHEN the setting is read
    let value = store.get_setting("reconnect", "absent").unwrap();

    // THEN the caller sees the stored value and never notices the cut
    assert_eq!(value, "kept");
    assert_eq!(fired.load(Ordering::SeqCst), 1);
}

#[test]
fn given_a_store_idle_when_its_connection_is_cut_when_a_read_is_issued_then_it_succeeds_on_a_fresh_connection() {
    let schema = schema_or_skip!();
    // GIVEN a store whose connection is terminated between two calls
    let application = format!("tw_idle_{}", schema.name());
    let mut store = PostgresStore::connect(
        &schema.dsn_for_application(&application),
        &crate::support::initial_admin_password,
    )
    .unwrap();
    store.upsert_agent(&make_agent("idle-agent")).unwrap();
    kill_connections(&application);

    // WHEN a read is issued
    let agent = store.get_agent("idle-agent").unwrap();

    // THEN it succeeds on a fresh connection
    let agent = agent.expect("the agent is found");
    assert_eq!(agent.hostname, "host-idle-agent");
}

#[test]
fn given_a_connection_cut_inside_a_transaction_when_a_user_is_created_then_the_call_fails_and_no_half_made_user_remains()
 {
    let schema = schema_or_skip!();
    // GIVEN a store whose connection dies inside the transaction that creates a user
    let application = format!("tw_txn_{}", schema.name());
    let mut store = PostgresStore::connect(
        &schema.dsn_for_application(&application),
        &crate::support::initial_admin_password,
    )
    .unwrap();
    // BEGIN and the INSERT of the user have run; the connection dies before its group is added.
    let fired = cut_connection_at(&mut store, &application, "INSERT INTO user_groups");

    // WHEN the user is created
    // THEN the call fails, no user without a group remains, and the store works again
    // (the one injected fault is consumed by this first call)
    assert!(matches!(
        store.create_user(GLOBAL_TENANT_ID, "cut@example.test", "hash", Level::Operator),
        Err(StoreError::Failed(_))
    ));
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert!(store.get_user_by_login("cut@example.test").unwrap().is_none());
    let user_id = store
        .create_user(GLOBAL_TENANT_ID, "cut@example.test", "hash", Level::Operator)
        .unwrap()
        .expect("the login is free again");
    assert_eq!(store.get_user(user_id).unwrap().expect("user").level, Level::Operator);
}

// ── Multiple nodes ───────────────────────────────────────────────────────────

#[test]
fn given_two_stores_on_one_schema_when_node_a_records_an_agent_and_metrics_then_node_b_sees_them_and_its_change_is_visible_to_a()
 {
    let schema = schema_or_skip!();
    // GIVEN two stores connected to the same schema
    let mut node_a = open(&schema);
    let mut node_b = open(&schema);

    // WHEN node A records an agent and metrics
    node_a.upsert_agent(&make_agent("shared-agent")).unwrap();
    let row = MetricsRow {
        agent_id: "shared-agent".to_string(),
        timestamp_ms: 5000,
        metrics_cbor: vec![0x01, 0x02, 0x03],
    };
    node_a.insert_metrics(&row).unwrap();

    // THEN node B sees them at once, and a change by B is visible to A
    assert!(node_b.get_agent("shared-agent").unwrap().is_some());
    let metrics = node_b.get_metrics("shared-agent", 10).unwrap();
    assert_eq!(metrics.len(), 1);
    assert_eq!(metrics[0].metrics_cbor, vec![0x01, 0x02, 0x03]);

    node_b.approve_agent("shared-agent").unwrap();
    assert!(node_a.get_agent("shared-agent").unwrap().expect("agent").approved);
}

#[test]
fn given_two_connections_and_offline_agents_when_both_insert_the_heartbeat_alert_at_once_then_each_agent_has_exactly_one()
 {
    let schema = schema_or_skip!();
    // GIVEN two connections to one database and several offline agents
    let mut node_a = open(&schema);
    let mut node_b = open(&schema);
    let ids: Vec<String> = (0..20).map(|i| format!("race-{i}")).collect();
    for id in &ids {
        node_a.upsert_agent(&make_agent(id)).unwrap();
    }

    // WHEN both nodes insert the heartbeat alert for every agent at the same time
    let go = Barrier::new(2);
    let errors = AtomicI32::new(0);
    let inserted = AtomicI32::new(0);
    let race = |node: &mut PostgresStore| {
        go.wait();
        for id in &ids {
            match node.insert_heartbeat_alert_if_absent(&heartbeat_alert(id)) {
                Ok(0) => {}
                Ok(_) => {
                    inserted.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => {
                    errors.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    };
    thread::scope(|scope| {
        scope.spawn(|| race(&mut node_a));
        scope.spawn(|| race(&mut node_b));
    });

    // THEN each agent has exactly one live heartbeat alert
    assert_eq!(errors.load(Ordering::SeqCst), 0);
    assert_eq!(usize::try_from(inserted.load(Ordering::SeqCst)).unwrap(), ids.len());
    let alerts = node_a.list_alerts(false).unwrap();
    for id in &ids {
        let live = alerts
            .iter()
            .filter(|alert| alert.agent_id == *id && alert.indicator == "Heartbeat")
            .count();
        assert_eq!(live, 1, "agent {id}");
    }
}

/// An agent with one unacknowledged cpu alert; returns the store and the alert id.
fn store_with_open_cpu_alert(schema: &TestSchema) -> (PostgresStore, i64) {
    let mut store = open(schema);
    store.upsert_agent(&make_agent("a1")).unwrap();
    let alert = AlertRecord {
        agent_id: "a1".to_string(),
        indicator: "cpu".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        created_at: 1000,
        ..AlertRecord::default()
    };
    let id = store.insert_alert(&alert).unwrap();
    (store, id)
}

#[test]
fn given_a_log_match_with_nul_bytes_from_an_agent_when_the_server_decodes_and_stores_it_then_postgresql_holds_it() {
    let schema = schema_or_skip!();
    // GIVEN a stored agent, and a log match it sent with NUL bytes in its path
    // and line, decoded the way the server's ingest decodes it
    let sent = thewatcher::proto::LogMatch {
        indicator_name: "app-errors".to_string(),
        path: "/var/log/a\u{0}b.log".to_string(),
        matched_line: "ERROR bin\u{0}ary".to_string(),
        severity: "red".to_string(),
    };
    let decoded = thewatcher::proto::lossy::unpack::<thewatcher::proto::LogMatch>(&thewatcher::proto::pack(&sent))
        .expect("the server decodes it")
        .value;
    let mut store = open(&schema);
    store.upsert_agent(&make_agent("a1")).unwrap();

    // WHEN it is stored, as the data plane stores it before raising its alert
    let stored = store.insert_log_match(&LogMatchRecord {
        agent_id: "a1".to_string(),
        indicator_name: decoded.indicator_name,
        path: decoded.path,
        matched_line: decoded.matched_line,
        severity: decoded.severity,
        created_at: 1,
        ..LogMatchRecord::default()
    });

    // THEN PostgreSQL accepts it, with U+FFFD where each NUL was
    assert!(stored.is_ok(), "{stored:?}");
    let matches = store.list_log_matches("a1", 10).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].matched_line, "ERROR bin\u{FFFD}ary");
    assert_eq!(matches[0].path, "/var/log/a\u{FFFD}b.log");
}

#[test]
fn given_an_open_cpu_alert_when_the_open_alert_check_runs_then_it_matches_only_the_same_agent_indicator_and_severity() {
    let schema = schema_or_skip!();
    // GIVEN an agent with one unacknowledged cpu alert
    let (mut store, _id) = store_with_open_cpu_alert(&schema);

    // WHEN the alert is open
    // THEN has_open_alert matches only the same agent, indicator and severity
    assert!(store.has_open_alert("a1", "cpu", "red").unwrap());
    assert!(!store.has_open_alert("a1", "cpu", "amber").unwrap());
    assert!(!store.has_open_alert("a1", "memory", "red").unwrap());
    assert!(!store.has_open_alert("a2", "cpu", "red").unwrap());
}

#[test]
fn given_an_open_cpu_alert_when_it_is_acknowledged_then_it_is_no_longer_open() {
    let schema = schema_or_skip!();
    // GIVEN an agent with one unacknowledged cpu alert
    let (mut store, id) = store_with_open_cpu_alert(&schema);

    // WHEN the alert is acknowledged
    store.acknowledge_alert(id, "admin", 2000, "").unwrap();

    // THEN it is no longer open
    assert!(!store.has_open_alert("a1", "cpu", "red").unwrap());
}

#[test]
fn given_an_open_cpu_alert_when_it_is_deleted_then_it_is_no_longer_open() {
    let schema = schema_or_skip!();
    // GIVEN an agent with one unacknowledged cpu alert
    let (mut store, id) = store_with_open_cpu_alert(&schema);

    // WHEN the alert is deleted
    store.soft_delete_alert(id, 2000).unwrap();

    // THEN it is no longer open
    assert!(!store.has_open_alert("a1", "cpu", "red").unwrap());
}

#[test]
fn given_an_agent_when_a_heartbeat_alert_is_inserted_twice_then_the_first_returns_the_new_id_and_the_second_returns_0()
{
    let schema = schema_or_skip!();
    // GIVEN an agent with one unacknowledged cpu alert
    let (mut store, _id) = store_with_open_cpu_alert(&schema);

    // WHEN a heartbeat alert is inserted twice
    let first = store.insert_heartbeat_alert_if_absent(&heartbeat_alert("a1")).unwrap();
    let second = store.insert_heartbeat_alert_if_absent(&heartbeat_alert("a1")).unwrap();

    // THEN the first returns the new alert id and the second returns 0
    assert!(first > 0);
    assert_eq!(second, 0);
    assert!(store.has_open_alert("a1", "Heartbeat", "red").unwrap());
}

// ── Threads ──────────────────────────────────────────────────────────────────

#[test]
fn given_a_shared_store_when_eight_threads_mix_transactional_and_plain_calls_then_no_call_fails_and_the_state_is_consistent()
 {
    let schema = schema_or_skip!();
    // GIVEN a shared store with an agent and a viewer who is also added to and taken out of operator
    let (store, _pid) = open_shared(&schema);
    let id = "pg-concurrent";
    store.upsert_agent(&make_agent(id)).unwrap();
    let user = add_shared_user(store.as_ref(), "concurrent@example.test", "hash");
    let groups = store.list_groups(GLOBAL_TENANT_ID).unwrap();
    let group_of = |level: Level| {
        groups
            .iter()
            .find(|group| group.level == level)
            .expect("group")
            .group_id
    };
    let (viewers, operators) = (group_of(Level::Viewer), group_of(Level::Operator));
    let errors = AtomicI32::new(0);

    // WHEN threads mix transactional and plain calls
    thread::scope(|scope| {
        for t in 0..8_i32 {
            let (store, errors) = (&store, &errors);
            scope.spawn(move || {
                for i in 0..25_i32 {
                    let result = match (t + i) % 4 {
                        0 if i % 2 == 1 => store.remove_group_member(GLOBAL_TENANT_ID, operators, user).map(|_| ()),
                        0 => store.add_group_member(GLOBAL_TENANT_ID, operators, user).map(|_| ()),
                        1 => store.touch_agent(id, i64::from(i), true, ""),
                        2 => store.get_user_groups(user).map(|_| ()),
                        _ => store.get_agent(id).map(|_| ()),
                    };
                    if result.is_err() {
                        errors.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    });

    // THEN no call fails and the final state is consistent: viewer is never taken away
    assert_eq!(errors.load(Ordering::SeqCst), 0);
    let held = store.get_user_groups(user).unwrap();
    assert!(held == vec![viewers] || held == vec![viewers, operators], "{held:?}");
}

// ── #145: sessions and credentials ───────────────────────────────────────────

/// A user with the credentials a login verified, and the session it would create.
struct LoginFixture {
    user_id: i64,
    old_hash: String,
    suffix: String,
    session: SessionRecord,
}

fn login_fixture(store: &dyn Store, prefix: &str) -> LoginFixture {
    let suffix = unique_suffix();
    let old_hash = format!("old-hash-{suffix}");
    let user_id = add_shared_user(store, &format!("{prefix}-{suffix}"), &old_hash);
    let session = make_session(user_id, &format!("{prefix}-token-{suffix}"), FAR_FUTURE_MS);
    LoginFixture {
        user_id,
        old_hash,
        suffix,
        session,
    }
}

/// A login that runs while a side connection holds a credential change open
/// (`change_sql` run inside BEGIN) must wait for it and then create no session.
fn login_waits_for_a_change(change_sql: &dyn Fn(&LoginFixture) -> String) {
    let schema = schema_or_skip!();
    // GIVEN a user whose password or enabled flag is being changed in an open transaction
    let (store, waiter_pid) = open_shared(&schema);
    let fixture = login_fixture(store.as_ref(), "race");

    // Declared before the side connection so that connection closes (and
    // releases its lock) first if an assertion fails.
    let mut login: BackgroundCall<Result<bool, StoreError>> = BackgroundCall::new();
    let mut side = side_connection(&schema);
    let mut observer = side_connection(&schema);
    let holder_pid = side.backend_pid();
    run(&mut side, "BEGIN");

    // WHEN the change is made and not yet committed
    run(&mut side, &change_sql(&fixture));
    {
        let (store, session, old_hash) = (Arc::clone(&store), fixture.session.clone(), fixture.old_hash.clone());
        login.start(move || store.create_session_if_credentials_current(&session, &old_hash));
    }
    let blocked = wait_until_blocked_by(&mut observer, waiter_pid, holder_pid) && login.running();
    run(&mut side, "COMMIT");
    let created = login.get().unwrap();

    // THEN the login waited for the change and then created no session
    assert!(blocked);
    assert!(!created);
    assert_eq!(store.delete_sessions_for_user(fixture.user_id, "").unwrap(), 0);
}

#[test]
fn given_a_password_change_not_yet_committed_when_a_login_runs_then_it_waits_and_creates_no_session() {
    login_waits_for_a_change(&|fixture| {
        format!(
            "UPDATE users SET password_hash='new-hash-{}' WHERE user_id={}",
            fixture.suffix, fixture.user_id
        )
    });
}

#[test]
fn given_a_disable_not_yet_committed_when_a_login_runs_then_it_waits_and_creates_no_session() {
    login_waits_for_a_change(&|fixture| format!("UPDATE users SET disabled=TRUE WHERE user_id={}", fixture.user_id));
}

/// A user with one session, on a plain store.
fn user_with_session(store: &mut PostgresStore, prefix: &str) -> (i64, SessionRecord, String) {
    let suffix = unique_suffix();
    let user_id = add_user(store, &format!("{prefix}-{suffix}"), &format!("hash-{suffix}"));
    let session = make_session(user_id, &format!("{prefix}-token-{suffix}"), FAR_FUTURE_MS);
    store.create_session(&session).unwrap();
    (user_id, session, suffix)
}

#[test]
fn given_a_user_with_a_session_when_the_password_is_replaced_then_the_session_is_revoked_and_the_hash_changed() {
    let schema = schema_or_skip!();
    // GIVEN a user with a session
    let mut store = open(&schema);
    let (user_id, session, suffix) = user_with_session(&mut store, "rev");

    // WHEN the password is replaced
    let revoked = store
        .update_user_password_and_revoke_sessions(user_id, &format!("new-{suffix}"), "")
        .unwrap();

    // THEN the session is revoked and the hash changed
    assert_eq!(revoked, Some(1));
    assert!(store.get_session(&session.token, 1).unwrap().is_none());
    let user = store
        .get_user_by_login(&format!("rev-{suffix}"))
        .unwrap()
        .expect("user");
    assert_eq!(user.password_hash, format!("new-{suffix}"));
}

#[test]
fn given_an_unknown_user_when_the_password_is_replaced_then_no_user_is_reported_as_updated() {
    let schema = schema_or_skip!();
    // GIVEN a store
    let mut store = open(&schema);

    // WHEN the password of an unknown user is replaced
    let revoked = store.update_user_password_and_revoke_sessions(-1, "x", "").unwrap();

    // THEN no user is reported as updated
    assert_eq!(revoked, None);
}

#[test]
fn given_a_user_with_a_session_when_the_user_is_disabled_then_the_user_is_disabled_and_the_session_is_gone() {
    let schema = schema_or_skip!();
    // GIVEN a user with a session
    let mut store = open(&schema);
    let (user_id, session, _suffix) = user_with_session(&mut store, "rev");

    // WHEN the user is disabled
    let affected = store
        .disable_user_and_revoke_sessions(user_id, GLOBAL_TENANT_ID)
        .unwrap();

    // THEN the user is disabled and the session is gone
    assert_eq!(affected, 1);
    assert!(store.get_session(&session.token, 1).unwrap().is_none());
}

/// A user, one connection for logins and another for credential changes.
struct OrderFixture {
    login_store: PostgresStore,
    change_store: Arc<Synchronized<PostgresStore>>,
    waiter_pid: i32,
    user_id: i64,
    suffix: String,
    session: SessionRecord,
    held_login: String,
}

fn order_fixture(schema: &TestSchema) -> OrderFixture {
    let login_store = open(schema);
    let (change_store, waiter_pid) = open_shared(schema);
    let suffix = unique_suffix();
    let old_hash = format!("old-hash-{suffix}");
    let user_id = add_shared_user(change_store.as_ref(), &format!("order-{suffix}"), &old_hash);
    let session = make_session(user_id, &format!("order-token-{suffix}"), FAR_FUTURE_MS);
    // The same lock-then-insert a login performs, but left open so the
    // change can start while the login is still in flight.
    let held_login = format!(
        "WITH u AS (SELECT user_id FROM users WHERE user_id={user_id} AND password_hash='{old_hash}' \
         AND disabled=FALSE FOR SHARE) \
         INSERT INTO sessions(token,user_id,created_at,expires_at) SELECT '{}',user_id,1,4000000000000 FROM u",
        session.token
    );
    OrderFixture {
        login_store,
        change_store,
        waiter_pid,
        user_id,
        suffix,
        session,
        held_login,
    }
}

#[test]
fn given_a_committed_login_when_the_password_is_reset_afterwards_then_the_session_is_revoked() {
    let schema = schema_or_skip!();
    // GIVEN a user, one connection for logins and another for credential changes
    let mut fixture = order_fixture(&schema);
    let old_hash = format!("old-hash-{}", fixture.suffix);

    // WHEN the login commits and the password is reset afterwards
    assert!(
        fixture
            .login_store
            .create_session_if_credentials_current(&fixture.session, &old_hash)
            .unwrap()
    );
    let revoked = fixture
        .change_store
        .update_user_password_and_revoke_sessions(fixture.user_id, &format!("new-{}", fixture.suffix), "")
        .unwrap();

    // THEN the session is revoked
    assert_eq!(revoked, Some(1));
    assert_eq!(
        fixture
            .change_store
            .delete_sessions_for_user(fixture.user_id, "")
            .unwrap(),
        0
    );
}

#[test]
fn given_a_committed_login_when_the_user_is_disabled_afterwards_then_the_session_is_revoked() {
    let schema = schema_or_skip!();
    // GIVEN a user, one connection for logins and another for credential changes
    let mut fixture = order_fixture(&schema);
    let old_hash = format!("old-hash-{}", fixture.suffix);

    // WHEN the login commits and the user is disabled afterwards
    assert!(
        fixture
            .login_store
            .create_session_if_credentials_current(&fixture.session, &old_hash)
            .unwrap()
    );
    let affected = fixture
        .change_store
        .disable_user_and_revoke_sessions(fixture.user_id, GLOBAL_TENANT_ID)
        .unwrap();

    // THEN the session is revoked
    assert_eq!(affected, 1);
    assert_eq!(
        fixture
            .change_store
            .delete_sessions_for_user(fixture.user_id, "")
            .unwrap(),
        0
    );
}

#[test]
fn given_a_login_holding_the_row_lock_when_a_password_reset_starts_then_it_waits_and_still_deletes_the_committed_session()
 {
    let schema = schema_or_skip!();
    // GIVEN a user, one connection for logins and another for credential changes
    let fixture = order_fixture(&schema);
    // Declared before the side connection so that connection closes (and
    // releases its locks) first if an assertion fails.
    let mut reset: BackgroundCall<Result<Option<i32>, StoreError>> = BackgroundCall::new();
    let mut login_tx = side_connection(&schema);
    let mut observer = side_connection(&schema);
    let holder_pid = login_tx.backend_pid();

    // WHEN the password reset starts while the login still holds the row lock and commits later
    run(&mut login_tx, "BEGIN");
    run(&mut login_tx, &fixture.held_login);
    {
        let (store, user_id, new_hash) = (
            Arc::clone(&fixture.change_store),
            fixture.user_id,
            format!("new-{}", fixture.suffix),
        );
        reset.start(move || store.update_user_password_and_revoke_sessions(user_id, &new_hash, ""));
    }
    let blocked = wait_until_blocked_by(&mut observer, fixture.waiter_pid, holder_pid) && reset.running();
    run(&mut login_tx, "COMMIT");
    let revoked = reset.get().unwrap();

    // THEN the reset waited for the login and still deletes the session it committed
    assert!(blocked);
    assert_eq!(revoked, Some(1));
    assert_eq!(
        fixture
            .change_store
            .delete_sessions_for_user(fixture.user_id, "")
            .unwrap(),
        0
    );
    let user = fixture
        .change_store
        .get_user_by_login(&format!("order-{}", fixture.suffix))
        .unwrap()
        .expect("user");
    assert_eq!(user.password_hash, format!("new-{}", fixture.suffix));
}

#[test]
fn given_a_login_holding_the_row_lock_when_a_disable_starts_then_it_waits_and_still_deletes_the_committed_session() {
    let schema = schema_or_skip!();
    // GIVEN a user, one connection for logins and another for credential changes
    let fixture = order_fixture(&schema);
    let mut disable: BackgroundCall<Result<i32, StoreError>> = BackgroundCall::new();
    let mut login_tx = side_connection(&schema);
    let mut observer = side_connection(&schema);
    let holder_pid = login_tx.backend_pid();

    // WHEN the disable starts while the login still holds the row lock and commits later
    run(&mut login_tx, "BEGIN");
    run(&mut login_tx, &fixture.held_login);
    {
        let (store, user_id) = (Arc::clone(&fixture.change_store), fixture.user_id);
        disable.start(move || store.disable_user_and_revoke_sessions(user_id, GLOBAL_TENANT_ID));
    }
    let blocked = wait_until_blocked_by(&mut observer, fixture.waiter_pid, holder_pid) && disable.running();
    run(&mut login_tx, "COMMIT");
    let affected = disable.get().unwrap();

    // THEN the disable waited for the login and still deletes the session it committed
    assert!(blocked);
    assert_eq!(affected, 1);
    assert_eq!(
        fixture
            .change_store
            .delete_sessions_for_user(fixture.user_id, "")
            .unwrap(),
        0
    );
}

// ── Session tokens at rest (#145) ─────────────────────────────────────────────

/// A user with a session created from a raw token.
fn hashed_session_fixture(schema: &TestSchema) -> (PostgresStore, i64, String, String) {
    let mut store = open(schema);
    let suffix = unique_suffix();
    let user_id = add_user(&mut store, &format!("hash-{suffix}"), "hash-of-password");
    let first = format!("raw-first-{suffix}");
    let second = format!("raw-second-{suffix}");
    store
        .create_session(&make_session(user_id, &first, FAR_FUTURE_MS))
        .unwrap();
    (store, user_id, first, second)
}

#[test]
fn given_a_session_created_from_a_raw_token_when_the_table_is_read_then_it_holds_the_hex_hash_and_no_row_equals_the_raw_token()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with a session created from a raw token
    let (_store, user_id, first, _second) = hashed_session_fixture(&schema);

    // WHEN the table is read straight from the database
    let rows = stored_session_tokens(&schema.dsn(), user_id);

    // THEN the table holds the hex hash and no row equals the raw token
    assert_eq!(rows, vec![hashed(&first)]);
    assert_ne!(rows[0], first);
}

#[test]
fn given_a_session_created_from_a_raw_token_when_it_is_looked_up_then_the_record_carries_the_raw_token() {
    let schema = schema_or_skip!();
    // GIVEN a user with a session created from a raw token
    let (mut store, _user_id, first, _second) = hashed_session_fixture(&schema);

    // WHEN the session is looked up with the raw token
    let found = store.get_session(&first, 5000).unwrap();

    // THEN the record carries the raw token, so passing it back never hashes twice
    let found = found.expect("the session is found");
    assert_eq!(found.token, first);
    assert!(store.get_session(&found.token, 5000).unwrap().is_some());
    assert!(store.get_session(&hashed(&first), 5000).unwrap().is_none());
}

#[test]
fn given_a_session_created_from_a_raw_token_when_it_is_deleted_by_its_raw_token_then_it_is_gone() {
    let schema = schema_or_skip!();
    // GIVEN a user with a session created from a raw token
    let (mut store, user_id, first, _second) = hashed_session_fixture(&schema);

    // WHEN the session is deleted by its raw token
    store.delete_session(&first).unwrap();

    // THEN it is gone
    assert!(store.get_session(&first, 5000).unwrap().is_none());
    assert!(stored_session_tokens(&schema.dsn(), user_id).is_empty());
}

#[test]
fn given_two_sessions_when_the_others_are_revoked_while_keeping_the_first_then_only_the_kept_session_survives() {
    let schema = schema_or_skip!();
    // GIVEN a user with a session created from a raw token, and a second one
    let (mut store, user_id, first, second) = hashed_session_fixture(&schema);
    store
        .create_session(&make_session(user_id, &second, FAR_FUTURE_MS))
        .unwrap();

    // WHEN the user's other sessions are revoked while keeping the first
    let revoked = store.delete_sessions_for_user(user_id, &first).unwrap();

    // THEN only the kept session survives
    assert_eq!(revoked, 1);
    assert!(store.get_session(&first, 5000).unwrap().is_some());
    assert!(store.get_session(&second, 5000).unwrap().is_none());
}

#[test]
fn given_two_sessions_when_a_password_change_keeps_the_callers_raw_token_then_that_session_survives_and_the_other_is_revoked()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with a session created from a raw token, and a second one
    let (mut store, user_id, first, second) = hashed_session_fixture(&schema);
    store
        .create_session(&make_session(user_id, &second, FAR_FUTURE_MS))
        .unwrap();

    // WHEN a password change keeps the caller's raw token
    let revoked = store
        .update_user_password_and_revoke_sessions(user_id, "new-hash", &second)
        .unwrap();

    // THEN that session survives and the other is revoked
    assert_eq!(revoked, Some(1));
    assert!(store.get_session(&second, 5000).unwrap().is_some());
    assert!(store.get_session(&first, 5000).unwrap().is_none());
}

#[test]
fn given_two_sessions_when_every_session_is_revoked_with_no_kept_token_then_none_is_left() {
    let schema = schema_or_skip!();
    // GIVEN a user with a session created from a raw token, and a second one
    let (mut store, user_id, _first, second) = hashed_session_fixture(&schema);
    store
        .create_session(&make_session(user_id, &second, FAR_FUTURE_MS))
        .unwrap();

    // WHEN every session of the user is revoked with no kept token
    // THEN none is left
    assert_eq!(store.delete_sessions_for_user(user_id, "").unwrap(), 2);
    assert!(stored_session_tokens(&schema.dsn(), user_id).is_empty());
}

#[test]
fn given_an_expired_and_a_live_session_when_expired_sessions_are_purged_then_only_the_expired_row_is_removed() {
    let schema = schema_or_skip!();
    // GIVEN a user with a live session and an expired one
    let (mut store, user_id, first, second) = hashed_session_fixture(&schema);
    store.create_session(&make_session(user_id, &second, 2000)).unwrap();

    // WHEN an expired session is purged
    store.delete_expired_sessions(5000).unwrap();

    // THEN only the expired row is removed
    assert_eq!(stored_session_tokens(&schema.dsn(), user_id), vec![hashed(&first)]);
}

#[test]
fn given_a_verified_login_when_a_session_is_created_after_the_credentials_check_then_the_table_holds_only_the_hash() {
    let schema = schema_or_skip!();
    // GIVEN a user and the password hash a login just verified
    let mut store = open(&schema);
    let suffix = unique_suffix();
    let password_hash = format!("login-hash-{suffix}");
    let user_id = add_user(&mut store, &format!("login-{suffix}"), &password_hash);
    let token = format!("login-token-{suffix}");

    // WHEN create_session_if_credentials_current succeeds
    assert!(
        store
            .create_session_if_credentials_current(&make_session(user_id, &token, FAR_FUTURE_MS), &password_hash)
            .unwrap()
    );

    // THEN the table holds only the hash and the raw token still looks up
    assert_eq!(stored_session_tokens(&schema.dsn(), user_id), vec![hashed(&token)]);
    let found = store.get_session(&token, 5000).unwrap().expect("the session is found");
    assert_eq!(found.token, token);
}

// ── Concurrent membership and account changes ───────────────────────────────

/// Runs `first` and `second` at the same moment, each on its own connection.
fn in_lock_step<A: Send, B: Send>(first: impl FnOnce() -> A + Send, second: impl FnOnce() -> B + Send) -> (A, B) {
    let gate = Barrier::new(2);
    thread::scope(|scope| {
        let a = scope.spawn(|| {
            gate.wait();
            first()
        });
        let b = scope.spawn(|| {
            gate.wait();
            second()
        });
        (a.join().expect("first call"), b.join().expect("second call"))
    })
}

#[test]
fn given_a_user_in_two_groups_when_two_connections_take_away_one_group_each_in_lock_step_then_the_user_always_keeps_a_group()
 {
    let schema = schema_or_skip!();
    // GIVEN a user in the viewer and operator groups, and two connections
    let mut first = open(&schema);
    let mut second = open(&schema);
    let tenant = add_tenant(&mut first);
    let user = first
        .create_user(tenant, "two-groups@example.test", "hash", Level::Operator)
        .unwrap()
        .expect("a free login");
    let viewers = group_of(&mut first, tenant, Level::Viewer);
    let operators = group_of(&mut first, tenant, Level::Operator);

    // WHEN each connection takes away a different one of the two groups, many times in lock step
    let mut empty = 0;
    for _round in 0..150 {
        first.add_group_member(tenant, viewers, user).unwrap();
        first.add_group_member(tenant, operators, user).unwrap();
        let (a, b) = in_lock_step(
            || first.remove_group_member(tenant, viewers, user),
            || second.remove_group_member(tenant, operators, user),
        );
        a.expect("the first removal");
        b.expect("the second removal");
        if first.get_user_groups(user).unwrap().is_empty() {
            empty += 1;
        }
    }

    // THEN no round ends with the user in no group (the removals ran one after the other)
    assert_eq!(empty, 0);
}

#[test]
fn given_a_tenant_with_two_admins_when_two_connections_remove_one_each_in_lock_step_then_exactly_one_is_refused_as_the_last()
 {
    let schema = schema_or_skip!();
    // GIVEN a tenant with two enabled admins, and two connections
    let mut first = open(&schema);
    let mut second = open(&schema);
    let tenant = add_tenant(&mut first);
    let one = first
        .create_user(tenant, "one@example.test", "hash", Level::Admin)
        .unwrap()
        .expect("a free login");
    let two = first
        .create_user(tenant, "two@example.test", "hash", Level::Admin)
        .unwrap()
        .expect("a free login");
    let admins = group_of(&mut first, tenant, Level::Admin);

    // WHEN each connection removes a different admin, in a different way, many times in lock step
    for round in 0..150 {
        let (a, b) = if round % 2 == 0 {
            in_lock_step(
                || first.disable_user(one, tenant),
                || second.disable_user_and_revoke_sessions(two, tenant),
            )
        } else {
            in_lock_step(
                || first.disable_user(one, tenant),
                || second.remove_group_member(tenant, admins, two),
            )
        };
        let (a, b) = (a.expect("the first removal"), b.expect("the second removal"));

        // THEN exactly one of the two went through, and the tenant keeps an enabled admin
        assert!(
            (a == 1 && b == LAST_ADMIN) || (a == LAST_ADMIN && b == 1),
            "round {round}: {a} and {b}"
        );
        let enabled_admins = first
            .list_users(tenant)
            .unwrap()
            .iter()
            .filter(|user| !user.disabled && user.level == Level::Admin)
            .count();
        assert_eq!(enabled_admins, 1, "round {round}");

        // Put the tenant back: two enabled admins.
        for id in [one, two] {
            first.enable_user(id, tenant).unwrap();
            first.add_group_member(tenant, admins, id).unwrap();
        }
    }
}

#[test]
fn given_two_connections_creating_the_same_login_in_other_capitals_in_lock_step_then_exactly_one_creates_it() {
    let schema = schema_or_skip!();
    // GIVEN two tenants and two connections
    let mut first = open(&schema);
    let mut second = open(&schema);
    let one = add_tenant(&mut first);
    let two = add_tenant(&mut first);

    // WHEN each connection creates the same login, in other capitals, in its own tenant, many times in lock step
    for round in 0..100 {
        let (a, b) = in_lock_step(
            || first.create_user(one, &format!("Race{round}@Example.test"), "hash", Level::Viewer),
            || second.create_user(two, &format!("race{round}@example.TEST"), "hash", Level::Admin),
        );
        let (a, b) = (a.expect("the first creation"), b.expect("the second creation"));

        // THEN exactly one of them got the login, and there is one account with its key
        assert!(a.is_some() != b.is_some(), "round {round}: {a:?} and {b:?}");
        assert_eq!(
            query_scalar(&format!(
                "SELECT count(*) FROM {}.users WHERE login_key='race{round}@example.test'",
                schema.name()
            )),
            "1",
            "round {round}"
        );
    }
}

#[test]
fn given_two_connections_creating_the_same_tenant_name_in_lock_step_then_exactly_one_creates_it_with_its_groups() {
    let schema = schema_or_skip!();
    // GIVEN two connections
    let mut first = open(&schema);
    let mut second = open(&schema);

    // WHEN both create a tenant of the same name, many times in lock step
    for round in 0..100 {
        let name = format!("Raced {round}");
        let (a, b) = in_lock_step(|| first.create_tenant(&name, 1), || second.create_tenant(&name, 1));
        let (a, b) = (a.expect("the first creation"), b.expect("the second creation"));

        // THEN exactly one created it, and it has its three groups
        assert!(a.is_some() != b.is_some(), "round {round}: {a:?} and {b:?}");
        let tenant_id = a.or(b).expect("one id");
        assert_eq!(first.list_groups(tenant_id).unwrap().len(), 3, "round {round}");
    }
}

#[test]
fn given_a_held_admin_group_lock_when_an_admin_is_disabled_then_the_disable_waits_for_the_lock_and_then_goes_ahead() {
    let schema = schema_or_skip!();
    // GIVEN a tenant with two enabled admins
    let (store, waiter_pid) = open_shared(&schema);
    let tenant = store
        .create_tenant(&format!("locked-{}", unique_suffix()), 1)
        .unwrap()
        .expect("a free name");
    let one = store
        .create_user(tenant, "lock-one@example.test", "hash", Level::Admin)
        .unwrap()
        .expect("a free login");
    store
        .create_user(tenant, "lock-two@example.test", "hash", Level::Admin)
        .unwrap()
        .expect("a free login");
    // Declared before the side connections so they close (and release the lock) first if an assertion fails.
    let mut disable: BackgroundCall<Result<i32, StoreError>> = BackgroundCall::new();
    let mut holder = side_connection(&schema);
    let mut observer = side_connection(&schema);
    let holder_pid = holder.backend_pid();

    // WHEN another transaction holds the tenant's admin group row (as a removal in flight does)
    run(&mut holder, "BEGIN");
    run(
        &mut holder,
        &format!("SELECT 1 FROM groups WHERE tenant_id={tenant} AND level=3 FOR NO KEY UPDATE"),
    );
    {
        let store = Arc::clone(&store);
        disable.start(move || store.disable_user(one, tenant));
    }
    let blocked = wait_until_blocked_by(&mut observer, waiter_pid, holder_pid) && disable.running();
    run(&mut holder, "COMMIT");
    let changed = disable.get().unwrap();

    // THEN the disable waited for it and then went ahead
    assert!(blocked);
    assert_eq!(changed, 1);
    assert!(store.get_user(one).unwrap().expect("user").disabled);
}

#[test]
fn given_an_agent_being_added_to_a_suspended_tenant_when_the_tenant_is_deleted_then_the_delete_waits_and_is_refused() {
    let schema = schema_or_skip!();
    // GIVEN a suspended tenant with no agents
    let (store, waiter_pid) = open_shared(&schema);
    let tenant = store
        .create_tenant(&format!("doomed-{}", unique_suffix()), 1)
        .unwrap()
        .expect("a free name");
    assert_eq!(store.set_tenant_suspended(tenant, true).unwrap(), 1);
    // Declared before the side connections so they close (and release the lock) first if an assertion fails.
    let mut delete: BackgroundCall<Result<i32, StoreError>> = BackgroundCall::new();
    let mut holder = side_connection(&schema);
    let mut observer = side_connection(&schema);
    let holder_pid = holder.backend_pid();

    // WHEN another transaction is adding an agent to it while the tenant is deleted
    run(&mut holder, "BEGIN");
    run(
        &mut holder,
        &format!("INSERT INTO agents(agent_id, tenant_id) VALUES('late-agent-{tenant}', {tenant})"),
    );
    {
        let store = Arc::clone(&store);
        delete.start(move || store.delete_tenant(tenant));
    }
    let blocked = wait_until_blocked_by(&mut observer, waiter_pid, holder_pid) && delete.running();
    run(&mut holder, "COMMIT");
    let result = delete.get().unwrap();

    // THEN the delete waited for the agent, then refused, and the tenant and its agent remain
    assert!(blocked);
    assert_eq!(result, TENANT_IN_USE);
    assert!(store.get_tenant(tenant).unwrap().is_some());
    assert!(store.get_agent(&format!("late-agent-{tenant}")).unwrap().is_some());
}

// ── Self-service password change and enable (#145) ───────────────────────────

/// A user with two sessions: the caller's (`keep`) and another (`other`).
struct SelfServiceFixture {
    store: PostgresStore,
    user_id: i64,
    login: String,
    old_hash: String,
    new_hash: String,
    keep: String,
    other: String,
}

fn self_service_fixture(schema: &TestSchema) -> SelfServiceFixture {
    let mut store = open(schema);
    let suffix = unique_suffix();
    let old_hash = format!("old-{suffix}");
    let login = format!("own-{suffix}");
    let user_id = add_user(&mut store, &login, &old_hash);
    let keep = format!("own-keep-{suffix}");
    let other = format!("own-other-{suffix}");
    store
        .create_session(&make_session(user_id, &keep, FAR_FUTURE_MS))
        .unwrap();
    store
        .create_session(&make_session(user_id, &other, FAR_FUTURE_MS))
        .unwrap();
    SelfServiceFixture {
        store,
        user_id,
        login,
        old_hash,
        new_hash: format!("new-{suffix}"),
        keep,
        other,
    }
}

impl SelfServiceFixture {
    fn change(&mut self, clock: WallClock<'_>) -> thewatcher_server::store::PasswordChangeResult {
        self.store
            .update_user_password_if_current_and_revoke_sessions(
                self.user_id,
                &self.old_hash,
                &self.new_hash,
                &self.keep,
                clock,
            )
            .unwrap()
    }

    fn stored_hash(&mut self) -> String {
        self.store
            .get_user_by_login(&self.login)
            .unwrap()
            .expect("user")
            .password_hash
    }

    fn has_session(&mut self, token: &str) -> bool {
        self.store.get_session(token, 5000).unwrap().is_some()
    }
}

#[test]
fn given_the_stored_hash_when_a_self_service_change_names_it_then_the_hash_changes_and_only_the_other_session_is_revoked()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions
    let mut f = self_service_fixture(&schema);

    // WHEN the change names the stored hash
    let result = f.change(&fixed_clock(5000));

    // THEN the hash changes and only the other session is revoked
    assert_eq!(result.status, PasswordChangeStatus::Changed);
    assert_eq!(result.revoked, 1);
    assert_eq!(f.stored_hash(), f.new_hash);
    let (keep, other) = (f.keep.clone(), f.other.clone());
    assert!(f.has_session(&keep));
    assert!(!f.has_session(&other));
}

#[test]
fn given_an_admin_reset_after_verification_when_the_self_service_change_runs_then_it_is_refused_and_nothing_is_revoked()
{
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions
    let mut f = self_service_fixture(&schema);

    // WHEN an admin reset replaced the hash after it was verified
    f.store.update_user_password(f.user_id, "reset-hash").unwrap();
    let result = f.change(&fixed_clock(5000));

    // THEN the change is refused and nothing is revoked
    assert_eq!(result.status, PasswordChangeStatus::PasswordChanged);
    assert_eq!(f.stored_hash(), "reset-hash");
    let (keep, other) = (f.keep.clone(), f.other.clone());
    assert!(f.has_session(&keep));
    assert!(f.has_session(&other));
}

#[test]
fn given_a_user_disabled_with_sessions_revoked_when_the_self_service_change_runs_then_nothing_changes_and_the_session_ended()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions
    let mut f = self_service_fixture(&schema);

    // WHEN the user was disabled, and their sessions revoked, after the password was verified
    assert_eq!(
        f.store
            .disable_user_and_revoke_sessions(f.user_id, GLOBAL_TENANT_ID)
            .unwrap(),
        1
    );
    let result = f.change(&fixed_clock(5000));

    // THEN nothing changes and the store reports that the session ended
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(f.stored_hash(), f.old_hash);
}

#[test]
fn given_a_user_disabled_and_enabled_again_when_the_self_service_change_runs_then_the_session_that_verified_the_password_is_gone()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions
    let mut f = self_service_fixture(&schema);

    // WHEN the user was disabled and enabled again after the password was verified
    assert_eq!(
        f.store
            .disable_user_and_revoke_sessions(f.user_id, GLOBAL_TENANT_ID)
            .unwrap(),
        1
    );
    assert!(
        f.store
            .enable_user_and_revoke_sessions(f.user_id, GLOBAL_TENANT_ID)
            .unwrap()
            .is_some()
    );
    let result = f.change(&fixed_clock(5000));

    // THEN nothing changes: the session that verified the password is gone
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(f.stored_hash(), f.old_hash);
}

#[test]
fn given_a_user_disabled_without_revoking_sessions_when_the_self_service_change_runs_then_nothing_changes_or_is_revoked()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions
    let mut f = self_service_fixture(&schema);

    // WHEN the user was disabled without their sessions being revoked
    assert_eq!(f.store.disable_user(f.user_id, GLOBAL_TENANT_ID).unwrap(), 1);
    let result = f.change(&fixed_clock(5000));

    // THEN nothing changes or is revoked while the user is disabled
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(f.stored_hash(), f.old_hash);
    // Re-enabled without a revoke, both sessions are still there.
    assert_eq!(f.store.enable_user(f.user_id, GLOBAL_TENANT_ID).unwrap(), 1);
    let (keep, other) = (f.keep.clone(), f.other.clone());
    assert!(f.has_session(&keep));
    assert!(f.has_session(&other));
}

#[test]
fn given_the_callers_session_ended_when_the_self_service_change_runs_then_nothing_changes_and_the_other_session_is_kept()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions
    let mut f = self_service_fixture(&schema);

    // WHEN the caller's session ended after the password was verified
    f.store.delete_session(&f.keep).unwrap();
    let result = f.change(&fixed_clock(5000));

    // THEN nothing changes and the user's other session is kept
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(f.stored_hash(), f.old_hash);
    let other = f.other.clone();
    assert!(f.has_session(&other));
}

#[test]
fn given_an_unknown_user_when_the_self_service_change_runs_then_the_store_reports_it() {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions
    let mut f = self_service_fixture(&schema);

    // WHEN the user does not exist
    let result = f
        .store
        .update_user_password_if_current_and_revoke_sessions(-1, "x", "y", &f.keep, &fixed_clock(5000))
        .unwrap();

    // THEN the store reports it
    assert_eq!(result.status, PasswordChangeStatus::UserNotFound);
}

#[test]
fn given_the_callers_session_expired_but_not_purged_when_the_self_service_change_runs_then_nothing_changes_and_the_session_ended()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions (they expire at FAR_FUTURE_MS)
    let mut f = self_service_fixture(&schema);

    // WHEN the caller's session expired after the password was verified, before it was purged
    // (at that instant the session is no longer valid, although its row is still there)
    let result = f.change(&fixed_clock(FAR_FUTURE_MS));

    // THEN nothing changes and the store reports that the session ended
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(f.stored_hash(), f.old_hash);
    let other = f.other.clone();
    assert!(f.has_session(&other));
}

#[test]
fn given_a_session_that_expires_after_the_first_clock_reading_when_the_change_runs_then_nothing_changes_or_is_revoked()
{
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions
    let mut f = self_service_fixture(&schema);

    // WHEN the caller's session expires after the change first reads the clock, before it commits
    // (the first reading is the last instant the session is valid; every later reading is the expiry itself)
    let result = f.change(&clock_reaching(FAR_FUTURE_MS - 1, FAR_FUTURE_MS));

    // THEN nothing changes or is revoked and the store reports that the session ended
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(f.stored_hash(), f.old_hash);
    let other = f.other.clone();
    assert!(f.has_session(&other));
}

// ── Sign-out of the caller's session on another node ─────────────────────────

/// What a self-service change did while another node's sign-out of the
/// caller's session was in flight.
struct SignOutOutcome {
    store: Arc<Synchronized<PostgresStore>>,
    login: String,
    old_hash: String,
    new_hash: String,
    mine: String,
    other: String,
    blocked: bool,
    result: thewatcher_server::store::PasswordChangeResult,
}

impl SignOutOutcome {
    fn stored_hash(&self) -> String {
        self.store
            .get_user_by_login(&self.login)
            .unwrap()
            .expect("user")
            .password_hash
    }

    fn has_session(&self, token: &str) -> bool {
        self.store.get_session(token, 5000).unwrap().is_some()
    }
}

/// A user with two sessions, one of which another connection is signing out:
/// its DELETE of the caller's session row is made but not yet committed when
/// the change starts. `finish` then ends the sign-out (and may move the clock
/// the change reads) while the change waits for it.
fn change_while_sign_out_is_in_flight(
    schema: &TestSchema,
    finish: impl FnOnce(&mut Connection, &AtomicI64),
) -> SignOutOutcome {
    let (store, waiter_pid) = open_shared(schema);
    let suffix = unique_suffix();
    let old_hash = format!("old-{suffix}");
    let new_hash = format!("new-{suffix}");
    let login = format!("out-{suffix}");
    let user_id = add_shared_user(store.as_ref(), &login, &old_hash);
    let mine = format!("out-mine-{suffix}");
    let other = format!("out-other-{suffix}");
    // The caller's session expires at 10'000 on the clock the change reads;
    // the clock starts at 5'000 and only the test moves it.
    let clock_ms = Arc::new(AtomicI64::new(5_000));
    store
        .create_session(&make_session(user_id, &mine, MINE_EXPIRES_AT))
        .unwrap();
    store
        .create_session(&make_session(user_id, &other, FAR_FUTURE_MS))
        .unwrap();
    let delete_mine = format!("DELETE FROM sessions WHERE token='{}'", hashed(&mine));

    // Declared first, so the connections close (rolling back and releasing
    // their locks) before the call is joined.
    let mut change: BackgroundCall<Result<thewatcher_server::store::PasswordChangeResult, StoreError>> =
        BackgroundCall::new();
    let mut observer = side_connection(schema);
    let mut logout = side_connection(schema);
    run(&mut logout, "BEGIN");
    run(&mut logout, &delete_mine);
    let holder_pid = logout.backend_pid();
    {
        let (store, clock_ms, old_hash, new_hash, mine) = (
            Arc::clone(&store),
            Arc::clone(&clock_ms),
            old_hash.clone(),
            new_hash.clone(),
            mine.clone(),
        );
        change.start(move || {
            let clock = || clock_ms.load(Ordering::SeqCst);
            store.update_user_password_if_current_and_revoke_sessions(user_id, &old_hash, &new_hash, &mine, &clock)
        });
    }
    let blocked = wait_until_blocked_by(&mut observer, waiter_pid, holder_pid) && change.running();

    finish(&mut logout, &clock_ms);
    let result = change.get().unwrap();

    SignOutOutcome {
        store,
        login,
        old_hash,
        new_hash,
        mine,
        other,
        blocked,
        result,
    }
}

const MINE_EXPIRES_AT: i64 = 10_000;

#[test]
fn given_a_sign_out_in_flight_when_it_commits_while_the_change_waits_then_the_change_changes_nothing() {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions, one of which another connection is signing out
    // WHEN the change runs before that sign-out commits, and the sign-out commits
    let outcome = change_while_sign_out_is_in_flight(&schema, |logout, _clock| run(logout, "COMMIT"));

    // THEN the change waited for it and then changed nothing
    assert!(outcome.blocked);
    assert_eq!(outcome.result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(outcome.result.revoked, 0);
    assert_eq!(outcome.stored_hash(), outcome.old_hash);
    assert!(outcome.has_session(&outcome.other));
}

#[test]
fn given_a_sign_out_in_flight_when_it_rolls_back_after_the_callers_session_expired_then_the_change_judges_expiry_after_the_wait()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions, one of which another connection is signing out
    // WHEN the change runs before that sign-out commits, and the sign-out rolls back
    // only after the caller's session expired (the change read the clock before it
    // blocked; time moves on while it waits, which a row lock does not prevent)
    let outcome = change_while_sign_out_is_in_flight(&schema, |logout, clock| {
        clock.store(MINE_EXPIRES_AT, Ordering::SeqCst);
        run(logout, "ROLLBACK");
    });

    // THEN the change judges expiry after the wait and changes nothing
    assert!(outcome.blocked);
    assert_eq!(outcome.result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(outcome.result.revoked, 0);
    assert_eq!(outcome.stored_hash(), outcome.old_hash);
    assert!(outcome.has_session(&outcome.other));
    assert!(outcome.has_session(&outcome.mine)); // rolled back, not deleted
}

#[test]
fn given_a_sign_out_in_flight_when_it_rolls_back_while_the_callers_session_is_valid_then_the_change_goes_ahead_keeping_it()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two sessions, one of which another connection is signing out
    // WHEN the change runs before that sign-out commits, and the sign-out rolls back
    // while the caller's session is still valid
    let outcome = change_while_sign_out_is_in_flight(&schema, |logout, _clock| run(logout, "ROLLBACK"));

    // THEN the change waited for it and then went ahead, keeping the caller's session
    assert!(outcome.blocked);
    assert_eq!(outcome.result.status, PasswordChangeStatus::Changed);
    assert_eq!(outcome.result.revoked, 1);
    assert_eq!(outcome.stored_hash(), outcome.new_hash);
    assert!(outcome.has_session(&outcome.mine));
    assert!(!outcome.has_session(&outcome.other));
}

// A self-service password change holds the caller's session row FOR SHARE and
// then deletes the user's other sessions. A purge that waited for that row
// while holding the user's other expired rows would deadlock with it, so the
// purge must skip rows another transaction holds and leave them for later.
#[test]
fn given_an_expired_session_locked_by_another_transaction_when_a_purge_runs_then_it_skips_the_held_row_and_a_later_purge_removes_it()
 {
    let schema = schema_or_skip!();
    // GIVEN a user with two expired sessions, one of them locked by another transaction
    let (store, _pid) = open_shared(&schema);
    let suffix = unique_suffix();
    let user_id = add_shared_user(store.as_ref(), &format!("purge-{suffix}"), "hash");
    let held = format!("purge-held-{suffix}");
    store.create_session(&make_session(user_id, &held, 2_000)).unwrap();
    store
        .create_session(&make_session(user_id, &format!("purge-loose-{suffix}"), 2_000))
        .unwrap();

    // Declared first, so the connections close (releasing the lock) before
    // the call is joined.
    let mut purge: BackgroundCall<Result<i32, StoreError>> = BackgroundCall::new();
    let mut observer = side_connection(&schema);
    let mut holder = side_connection(&schema);
    // This user's session rows, counted on a connection of its own.
    let rows_left = |observer: &mut Connection| -> i64 {
        let sql = format!("SELECT COUNT(*) FROM sessions WHERE user_id={user_id}");
        observer
            .exec("rows_left", &sql)
            .unwrap()
            .text(0, 0)
            .parse()
            .expect("a count")
    };

    // WHEN a purge runs while that transaction still holds the lock
    run(&mut holder, "BEGIN");
    // What a self-service password change holds on the caller's session.
    run(
        &mut holder,
        &format!("SELECT 1 FROM sessions WHERE token='{}' FOR SHARE", hashed(&held)),
    );
    {
        let store = Arc::clone(&store);
        purge.start(move || store.delete_expired_sessions(5_000));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while purge.running() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let finished_while_held = !purge.running();
    let left_while_held = rows_left(&mut observer);
    run(&mut holder, "COMMIT");
    let removed = purge.get().unwrap();
    let removed_later = store.delete_expired_sessions(5_000).unwrap();
    let left_at_end = rows_left(&mut observer);

    // THEN it removes the other expired session without waiting, and a later purge removes the held one
    assert!(finished_while_held);
    assert_eq!(left_while_held, 1);
    assert!(removed >= 1); // the shared test database may hold other expired rows
    assert!(removed_later >= 1);
    assert_eq!(left_at_end, 0);
}

// ── Test DSN builder ─────────────────────────────────────────────────────────

/// The value libpq parsed for `keyword`, if the DSN names it.
fn setting<'a>(settings: &'a [(String, String)], keyword: &str) -> Option<&'a str> {
    settings
        .iter()
        .find(|(name, _)| name == keyword)
        .map(|(_, value)| value.as_str())
}

const EXTRA_OPTION: &str = "-c default_transaction_isolation=serializable";

// Needs no server: libpq parses and rebuilds the DSN locally. The isolation
// tests below open a connection with an extra server option, and the test DSN
// may be in either libpq form, so the option cannot simply be appended.
#[test]
fn given_a_uri_dsn_with_credentials_a_port_and_a_query_parameter_when_a_server_option_is_added_then_the_result_keeps_every_setting_and_carries_the_option()
 {
    // GIVEN a URI-form DSN with credentials, a port and a query parameter
    // The password is made at run time, so no credential is written in the
    // source; any value shows that the password survives the rebuild.
    let secret = format!("pw{}", unique_suffix());
    let dsn = format!("postgresql://tw_user:{secret}@db.example:6543/tw_db?sslmode=disable");

    // WHEN the server option is added
    let rebuilt = dsn_with_server_options(&dsn, EXTRA_OPTION).expect("the DSN parses");
    let settings = conninfo_settings(&rebuilt).expect("the result parses");

    // THEN the result parses, keeps every setting and carries the option
    assert!(!settings.is_empty());
    assert_eq!(setting(&settings, "user"), Some("tw_user"));
    assert_eq!(setting(&settings, "password"), Some(secret.as_str()));
    assert_eq!(setting(&settings, "host"), Some("db.example"));
    assert_eq!(setting(&settings, "port"), Some("6543"));
    assert_eq!(setting(&settings, "dbname"), Some("tw_db"));
    assert_eq!(setting(&settings, "sslmode"), Some("disable"));
    assert_eq!(setting(&settings, "options"), Some(EXTRA_OPTION));
}

#[test]
fn given_a_keyword_dsn_with_existing_options_and_a_quoted_password_when_a_server_option_is_added_then_the_existing_options_stay_in_front()
 {
    // GIVEN a keyword DSN that already sets server options and has a password with a quote and a backslash
    let dsn = r"host=localhost dbname=tw_db password='it\'s\\x' options='-c statement_timeout=5000'";

    // WHEN the server option is added
    let rebuilt = dsn_with_server_options(dsn, EXTRA_OPTION).expect("the DSN parses");
    let settings = conninfo_settings(&rebuilt).expect("the result parses");

    // THEN the existing options stay in front of the new one and the password is unchanged
    assert!(!settings.is_empty());
    assert_eq!(
        setting(&settings, "options"),
        Some(format!("-c statement_timeout=5000 {EXTRA_OPTION}").as_str())
    );
    assert_eq!(setting(&settings, "password"), Some(r"it's\x"));
    assert_eq!(setting(&settings, "host"), Some("localhost"));
    assert_eq!(setting(&settings, "dbname"), Some("tw_db"));
}

#[test]
fn given_a_dsn_libpq_cannot_parse_when_a_server_option_is_added_then_it_is_refused_instead_of_producing_a_broken_dsn() {
    // GIVEN a DSN that libpq cannot parse
    let dsn = "host='unterminated";

    // WHEN adding an option is attempted
    let result = dsn_with_server_options(dsn, EXTRA_OPTION);

    // THEN adding an option is refused instead of producing a broken DSN
    assert!(result.is_err());
}

// ── Isolation level ──────────────────────────────────────────────────────────

// The store's compare-and-swap updates and row locks rely on READ COMMITTED
// re-checking a row after a lock wait. A DSN option, ALTER ROLE or ALTER
// DATABASE can make a stricter level the default for every connection.

/// Value of `SHOW transaction_isolation` on conn: inside a transaction block
/// the block's level, outside one the level a single statement runs at.
fn isolation_level(conn: &mut Connection) -> String {
    conn.exec("isolation_level", "SHOW transaction_isolation")
        .unwrap()
        .text(0, 0)
}

#[test]
fn given_a_connection_whose_default_became_repeatable_read_when_a_store_transaction_is_opened_then_it_runs_at_read_committed()
 {
    let schema = schema_or_skip!();
    // GIVEN a connection whose default isolation level was changed to REPEATABLE READ after it opened
    let mut conn = Connection::open(&schema.dsn()).unwrap();
    assert!(conn.run_command("SET default_transaction_isolation = 'repeatable read'"));

    // WHEN a store transaction is opened on it
    let mut tx = thewatcher_server::store::postgres::raii::Transaction::begin(&mut conn).unwrap();
    let level = isolation_level(&mut tx);

    // THEN the transaction runs at READ COMMITTED
    assert_eq!(level, "read committed");
}

#[test]
fn given_a_dsn_making_serializable_the_default_when_a_statement_runs_outside_a_transaction_then_it_runs_at_read_committed()
 {
    let schema = schema_or_skip!();
    // GIVEN a store connection opened with a DSN that makes SERIALIZABLE the default
    let dsn = dsn_with_server_options(&schema.dsn(), "-c default_transaction_isolation=serializable")
        .expect("the test DSN parses");
    let mut conn = Connection::open(&dsn).unwrap();

    // WHEN a statement runs outside any transaction block
    let level = isolation_level(&mut conn);

    // THEN it runs at READ COMMITTED too
    assert_eq!(level, "read committed");
}

// ── Enabling, alert paging, groups ───────────────────────────────────────────

/// A disabled user holding a leftover session.
fn disabled_user_with_leftover_session(schema: &TestSchema) -> (PostgresStore, i64, String) {
    let mut store = open(schema);
    let suffix = unique_suffix();
    let user_id = add_user(&mut store, &format!("en-{suffix}"), "hash");
    store.disable_user(user_id, GLOBAL_TENANT_ID).unwrap();
    store
        .create_session(&make_session(user_id, &format!("en-old-{suffix}"), FAR_FUTURE_MS))
        .unwrap();
    (store, user_id, suffix)
}

#[test]
fn given_a_disabled_user_with_a_leftover_session_when_enabled_and_retried_then_only_the_first_revokes_and_the_new_session_survives()
 {
    let schema = schema_or_skip!();
    // GIVEN a disabled user holding a leftover session
    let (mut store, user_id, suffix) = disabled_user_with_leftover_session(&schema);

    // WHEN the user is enabled, a session is created and the enable is retried
    let first = store
        .enable_user_and_revoke_sessions(user_id, GLOBAL_TENANT_ID)
        .unwrap();
    store
        .create_session(&make_session(user_id, &format!("en-new-{suffix}"), FAR_FUTURE_MS))
        .unwrap();
    let retry = store
        .enable_user_and_revoke_sessions(user_id, GLOBAL_TENANT_ID)
        .unwrap();

    // THEN the first revokes the leftover, the retry revokes nothing and the new session survives
    assert_eq!(first, Some(1));
    assert_eq!(retry, Some(0));
    assert!(store.get_session(&format!("en-old-{suffix}"), 5000).unwrap().is_none());
    assert!(store.get_session(&format!("en-new-{suffix}"), 5000).unwrap().is_some());
}

#[test]
fn given_a_store_when_an_unknown_user_is_enabled_then_the_store_reports_no_such_user() {
    let schema = schema_or_skip!();
    // GIVEN a disabled user holding a leftover session
    let (mut store, _user_id, _suffix) = disabled_user_with_leftover_session(&schema);

    // WHEN an unknown user is enabled
    let result = store.enable_user_and_revoke_sessions(-1, GLOBAL_TENANT_ID).unwrap();

    // THEN the store reports no such user
    assert_eq!(result, None);
}

#[test]
fn given_three_alerts_two_sharing_a_created_at_when_the_cursor_is_the_later_tied_alert_then_the_tied_lower_id_and_the_older_follow()
 {
    let schema = schema_or_skip!();
    // GIVEN three alerts of one agent, two sharing a created_at
    let mut store = open(&schema);
    let agent_id = "pg-test-agent-cursor";
    store.upsert_agent(&make_agent(agent_id)).unwrap();
    let mut add = |created_at: i64| {
        let alert = AlertRecord {
            agent_id: agent_id.to_string(),
            indicator: "cpu".to_string(),
            old_status: "green".to_string(),
            new_status: "red".to_string(),
            message: "m".to_string(),
            created_at,
            ..AlertRecord::default()
        };
        store.insert_alert(&alert).unwrap()
    };
    let older = add(1_790_000_000_100);
    let tie_a = add(1_790_000_000_200);
    let tie_b = add(1_790_000_000_200);

    // WHEN the cursor is the later of the tied alerts
    let query = AlertQuery {
        before: Some(AlertCursor {
            created_at: 1_790_000_000_200,
            alert_id: tie_b,
        }),
        limit: 10,
        ..AlertQuery::default()
    };
    let mine: Vec<i64> = store
        .query_alerts(&query)
        .unwrap()
        .into_iter()
        .filter(|row| row.agent_id == agent_id)
        .map(|row| row.alert_id)
        .collect();

    // THEN the tied lower id and the older alert follow, newest first
    assert_eq!(mine, vec![tie_a, older]);
}

#[test]
fn given_a_store_when_a_tenant_is_created_twice_then_the_first_returns_the_id_and_the_second_reports_it_exists() {
    let schema = schema_or_skip!();
    // GIVEN a PostgresStore
    let mut store = open(&schema);
    let name = format!("pg-test-tenant-{}", unique_suffix());

    // WHEN the tenant is created twice
    let first = store.create_tenant(&name, 1).unwrap();
    let second = store.create_tenant(&name, 2).unwrap();

    // THEN the first create returns the id and the second reports it exists
    assert!(first.is_some());
    assert!(second.is_none());
}

// ── Agent address (issues #64, #65) ──────────────────────────────────────────

#[test]
fn given_an_agent_with_an_address_when_an_update_carries_no_address_then_the_last_known_address_is_kept() {
    let schema = schema_or_skip!();
    // GIVEN a PostgresStore and an agent with an address
    let mut store = open(&schema);
    let id = "pg-test-agent-ip";
    let mut rec = make_agent(id);
    rec.ip_address = "203.0.113.9".to_string();
    store.upsert_agent(&rec).unwrap();

    // WHEN an update carries no address
    rec.ip_address.clear();
    store.upsert_agent(&rec).unwrap();

    // THEN the last known address is kept
    assert_eq!(store.get_agent(id).unwrap().expect("agent").ip_address, "203.0.113.9");
}

#[test]
fn given_an_agent_with_an_address_when_it_connects_from_a_new_address_then_the_new_address_replaces_the_old_one() {
    let schema = schema_or_skip!();
    // GIVEN a PostgresStore and an agent with an address
    let mut store = open(&schema);
    let id = "pg-test-agent-ip";
    let mut rec = make_agent(id);
    rec.ip_address = "203.0.113.9".to_string();
    store.upsert_agent(&rec).unwrap();

    // WHEN the agent connects from a new address
    rec.ip_address = "198.51.100.2".to_string();
    store.upsert_agent(&rec).unwrap();

    // THEN the new address replaces the old one
    assert_eq!(store.get_agent(id).unwrap().expect("agent").ip_address, "198.51.100.2");
}

// ── Approval and configuration saves (#62, #63, #112) ────────────────────────

/// A pending agent.
fn pending_agent(schema: &TestSchema) -> PostgresStore {
    let mut store = open(schema);
    store.upsert_agent(&make_agent("pg-approve-agent")).unwrap();
    store
}

#[test]
fn given_a_pending_agent_when_it_is_approved_then_it_is_approved_and_can_no_longer_be_approved_or_rejected() {
    let schema = schema_or_skip!();
    // GIVEN a pending agent
    let mut store = pending_agent(&schema);

    // WHEN it is approved
    assert!(store.approve_pending_agent("pg-approve-agent").unwrap());

    // THEN it is approved, still in its tenant, and can no longer be approved or rejected
    let agent = store.get_agent("pg-approve-agent").unwrap().expect("agent");
    assert!(agent.approved);
    assert_eq!(agent.tenant_id, GLOBAL_TENANT_ID);
    assert!(!store.approve_pending_agent("pg-approve-agent").unwrap());
    assert!(!store.reject_agent("pg-approve-agent").unwrap());
    assert!(!store.approve_pending_agent("pg-no-such-agent").unwrap());
}

#[test]
fn given_an_approved_agent_when_its_configure_fields_are_saved_then_they_are_stored_and_an_unknown_agent_is_reported() {
    let schema = schema_or_skip!();
    // GIVEN an approved agent
    let mut store = pending_agent(&schema);
    assert!(store.approve_pending_agent("pg-approve-agent").unwrap());

    // WHEN its Configure fields are saved
    let current = store.get_agent("pg-approve-agent").unwrap().expect("agent");
    let update = AgentConfigUpdate {
        collection_interval: 77,
        heartbeat_interval: current.heartbeat_interval,
        process_limit: current.process_limit,
        collector_config: current.collector_config.clone(),
        runbook_markdown: Some("steps".to_string()),
    };
    assert!(store.save_agent_configuration("pg-approve-agent", &update).unwrap());

    // THEN they are stored, and saving them for an unknown agent changes nothing and says so
    let saved = store.get_agent("pg-approve-agent").unwrap().expect("agent");
    assert_eq!(saved.collection_interval, 77);
    assert_eq!(saved.runbook_markdown, "steps");
    assert!(!store.save_agent_configuration("pg-no-such-agent", &update).unwrap());
}

#[test]
fn given_a_pending_agent_when_it_is_rejected_then_reject_agent_reports_true_once_and_then_false() {
    let schema = schema_or_skip!();
    // GIVEN a pending agent
    let mut store = pending_agent(&schema);
    store.upsert_agent(&make_agent("pg-reject-agent")).unwrap();

    // WHEN a pending agent is rejected
    // THEN reject_agent reports true once, then false
    assert!(store.reject_agent("pg-reject-agent").unwrap());
    assert!(!store.reject_agent("pg-reject-agent").unwrap());
    assert!(!store.reject_agent("pg-no-such-agent").unwrap());
}

#[test]
fn given_a_suspended_tenant_when_its_users_session_is_read_or_a_login_creates_one_then_neither_is_allowed() {
    let schema = schema_or_skip!();
    // GIVEN a user of a tenant, with a session
    let mut store = open(&schema);
    let tenant = add_tenant(&mut store);
    let hash = "tenant-hash";
    let user_id = store
        .create_user(tenant, "member@suspended.test", hash, Level::Operator)
        .unwrap()
        .expect("a free login");
    store
        .create_session(&make_session(user_id, "member-token", FAR_FUTURE_MS))
        .unwrap();
    let session = store
        .get_session("member-token", 5000)
        .unwrap()
        .expect("the session is live");
    assert_eq!(
        (session.tenant_id, session.global, session.level),
        (tenant, false, Level::Operator)
    );

    // WHEN the tenant is suspended
    run_sql(&format!(
        "UPDATE {}.tenants SET suspended=TRUE WHERE tenant_id={tenant}",
        schema.name()
    ))
    .unwrap();

    // THEN its session reads as none, and a login cannot create another
    assert!(store.get_session("member-token", 5000).unwrap().is_none());
    assert!(
        !store
            .create_session_if_credentials_current(&make_session(user_id, "second-token", FAR_FUTURE_MS), hash)
            .unwrap()
    );
}

#[test]
fn given_either_bytea_output_setting_when_bytes_are_read_then_they_are_decoded_to_the_same_bytes() {
    let schema = schema_or_skip!();
    for output in ["hex", "escape"] {
        // GIVEN a session whose server sends BYTEA in the `output` form
        let mut conn = Connection::open(&schema.dsn()).unwrap();
        conn.exec("bytea output", &format!("SET bytea_output = '{output}';"))
            .unwrap();

        // WHEN bytes with a NUL, a backslash, a quote and non-ASCII are read back
        let res = conn
            .exec("bytea read", r"SELECT '\x00ff805c2741'::bytea, '\x'::bytea;")
            .unwrap();

        // THEN both forms decode to exactly those bytes
        assert_eq!(
            res.bytea(0, 0).unwrap(),
            [0x00, 0xff, 0x80, 0x5c, 0x27, 0x41],
            "bytea_output={output}"
        );
        assert!(res.bytea(0, 1).unwrap().is_empty(), "bytea_output={output}");
    }
}

// ── Tenant suspension and deletion against sign-ins and memberships ─────────

#[test]
fn given_a_suspension_in_flight_when_a_user_of_the_tenant_signs_in_changing_its_password_then_it_waits_and_changes_nothing()
 {
    let schema = schema_or_skip!();
    // GIVEN a user of a tenant
    let (store, waiter_pid) = open_shared(&schema);
    let tenant = store
        .create_tenant(&format!("pausing-{}", unique_suffix()), 1)
        .unwrap()
        .expect("a free name");
    let old_hash = format!("old-{}", unique_suffix());
    let user_id = store
        .create_user(
            tenant,
            &format!("pausing-{}@test.example", unique_suffix()),
            &old_hash,
            Level::Admin,
        )
        .unwrap()
        .expect("a free login");
    // Declared before the side connections so they close (and release the lock) first if an assertion fails.
    let mut change: BackgroundCall<Result<Option<i32>, StoreError>> = BackgroundCall::new();
    let mut holder = side_connection(&schema);
    let mut observer = side_connection(&schema);
    let holder_pid = holder.backend_pid();

    // WHEN the tenant is being suspended while the user signs in with its password and a new one
    run(&mut holder, "BEGIN");
    run(
        &mut holder,
        &format!("UPDATE tenants SET suspended=TRUE WHERE tenant_id={tenant}"),
    );
    {
        let store = Arc::clone(&store);
        let session = make_session(user_id, &format!("pausing-token-{}", unique_suffix()), FAR_FUTURE_MS);
        let old_hash = old_hash.clone();
        change.start(move || store.update_user_password_if_current_and_create_session(&session, &old_hash, "new-hash"));
    }
    let blocked = wait_until_blocked_by(&mut observer, waiter_pid, holder_pid) && change.running();
    run(&mut holder, "COMMIT");
    let result = change.get().unwrap();

    // THEN the sign-in waited for the suspension, then changed nothing and started no session
    assert!(blocked);
    assert_eq!(result, None);
    assert_eq!(store.get_user(user_id).unwrap().unwrap().password_hash, old_hash);
}

/// What became of a membership change that raced a real tenant deletion: see
/// [`race_with_tenant_deletion`].
struct DeletionRace {
    /// The deletion locked the tenant's groups and then waited for its first
    /// user, which a side connection held.
    deletion_waited: bool,
    /// The change then waited for the deletion.
    change_waited: bool,
    deleted: Result<i32, StoreError>,
    changed: Result<i32, StoreError>,
}

/// Runs the real `delete_tenant` of a suspended tenant against a membership
/// change of one of its users, `target`, a user of `target_level`, at the one
/// point where lock order decides whether the two deadlock: the deletion holds
/// every group of the tenant and has not yet locked `target`. A side
/// connection holds the tenant's first user (a viewer made before `target`,
/// so the deletion, which locks users in id order, waits there first) until
/// `change` is waiting for the deletion, then lets it go. A change that held
/// `target` before a group the deletion holds deadlocks with it here, and
/// PostgreSQL aborts one of them.
fn race_with_tenant_deletion(
    schema: &TestSchema,
    target_level: Level,
    change: impl FnOnce(&Synchronized<PostgresStore>, i64, &[GroupRecord], i64) -> Result<i32, StoreError> + Send + 'static,
) -> DeletionRace {
    let (store, deletion_pid) = open_shared(schema);
    let (changer, change_pid) = open_shared(schema);
    let tenant = store
        .create_tenant(&format!("closing-{}", unique_suffix()), 1)
        .unwrap()
        .expect("a free name");
    let new_user = |level: Level| {
        store
            .create_user(
                tenant,
                &format!("closing-{}@test.example", unique_suffix()),
                "hash",
                level,
            )
            .unwrap()
            .expect("a free login")
    };
    let first_user = new_user(Level::Viewer);
    let target = new_user(target_level);
    assert!(first_user < target, "the deletion locks the held user first");
    assert_eq!(store.set_tenant_suspended(tenant, true).unwrap(), 1);
    let groups = store.list_groups(tenant).unwrap();
    // Declared before the side connections so they close (and release the lock) first if an assertion fails.
    let mut deletion: BackgroundCall<Result<i32, StoreError>> = BackgroundCall::new();
    let mut changing: BackgroundCall<Result<i32, StoreError>> = BackgroundCall::new();
    let mut holder = side_connection(schema);
    let mut observer = side_connection(schema);
    let holder_pid = holder.backend_pid();

    run(&mut holder, "BEGIN");
    run(
        &mut holder,
        &format!("SELECT 1 FROM users WHERE user_id={first_user} FOR UPDATE"),
    );
    {
        let store = Arc::clone(&store);
        deletion.start(move || store.delete_tenant(tenant));
    }
    let deletion_waited = wait_until_blocked_by(&mut observer, deletion_pid, holder_pid) && deletion.running();
    {
        let changer = Arc::clone(&changer);
        changing.start(move || change(&changer, tenant, &groups, target));
    }
    let change_waited = wait_until_blocked_by(&mut observer, change_pid, deletion_pid) && changing.running();
    run(&mut holder, "ROLLBACK");
    DeletionRace {
        deletion_waited,
        change_waited,
        deleted: deletion.get(),
        changed: changing.get(),
    }
}

fn group_id_of(groups: &[GroupRecord], level: Level) -> i64 {
    groups
        .iter()
        .find(|group| group.level == level)
        .expect("the tenant's group")
        .group_id
}

#[test]
fn given_a_tenant_deletion_holding_the_groups_when_a_member_is_added_to_one_then_the_add_waits_and_neither_deadlocks() {
    let schema = schema_or_skip!();
    // GIVEN a suspended tenant with a viewer
    // WHEN the tenant is deleted, and the viewer is added to the operator group while the deletion holds the
    // tenant's groups and has not yet locked the viewer
    let race = race_with_tenant_deletion(&schema, Level::Viewer, |store, tenant, groups, user_id| {
        store.add_group_member(tenant, group_id_of(groups, Level::Operator), user_id)
    });

    // THEN the add waited for the deletion before it held the user, so the deletion went through without a
    // deadlock, and the add then found nothing to add to
    assert!(race.deletion_waited);
    assert!(race.change_waited);
    assert_eq!(race.deleted.unwrap(), 1, "the deletion deadlocked with the add");
    assert_eq!(race.changed.unwrap(), 0, "the add deadlocked with the deletion");
}

#[test]
fn given_a_tenant_deletion_holding_the_groups_when_a_users_last_group_is_removed_then_the_removal_waits_and_neither_deadlocks()
 {
    let schema = schema_or_skip!();
    // GIVEN a suspended tenant with an operator whose only group is the operator group
    // WHEN the tenant is deleted, and the operator is taken out of its only group (which puts it in the viewer
    // group) while the deletion holds the tenant's groups and has not yet locked the operator
    let race = race_with_tenant_deletion(&schema, Level::Operator, |store, tenant, groups, user_id| {
        store.remove_group_member(tenant, group_id_of(groups, Level::Operator), user_id)
    });

    // THEN the removal waited for the deletion before it held the user, so the deletion went through without a
    // deadlock, and the removal then found nothing to take away
    assert!(race.deletion_waited);
    assert!(race.change_waited);
    assert_eq!(race.deleted.unwrap(), 1, "the deletion deadlocked with the removal");
    assert_eq!(race.changed.unwrap(), 0, "the removal deadlocked with the deletion");
}

#[test]
fn given_a_token_being_replaced_when_a_pending_agent_is_stored_with_the_old_one_then_it_waits_and_stores_nothing() {
    let schema = schema_or_skip!();
    // GIVEN a tenant and its token
    let (store, waiter_pid) = open_shared(&schema);
    let tenant = store
        .create_tenant(&format!("rotating-{}", unique_suffix()), 1)
        .unwrap()
        .expect("a free name");
    let old = store
        .get_enrollment_token(tenant)
        .unwrap()
        .expect("every tenant has a token")
        .token;
    let agent_id = format!("rotating-agent-{}", unique_suffix());
    // Declared before the side connections so they close (and release the lock) first if an assertion fails.
    let mut stored: BackgroundCall<Result<PendingWrite, StoreError>> = BackgroundCall::new();
    let mut holder = side_connection(&schema);
    let mut observer = side_connection(&schema);
    let holder_pid = holder.backend_pid();

    // WHEN a regenerate has replaced the token but not committed yet, a request that looked the old token up
    // stores its pending agent, and the regenerate then commits
    run(&mut holder, "BEGIN");
    run(&mut holder, "SET LOCAL lock_timeout = '5s'");
    run(
        &mut holder,
        &format!("UPDATE tenants SET enrollment_token_hash='replaced' WHERE tenant_id={tenant}"),
    );
    {
        let store = Arc::clone(&store);
        let record = AgentRecord {
            agent_id: agent_id.clone(),
            tenant_id: tenant,
            ..AgentRecord::default()
        };
        stored.start(move || store.upsert_pending_agent(&record, &old));
    }
    let blocked = wait_until_blocked_by(&mut observer, waiter_pid, holder_pid) && stored.running();
    run(&mut holder, "COMMIT");
    let result = stored.get();

    // THEN the store waited for the regenerate, then found the token replaced and stored nothing
    assert!(blocked);
    assert_eq!(result.unwrap(), PendingWrite::TokenChanged);
    assert!(store.get_agent(&agent_id).unwrap().is_none());
}

#[test]
fn given_another_server_storing_the_same_new_agent_in_another_tenant_when_a_pending_agent_is_stored_then_it_waits_and_stores_nothing()
 {
    let schema = schema_or_skip!();
    // GIVEN tenant Acme and its token
    let (store, waiter_pid) = open_shared(&schema);
    let acme = store
        .create_tenant(&format!("racing-{}", unique_suffix()), 1)
        .unwrap()
        .expect("a free name");
    let token = store
        .get_enrollment_token(acme)
        .unwrap()
        .expect("every tenant has a token")
        .token;
    let agent_id = format!("racing-agent-{}", unique_suffix());
    // Declared before the side connections so they close (and release the lock) first if an assertion fails.
    let mut stored: BackgroundCall<Result<PendingWrite, StoreError>> = BackgroundCall::new();
    let mut holder = side_connection(&schema);
    let mut observer = side_connection(&schema);
    let holder_pid = holder.backend_pid();

    // WHEN another server has inserted the agent, pending in the global tenant with key K, but not committed, this
    // server stores it for Acme with key ATTACKER after reading no record, and the other server then commits
    run(&mut holder, "BEGIN");
    run(&mut holder, "SET LOCAL lock_timeout = '5s'");
    run(
        &mut holder,
        &format!(
            "INSERT INTO agents(agent_id,tenant_id,curve_public_key_z85,hostname) \
             VALUES('{agent_id}',{GLOBAL_TENANT_ID},'K','first')"
        ),
    );
    {
        let store = Arc::clone(&store);
        let record = AgentRecord {
            agent_id: agent_id.clone(),
            tenant_id: acme,
            curve_public_key_z85: "ATTACKER".to_string(),
            hostname: "second".to_string(),
            ..AgentRecord::default()
        };
        stored.start(move || store.upsert_pending_agent(&record, &token));
    }
    let blocked = wait_until_blocked_by(&mut observer, waiter_pid, holder_pid) && stored.running();
    run(&mut holder, "COMMIT");
    let result = stored.get();

    // THEN the store waited for the other insert, then found the record another tenant's and wrote nothing
    assert!(blocked);
    assert_eq!(result.unwrap(), PendingWrite::RecordChanged);
    let agent = store.get_agent(&agent_id).unwrap().expect("the other server's record");
    assert_eq!(agent.tenant_id, GLOBAL_TENANT_ID);
    assert_eq!(agent.curve_public_key_z85, "K");
    assert_eq!(agent.hostname, "first");
}
