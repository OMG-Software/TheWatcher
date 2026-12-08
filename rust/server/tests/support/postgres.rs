//! Shared helpers for the PostgreSQL store tests (port of
//! `server_tests/postgres_test_support.hpp` and `server_tests/postgres_dsn.hpp`).
//!
//! Server selection: `THEWATCHER_POSTGRES_TEST_DSN`. When it is unset, or no
//! server answers, tests skip with a note on stderr (local developers usually
//! have no server); with `THEWATCHER_REQUIRE_POSTGRES=1` (set in CI) they fail
//! instead, so a broken CI service can never turn the suite into a silent
//! pass. Every test gets its own schema, so tests are isolated and safe to
//! re-run on a used database.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use thewatcher_server::store::postgres::raii::Connection;

/// The DSN of the test server, when one is configured.
pub fn postgres_test_dsn() -> Option<String> {
    std::env::var("THEWATCHER_POSTGRES_TEST_DSN")
        .ok()
        .filter(|dsn| !dsn.is_empty())
}

/// CI sets `THEWATCHER_REQUIRE_POSTGRES=1`: an unavailable server then fails
/// the test instead of skipping it.
pub fn postgres_required() -> bool {
    std::env::var("THEWATCHER_REQUIRE_POSTGRES").is_ok_and(|value| value == "1")
}

/// Probes the server once. `None` when it is reachable, otherwise why it is not.
fn probe_error() -> &'static Option<String> {
    static ERROR: OnceLock<Option<String>> = OnceLock::new();
    ERROR.get_or_init(|| {
        let Some(dsn) = postgres_test_dsn() else {
            return Some("THEWATCHER_POSTGRES_TEST_DSN is not set".to_string());
        };
        Connection::open(&dsn).err().map(|error| error.to_string())
    })
}

/// True when the PostgreSQL tests can run. Otherwise prints why the test is
/// skipped and returns false, or panics when PostgreSQL is required.
pub fn postgres_available() -> bool {
    let Some(error) = probe_error() else {
        return true;
    };
    let message = format!(
        "PostgreSQL is not reachable ({error}). Set THEWATCHER_POSTGRES_TEST_DSN to run the PostgreSQL tests; \
         see docs/development.md."
    );
    assert!(!postgres_required(), "THEWATCHER_REQUIRE_POSTGRES=1 but {message}");
    eprintln!("SKIPPED: {message}");
    false
}

/// Runs one statement on a fresh connection (setup, teardown, fault injection).
pub fn run_sql(sql: &str) -> Result<(), String> {
    let dsn = postgres_test_dsn().ok_or("THEWATCHER_POSTGRES_TEST_DSN is not set")?;
    let mut conn = Connection::open(&dsn).map_err(|error| error.to_string())?;
    conn.exec("run_sql", sql)
        .map(|_| ())
        .map_err(|error| format!("run_sql failed: {error}"))
}

/// Runs a query that returns one value and returns it as text ("" for no row or NULL).
pub fn query_scalar(sql: &str) -> String {
    let Some(dsn) = postgres_test_dsn() else {
        return String::new();
    };
    let Ok(mut conn) = Connection::open(&dsn) else {
        return String::new();
    };
    match conn.exec("query_scalar", sql) {
        Ok(res) if res.rows() > 0 => res.text(0, 0),
        _ => String::new(),
    }
}

// ── DSN builders ──────────────────────────────────────────────────────────────

fn is_uri(dsn: &str) -> bool {
    dsn.starts_with("postgresql://") || dsn.starts_with("postgres://")
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Single-quotes a keyword/value item when it holds whitespace, quotes or
/// backslashes, escaping the latter two.
fn quote_keyword_value(value: &str) -> String {
    if !value.is_empty() && !value.contains([' ', '\t', '\'', '\\']) {
        return value.to_string();
    }
    let mut out = String::from("'");
    for c in value.chars() {
        if c == '\'' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// Returns `dsn` with `key=value` added, in the DSN's own syntax: a keyword/
/// value string gets a (quoted if needed) keyword, a postgresql:// URI gets a
/// URL-encoded query parameter and keeps any existing query. Mixing the two
/// forms is not a valid libpq connection string.
pub fn dsn_with_param(dsn: &str, key: &str, value: &str) -> String {
    let dsn = dsn.trim_end_matches(' ');
    if !is_uri(dsn) {
        return format!("{dsn} {key}={}", quote_keyword_value(value));
    }
    let separator = if dsn.contains('?') { '&' } else { '?' };
    format!("{dsn}{separator}{key}={}", percent_encode(value))
}

/// Pins the connection to `schema` through the search_path startup option.
pub fn dsn_with_search_path(dsn: &str, schema: &str) -> String {
    dsn_with_param(dsn, "options", &format!("-csearch_path={schema}"))
}

// ── Test schema ───────────────────────────────────────────────────────────────

/// A uniquely named schema created on construction and dropped (CASCADE) on
/// drop. `dsn()` selects it through search_path, which is also how an operator
/// would put the store in a non-public schema.
pub struct TestSchema {
    name: String,
}

impl TestSchema {
    /// Creates a fresh schema, or `None` when the test must skip because no
    /// server is available (see [`postgres_available`]).
    pub fn create() -> Option<Self> {
        if !postgres_available() {
            return None;
        }
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        let name = format!(
            "tw_test_{}_{}_{}",
            std::process::id(),
            nanos % 1_000_000,
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        run_sql(&format!("CREATE SCHEMA {name}")).unwrap_or_else(|error| panic!("{error}"));
        Some(Self { name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// DSN of the test server with search_path pinned to this schema.
    pub fn dsn(&self) -> String {
        let base = postgres_test_dsn().unwrap_or_default();
        dsn_with_search_path(&base, &self.name)
    }

    /// As [`dsn`](Self::dsn), with `application_name` set, which tags the
    /// connection so a test can find and terminate it.
    pub fn dsn_for_application(&self, application_name: &str) -> String {
        dsn_with_param(&self.dsn(), "application_name", application_name)
    }
}

impl Drop for TestSchema {
    fn drop(&mut self) {
        // Best effort: a schema that cannot be dropped is left for the next run.
        let _ = run_sql(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.name));
    }
}
