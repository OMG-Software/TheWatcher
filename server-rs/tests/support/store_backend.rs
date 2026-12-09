//! Runs one store scenario against every backend this build has (port of
//! `server_tests/store_test_backend.hpp`).
//!
//! The Catch2 suite built the same scenario list against SQLite and, when built
//! with `THEWATCHER_STORE_TEST_POSTGRES`, against PostgreSQL: the parity contract
//! of the `Store` interface. Here [`store_scenarios!`] turns each scenario into a
//! module named after it, with a `sqlite` test and, with the `postgres` feature,
//! a `postgres` test:
//!
//! ```ignore
//! store_scenarios! {
//!     given_an_empty_store_when_agents_are_listed_then_none_are_returned(store) {
//!         // GIVEN / WHEN / THEN, using `store: &dyn Store`
//!     }
//! }
//! ```
//!
//! The PostgreSQL test is skipped (it returns early) when no server is reachable;
//! `TestSchema::create` itself panics when `THEWATCHER_REQUIRE_POSTGRES=1`.

use std::any::Any;
use std::path::Path;

use thewatcher_server::store::sqlite::SqliteStore;
use thewatcher_server::store::{Store, Synchronized};

/// The store under test, plus whatever must outlive it (the PostgreSQL schema).
pub struct TestStore {
    // Declared first: dropped first, so the store is gone before its schema is.
    store: Box<dyn Store>,
    _schema: Option<Box<dyn Any>>,
}

impl TestStore {
    /// A private in-memory SQLite database.
    pub fn sqlite_memory() -> TestStore {
        TestStore {
            store: sqlite_store(":memory:"),
            _schema: None,
        }
    }

    /// A store in a private, throwaway PostgreSQL schema; `None` when no
    /// PostgreSQL server is available (the test is then skipped).
    #[cfg(feature = "postgres")]
    pub fn postgres() -> Option<TestStore> {
        let schema = super::postgres::TestSchema::create()?;
        let backend = thewatcher_server::store::postgres::PostgresStore::connect(
            &schema.dsn(),
            &crate::support::initial_admin_password,
        )
        .expect("connect to the test schema");
        Some(TestStore {
            store: Box::new(Synchronized::new(backend)),
            _schema: Some(Box::new(schema)),
        })
    }

    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }
}

/// A SQLite store (as `make_store("sqlite", path)` builds it) on `path`.
pub fn sqlite_store(path: &str) -> Box<dyn Store> {
    let backend = SqliteStore::open(path, &crate::support::initial_admin_password).expect("open the SQLite store");
    Box::new(Synchronized::new(backend))
}

/// The path of a database file `name` inside `dir`, as the string the store takes.
pub fn db_path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

/// Declares store scenarios; see the module docs. Each `name(store) { body }`
/// becomes `mod name` with a `sqlite` test and a `postgres` test.
#[allow(unused_macros)]
macro_rules! store_scenarios {
    ($( $name:ident ($store:ident) $body:block )*) => {
        $(
            mod $name {
                #[allow(unused_imports)]
                use super::*;

                fn scenario($store: &dyn thewatcher_server::store::Store) $body

                #[test]
                fn sqlite() {
                    let backend = $crate::support::store_backend::TestStore::sqlite_memory();
                    scenario(backend.store());
                }

                #[cfg(feature = "postgres")]
                #[test]
                fn postgres() {
                    let Some(backend) = $crate::support::store_backend::TestStore::postgres() else {
                        return;
                    };
                    scenario(backend.store());
                }
            }
        )*
    };
}

#[allow(unused_imports)]
pub(crate) use store_scenarios;
