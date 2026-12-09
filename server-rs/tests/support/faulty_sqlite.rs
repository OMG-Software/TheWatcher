//! A SQLite store on a file, with a second connection to the same file that
//! can make one kind of write fail: a trigger aborts it, as a full disk or a
//! failing device would, without touching the schema the store relies on.
//! [`FaultySqlite::repair`] drops the triggers again.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use thewatcher_server::store::{Store, make_store};

pub struct FaultySqlite {
    pub store: Arc<dyn Store>,
    raw: rusqlite::Connection,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

impl FaultySqlite {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("faulty.db");
        let store = make_store(
            "sqlite",
            &path.to_string_lossy(),
            &crate::support::initial_admin_password,
        )
        .expect("open the store");
        let raw = rusqlite::Connection::open(&path).expect("open a second connection");
        Self {
            store,
            raw,
            path,
            _dir: dir,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The second connection, for setting up rows the store API cannot.
    pub fn raw(&self) -> &rusqlite::Connection {
        &self.raw
    }

    /// Makes every `operation` (`INSERT`, `UPDATE` or `DELETE`) on `table`
    /// fail, until [`repair`](Self::repair).
    pub fn fail(&self, operation: &str, table: &str) {
        self.raw
            .execute_batch(&format!(
                "CREATE TRIGGER fault_{table}_{operation} BEFORE {operation} ON {table} \
                 BEGIN SELECT RAISE(ABORT, 'injected fault'); END;"
            ))
            .expect("install the fault");
    }

    /// Drops every fault installed by [`fail`](Self::fail).
    pub fn repair(&self) {
        let names: Vec<String> = self
            .raw
            .prepare("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'fault_%';")
            .expect("list the faults")
            .query_map([], |row| row.get(0))
            .expect("list the faults")
            .collect::<Result<_, _>>()
            .expect("read the faults");
        for name in names {
            self.raw
                .execute_batch(&format!("DROP TRIGGER {name};"))
                .expect("drop the fault");
        }
    }
}
