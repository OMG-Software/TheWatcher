//! RAII building blocks for the PostgreSQL store (port of
//! `server/postgres_raii.hpp`): an owning, self-healing connection handle, a
//! result handle and a transaction guard, over the raw libpq API of `pq-sys`.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::time::Duration;

use pq_sys::{
    ConnStatusType, ExecStatusType, PG_DIAG_SQLSTATE, PGconn, PGresult, PQclear, PQcmdTuples, PQerrorMessage, PQexec,
    PQexecParams, PQfinish, PQfreemem, PQgetisnull, PQgetvalue, PQnfields, PQntuples, PQreset, PQresultErrorField,
    PQresultErrorMessage, PQresultStatus, PQsetNoticeProcessor, PQstatus, PQunescapeBytea,
};
use thewatcher::text_safety::replace_invalid_utf8;

use crate::store::{StoreError, StoreResult};

/// SQLSTATE 23505 is unique_violation.
const SQLSTATE_UNIQUE_VIOLATION: &[u8] = b"23505";

/// Test seam: called with the SQL text just before each statement is sent
/// (after any reconnect, never for BEGIN/COMMIT/ROLLBACK). Lets a test cut the
/// connection while a statement or transaction is in flight. Unset, and so a
/// no-op, in production.
pub type StatementHook = Box<dyn FnMut(&str) + Send>;

/// Text libpq gave back (a `char*` it owns), made UTF-8: a message or a TEXT
/// value may hold bytes that are not.
fn text_of(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: libpq returns NUL-terminated strings it owns; the pointer was
    // checked for null and the bytes are copied before libpq can free them.
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    replace_invalid_utf8(bytes)
}

/// A buffer libpq allocated for the caller, freed with `PQfreemem` when
/// dropped.
struct LibpqBuffer {
    ptr: NonNull<u8>,
    length: usize,
}

impl LibpqBuffer {
    /// Owns `ptr` (`length` bytes); `None` when libpq returned null.
    fn new(ptr: *mut u8, length: usize) -> Option<Self> {
        NonNull::new(ptr).map(|ptr| Self { ptr, length })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: libpq allocated `length` bytes at `ptr`, which stay valid
        // until `drop` frees them.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.length) }
    }
}

impl Drop for LibpqBuffer {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from libpq and is freed exactly once, here.
        unsafe { PQfreemem(self.ptr.as_ptr().cast::<c_void>()) };
    }
}

/// The bytes of a BYTEA value in its text form, hex or escape, decoded by
/// libpq's `PQunescapeBytea`.
fn unescape_bytea(text: &CStr) -> StoreResult<Vec<u8>> {
    let mut length = 0_usize;
    // SAFETY: `text` is NUL-terminated. libpq returns a buffer of `length`
    // bytes it allocated, or null when it could not allocate one.
    let decoded = unsafe { PQunescapeBytea(text.as_ptr().cast(), &raw mut length) };
    let buffer =
        LibpqBuffer::new(decoded, length).ok_or_else(|| StoreError::failed("PQunescapeBytea: out of memory"))?;
    Ok(buffer.bytes().to_vec())
}

/// Something that cannot be sent as a libpq string (a NUL byte inside it).
fn c_string(text: &str, what: &str) -> StoreResult<CString> {
    CString::new(text).map_err(|_| StoreError::failed(format!("{what} contains a NUL byte")))
}

/// Owns a PGresult and clears it on drop.
pub struct PgResult {
    ptr: NonNull<PGresult>,
}

impl PgResult {
    pub fn status(&self) -> ExecStatusType {
        // SAFETY: `ptr` is a live result owned by `self`.
        unsafe { PQresultStatus(self.ptr.as_ptr()) }
    }

    fn error_message(&self) -> String {
        // SAFETY: `ptr` is a live result owned by `self`.
        text_of(unsafe { PQresultErrorMessage(self.ptr.as_ptr()) })
    }

    fn sqlstate(&self) -> Option<Vec<u8>> {
        // SAFETY: `ptr` is a live result owned by `self`.
        let field = unsafe { PQresultErrorField(self.ptr.as_ptr(), c_int::from(PG_DIAG_SQLSTATE)) };
        if field.is_null() {
            return None;
        }
        // SAFETY: libpq returns a NUL-terminated string owned by the result.
        Some(unsafe { CStr::from_ptr(field) }.to_bytes().to_vec())
    }

    /// Succeeds for a command or a row set. Otherwise fails with
    /// "`ctx`: message", as UniqueViolation for SQLSTATE 23505.
    pub fn check(self, ctx: &str) -> StoreResult<Self> {
        let status = self.status();
        if status == ExecStatusType::PGRES_COMMAND_OK || status == ExecStatusType::PGRES_TUPLES_OK {
            return Ok(self);
        }
        let message = format!("{ctx}: {}", self.error_message());
        if self.sqlstate().as_deref() == Some(SQLSTATE_UNIQUE_VIOLATION) {
            return Err(StoreError::UniqueViolation(message));
        }
        Err(StoreError::Failed(message))
    }

    /// Number of rows.
    pub fn rows(&self) -> usize {
        // SAFETY: `ptr` is a live result owned by `self`.
        usize::try_from(unsafe { PQntuples(self.ptr.as_ptr()) }).unwrap_or(0)
    }

    /// Number of columns.
    pub fn columns(&self) -> usize {
        // SAFETY: `ptr` is a live result owned by `self`.
        usize::try_from(unsafe { PQnfields(self.ptr.as_ptr()) }).unwrap_or(0)
    }

    fn position(row: usize, column: usize) -> Option<(c_int, c_int)> {
        Some((c_int::try_from(row).ok()?, c_int::try_from(column).ok()?))
    }

    pub fn is_null(&self, row: usize, column: usize) -> bool {
        let Some((row, column)) = Self::position(row, column) else {
            return true;
        };
        // SAFETY: `ptr` is a live result; libpq answers true for out-of-range cells.
        unsafe { PQgetisnull(self.ptr.as_ptr(), row, column) != 0 }
    }

    /// The NUL-terminated text of a cell, owned by the result; `None` for
    /// NULL or a cell out of range. Results are in text mode, so no cell holds
    /// a NUL before its end: a BYTEA cell is its escaped text form.
    fn value(&self, row: usize, column: usize) -> Option<*const c_char> {
        if self.is_null(row, column) {
            return None;
        }
        let (row, column) = Self::position(row, column)?;
        // SAFETY: `ptr` is a live result.
        let value = unsafe { PQgetvalue(self.ptr.as_ptr(), row, column) };
        (!value.is_null()).then_some(value.cast_const())
    }

    /// The raw bytes of a cell (without the terminating NUL); empty for NULL.
    fn raw(&self, row: usize, column: usize) -> &[u8] {
        let Some(value) = self.value(row, column) else {
            return &[];
        };
        // SAFETY: libpq returns a NUL-terminated string that lives as long as
        // the result, which the returned borrow of `self` keeps alive.
        unsafe { CStr::from_ptr(value) }.to_bytes()
    }

    /// TEXT cell; NULL is "". Bytes that are not UTF-8 become U+FFFD.
    pub fn text(&self, row: usize, column: usize) -> String {
        replace_invalid_utf8(self.raw(row, column))
    }

    fn number<T: std::str::FromStr>(&self, row: usize, column: usize, what: &str) -> StoreResult<Option<T>> {
        if self.is_null(row, column) {
            return Ok(None);
        }
        let text = self.text(row, column);
        text.trim()
            .parse::<T>()
            .map(Some)
            .map_err(|_| StoreError::failed(format!("unexpected {what} value from PostgreSQL: {text}")))
    }

    /// BIGINT cell; NULL is 0.
    pub fn int64(&self, row: usize, column: usize) -> StoreResult<i64> {
        Ok(self.number::<i64>(row, column, "integer")?.unwrap_or(0))
    }

    /// INTEGER cell; NULL is 0.
    pub fn int(&self, row: usize, column: usize) -> StoreResult<i32> {
        Ok(self.number::<i32>(row, column, "integer")?.unwrap_or(0))
    }

    /// DOUBLE PRECISION cell; NULL is 0.
    pub fn double(&self, row: usize, column: usize) -> StoreResult<f64> {
        Ok(self.number::<f64>(row, column, "floating point")?.unwrap_or(0.0))
    }

    /// BOOLEAN cell ("t"); NULL is false.
    pub fn boolean(&self, row: usize, column: usize) -> bool {
        matches!(self.raw(row, column).first(), Some(b't' | b'1'))
    }

    /// BYTEA cell; NULL is empty. The text the server sends depends on its
    /// `bytea_output` setting: the hex form (`\xABCD...`, the default) or the
    /// older escape form (octal escapes such as `\000`, `\\` for a
    /// backslash). libpq's `PQunescapeBytea` reads both; the C++ server read
    /// only the hex form and returned escape-form text undecoded.
    pub fn bytea(&self, row: usize, column: usize) -> StoreResult<Vec<u8>> {
        let Some(value) = self.value(row, column) else {
            return Ok(Vec::new());
        };
        // SAFETY: libpq returns a NUL-terminated string that lives as long as
        // the result, which `self` keeps alive for this call.
        unescape_bytea(unsafe { CStr::from_ptr(value) })
    }

    /// Rows affected by an INSERT, UPDATE or DELETE (the command tag's count).
    pub fn affected(&self) -> i32 {
        // SAFETY: `ptr` is a live result owned by `self`.
        let tuples = unsafe { PQcmdTuples(self.ptr.as_ptr()) };
        text_of(tuples).trim().parse().unwrap_or(0)
    }
}

impl Drop for PgResult {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from libpq, is owned by `self` and is cleared once.
        unsafe { PQclear(self.ptr.as_ptr()) };
    }
}

/// libpq hands NULL back when it cannot even build a result (out of memory).
fn wrap(raw: *mut PGresult) -> Option<PgResult> {
    NonNull::new(raw).map(|ptr| PgResult { ptr })
}

/// A parameter list for `Connection::exec_params`: `None` is SQL NULL.
pub type Params<'a> = &'a [Option<String>];

/// Not interested in server notices (see `Connection::open`).
unsafe extern "C" fn ignore_notice(_arg: *mut c_void, _message: *const c_char) {}

/// Owns a PGconn and keeps it usable. Statements run through `exec` and
/// `exec_params`, which first re-establish a dead connection (PQreset, a few
/// attempts), so a pgBouncer restart or a failover is survived without
/// restarting the server process.
///
/// Reconnect policy:
///  - Outside a transaction a connection found dead before a statement is
///    reset, then the statement runs.
///  - If the connection dies during a read-only statement (SELECT), the
///    statement is retried once on the fresh connection.
///  - A write that fails because the connection died is NOT retried: it may
///    already have been applied. It fails; the next call reconnects.
///  - Inside a transaction nothing is reset: the session state would be lost
///    mid-transaction. The call fails, the guard rolls back, and the next
///    call reconnects.
pub struct Connection {
    conn: NonNull<PGconn>,
    in_transaction: bool,
    statement_hook: Option<StatementHook>,
}

// SAFETY: a PGconn may be used from any one thread at a time, and the store
// wraps every connection in a mutex (`Synchronized`) so it never is used from
// two at once. The pointer is owned by `Connection` alone.
unsafe impl Send for Connection {}

impl Connection {
    /// Connects with `dsn`. PQconnectdb returns a handle even on failure; it is
    /// owned before the status check, so a failing connect cannot leak it. The
    /// session's default isolation level is then pinned to READ COMMITTED,
    /// whatever the DSN options, role or database settings say, so statements
    /// run outside a `Transaction` (single-statement writes such as the login's
    /// FOR SHARE insert) get the same lock-wait re-checks as those inside one.
    pub fn open(dsn: &str) -> StoreResult<Self> {
        let dsn = c_string(dsn, "the PostgreSQL connection string")?;
        // SAFETY: `dsn` is a NUL-terminated string that outlives the call.
        let raw = unsafe { pq_sys::PQconnectdb(dsn.as_ptr()) };
        let Some(conn) = NonNull::new(raw) else {
            return Err(StoreError::failed("PostgreSQL connect failed: out of memory"));
        };
        let mut connection = Self {
            conn,
            in_transaction: false,
            statement_hook: None,
        };
        // SAFETY: the pointer is a live connection.
        if unsafe { PQstatus(connection.conn.as_ptr()) } != ConnStatusType::CONNECTION_OK {
            return Err(StoreError::failed(format!(
                "PostgreSQL connect failed: {}",
                connection.error_message()
            )));
        }
        // The idempotent migrations (CREATE ... IF NOT EXISTS) raise a NOTICE
        // per object on every start; they are not worth printing to stderr.
        // SAFETY: the pointer is a live connection and the callback is a plain
        // function that ignores its arguments.
        unsafe { PQsetNoticeProcessor(connection.conn.as_ptr(), Some(ignore_notice), ptr::null_mut()) };
        // READ COMMITTED for statements outside a Transaction as well.
        if !connection.pin_isolation_level() {
            return Err(StoreError::failed(format!(
                "PostgreSQL isolation setup failed: {}",
                connection.error_message()
            )));
        }
        Ok(connection)
    }

    /// libpq's last error message for this connection.
    pub fn error_message(&self) -> String {
        // SAFETY: the pointer is a live connection.
        text_of(unsafe { PQerrorMessage(self.conn.as_ptr()) })
    }

    /// Process ID of the server backend serving this connection (PQbackendPID).
    pub fn backend_pid(&self) -> i32 {
        // SAFETY: the pointer is a live connection.
        unsafe { pq_sys::PQbackendPID(self.conn.as_ptr()) }
    }

    /// Test seam, see [`StatementHook`].
    pub fn set_statement_hook(&mut self, hook: Option<StatementHook>) {
        self.statement_hook = hook;
    }

    fn is_ok(&self) -> bool {
        // SAFETY: the pointer is a live connection.
        unsafe { PQstatus(self.conn.as_ptr()) == ConnStatusType::CONNECTION_OK }
    }

    /// Same contract as PQexec, plus reconnection. `ctx` names the caller in
    /// the error; a result that is not a command or a row set is an error.
    pub fn exec(&mut self, ctx: &str, sql: &str) -> StoreResult<PgResult> {
        let sql_c = c_string(sql, "SQL text")?;
        self.run(ctx, sql, |conn| {
            // SAFETY: `conn` is the live connection and `sql_c` a NUL-terminated string.
            unsafe { PQexec(conn, sql_c.as_ptr()) }
        })
    }

    /// Same contract as PQexecParams (text parameters, text results), plus
    /// reconnection.
    pub fn exec_params(&mut self, ctx: &str, sql: &str, params: Params<'_>) -> StoreResult<PgResult> {
        let sql_c = c_string(sql, "SQL text")?;
        let mut owned = Vec::with_capacity(params.len());
        for param in params {
            owned.push(match param {
                Some(text) => Some(c_string(text, "a SQL parameter")?),
                None => None,
            });
        }
        let values: Vec<*const c_char> = owned
            .iter()
            .map(|param| param.as_ref().map_or(ptr::null(), |text| text.as_ptr()))
            .collect();
        let count = c_int::try_from(values.len()).map_err(|_| StoreError::failed("too many SQL parameters"))?;
        self.run(ctx, sql, |conn| {
            // SAFETY: `conn` is the live connection; `sql_c` is NUL-terminated;
            // `values` holds `count` pointers, each null or a NUL-terminated
            // string kept alive by `owned`; no types, lengths or formats are
            // given, so libpq infers the types and reads the values as text.
            unsafe {
                PQexecParams(
                    conn,
                    sql_c.as_ptr(),
                    count,
                    ptr::null(),
                    values.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                )
            }
        })
    }

    /// Re-establishes the connection when it is bad: up to `attempts` resets
    /// with a short, growing pause. Fails when it stays down or when a
    /// transaction is open.
    pub fn ensure_connected(&mut self, attempts: u32) -> StoreResult<()> {
        if self.is_ok() {
            return Ok(());
        }
        if self.in_transaction {
            return Err(StoreError::failed(format!(
                "PostgreSQL connection lost inside a transaction: {}",
                self.error_message()
            )));
        }
        for attempt in 1..=attempts {
            // SAFETY: the pointer is a live connection.
            unsafe { PQreset(self.conn.as_ptr()) };
            // PQreset opens a fresh session, which forgets the pinned isolation level.
            if self.is_ok() && self.pin_isolation_level() {
                return Ok(());
            }
            if attempt < attempts {
                std::thread::sleep(Duration::from_millis(u64::from(100 * attempt)));
            }
        }
        Err(StoreError::failed(format!(
            "PostgreSQL reconnect failed: {}",
            self.error_message()
        )))
    }

    /// Pins the session's default isolation level to READ COMMITTED, whatever
    /// the DSN options, role or database settings say. Every new session needs
    /// it, so it runs after the first connect and after each PQreset. Returns
    /// false if the statement failed.
    fn pin_isolation_level(&mut self) -> bool {
        self.run_command("SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED")
    }

    /// Runs a command that returns no rows straight on the connection (no
    /// reconnect, no hook). Returns whether it succeeded; the result is always
    /// cleared.
    pub fn run_command(&mut self, sql: &str) -> bool {
        let Ok(sql) = CString::new(sql) else {
            return false;
        };
        // SAFETY: the pointer is a live connection and `sql` is NUL-terminated.
        let result = wrap(unsafe { PQexec(self.conn.as_ptr(), sql.as_ptr()) });
        result.is_some_and(|result| result.status() == ExecStatusType::PGRES_COMMAND_OK)
    }

    /// True for statements that are safe to repeat.
    fn is_read_only(sql: &str) -> bool {
        sql.trim_start()
            .as_bytes()
            .get(..6)
            .is_some_and(|head| head.eq_ignore_ascii_case(b"SELECT"))
    }

    fn run(&mut self, ctx: &str, sql: &str, call: impl Fn(*mut PGconn) -> *mut PGresult) -> StoreResult<PgResult> {
        self.ensure_connected(3)?;
        if let Some(hook) = self.statement_hook.as_mut() {
            hook(sql);
        }
        let mut result = wrap(call(self.conn.as_ptr()));
        if !self.is_ok() && !self.in_transaction && Self::is_read_only(sql) {
            drop(result);
            self.ensure_connected(3)?;
            result = wrap(call(self.conn.as_ptr()));
        }
        match result {
            Some(result) => result.check(ctx),
            None => Err(StoreError::failed(format!("{ctx}: {}", self.error_message()))),
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: the pointer is a live connection owned by `self`, finished once.
        unsafe { PQfinish(self.conn.as_ptr()) };
    }
}

/// Scope guard for a transaction. Unless `commit()` succeeds, drop rolls back;
/// it never fails, so an error in flight is not masked by a failing ROLLBACK
/// (for example on a dropped connection). It dereferences to the connection, so
/// the statements of the transaction run through it.
///
/// The isolation level is pinned to READ COMMITTED here as well as on the
/// Connection, so a transaction on a connection opened some other way (or one
/// whose default was changed with SET) still gets it. The store's
/// compare-and-swap updates and row locks rely on it: a statement that waits
/// for a row lock re-checks its WHERE against the newly committed row. Under
/// REPEATABLE READ or SERIALIZABLE the same wait ends in a serialization
/// failure instead.
pub struct Transaction<'a> {
    conn: &'a mut Connection,
    open: bool,
}

impl<'a> Transaction<'a> {
    pub fn begin(conn: &'a mut Connection) -> StoreResult<Self> {
        conn.ensure_connected(3)?; // reconnect before, never inside, a transaction
        if !conn.run_command("BEGIN ISOLATION LEVEL READ COMMITTED") {
            return Err(StoreError::failed(format!("BEGIN failed: {}", conn.error_message())));
        }
        conn.in_transaction = true;
        Ok(Self { conn, open: true })
    }

    /// If COMMIT fails the guard attempts a rollback as it drops.
    pub fn commit(mut self) -> StoreResult<()> {
        if !self.conn.run_command("COMMIT") {
            return Err(StoreError::failed(format!(
                "COMMIT failed: {}",
                self.conn.error_message()
            )));
        }
        self.open = false;
        self.conn.in_transaction = false;
        Ok(())
    }
}

impl Deref for Transaction<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.conn
    }
}

impl DerefMut for Transaction<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.open {
            self.conn.run_command("ROLLBACK");
            self.conn.in_transaction = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_bytea_text_in_the_hex_and_the_escape_form_when_unescaped_then_both_give_the_same_bytes() {
        // GIVEN the bytes 00 ff 80 5c 27 41 as `bytea_output=hex` and
        // `bytea_output=escape` send them, and the empty value in each form
        let expected = [0x00, 0xff, 0x80, 0x5c, 0x27, 0x41];

        // WHEN they are unescaped
        // THEN both forms give exactly those bytes
        assert_eq!(unescape_bytea(cr"\x00ff805c2741").unwrap(), expected);
        assert_eq!(unescape_bytea(cr"\000\377\200\\'A").unwrap(), expected);
        assert!(unescape_bytea(cr"\x").unwrap().is_empty());
        assert!(unescape_bytea(c"").unwrap().is_empty());
    }
}
