//! The server's storage boundary (port of `server/store.hpp` and
//! `server/store_synchronized.hpp`).
//!
//! Two backends implement [`Backend`]: [`sqlite::SqliteStore`] (the default)
//! and [`postgres::PostgresStore`] (`DB_TYPE=postgres`). A backend owns one
//! database connection and takes `&mut self`, so it cannot be shared between
//! threads by mistake. [`make_store`] wraps it in [`Synchronized`], which
//! implements [`Store`] (`&self`) by holding one mutex for the whole of every
//! call: a transaction lives inside one call, so no other call can run inside
//! it. Both traits are generated from the one method list below, so a method
//! added to one is in the other and in the forwarder: a new method cannot
//! forget the lock.
//!
//! Contract (docs/architecture.md, "Store threading and transactions"):
//! - A method that writes more than one row or statement is atomic: it runs
//!   in the backend's transaction guard, which rolls back unless committed.
//! - Read paths return an error on a database error; "no rows" is only ever a
//!   successful, empty result.
//! - Never rewrite a whole agent row from a snapshot: use the narrow setters.
//!   `upsert_agent` is for enrollment (and test fixtures) only.

use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use thewatcher::collector_config::CollectorConfig;
use thewatcher::limits::{COLLECTION_INTERVAL_RANGE, in_range};

use crate::access::{GLOBAL_TENANT_ID, Level};
use crate::dsn_redaction::redact_dsn;
use crate::sodium;

#[cfg(feature = "postgres")]
pub mod postgres;
pub mod sqlite;

/// Rows returned by `get_metrics_in_window` when the caller gives no other
/// limit: 24 h of 30 s samples. The newest rows win, on every backend.
pub const METRICS_WINDOW_LIMIT: i32 = 2880;

/// Rows deleted per statement by `prune_metrics_before`.
pub const PRUNE_BATCH_ROWS: i32 = 5000;

/// Returned by the account and membership changes when the change would leave
/// the tenant's admin group with no enabled member (ADR-0019). Distinct from 0
/// (unknown or built-in user).
pub const LAST_ADMIN: i32 = -1;

/// Returned when a change targets a user or group of another tenant than the
/// caller's.
pub const OUT_OF_SCOPE: i32 = -2;

/// Returned by `remove_group_member` when viewer is the user's only group: a
/// user is never in no group, so it cannot be taken away (ADR-0019).
pub const ONLY_GROUP: i32 = -3;

/// Returned by `remove_group_member` for the built-in admin leaving the global
/// tenant's admin group, which it never does (ADR-0019).
pub const BUILT_IN_ADMIN: i32 = -4;

/// Returned by `rename_tenant` when another tenant has the name.
pub const NAME_TAKEN: i32 = -5;

/// Returned by `set_tenant_suspended` and `delete_tenant` for the global
/// tenant, which is never suspended or deleted (ADR-0018).
pub const BUILT_IN_TENANT: i32 = -6;

/// Returned by `delete_tenant` for a tenant that is not suspended or still has
/// agents: they are deleted first, on their own (ADR-0018).
pub const TENANT_IN_USE: i32 = -7;

/// What `create_tenant_with_admin` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewTenant {
    Created {
        tenant_id: i64,
        admin_user_id: i64,
    },
    /// Another tenant has the name; nothing was created.
    NameTaken,
    /// The admin's login is taken, by its lower case, anywhere on the server;
    /// nothing was created.
    LoginTaken,
}

/// Why the store refuses a database that an earlier release made (ADR-0023):
/// 0.13.0 starts from an empty database and never migrates one that has no
/// tenants.
pub const EARLIER_DATABASE: &str = "This database was made by a TheWatcher release before 0.13.0, which had no tenants. 0.13.0 does not migrate it: point the server at an empty database (a new SQLite path, or an empty PostgreSQL database or schema). See docs/adr/0023-the-multi-tenant-release-starts-from-an-empty-database.md.";

/// The schema version this build makes and reads, kept in `server_settings`
/// under [`SCHEMA_VERSION_SETTING`]. The first multi-tenant builds wrote no
/// version: their databases count as version 1 and are refused. Version 2 had
/// no enrollment tokens (they were in the server config); version 3 keeps one
/// per tenant (ADR-0021); version 4 keeps each tenant's settings in
/// `tenant_settings` (ADR-0018).
pub const SCHEMA_VERSION: i64 = 4;

/// The keys a tenant keeps for itself in `tenant_settings` (ADR-0018). Every
/// other setting, retention among them, is the whole server's and lives in
/// `server_settings`.
pub const TENANT_SETTING_KEYS: &[&str] = &[
    "notifications.webhook_url",
    "escalation_timeout_seconds",
    "offline_after_seconds",
    "reports.enabled",
    "reports.schedule",
    "reports.hour",
    "reports.day_of_week",
    "reports.webhook_url",
    "reports.last_sent_ms",
];

/// The `server_settings` key that holds the schema version.
pub const SCHEMA_VERSION_SETTING: &str = "schema_version";

/// The refusal for a multi-tenant database an earlier build made.
pub const OLDER_SCHEMA: &str = "This database was made by an earlier build of TheWatcher 0.13.0, before its schema was final. It is not migrated: point the server at an empty database (a new SQLite path, or an empty PostgreSQL database or schema). See docs/adr/0023-the-multi-tenant-release-starts-from-an-empty-database.md.";

/// The refusal for a database a newer release made.
pub const NEWER_SCHEMA: &str = "This database was made by a newer TheWatcher release, and this release cannot read it. Run the release that made it, or point this one at an empty database.";

/// The refusal for a database no server has set up yet, from a command that
/// only reads one (`--print-enrollment-token`).
pub const UNSET_DATABASE: &str = "This database has not been set up yet: start the server on it once, then try again.";

/// What a database already holds, judged before anything is written to it
/// (ADR-0023). A database this build refuses is an error instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExistingSchema {
    /// No tables yet: a new database.
    Empty,
    /// This build's multi-tenant schema.
    Current,
}

/// Whether a database whose `server_settings` holds `stored` (None when the
/// key or the table is missing) may be opened: Err carries the refusal.
pub(crate) fn check_schema_version(stored: Option<&str>) -> StoreResult<()> {
    match stored.and_then(|value| value.trim().parse::<i64>().ok()) {
        Some(SCHEMA_VERSION) => Ok(()),
        Some(newer) if newer > SCHEMA_VERSION => Err(StoreError::failed(NEWER_SCHEMA)),
        _ => Err(StoreError::failed(OLDER_SCHEMA)),
    }
}

/// Milliseconds since the Unix epoch, for rows the store creates on its own
/// (the global tenant at bootstrap).
pub(crate) fn store_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
}

/// A storage failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// A write violated a UNIQUE or PRIMARY KEY constraint (for example a
    /// second user with the same name), so the API can answer 409 instead of
    /// treating it as a server fault.
    #[error("{0}")]
    UniqueViolation(String),
    /// Any other database or runtime failure.
    #[error("{0}")]
    Failed(String),
}

impl StoreError {
    pub fn failed(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone, PartialEq)]
pub struct AgentRecord {
    pub agent_id: String,
    /// The tenant the agent belongs to. Set when the agent enrolls and never
    /// changed afterwards.
    pub tenant_id: i64,
    pub hostname: String,
    pub platform: String,
    pub curve_public_key_z85: String,
    /// Address the server last saw this agent connect from (the TCP peer, so
    /// the NAT or proxy address when one sits in between). Empty until known.
    pub ip_address: String,
    pub approved: bool,
    pub rejected: bool,
    pub connected: bool,
    pub maintenance: bool,
    pub maintenance_reason: String,
    pub maintenance_until: i64,
    pub collection_interval: i32,
    pub heartbeat_interval: i32,
    pub process_limit: i32,
    pub first_seen: i64,
    pub last_seen: i64,
    pub cpu_warning_pct_of_avg: f64,
    pub cpu_degraded_pct_of_avg: f64,
    pub cpu_critical_pct_of_avg: f64,
    pub memory_warning_pct_of_avg: f64,
    pub memory_degraded_pct_of_avg: f64,
    pub memory_critical_pct_of_avg: f64,
    pub disk_warning_pct_of_avg: f64,
    pub disk_degraded_pct_of_avg: f64,
    pub disk_critical_pct_of_avg: f64,
    pub network_warning_pct_of_avg: f64,
    pub network_degraded_pct_of_avg: f64,
    pub network_critical_pct_of_avg: f64,
    pub collector_config: CollectorConfig,
    pub description: String,
    pub runbook_markdown: String,
}

impl AgentRecord {
    /// The collection interval for the agent to keep. Agents refuse a whole
    /// configuration over an interval out of range, so the default stands in
    /// for one; the API does not store such an interval.
    pub fn valid_collection_interval(&self) -> i32 {
        if in_range(i64::from(self.collection_interval), COLLECTION_INTERVAL_RANGE) {
            self.collection_interval
        } else {
            Self::default().collection_interval
        }
    }
}

impl Default for AgentRecord {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            tenant_id: GLOBAL_TENANT_ID,
            hostname: String::new(),
            platform: String::new(),
            curve_public_key_z85: String::new(),
            ip_address: String::new(),
            approved: false,
            rejected: false,
            connected: false,
            maintenance: false,
            maintenance_reason: String::new(),
            maintenance_until: 0,
            collection_interval: 30,
            heartbeat_interval: 5,
            process_limit: 25,
            first_seen: 0,
            last_seen: 0,
            cpu_warning_pct_of_avg: 125.0,
            cpu_degraded_pct_of_avg: 150.0,
            cpu_critical_pct_of_avg: 200.0,
            memory_warning_pct_of_avg: 125.0,
            memory_degraded_pct_of_avg: 150.0,
            memory_critical_pct_of_avg: 200.0,
            disk_warning_pct_of_avg: 125.0,
            disk_degraded_pct_of_avg: 150.0,
            disk_critical_pct_of_avg: 200.0,
            network_warning_pct_of_avg: 125.0,
            network_degraded_pct_of_avg: 150.0,
            network_critical_pct_of_avg: 200.0,
            collector_config: CollectorConfig::default(),
            description: String::new(),
            runbook_markdown: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct MetricsRow {
    pub agent_id: String,
    pub timestamp_ms: i64,
    /// CBOR-encoded `SystemMetrics` payload (the wire format).
    pub metrics_cbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GroupRecord {
    pub group_id: i64,
    pub tenant_id: i64,
    /// The level the group gives; its name is the level's name.
    pub level: Level,
}

impl GroupRecord {
    pub fn name(&self) -> &'static str {
        self.level.name()
    }
}

/// A tenant (ADR-0018): everything a user can see belongs to exactly one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TenantRecord {
    pub tenant_id: i64,
    pub name: String,
    /// The global tenant, whose users reach every tenant.
    pub is_global: bool,
    /// A suspended tenant's users cannot sign in.
    pub suspended: bool,
    pub created_at: i64,
    /// How many agents and users it has, read with the tenant.
    pub agent_count: i64,
    pub user_count: i64,
}

/// The published password that releases before ADR-0016 gave the built-in
/// `thewatcher` account. It is never a credential here: it is only compared
/// against, to refuse it. A new database never gets it, as its first password
/// or as a new one, and an older database's account that still has it gets no
/// session: signing in with it must also set a new password (ADR-0014).
pub const DEFAULT_ADMIN_PASSWORD: &str = "look_at_me";

/// `server_settings` key: the hash the built-in admin was created with
/// (ADR-0016). While the account still has exactly this hash, its password is
/// the first one, and a sign-in must replace it. Any new password gets a new
/// salt, so the two stop matching whichever route changes it.
pub const INITIAL_ADMIN_PASSWORD_HASH_SETTING: &str = "initial_admin_password_hash";

/// Where a new database's built-in admin gets its first password (ADR-0016).
/// Asked only when the store creates the account, inside the bootstrap
/// transaction: an error stops the store from opening and creates nothing.
pub type InitialAdminPassword<'a> = &'a dyn Fn() -> anyhow::Result<String>;

/// The hash a new database's built-in admin is created with, of the password
/// `initial_admin_password` gives. The published default is refused: no new
/// database gets it.
pub(crate) fn hash_initial_admin_password(initial_admin_password: InitialAdminPassword<'_>) -> StoreResult<String> {
    let password = initial_admin_password().map_err(|error| {
        StoreError::failed(format!(
            "Cannot get the first password of the built-in admin thewatcher: {error:#}"
        ))
    })?;
    if password == DEFAULT_ADMIN_PASSWORD {
        return Err(StoreError::failed(
            "The first password of the built-in admin thewatcher cannot be the published default one",
        ));
    }
    sodium::hash_password(&password).map_err(|_| StoreError::failed("Unable to hash the first admin password"))
}

/// How many random bytes an enrollment token has: 48 hex characters, the
/// form `--init-config` used to write into the server config.
pub const ENROLLMENT_TOKEN_BYTES: usize = 24;

/// A tenant's enrollment token and when it was made (ADR-0021). Shown to the
/// tenant's admins, who copy it into install scripts, so it is kept readable;
/// lookups use its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentToken {
    pub token: String,
    pub created_at: i64,
}

/// The tenant an enrollment token belongs to, as enrollment needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollmentTenant {
    pub tenant_id: i64,
    /// A suspended tenant's token enrolls nothing.
    pub suspended: bool,
}

/// What [`Store::upsert_pending_agent`] did with a pending record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingWrite {
    /// The record was written.
    Stored,
    /// The token is no longer the tenant's, or the tenant is suspended.
    /// Nothing was written.
    TokenChanged,
    /// The agent's stored record is no longer a pending record that this one
    /// may update: it belongs to another tenant, was approved or rejected, or
    /// holds another public key. Nothing was written.
    RecordChanged,
}

/// The hash an enrollment token is stored and looked up by: libsodium's
/// generic hash, in hex.
pub fn enrollment_token_hash(token: &str) -> StoreResult<String> {
    sodium::generic_hash_hex(token.as_bytes()).map_err(|error| StoreError::failed(error.to_string()))
}

/// A new random enrollment token and its hash.
pub(crate) fn new_enrollment_token() -> StoreResult<(String, String)> {
    let token = sodium::random_hex(ENROLLMENT_TOKEN_BYTES).map_err(|error| StoreError::failed(error.to_string()))?;
    let hash = enrollment_token_hash(&token)?;
    Ok((token, hash))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserRecord {
    pub user_id: i64,
    pub tenant_id: i64,
    /// What the user signs in with: an email address, or `thewatcher` for the
    /// built-in admin (ADR-0020). Stored as typed; unique by its lower case.
    pub login: String,
    pub password_hash: String,
    /// The highest of the user's groups, read with the user.
    pub level: Level,
    pub built_in: bool,
    pub disabled: bool,
    /// The next sign-in must set a new password: someone else chose this
    /// one (a new tenant's first admin, ADR-0018). Any password change clears it.
    pub password_change_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionRecord {
    /// The raw token. Stores keep only its SHA-256 (`session_token`); a
    /// session read back carries the token it was looked up with.
    pub token: String,
    pub user_id: i64,
    /// Read with the session; not stored in it.
    pub login: String,
    /// The tenant the request acts in. A session read from the store holds the
    /// user's own; the API moves it to the tenant a global user names in the
    /// tenant header (ADR-0018), so every tenant check reads this field.
    pub tenant_id: i64,
    /// The user's own tenant, read with the session; the tenant header never
    /// changes it.
    pub user_tenant_id: i64,
    /// Whether the user's own tenant is the global one, read with the session.
    pub global: bool,
    /// The highest of the user's groups, read with the session, so a change
    /// of groups applies to the next request.
    pub level: Level,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Milliseconds since the Unix epoch, read afresh on every call, for a store
/// operation that must judge expiry at the moment it acts rather than when the
/// request arrived.
pub type WallClock<'a> = &'a (dyn Fn() -> i64 + Sync);

/// Outcome of `update_user_password_if_current_and_revoke_sessions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordChangeStatus {
    /// Hash replaced, sessions revoked.
    Changed,
    /// No such user.
    UserNotFound,
    /// The stored hash is no longer the expected one; nothing changed.
    PasswordChanged,
    /// The user was disabled or the caller's session is gone; nothing changed.
    SessionEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordChangeResult {
    pub status: PasswordChangeStatus,
    /// Sessions revoked, meaningful for `Changed`.
    pub revoked: i32,
}

/// The current status of one indicator of one agent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IndicatorStatusRow {
    pub agent_id: String,
    pub indicator: String,
    pub new_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatusHistoryRow {
    pub id: i64,
    pub agent_id: String,
    pub indicator: String,
    pub old_status: String,
    pub new_status: String,
    pub message: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlertRecord {
    pub alert_id: i64,
    pub agent_id: String,
    pub indicator: String,
    pub old_status: String,
    pub new_status: String,
    pub message: String,
    pub created_at: i64,
    pub acknowledged_by: String,
    pub acknowledged_at: i64,
    pub deleted_at: i64,
    pub note: String,
    pub escalated_at: i64,
    /// Resolved from the runbooks table when the alert is created.
    pub runbook_url: String,
    pub runbook_markdown: String,
}

/// Keyset cursor into the newest-first alert list (ORDER BY created_at DESC,
/// alert_id DESC): the position of the last alert a client has already seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AlertCursor {
    pub created_at: i64,
    pub alert_id: i64,
}

/// Filter for `query_alerts`. Filtering, the tenant and paging are done
/// in the database, so a request costs one query however many alerts exist.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlertQuery {
    /// Also return archived (soft-deleted) alerts.
    pub include_deleted: bool,
    /// Only alerts that nobody has acknowledged.
    pub unacknowledged_only: bool,
    /// > 0: only alerts of this tenant's agents.
    pub tenant_id: i64,
    /// Non-empty: only these ids (unknown ids simply do not match).
    pub alert_ids: Vec<i64>,
    /// <= 0: no limit.
    pub limit: i32,
    pub offset: i64,
    /// Only alerts strictly after this point in the list order, i.e.
    /// (created_at, alert_id) < (before.created_at, before.alert_id). Unlike
    /// offset it stays correct when alerts are added, acknowledged or archived
    /// between two requests.
    pub before: Option<AlertCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaintenanceWindowRecord {
    pub window_id: i64,
    pub tenant_id: i64,
    /// '*' for all agents of the tenant.
    pub agent_id: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub reason: String,
    pub created_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SilenceRecord {
    pub silence_id: i64,
    pub tenant_id: i64,
    /// '*' for all agents of the tenant.
    pub agent_id: String,
    /// '*' for all indicators.
    pub indicator: String,
    pub reason: String,
    pub until_ms: i64,
    pub created_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingStatusRecord {
    pub agent_id: String,
    pub indicator: String,
    /// The status being confirmed; for `logins`, who is known to be logged in, as JSON.
    pub target_status: String,
    pub count: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogMatchRecord {
    pub match_id: i64,
    pub agent_id: String,
    pub indicator_name: String,
    pub path: String,
    pub matched_line: String,
    pub severity: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunbookRecord {
    pub runbook_id: i64,
    pub tenant_id: i64,
    /// Empty for a runbook that applies to every agent of the tenant.
    pub agent_id: String,
    /// Exact name like "cpu", or "*" to match any indicator.
    pub indicator: String,
    /// "yellow", "amber", "red".
    pub status: String,
    pub url: String,
    pub markdown: String,
    pub notes: String,
    pub created_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ViewRecord {
    pub view_id: i64,
    pub tenant_id: i64,
    pub name: String,
    pub owner_user_id: i64,
    /// Populated on read.
    pub owner_login: String,
    /// Visible to the whole tenant; otherwise to its owner only.
    pub is_public: bool,
    /// Stored as JSON in config_json.
    pub agent_ids: Vec<String>,
    pub created_at: i64,
}

/// Everything the configure-modal save changes on one agent. Applied by
/// `save_agent_configuration` in a single transaction.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentConfigUpdate {
    pub collection_interval: i32,
    pub heartbeat_interval: i32,
    pub process_limit: i32,
    pub collector_config: CollectorConfig,
    /// `None` keeps the stored runbook.
    pub runbook_markdown: Option<String>,
}

impl Default for AgentConfigUpdate {
    fn default() -> Self {
        Self {
            collection_interval: 30,
            heartbeat_interval: 5,
            process_limit: 25,
            collector_config: CollectorConfig::default(),
            runbook_markdown: None,
        }
    }
}

/// Declares the storage interface once and generates from it:
/// - [`Backend`]: what a database backend implements (`&mut self`);
/// - [`Store`]: what the rest of the server calls (`&self`, thread safe);
/// - the [`Synchronized`] forwarder, which takes the lock around each call.
macro_rules! store_interface {
    ($(
        $(#[$doc:meta])*
        fn $name:ident(&self $(, $arg:ident: $ty:ty)* $(,)?) -> $ret:ty;
    )*) => {
        /// A database backend. One connection, used by one thread at a time:
        /// share it through [`Synchronized`] (see [`make_store`]).
        pub trait Backend: Send {
            $(
                $(#[$doc])*
                fn $name(&mut self $(, $arg: $ty)*) -> $ret;
            )*
        }

        /// The storage interface the server uses, safe to share between
        /// threads (HTTP workers, the server thread, the status engine).
        pub trait Store: Send + Sync {
            $(
                $(#[$doc])*
                fn $name(&self $(, $arg: $ty)*) -> $ret;
            )*

            /// Whether every call takes the store's one lock, so calls run one
            /// at a time ([`Synchronized`]). Test seam: it lets a test prove
            /// that [`make_store`] wraps every backend.
            fn is_synchronized(&self) -> bool {
                false
            }
        }

        impl<B: Backend> Store for Synchronized<B> {
            $(
                fn $name(&self $(, $arg: $ty)*) -> $ret {
                    let mut inner = self.lock_for_call(stringify!($name));
                    inner.$name($($arg),*)
                }
            )*

            fn is_synchronized(&self) -> bool {
                true
            }
        }
    };
}

store_interface! {
    fn upsert_agent(&self, rec: &AgentRecord) -> StoreResult<()>;
    fn get_agent(&self, agent_id: &str) -> StoreResult<Option<AgentRecord>>;
    fn list_agents(&self) -> StoreResult<Vec<AgentRecord>>;
    fn list_approved_agents(&self) -> StoreResult<Vec<AgentRecord>>;
    fn list_pending_agents(&self) -> StoreResult<Vec<AgentRecord>>;
    /// How many of the tenant's agents are pending (neither approved nor
    /// rejected): each tenant holds at most 1,000 (ADR-0021).
    fn count_pending_agents(&self, tenant_id: i64) -> StoreResult<i64>;
    fn approve_agent(&self, agent_id: &str) -> StoreResult<()>;
    /// Rejects a pending agent. Returns false, changing nothing, when the agent
    /// is unknown or not pending (already approved or rejected).
    fn reject_agent(&self, agent_id: &str) -> StoreResult<bool>;
    /// Approves a pending agent. Returns false, changing nothing, when the
    /// agent is unknown or no longer pending (already approved or rejected).
    fn approve_pending_agent(&self, agent_id: &str) -> StoreResult<bool>;
    /// Removes the agent and, in one transaction, everything keyed to its id
    /// without a foreign key: its silences, maintenance windows and
    /// agent-scoped runbooks, and its id in views. A re-enrolled agent with the
    /// same id then starts clean.
    fn delete_agent(&self, agent_id: &str) -> StoreResult<()>;
    fn mark_agents_offline_before(&self, cutoff_ms: i64) -> StoreResult<()>;
    /// Marks one agent disconnected. Used by the per-agent offline check (#46).
    fn mark_agent_offline(&self, agent_id: &str) -> StoreResult<()>;
    fn set_agent_maintenance(&self, agent_id: &str, maintenance: bool, reason: &str, until_ms: i64) -> StoreResult<()>;
    /// Puts an agent in maintenance and clears its active alerts (as
    /// `clear_active_alerts_for_agent`) in one transaction: a failure leaves
    /// the agent out of maintenance with its alerts open, so the whole step can
    /// be retried.
    fn enter_agent_maintenance(&self, agent_id: &str, reason: &str, until_ms: i64, cleared_at: i64) -> StoreResult<()>;
    fn set_agent_thresholds(&self, rec: &AgentRecord) -> StoreResult<()>;
    fn set_agent_collector_config(&self, agent_id: &str, config: &CollectorConfig) -> StoreResult<()>;
    /// Narrow update of last_seen, connected and (when not empty) the peer
    /// address the frame came from; an empty `ip_address` leaves the stored
    /// address alone. Cannot revert a concurrent change to any other column.
    fn touch_agent(&self, agent_id: &str, last_seen_ms: i64, connected: bool, ip_address: &str) -> StoreResult<()>;
    fn set_agent_collection_interval(&self, agent_id: &str, seconds: i32) -> StoreResult<()>;
    fn set_agent_heartbeat_interval(&self, agent_id: &str, seconds: i32) -> StoreResult<()>;
    fn set_agent_process_limit(&self, agent_id: &str, limit: i32) -> StoreResult<()>;
    /// Applies the whole configure-modal save atomically (intervals, process
    /// limit, collector config, optional runbook). Returns false, having
    /// changed nothing, when the agent does not exist. Fails, having changed
    /// nothing, when any part fails.
    fn save_agent_configuration(&self, agent_id: &str, update: &AgentConfigUpdate) -> StoreResult<bool>;

    /// Creates a tenant with its three groups in one transaction, and returns
    /// its id, or `None` when a tenant with this name already exists.
    fn create_tenant(&self, name: &str, created_at: i64) -> StoreResult<Option<i64>>;
    fn get_tenant(&self, tenant_id: i64) -> StoreResult<Option<TenantRecord>>;
    /// Whether tenant `tenant_id` is suspended, or `None` when there is no
    /// such tenant: one read by primary key, for the checks the data plane and
    /// command admission make on every frame and command. Unlike `get_tenant`
    /// it counts none of the tenant's agents and users.
    fn tenant_suspended(&self, tenant_id: i64) -> StoreResult<Option<bool>>;
    fn list_tenants(&self) -> StoreResult<Vec<TenantRecord>>;
    /// Creates a tenant with its three groups and its first admin, who must
    /// change the password at the first sign-in, in one transaction
    /// (ADR-0018). Creates nothing when the name or the login is taken.
    fn create_tenant_with_admin(
        &self,
        name: &str,
        admin_login: &str,
        password_hash: &str,
        created_at: i64,
    ) -> StoreResult<NewTenant>;
    /// The tenant's enrollment token; `None` for an unknown tenant. Every
    /// tenant gets one when it is created (ADR-0021).
    fn get_enrollment_token(&self, tenant_id: i64) -> StoreResult<Option<EnrollmentToken>>;
    /// Gives the tenant a new enrollment token, dated `created_at`, in place of
    /// its old one, which finds nothing from then on. `None`, changing nothing,
    /// for an unknown tenant.
    fn replace_enrollment_token(&self, tenant_id: i64, created_at: i64) -> StoreResult<Option<EnrollmentToken>>;
    /// The tenant whose enrollment token this is, found by the token's hash
    /// ([`enrollment_token_hash`]) rather than by comparing tokens; `None`
    /// when no tenant has it.
    fn find_enrollment_tenant(&self, token: &str) -> StoreResult<Option<EnrollmentTenant>>;
    /// Stores the pending record `rec` of an agent that asked with `token`,
    /// in one transaction that first checks that `token` is still the token
    /// of `rec.tenant_id` and that the tenant is not suspended (ADR-0021). A
    /// token replaced, or a tenant suspended, after the request looked the
    /// token up therefore stores nothing: [`PendingWrite::TokenChanged`].
    ///
    /// An existing record is updated only while it is still a pending record
    /// of `rec.tenant_id` with no key or `rec`'s key, checked in the same
    /// statement as the write: a record never changes tenant, and a pending
    /// key is fixed from first sight (SEC-06), even when another server
    /// sharing the database wrote the record after this request read it.
    /// Otherwise nothing is written: [`PendingWrite::RecordChanged`].
    fn upsert_pending_agent(&self, rec: &AgentRecord, token: &str) -> StoreResult<PendingWrite>;
    /// 1 renamed (or already so named), 0 unknown tenant, [`NAME_TAKEN`].
    fn rename_tenant(&self, tenant_id: i64, name: &str) -> StoreResult<i32>;
    /// Suspends or resumes a tenant: 1 done, 0 unknown, [`BUILT_IN_TENANT`]
    /// for the global tenant. Suspending also ends its users' sessions, in the
    /// same transaction; resuming does not bring them back.
    fn set_tenant_suspended(&self, tenant_id: i64, suspended: bool) -> StoreResult<i32>;
    /// Deletes a suspended tenant with no agents, and with it its groups,
    /// users, sessions, views, silences, maintenance windows and runbooks: 1
    /// done, 0 unknown, [`BUILT_IN_TENANT`], [`TENANT_IN_USE`].
    fn delete_tenant(&self, tenant_id: i64) -> StoreResult<i32>;

    /// The tenant's three groups, viewer first.
    fn list_groups(&self, tenant_id: i64) -> StoreResult<Vec<GroupRecord>>;
    fn get_group(&self, group_id: i64) -> StoreResult<Option<GroupRecord>>;
    /// The user whose login has the same lower case as `login` (ADR-0020).
    fn get_user_by_login(&self, login: &str) -> StoreResult<Option<UserRecord>>;
    fn get_user(&self, user_id: i64) -> StoreResult<Option<UserRecord>>;
    fn list_users(&self, tenant_id: i64) -> StoreResult<Vec<UserRecord>>;
    /// Every user on the server, by tenant and then by login (Control Panel).
    fn list_all_users(&self) -> StoreResult<Vec<UserRecord>>;
    /// Creates a user of `tenant_id` in the group of `level`, in one
    /// transaction. Returns `None`, creating nothing, when the login (by its
    /// lower case) is taken anywhere on the server.
    fn create_user(&self, tenant_id: i64, login: &str, password_hash: &str, level: Level) -> StoreResult<Option<i64>>;
    /// The ids of the user's groups.
    fn get_user_groups(&self, user_id: i64) -> StoreResult<Vec<i64>>;
    /// Puts the user in the group. Both must belong to `tenant_id`, the
    /// caller's tenant ([`OUT_OF_SCOPE`] otherwise); 0 when either is unknown,
    /// 1 when the user is in the group afterwards (whether or not it was
    /// before).
    fn add_group_member(&self, tenant_id: i64, group_id: i64, user_id: i64) -> StoreResult<i32>;
    /// Takes the user out of the group, in one transaction with its checks.
    /// Removing the user's last group puts them in viewer. Refused:
    /// [`OUT_OF_SCOPE`] for a group or user outside `tenant_id`, [`ONLY_GROUP`]
    /// when viewer is the user's only group, [`LAST_ADMIN`] when the admin
    /// group would keep no enabled member, [`BUILT_IN_ADMIN`] for the built-in
    /// admin leaving the global admin group. 0 when either is unknown, 1
    /// otherwise (also when the user was not in the group).
    fn remove_group_member(&self, tenant_id: i64, group_id: i64, user_id: i64) -> StoreResult<i32>;
    /// `disable_user`/`enable_user`/`delete_user` return the number of
    /// affected rows: 0 means the id was unknown or the built_in guard refused
    /// the change (the API maps that to 404), [`OUT_OF_SCOPE`] means the user
    /// belongs to another tenant than `tenant_id` (403), and [`LAST_ADMIN`]
    /// means the change would leave the tenant's admin group with no enabled
    /// member. The checks run inside the same transaction as the write, so two
    /// concurrent requests cannot both pass them.
    fn disable_user(&self, user_id: i64, tenant_id: i64) -> StoreResult<i32>;
    fn enable_user(&self, user_id: i64, tenant_id: i64) -> StoreResult<i32>;
    fn delete_user(&self, user_id: i64, tenant_id: i64) -> StoreResult<i32>;
    fn update_user_password(&self, user_id: i64, password_hash: &str) -> StoreResult<()>;
    fn create_session(&self, session: &SessionRecord) -> StoreResult<()>;
    /// Returns the session for `token`, or `None` when the token is unknown,
    /// expired at `now_ms`, or belongs to a disabled user.
    fn get_session(&self, token: &str, now_ms: i64) -> StoreResult<Option<SessionRecord>>;
    fn delete_session(&self, token: &str) -> StoreResult<()>;
    /// Revokes every session of `user_id` except the one whose token is
    /// `keep_token` (empty keeps none). Returns the number of rows removed.
    fn delete_sessions_for_user(&self, user_id: i64, keep_token: &str) -> StoreResult<i32>;
    /// Removes sessions that expired at or before `now_ms`. Returns the number
    /// removed. A row another transaction holds (PostgreSQL) is skipped rather
    /// than waited for and is left for a later purge.
    fn delete_expired_sessions(&self, now_ms: i64) -> StoreResult<i32>;
    /// Creates the session only while the user still exists, is enabled and
    /// still has `password_hash` (the hash the login verified). Returns false
    /// otherwise, so a login that raced a password reset or disable cannot
    /// mint a session after the old ones were revoked. Atomic.
    fn create_session_if_credentials_current(&self, session: &SessionRecord, password_hash: &str) -> StoreResult<bool>;
    /// An admin's reset of another user's password: replaces the password
    /// hash, marks the account to change it at the next sign-in (so the
    /// admin never knows the password the user goes on with) and revokes the
    /// user's sessions except `keep_token` (empty keeps none), as one atomic
    /// operation. Returns the number of sessions revoked, or `None` when the
    /// user does not exist.
    fn update_user_password_and_revoke_sessions(
        &self,
        user_id: i64,
        password_hash: &str,
        keep_token: &str,
    ) -> StoreResult<Option<i32>>;
    /// Self-service password change: replaces the hash and revokes every other
    /// session of the user in one transaction, keeping `caller_token` (the raw
    /// token of the session that asked). Applies only while the stored hash
    /// still equals `expected_hash`, the user is enabled and `caller_token` is
    /// still one of the user's unexpired sessions. Both stores read `clock`
    /// once their transaction has begun and again just before the commit.
    /// Otherwise nothing changes and the status says why, checked in this
    /// order: UserNotFound, PasswordChanged, SessionEnded. Atomic.
    fn update_user_password_if_current_and_revoke_sessions(
        &self,
        user_id: i64,
        expected_hash: &str,
        new_hash: &str,
        caller_token: &str,
        clock: WallClock<'_>,
    ) -> StoreResult<PasswordChangeResult>;
    /// Sign-in with a new password: replaces the hash, revokes every session
    /// of the user and creates `session`, in one transaction. Applies only
    /// while the user (`session.user_id`) is enabled and still has
    /// `expected_hash`, the hash the sign-in verified. Returns the number of
    /// sessions revoked, or `None` when nothing changed (no such user, a
    /// disabled one, or a password changed since it was verified). Atomic.
    fn update_user_password_if_current_and_create_session(
        &self,
        session: &SessionRecord,
        expected_hash: &str,
        new_hash: &str,
    ) -> StoreResult<Option<i32>>;
    /// Enables the user and, only when that is a real disabled-to-enabled
    /// change, revokes every leftover session of the user, in one transaction.
    /// Returns the number of sessions revoked (0 for an already enabled user),
    /// or `None` when the user does not exist. A user of another tenant than
    /// `tenant_id` is reported as `Some(OUT_OF_SCOPE)`.
    fn enable_user_and_revoke_sessions(&self, user_id: i64, tenant_id: i64) -> StoreResult<Option<i32>>;
    /// Disables the user and revokes all of their sessions as one atomic
    /// operation. Returns the number of users affected (0: unknown id or
    /// built-in; nothing is revoked then), or a negative refusal as
    /// `disable_user` does.
    fn disable_user_and_revoke_sessions(&self, user_id: i64, tenant_id: i64) -> StoreResult<i32>;

    fn insert_metrics(&self, row: &MetricsRow) -> StoreResult<()>;
    /// The newest `limit` rows of the agent, newest first. A limit <= 0
    /// returns nothing.
    fn get_metrics(&self, agent_id: &str, limit: i32) -> StoreResult<Vec<MetricsRow>>;
    /// The newest `limit` rows in [since_ms, until_ms], oldest first. A limit
    /// <= 0 returns nothing (every backend; there is no "unlimited").
    fn get_metrics_in_window(&self, agent_id: &str, since_ms: i64, until_ms: i64, limit: i32) -> StoreResult<Vec<MetricsRow>>;
    /// A thinned-out history: the first row in every `step_ms` milliseconds
    /// (counted from the epoch) of [since_ms, until_ms], oldest first; the
    /// later insert wins a timestamp tie. It seeks from one to the next, so the
    /// cost is that of the rows returned, not of those skipped. A step <= 0
    /// returns nothing.
    fn sample_metrics(&self, agent_id: &str, since_ms: i64, until_ms: i64, step_ms: i64) -> StoreResult<Vec<MetricsRow>>;
    /// One row per agent; the later insert wins a timestamp tie; sorted by agent id.
    fn latest_metrics(&self) -> StoreResult<Vec<MetricsRow>>;

    fn insert_status_history(&self, row: &StatusHistoryRow) -> StoreResult<()>;
    /// Records a status transition and the alert it raises in one transaction
    /// and returns the alert id. A failure stores neither, so the next
    /// evaluation still sees the old status and raises the alert again.
    fn insert_status_history_with_alert(&self, row: &StatusHistoryRow, alert: &AlertRecord) -> StoreResult<i64>;
    fn latest_status_for_indicator(&self, agent_id: &str, indicator: &str) -> StoreResult<Option<StatusHistoryRow>>;
    fn list_status_history(&self, agent_id: &str, limit: i32) -> StoreResult<Vec<StatusHistoryRow>>;
    /// The newest status row of every indicator the agent has (one row each).
    fn latest_status_per_indicator(&self, agent_id: &str) -> StoreResult<Vec<StatusHistoryRow>>;
    /// The newest status of every indicator of every agent, in one query,
    /// ordered by agent then indicator.
    fn latest_indicator_status_all(&self) -> StoreResult<Vec<IndicatorStatusRow>>;
    fn get_pending_status(&self, agent_id: &str, indicator: &str) -> StoreResult<Option<PendingStatusRecord>>;
    fn set_pending_status(&self, agent_id: &str, indicator: &str, target_status: &str, count: i32) -> StoreResult<()>;
    fn clear_pending_status(&self, agent_id: &str, indicator: &str) -> StoreResult<()>;
    fn insert_alert(&self, alert: &AlertRecord) -> StoreResult<i64>;
    /// Inserts `alert` only when the agent has no live (not deleted) Heartbeat
    /// alert, atomically (across server nodes on PostgreSQL). Returns the new
    /// alert id, or 0 when a live Heartbeat alert already existed.
    fn insert_heartbeat_alert_if_absent(&self, alert: &AlertRecord) -> StoreResult<i64>;
    fn list_alerts(&self, include_deleted: bool) -> StoreResult<Vec<AlertRecord>>;
    fn list_unacknowledged_alerts(&self) -> StoreResult<Vec<AlertRecord>>;
    /// Newest first. `runbook_markdown` is filled from the alert's agent.
    fn query_alerts(&self, query: &AlertQuery) -> StoreResult<Vec<AlertRecord>>;
    /// Returns the alert with this id, archived or not.
    fn get_alert(&self, alert_id: i64) -> StoreResult<Option<AlertRecord>>;
    fn acknowledge_alert(&self, alert_id: i64, username: &str, acknowledged_at: i64, note: &str) -> StoreResult<()>;
    fn bulk_acknowledge_alerts(&self, alert_ids: &[i64], username: &str, acknowledged_at: i64, note: &str) -> StoreResult<()>;
    fn soft_delete_alert(&self, alert_id: i64, deleted_at: i64) -> StoreResult<()>;
    fn bulk_soft_delete_alerts(&self, alert_ids: &[i64], deleted_at: i64) -> StoreResult<()>;
    fn clear_active_alerts_for_agent(&self, agent_id: &str, cleared_at: i64) -> StoreResult<()>;
    fn set_agent_description(&self, agent_id: &str, description: &str) -> StoreResult<()>;
    fn set_agent_runbook(&self, agent_id: &str, markdown: &str) -> StoreResult<()>;
    /// Approved, disconnected agents out of maintenance with no open
    /// Heartbeat alert, leaving out agents of a suspended tenant (ADR-0018).
    fn get_offline_unalerted_agent_ids(&self) -> StoreResult<Vec<String>>;
    /// True when an alert for agent_id/indicator with this new_status is still
    /// open: neither acknowledged nor deleted. Used to de-duplicate alerts.
    fn has_open_alert(&self, agent_id: &str, indicator: &str, new_status: &str) -> StoreResult<bool>;
    fn archive_heartbeat_alerts_for_agent(&self, agent_id: &str, deleted_at: i64) -> StoreResult<()>;
    /// Escalates the tenant's open alerts created before `cutoff_ms`: each
    /// tenant has its own escalation timeout (ADR-0018).
    fn escalate_old_alerts(&self, tenant_id: i64, cutoff_ms: i64, now_ms: i64) -> StoreResult<()>;
    fn count_metrics_in_window(&self, agent_id: &str, since_ms: i64, until_ms: i64) -> StoreResult<i64>;
    fn create_maintenance_window(&self, rec: &MaintenanceWindowRecord) -> StoreResult<i64>;
    fn list_maintenance_windows(&self, tenant_id: i64) -> StoreResult<Vec<MaintenanceWindowRecord>>;
    fn get_maintenance_window(&self, window_id: i64) -> StoreResult<Option<MaintenanceWindowRecord>>;
    fn delete_maintenance_window(&self, window_id: i64) -> StoreResult<()>;
    fn active_maintenance_windows(&self, now_ms: i64) -> StoreResult<Vec<MaintenanceWindowRecord>>;
    /// The stored value, or `fallback` when the key is absent.
    fn get_setting(&self, key: &str, fallback: &str) -> StoreResult<String>;
    fn set_setting(&self, key: &str, value: &str) -> StoreResult<()>;
    /// Stores every `(key, value)` pair in one transaction: all of them or none.
    fn set_settings(&self, settings: &[(&str, &str)]) -> StoreResult<()>;
    /// The tenant's own value for `key` ([`TENANT_SETTING_KEYS`], ADR-0018),
    /// or `fallback` when it has none (or there is no such tenant).
    fn get_tenant_setting(&self, tenant_id: i64, key: &str, fallback: &str) -> StoreResult<String>;
    /// Every tenant's stored value for `key`, by tenant id. A tenant with no
    /// value is left out.
    fn list_tenant_setting(&self, key: &str) -> StoreResult<Vec<(i64, String)>>;
    /// Stores every `(key, value)` pair for the tenant in one transaction:
    /// all of them or none. `false`, storing nothing, for an unknown tenant.
    /// Deleting the tenant deletes its settings.
    fn set_tenant_settings(&self, tenant_id: i64, settings: &[(&str, &str)]) -> StoreResult<bool>;
    fn create_silence(&self, rec: &SilenceRecord) -> StoreResult<i64>;
    fn list_silences(&self, tenant_id: i64) -> StoreResult<Vec<SilenceRecord>>;
    fn get_silence(&self, silence_id: i64) -> StoreResult<Option<SilenceRecord>>;
    fn delete_silence(&self, silence_id: i64) -> StoreResult<()>;
    /// Whether a live silence covers the indicator: one for the agent, or a
    /// '*' one of the agent's tenant.
    fn is_silenced(&self, agent_id: &str, indicator: &str, now_ms: i64) -> StoreResult<bool>;
    fn prune_metrics_before(&self, cutoff_ms: i64) -> StoreResult<()>;
    /// Retention (#76). Each prune deletes rows older than `cutoff_ms`.
    /// status_history keeps the newest row of every (agent, indicator) pair so
    /// the current state survives pruning. Alerts are only removed once they
    /// were acknowledged or soft-deleted: an open alert is never pruned.
    /// Silences are judged by their expiry and maintenance windows by their end.
    fn prune_status_history_before(&self, cutoff_ms: i64) -> StoreResult<()>;
    fn prune_alerts_before(&self, cutoff_ms: i64) -> StoreResult<()>;
    fn prune_log_matches_before(&self, cutoff_ms: i64) -> StoreResult<()>;
    fn prune_silences_before(&self, cutoff_ms: i64) -> StoreResult<()>;
    fn prune_maintenance_windows_before(&self, cutoff_ms: i64) -> StoreResult<()>;
    fn insert_log_match(&self, rec: &LogMatchRecord) -> StoreResult<()>;
    fn list_log_matches(&self, agent_id: &str, limit: i32) -> StoreResult<Vec<LogMatchRecord>>;
    fn create_view(&self, rec: &ViewRecord) -> StoreResult<i64>;
    fn get_view(&self, view_id: i64) -> StoreResult<Option<ViewRecord>>;
    /// The tenant's views that `user_id` may see: its own and the public ones.
    fn list_views(&self, tenant_id: i64, user_id: i64) -> StoreResult<Vec<ViewRecord>>;
    fn update_view(&self, rec: &ViewRecord) -> StoreResult<()>;
    fn delete_view(&self, view_id: i64) -> StoreResult<()>;

    /// Runbook links, attached to alerts by indicator and status on creation.
    fn create_runbook(&self, rec: &RunbookRecord) -> StoreResult<i64>;
    fn list_runbooks(&self, tenant_id: i64) -> StoreResult<Vec<RunbookRecord>>;
    fn get_runbook_by_id(&self, runbook_id: i64) -> StoreResult<Option<RunbookRecord>>;
    fn delete_runbook(&self, runbook_id: i64) -> StoreResult<()>;
    /// The best runbook for an alert on `agent_id`: only that agent's runbooks
    /// or generic ones (empty agent_id) of its tenant match (SEC-11). Precedence (#53): the
    /// agent's own runbook beats a generic one; within each, the exact
    /// indicator ("disk:/") beats its kind ("disk"), which beats '*'; then the
    /// newest wins.
    fn get_runbook(&self, agent_id: &str, indicator: &str, status: &str) -> StoreResult<Option<RunbookRecord>>;
    /// Every runbook that matches, best first (the order of `get_runbook`,
    /// which returns the first). The kind ("disk") only counts for the
    /// built-in kinds (`indicators::is_known_kind`).
    fn get_runbook_candidates(&self, agent_id: &str, indicator: &str, status: &str) -> StoreResult<Vec<RunbookRecord>>;
}

/// What a call is doing with the store's lock, as reported to the observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockEvent {
    /// Another call holds the lock; this one is about to block.
    Waiting,
    /// This call now holds the lock and is about to run.
    Acquired,
}

/// Told, with the method's name, when a call has to wait for the store's lock
/// and when it takes it.
pub type LockObserver = Box<dyn Fn(&'static str, LockEvent) + Send + Sync>;

/// Makes a [`Backend`] safe to share between threads by holding one mutex for
/// the whole of every call. The lock is only ever held by a guard, so it is
/// released however the call ends.
pub struct Synchronized<B> {
    inner: Mutex<B>,
    observer: Option<LockObserver>,
}

impl<B: Backend> Synchronized<B> {
    pub fn new(inner: B) -> Self {
        Self {
            inner: Mutex::new(inner),
            observer: None,
        }
    }

    /// Test seam, set before the store is shared between threads: runs on the
    /// calling thread with the method's name each time a call has to wait for
    /// the lock and each time it takes it, so a test can prove that two calls
    /// really overlapped. An `Acquired` event runs with the lock held, so the
    /// observer must not call into this store. Production installs none.
    pub fn with_lock_observer(inner: B, observer: LockObserver) -> Self {
        Self {
            inner: Mutex::new(inner),
            observer: Some(observer),
        }
    }

    fn lock_for_call(&self, method: &'static str) -> MutexGuard<'_, B> {
        let Some(observer) = &self.observer else {
            return self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        };
        let guard = match self.inner.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                observer(method, LockEvent::Waiting);
                self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
            }
        };
        observer(method, LockEvent::Acquired);
        guard
    }
}

/// Opens the store named by `db_type` ("sqlite" or "postgres") on
/// `db_path_or_dsn`, runs its schema migration and default-admin bootstrap,
/// and wraps it in [`Synchronized`]. A new database's built-in admin gets the
/// password `initial_admin_password` gives (ADR-0016).
pub fn make_store(
    db_type: &str,
    db_path_or_dsn: &str,
    initial_admin_password: InitialAdminPassword<'_>,
) -> anyhow::Result<Arc<dyn Store>> {
    // The PostgreSQL target is a DSN that may carry a password: never log it raw.
    let logged_target = if db_type == "postgres" {
        redact_dsn(db_path_or_dsn)
    } else {
        db_path_or_dsn.to_string()
    };
    log::debug!("Creating store db_type={db_type} target={logged_target}");
    match db_type {
        "sqlite" => Ok(Arc::new(Synchronized::new(sqlite::SqliteStore::open(
            db_path_or_dsn,
            initial_admin_password,
        )?))),
        #[cfg(feature = "postgres")]
        "postgres" => Ok(Arc::new(Synchronized::new(postgres::PostgresStore::connect(
            db_path_or_dsn,
            initial_admin_password,
        )?))),
        other => anyhow::bail!("Unsupported db_type: {other}"),
    }
}

/// Opens the existing database named by `db_type` on `db_path_or_dsn` to read
/// it, for commands that must change nothing (`--print-enrollment-token`).
/// Unlike [`make_store`] it creates no file, table or row and migrates
/// nothing: a missing SQLite file, a database no server has set up
/// ([`UNSET_DATABASE`]) and one this build refuses (ADR-0023) are errors.
pub fn open_existing_store(db_type: &str, db_path_or_dsn: &str) -> anyhow::Result<Arc<dyn Store>> {
    let logged_target = if db_type == "postgres" {
        redact_dsn(db_path_or_dsn)
    } else {
        db_path_or_dsn.to_string()
    };
    log::debug!("Opening the existing store db_type={db_type} target={logged_target}");
    match db_type {
        "sqlite" => Ok(Arc::new(Synchronized::new(sqlite::SqliteStore::open_existing(
            db_path_or_dsn,
        )?))),
        #[cfg(feature = "postgres")]
        "postgres" => Ok(Arc::new(Synchronized::new(postgres::PostgresStore::open_existing(
            db_path_or_dsn,
        )?))),
        other => anyhow::bail!("Unsupported db_type: {other}"),
    }
}
