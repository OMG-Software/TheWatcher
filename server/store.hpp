#pragma once

#include "common/collector_config.hpp"
#include "common/metrics.hpp"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace thewatcher::server
{

// Rows returned by Store::get_metrics_in_window when the caller gives no limit:
// 24 h of 30 s samples. The newest rows win, on every backend.
inline constexpr int kMetricsWindowLimit = 2880;

// Rows deleted per statement by prune_metrics_before.
inline constexpr int kPruneBatchRows = 5000;

// Thrown when a write violates a UNIQUE or PRIMARY KEY constraint (for example
// a second user with the same name), so the API can answer 409 instead of
// treating it as a server fault.
class UniqueViolation : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

struct AgentRecord
{
    std::string agent_id;
    std::string hostname;
    std::string platform;
    std::string curve_public_key_z85;
    // Address the server last saw this agent connect from (the TCP peer, so
    // the NAT or proxy address when one sits in between). Empty until known.
    std::string ip_address;
    bool approved = false;
    bool rejected = false;
    bool connected = false;
    bool maintenance = false;
    std::string maintenance_reason;
    int64_t maintenance_until = 0;
    int collection_interval = 30;
    int heartbeat_interval = 5;
    int process_limit = 25;
    int64_t first_seen = 0;
    int64_t last_seen = 0;
    double cpu_warning_pct_of_avg = 125.0;
    double cpu_degraded_pct_of_avg = 150.0;
    double cpu_critical_pct_of_avg = 200.0;
    double memory_warning_pct_of_avg = 125.0;
    double memory_degraded_pct_of_avg = 150.0;
    double memory_critical_pct_of_avg = 200.0;
    double disk_warning_pct_of_avg = 125.0;
    double disk_degraded_pct_of_avg = 150.0;
    double disk_critical_pct_of_avg = 200.0;
    double network_warning_pct_of_avg = 125.0;
    double network_degraded_pct_of_avg = 150.0;
    double network_critical_pct_of_avg = 200.0;
    CollectorConfig collector_config;
    std::string description;
    std::string runbook_markdown;
};

struct MetricsRow
{
    std::string agent_id;
    int64_t timestamp_ms = 0;
    std::vector<uint8_t> metrics_cbor; // CBOR-encoded SystemMetrics payload (matches the wire format).
};

struct GroupRecord
{
    int64_t group_id = 0;
    std::string name;
    bool built_in = false;
};

struct UserRecord
{
    int64_t user_id = 0;
    std::string username;
    std::string password_hash;
    std::string role;
    bool built_in = false;
    bool disabled = false;
};

struct SessionRecord
{
    std::string token;
    int64_t user_id = 0;
    std::string username;
    std::string role;
    int64_t created_at = 0;
    int64_t expires_at = 0;
};

// Milliseconds since the Unix epoch, read afresh on every call, for a store
// operation that must judge expiry at the moment it acts rather than when
// the request arrived.
using WallClock = std::function<int64_t()>;

// Outcome of Store::update_user_password_if_current_and_revoke_sessions.
struct PasswordChangeResult
{
    enum class Status
    {
        Changed,         // hash replaced, sessions revoked
        UserNotFound,    // no such user
        PasswordChanged, // the stored hash is no longer the expected one; nothing changed
        SessionEnded,    // the user was disabled or the caller's session is gone; nothing changed
    };
    Status status = Status::UserNotFound;
    int revoked = 0; // sessions revoked, meaningful for Changed
};

// The current status of one indicator of one agent (see Store::latest_indicator_status_all).
struct IndicatorStatusRow
{
    std::string agent_id;
    std::string indicator;
    std::string new_status;
};

struct StatusHistoryRow
{
    int64_t id = 0;
    std::string agent_id;
    std::string indicator;
    std::string old_status;
    std::string new_status;
    std::string message;
    int64_t created_at = 0;
};

struct AlertRecord
{
    int64_t alert_id = 0;
    std::string agent_id;
    std::string indicator;
    std::string old_status;
    std::string new_status;
    std::string message;
    int64_t created_at = 0;
    std::string acknowledged_by;
    int64_t acknowledged_at = 0;
    int64_t deleted_at = 0;
    std::string note;
    int64_t escalated_at = 0;
    std::string runbook_url; // resolved from the runbooks table (see get_runbook) when the alert is created
    std::string runbook_markdown;
};

// Keyset cursor into the newest-first alert list (ORDER BY created_at DESC,
// alert_id DESC): the position of the last alert a client has already seen.
struct AlertCursor
{
    int64_t created_at = 0;
    int64_t alert_id = 0;
};

// Filter for Store::query_alerts. Filtering, group visibility and paging are
// done in the database so a request costs one query however many alerts exist.
struct AlertQuery
{
    bool include_deleted = false;     // also return archived (soft-deleted) alerts
    bool unacknowledged_only = false; // only alerts that nobody has acknowledged
    int64_t visible_to_user_id = 0;   // > 0: only alerts of agents in this user's groups
    std::vector<int64_t> alert_ids;   // non-empty: only these ids (unknown ids simply do not match)
    int limit = 0;                    // <= 0: no limit
    int64_t offset = 0;
    // Only alerts strictly after this point in the list order, i.e.
    // (created_at, alert_id) < (before->created_at, before->alert_id). Unlike
    // offset it stays correct when alerts are added, acknowledged or archived
    // between two requests.
    std::optional<AlertCursor> before;
};

struct MaintenanceWindowRecord
{
    int64_t window_id = 0;
    std::string agent_id; // '*' for all agents
    int64_t start_ms = 0;
    int64_t end_ms = 0;
    std::string reason;
    std::string created_by;
    int64_t created_at = 0;
};

struct SilenceRecord
{
    int64_t silence_id = 0;
    std::string agent_id;  // '*' for all agents
    std::string indicator; // '*' for all indicators
    std::string reason;
    int64_t until_ms = 0;
    std::string created_by;
    int64_t created_at = 0;
};

struct PendingStatusRecord
{
    std::string agent_id;
    std::string indicator;
    std::string target_status;
    int count = 0;
};

struct LogMatchRecord
{
    int64_t match_id = 0;
    std::string agent_id;
    std::string indicator_name;
    std::string path;
    std::string matched_line;
    std::string severity;
    int64_t created_at = 0;
};

struct RunbookRecord
{
    int64_t runbook_id = 0;
    std::string agent_id;
    std::string indicator; // exact name like "cpu", or "*" to match any indicator
    std::string status;    // "yellow", "amber", "red"
    std::string url;
    std::string markdown;
    std::string notes;
    std::string created_by;
    int64_t created_at = 0;
};

struct ViewRecord
{
    int64_t view_id = 0;
    std::string name;
    int64_t owner_user_id = 0;
    std::string owner_username; // populated on read
    bool is_public = false;
    int64_t group_id = 0;
    std::vector<std::string> agent_ids; // stored as JSON in config_json
    int64_t created_at = 0;
};

// Returned by disable_user, delete_user and update_user_access when the change
// would leave the system without an enabled global admin. Distinct from 0
// (unknown or built-in user).
constexpr int kLastGlobalAdmin = -1;

// Returned when a scoped change targets a user the actor may not touch.
constexpr int kOutOfScope = -2;

// Who is acting, as far as the store must enforce it. A global admin passes the
// default (unrestricted). A group admin passes restricted = true with their own
// group ids, and the store re-reads the target's role and groups inside the
// write transaction, so the check cannot go stale between a read and the write:
//  - account actions (role change, disable, enable, delete) need a group-scoped
//    target whose groups are all in group_ids;
//  - a membership change needs a group-scoped target sharing a group with
//    group_ids, may only assign groups from group_ids, and keeps the target's
//    memberships outside group_ids.
struct UserScope
{
    bool restricted = false;
    std::vector<int64_t> group_ids;
};

// What a scoped change needs from the target (see UserScope).
enum class ScopeKind
{
    Account,   // role change, disable, enable, delete
    Membership // group membership edit
};

// The legacy role names (admin, operator, viewer) are the global roles.
inline std::string normalized_role_name(const std::string& role)
{
    if (role == "admin")
        return "global_admin";
    if (role == "operator")
        return "global_operator";
    if (role == "viewer")
        return "global_viewer";
    return role;
}

inline bool is_global_role_name(const std::string& role)
{
    const auto normalized = normalized_role_name(role);
    return normalized == "global_admin" || normalized == "global_operator" || normalized == "global_viewer";
}

// May a restricted scope act on a target with this role and these groups? An
// unrestricted scope always may. Both stores call this with the target's state
// read inside the write transaction.
inline bool within_scope(const UserScope& scope, const std::string& target_role,
                         const std::vector<int64_t>& target_groups, ScopeKind kind)
{
    if (!scope.restricted)
        return true;
    if (is_global_role_name(target_role))
        return false;
    const auto in_scope = [&](int64_t id) {
        return std::find(scope.group_ids.begin(), scope.group_ids.end(), id) != scope.group_ids.end();
    };
    if (kind == ScopeKind::Membership)
        return std::any_of(target_groups.begin(), target_groups.end(), in_scope);
    return !target_groups.empty() && std::all_of(target_groups.begin(), target_groups.end(), in_scope);
}

// The target's new memberships for a scoped edit: the groups it holds outside
// the scope stay, and `requested` replaces the ones inside it. `requested`
// must already be a subset of the scope.
inline std::vector<int64_t> merge_scoped_memberships(const UserScope& scope, const std::vector<int64_t>& current,
                                                     const std::vector<int64_t>& requested)
{
    std::vector<int64_t> merged = requested;
    for (const auto id : current)
    {
        if (std::find(scope.group_ids.begin(), scope.group_ids.end(), id) == scope.group_ids.end())
            merged.push_back(id);
    }
    std::sort(merged.begin(), merged.end());
    merged.erase(std::unique(merged.begin(), merged.end()), merged.end());
    return merged;
}

// True when every id is in the scope.
inline bool all_in_scope(const UserScope& scope, const std::vector<int64_t>& ids)
{
    return std::all_of(ids.begin(), ids.end(), [&](int64_t id) {
        return std::find(scope.group_ids.begin(), scope.group_ids.end(), id) != scope.group_ids.end();
    });
}

// What update_user_access should do once the target's current state is known.
struct AccessPlan
{
    int verdict = 1;                            // 1 = go ahead, kOutOfScope = refuse
    std::optional<std::string> role;            // set only when the role really changes
    std::optional<std::vector<int64_t>> groups; // the final memberships to store
};

// Both stores call this inside the write transaction with the target's role and
// groups read there, so the scope rules live in one place.
inline AccessPlan plan_access_update(const UserScope& scope, const std::optional<std::string>& role,
                                     const std::optional<std::vector<int64_t>>& group_ids,
                                     const std::string& target_role, const std::vector<int64_t>& target_groups)
{
    AccessPlan plan;
    // Re-sending the current role is not a role change.
    if (role && normalized_role_name(*role) != normalized_role_name(target_role))
        plan.role = role;
    plan.groups = group_ids;
    if (!scope.restricted)
        return plan;

    // A role change reaches every group of the user and may only pick a group
    // role; a membership change only needs the target to share a group.
    const bool allowed = plan.role ? !is_global_role_name(*plan.role) &&
                                         within_scope(scope, target_role, target_groups, ScopeKind::Account)
                                   : within_scope(scope, target_role, target_groups, ScopeKind::Membership);
    if (!allowed || (group_ids && !all_in_scope(scope, *group_ids)))
        plan.verdict = kOutOfScope;
    else if (group_ids)
        plan.groups = merge_scoped_memberships(scope, target_groups, *group_ids);
    return plan;
}

// Keeping an admin role cannot remove the last admin, so only a demotion needs
// the last-admin guard.
inline bool keeps_admin_role(const std::string& role)
{
    return role == "global_admin" || role == "admin";
}

// Everything the configure-modal save changes on one agent. Applied by
// Store::save_agent_configuration in a single transaction.
struct AgentConfigUpdate
{
    int collection_interval = 30;
    int heartbeat_interval = 5;
    int process_limit = 25;
    CollectorConfig collector_config;
    std::optional<std::string> runbook_markdown;   // nullopt keeps the stored runbook
    std::optional<std::vector<int64_t>> group_ids; // nullopt keeps the group memberships
};

// Threading and transaction contract (see docs/architecture.md, "Store
// threading and transactions"):
//  - Implementations are not thread safe. make_store() returns a store wrapped
//    in SynchronizedStore, which holds one mutex for every call, so callers on
//    any thread (HTTP workers, the server thread, the status engine) can share
//    it. Every new virtual method must be forwarded there. The compiler
//    enforces that only for PURE virtual methods (a missing override leaves
//    SynchronizedStore abstract); a virtual with a default implementation
//    would silently run unlocked, so declare new methods pure (= 0).
//  - A method that writes more than one row or statement must be atomic: wrap
//    it in the backend's RAII transaction guard.
//  - Read paths throw on database errors; "no rows" is only ever a successful,
//    empty result.
//  - Never rewrite a whole agent row from a snapshot: use the narrow setters
//    below. upsert_agent is for enrollment (and test fixtures) only.
class Store
{
public:
    virtual ~Store() = default;

    virtual void upsert_agent(const AgentRecord& rec) = 0;
    virtual std::optional<AgentRecord> get_agent(const std::string& agent_id) = 0;
    virtual std::vector<AgentRecord> list_agents() = 0;
    virtual std::vector<AgentRecord> list_approved_agents() = 0;
    virtual std::vector<AgentRecord> list_pending_agents() = 0;
    virtual void approve_agent(const std::string& agent_id) = 0;
    // Rejects a pending agent. Returns false, changing nothing, when the agent is
    // unknown or not pending (already approved or rejected).
    virtual bool reject_agent(const std::string& agent_id) = 0;
    // Approves a pending agent and sets its groups in one transaction. Returns
    // false, changing nothing, when the agent is unknown or no longer pending
    // (already approved or rejected). Throws, changing nothing, when a group
    // does not exist.
    virtual bool approve_pending_agent(const std::string& agent_id, const std::vector<int64_t>& group_ids) = 0;
    // Removes the agent and, in one transaction, everything keyed to its id
    // without a foreign key: its silences, maintenance windows and agent-scoped
    // runbooks, and its id in views. A re-enrolled agent with the same id then
    // starts clean.
    virtual void delete_agent(const std::string& agent_id) = 0;
    virtual void mark_agents_offline_before(int64_t cutoff_ms) = 0;
    // Marks one agent disconnected. Used by the per-agent offline check (#46).
    virtual void mark_agent_offline(const std::string& agent_id) = 0;
    virtual void set_agent_maintenance(const std::string& agent_id, bool maintenance, const std::string& reason,
                                       int64_t until_ms) = 0;
    virtual void set_agent_thresholds(const AgentRecord& rec) = 0;
    virtual void set_agent_collector_config(const std::string& agent_id, const CollectorConfig& config) = 0;
    // Narrow updates: each touches only the named columns, so it cannot
    // revert a concurrent change to any other column.
    // `ip_address` is the peer address the frame came from; an empty one leaves the stored address alone.
    virtual void touch_agent(const std::string& agent_id, int64_t last_seen_ms, bool connected,
                             const std::string& ip_address = {}) = 0;
    virtual void set_agent_collection_interval(const std::string& agent_id, int seconds) = 0;
    virtual void set_agent_heartbeat_interval(const std::string& agent_id, int seconds) = 0;
    virtual void set_agent_process_limit(const std::string& agent_id, int limit) = 0;
    // Applies the whole configure-modal save atomically (intervals, process
    // limit, collector config, optional runbook, optional group memberships).
    // Returns false, having changed nothing, when the agent does not exist.
    // Throws, having changed nothing, when any part fails (for example an
    // unknown group id).
    virtual bool save_agent_configuration(const std::string& agent_id, const AgentConfigUpdate& update) = 0;

    virtual std::vector<GroupRecord> list_groups() = 0;
    virtual int64_t create_group(const std::string& name) = 0;
    // Inserts the group and returns its id, or returns nothing when a group with
    // this name already exists. One atomic statement, so two concurrent creators
    // of the same name cannot both be told they inserted it. create_group stays
    // idempotent for bootstrap.
    virtual std::optional<int64_t> create_group_if_absent(const std::string& name) = 0;
    virtual std::vector<int64_t> get_agent_groups(const std::string& agent_id) = 0;
    virtual void set_agent_groups(const std::string& agent_id, const std::vector<int64_t>& group_ids) = 0;
    virtual std::optional<UserRecord> get_user_by_username(const std::string& username) = 0;
    virtual std::vector<UserRecord> list_users() = 0;
    virtual int64_t create_user(const std::string& username, const std::string& password_hash,
                                const std::string& role) = 0;
    virtual void set_user_groups(int64_t user_id, const std::vector<int64_t>& group_ids) = 0;
    virtual std::vector<int64_t> get_user_groups(int64_t user_id) = 0;
    // disable_user/enable_user/delete_user/update_user_access return the number
    // of affected rows: 0 means the id was unknown or the built_in guard refused
    // the change (the API layer maps that to 404), kOutOfScope means a
    // restricted scope may not touch the target (403), and kLastGlobalAdmin means
    // the change would leave no enabled global admin. The last-admin check
    // runs inside the same statement or transaction as the write, so two
    // concurrent requests cannot both pass it.
    virtual int disable_user(int64_t user_id, const UserScope& scope = {}) = 0;
    virtual int enable_user(int64_t user_id, const UserScope& scope = {}) = 0;
    virtual int delete_user(int64_t user_id, const UserScope& scope = {}) = 0;
    // Sets a user's role and/or group membership in one transaction; an empty
    // optional leaves that part unchanged. The built-in user is refused (0).
    virtual int update_user_access(int64_t user_id, const std::optional<std::string>& role,
                                   const std::optional<std::vector<int64_t>>& group_ids,
                                   const UserScope& scope = {}) = 0;
    virtual void update_user_password(int64_t user_id, const std::string& password_hash) = 0;
    virtual void create_session(const SessionRecord& session) = 0;
    // Returns the session for token, or nullopt when the token is unknown,
    // expired at now_ms, or belongs to a disabled user.
    virtual std::optional<SessionRecord> get_session(const std::string& token, int64_t now_ms) = 0;
    virtual void delete_session(const std::string& token) = 0;
    // Revokes every session of user_id except the one whose token is
    // keep_token (empty keeps none). Returns the number of rows removed.
    virtual int delete_sessions_for_user(int64_t user_id, const std::string& keep_token = "") = 0;
    // Removes sessions that expired at or before now_ms. Returns the number
    // removed. A row another transaction holds (PostgreSQL) is skipped rather
    // than waited for and is left for a later purge, so a purge never holds
    // some of a user's rows while waiting on another of them.
    virtual int delete_expired_sessions(int64_t now_ms) = 0;
    // Creates the session only while the user still exists, is enabled and
    // still has password_hash (the hash the login verified). Returns false
    // otherwise, so a login that raced a password reset or disable cannot
    // mint a session after the old ones were revoked. Atomic.
    virtual bool create_session_if_credentials_current(const SessionRecord& session,
                                                       const std::string& password_hash) = 0;
    // Replaces the password hash and revokes the user's sessions except
    // keep_token (empty keeps none) as one atomic operation: either both
    // happen or neither does. Returns the number of sessions revoked.
    virtual std::optional<int> update_user_password_and_revoke_sessions(int64_t user_id,
                                                                        const std::string& password_hash,
                                                                        const std::string& keep_token = "") = 0;
    // Self-service password change: replaces the hash and revokes every other
    // session of the user in one transaction, keeping caller_token (the raw
    // token of the session that asked). The update is one statement that
    // applies only while the stored hash still equals expected_hash (the hash
    // the caller verified the current password against), the user is enabled
    // and caller_token is still one of the user's sessions and unexpired
    // (expires_at > now, as get_session checks). The request's arrival time is
    // not used: both stores read `clock` once their transaction has begun
    // (SQLite then holds the write lock) and again after their last
    // statement, just before the commit, because the session can run out
    // while a statement waits for a lock or runs. Otherwise nothing
    // is changed or revoked and the status says why, checked in this order:
    // UserNotFound (no such user), PasswordChanged (an admin reset landed in
    // between; it may also have revoked the caller's session), SessionEnded
    // (the user was disabled, or the caller's session was revoked, signed out
    // or expired, so the request no longer speaks for a live session). The
    // caller's session stays valid until the change commits: SQLite holds the
    // only write lock for the whole transaction, and PostgreSQL locks the
    // session row FOR SHARE after the update, so a sign-out on another node
    // either commits first (and the change is refused) or waits. Atomic.
    virtual PasswordChangeResult update_user_password_if_current_and_revoke_sessions(int64_t user_id,
                                                                                     const std::string& expected_hash,
                                                                                     const std::string& new_hash,
                                                                                     const std::string& caller_token,
                                                                                     const WallClock& clock) = 0;
    // Enables the user and, only when that is a real disabled-to-enabled
    // change, revokes every leftover session of the user, in one transaction.
    // Returns the number of sessions revoked (0 for an already enabled user,
    // which is not an error), or nullopt when the user does not exist.
    // With a restricted `scope`, a target outside it is reported as the value kOutOfScope
    // (not as a session count); nullopt still means no such user.
    virtual std::optional<int> enable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope = {}) = 0;
    // Disables the user and revokes all of their sessions as one atomic
    // operation, so re-enabling cannot revive old sessions. Returns the number
    // of users affected (0: unknown id or built-in; nothing is revoked then).
    virtual int disable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope = {}) = 0;

    virtual void insert_metrics(const MetricsRow& row) = 0;
    virtual std::vector<MetricsRow> get_metrics(const std::string& agent_id, int limit = 100) = 0;
    // The newest `limit` rows in [since_ms, until_ms], oldest first. A limit <= 0
    // returns nothing (every backend; there is no "unlimited").
    virtual std::vector<MetricsRow> get_metrics_in_window(const std::string& agent_id, int64_t since_ms,
                                                          int64_t until_ms, int limit = kMetricsWindowLimit) = 0;
    virtual std::vector<MetricsRow> latest_metrics() = 0;

    virtual void insert_status_history(const StatusHistoryRow& row) = 0;
    virtual std::optional<StatusHistoryRow> latest_status_for_indicator(const std::string& agent_id,
                                                                        const std::string& indicator) = 0;
    virtual std::vector<StatusHistoryRow> list_status_history(const std::string& agent_id, int limit = 100) = 0;
    // The newest status row of every indicator the agent has (one row each).
    virtual std::vector<StatusHistoryRow> latest_status_per_indicator(const std::string& agent_id) = 0;
    // The newest status of every indicator of every agent, in one query, ordered by agent then indicator.
    // status_history stores transitions, so a stable indicator's newest row can be arbitrarily old.
    virtual std::vector<IndicatorStatusRow> latest_indicator_status_all() = 0;
    virtual std::optional<PendingStatusRecord> get_pending_status(const std::string& agent_id,
                                                                  const std::string& indicator) = 0;
    virtual void set_pending_status(const std::string& agent_id, const std::string& indicator,
                                    const std::string& target_status, int count) = 0;
    virtual void clear_pending_status(const std::string& agent_id, const std::string& indicator) = 0;
    virtual int64_t insert_alert(const AlertRecord& alert) = 0;
    // Inserts `alert` only when the agent has no live (not deleted) Heartbeat
    // alert, as one atomic statement. Returns the new alert id, or 0 when a live
    // Heartbeat alert already existed and nothing was inserted.
    virtual int64_t insert_heartbeat_alert_if_absent(const AlertRecord& alert) = 0;
    virtual std::vector<AlertRecord> list_alerts(bool include_deleted = false) = 0;
    virtual std::vector<AlertRecord> list_unacknowledged_alerts() = 0;
    // Newest first. runbook_markdown is filled from the alert's agent.
    virtual std::vector<AlertRecord> query_alerts(const AlertQuery& query) = 0;
    // Returns the alert with this id, archived or not, or nullopt.
    virtual std::optional<AlertRecord> get_alert(int64_t alert_id) = 0;
    virtual void acknowledge_alert(int64_t alert_id, const std::string& username, int64_t acknowledged_at,
                                   const std::string& note = "") = 0;
    virtual void bulk_acknowledge_alerts(const std::vector<int64_t>& alert_ids, const std::string& username,
                                         int64_t acknowledged_at, const std::string& note = "") = 0;
    virtual void soft_delete_alert(int64_t alert_id, int64_t deleted_at) = 0;
    virtual void bulk_soft_delete_alerts(const std::vector<int64_t>& alert_ids, int64_t deleted_at) = 0;
    virtual void clear_active_alerts_for_agent(const std::string& agent_id, int64_t cleared_at) = 0;
    virtual void set_agent_description(const std::string& agent_id, const std::string& description) = 0;
    virtual void set_agent_runbook(const std::string& agent_id, const std::string& markdown) = 0;
    virtual std::vector<std::string> get_offline_unalerted_agent_ids() = 0;
    // True when an alert for agent_id/indicator with this new_status is still
    // open: neither acknowledged nor deleted. Used to de-duplicate alerts.
    virtual bool has_open_alert(const std::string& agent_id, const std::string& indicator,
                                const std::string& new_status) = 0;
    virtual void archive_heartbeat_alerts_for_agent(const std::string& agent_id, int64_t deleted_at) = 0;
    virtual void escalate_old_alerts(int64_t cutoff_ms, int64_t now_ms) = 0;
    virtual int64_t count_metrics_in_window(const std::string& agent_id, int64_t since_ms, int64_t until_ms) = 0;
    virtual int64_t create_maintenance_window(const MaintenanceWindowRecord& rec) = 0;
    virtual std::vector<MaintenanceWindowRecord> list_maintenance_windows() = 0;
    virtual void delete_maintenance_window(int64_t window_id) = 0;
    virtual std::vector<MaintenanceWindowRecord> active_maintenance_windows(int64_t now_ms) = 0;
    virtual std::string get_setting(const std::string& key, const std::string& fallback = "") = 0;
    virtual void set_setting(const std::string& key, const std::string& value) = 0;
    virtual int64_t create_silence(const SilenceRecord& rec) = 0;
    virtual std::vector<SilenceRecord> list_silences() = 0;
    virtual void delete_silence(int64_t silence_id) = 0;
    virtual bool is_silenced(const std::string& agent_id, const std::string& indicator, int64_t now_ms) = 0;
    virtual void prune_metrics_before(int64_t cutoff_ms) = 0;
    // Retention (#76). Each method deletes rows older than cutoff_ms.
    // status_history keeps the newest row of every (agent, indicator) pair so
    // the current state survives pruning. Alerts are only removed once they
    // were acknowledged or soft-deleted: an open alert is never pruned.
    // Silences are judged by their expiry and maintenance windows by their end.
    virtual void prune_status_history_before(int64_t cutoff_ms) = 0;
    virtual void prune_alerts_before(int64_t cutoff_ms) = 0;
    virtual void prune_log_matches_before(int64_t cutoff_ms) = 0;
    virtual void prune_silences_before(int64_t cutoff_ms) = 0;
    virtual void prune_maintenance_windows_before(int64_t cutoff_ms) = 0;
    virtual void insert_log_match(const LogMatchRecord& rec) = 0;
    virtual std::vector<LogMatchRecord> list_log_matches(const std::string& agent_id, int limit = 200) = 0;
    virtual int64_t create_view(const ViewRecord& rec) = 0;
    virtual std::optional<ViewRecord> get_view(int64_t view_id) = 0;
    virtual std::vector<ViewRecord> list_views(
        int64_t user_id) = 0; // all when user_id <= 0; otherwise own/public/group
    virtual void update_view(const ViewRecord& rec) = 0;
    virtual void delete_view(int64_t view_id) = 0;

    // Runbook links — attached to alerts by indicator+status on creation.
    virtual int64_t create_runbook(const RunbookRecord& rec) = 0;
    virtual std::vector<RunbookRecord> list_runbooks() = 0;
    virtual void delete_runbook(int64_t runbook_id) = 0;
    // Returns the best runbook for an alert on `agent_id`: only that agent's
    // runbooks or generic ones (empty agent_id) match (SEC-11). Precedence
    // (#53): the agent's own runbook beats a generic one; within each, the exact
    // indicator ("disk:/") beats its kind ("disk"), which beats '*'; then the
    // newest wins.
    virtual std::optional<RunbookRecord> get_runbook(const std::string& agent_id, const std::string& indicator,
                                                     const std::string& status) = 0;
    // Every runbook that matches, best first (same order as get_runbook, which
    // returns the first). Lets the caller skip a stored URL that fails
    // validation and fall back to the next match. The kind ("disk") only
    // counts for the built-in kinds (indicators::is_known_kind).
    virtual std::vector<RunbookRecord> get_runbook_candidates(const std::string& agent_id, const std::string& indicator,
                                                              const std::string& status) = 0;
};

std::unique_ptr<Store> make_store(const std::string& db_type, const std::string& db_path_or_dsn);

} // namespace thewatcher::server
