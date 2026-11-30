#pragma once

#ifdef HAVE_LIBPQ

#include "postgres_raii.hpp"
#include "store.hpp"

#include <string>

#include <libpq-fe.h>

namespace thewatcher::server
{

class PostgresStore final : public Store
{
public:
    explicit PostgresStore(const std::string& dsn);
    ~PostgresStore() override;

    // Process ID of the server backend serving this store's connection
    // (PQbackendPID). For diagnostics and for tests that must name exactly
    // which backend is waiting on a lock (pg_blocking_pids). Not part of Store.
    int backend_pid() const noexcept;

    // Test seam, see postgres::Connection::set_statement_hook. Unset in production.
    void set_statement_hook(postgres::Connection::StatementHook hook)
    {
        conn_.set_statement_hook(std::move(hook));
    }

    void upsert_agent(const AgentRecord& rec) override;
    std::optional<AgentRecord> get_agent(const std::string& agent_id) override;
    std::vector<AgentRecord> list_agents() override;
    std::vector<AgentRecord> list_approved_agents() override;
    std::vector<AgentRecord> list_pending_agents() override;
    void approve_agent(const std::string& agent_id) override;
    bool reject_agent(const std::string& agent_id) override;
    bool approve_pending_agent(const std::string& agent_id, const std::vector<int64_t>& group_ids) override;
    void delete_agent(const std::string& agent_id) override;
    void mark_agents_offline_before(int64_t cutoff_ms) override;
    void mark_agent_offline(const std::string& agent_id) override;
    void set_agent_maintenance(const std::string& agent_id, bool maintenance, const std::string& reason,
                               int64_t until_ms) override;
    void set_agent_thresholds(const AgentRecord& rec) override;
    void set_agent_collector_config(const std::string& agent_id, const CollectorConfig& config) override;
    void touch_agent(const std::string& agent_id, int64_t last_seen_ms, bool connected,
                     const std::string& ip_address = {}) override;
    void set_agent_collection_interval(const std::string& agent_id, int seconds) override;
    void set_agent_heartbeat_interval(const std::string& agent_id, int seconds) override;
    void set_agent_process_limit(const std::string& agent_id, int limit) override;
    bool save_agent_configuration(const std::string& agent_id, const AgentConfigUpdate& update) override;

    std::vector<GroupRecord> list_groups() override;
    int64_t create_group(const std::string& name) override;
    std::optional<int64_t> create_group_if_absent(const std::string& name) override;
    std::vector<int64_t> get_agent_groups(const std::string& agent_id) override;
    void set_agent_groups(const std::string& agent_id, const std::vector<int64_t>& group_ids) override;
    std::optional<UserRecord> get_user_by_username(const std::string& username) override;
    std::vector<UserRecord> list_users() override;
    int64_t create_user(const std::string& username, const std::string& password_hash,
                        const std::string& role) override;
    void set_user_groups(int64_t user_id, const std::vector<int64_t>& group_ids) override;
    std::vector<int64_t> get_user_groups(int64_t user_id) override;
    // SEC-14: built-in users are never changed. Returns the affected row
    // count, so 0 means an unknown id or a built-in user. Throws on SQL error.
    int disable_user(int64_t user_id, const UserScope& scope = {}) override;
    int enable_user(int64_t user_id, const UserScope& scope = {}) override;
    // SEC-14: built-in users are never deleted. Returns the affected row
    // count, so 0 means an unknown id or a built-in user. Throws on SQL error.
    int delete_user(int64_t user_id, const UserScope& scope = {}) override;
    int update_user_access(int64_t user_id, const std::optional<std::string>& role,
                           const std::optional<std::vector<int64_t>>& group_ids, const UserScope& scope = {}) override;
    void update_user_password(int64_t user_id, const std::string& password_hash) override;
    void create_session(const SessionRecord& session) override;
    // Returns the session only while it is unexpired and its user is enabled;
    // otherwise nullopt. Throws on SQL error.
    std::optional<SessionRecord> get_session(const std::string& token, int64_t now_ms) override;
    void delete_session(const std::string& token) override;
    int delete_sessions_for_user(int64_t user_id, const std::string& keep_token = "") override;
    int delete_expired_sessions(int64_t now_ms) override;
    bool create_session_if_credentials_current(const SessionRecord& session, const std::string& password_hash) override;
    std::optional<int> update_user_password_and_revoke_sessions(int64_t user_id, const std::string& password_hash,
                                                                const std::string& keep_token = "") override;
    PasswordChangeResult update_user_password_if_current_and_revoke_sessions(int64_t user_id,
                                                                             const std::string& expected_hash,
                                                                             const std::string& new_hash,
                                                                             const std::string& caller_token,
                                                                             const WallClock& clock) override;
    std::optional<int> enable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope = {}) override;
    int disable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope = {}) override;

    void insert_metrics(const MetricsRow& row) override;
    std::vector<MetricsRow> get_metrics(const std::string& agent_id, int limit) override;
    std::vector<MetricsRow> get_metrics_in_window(const std::string& agent_id, int64_t since_ms, int64_t until_ms,
                                                  int limit = kMetricsWindowLimit) override;
    std::vector<MetricsRow> latest_metrics() override;

    void insert_status_history(const StatusHistoryRow& row) override;
    std::optional<StatusHistoryRow> latest_status_for_indicator(const std::string& agent_id,
                                                                const std::string& indicator) override;
    std::vector<StatusHistoryRow> list_status_history(const std::string& agent_id, int limit) override;
    std::vector<StatusHistoryRow> latest_status_per_indicator(const std::string& agent_id) override;
    std::vector<IndicatorStatusRow> latest_indicator_status_all() override;
    std::optional<PendingStatusRecord> get_pending_status(const std::string& agent_id,
                                                          const std::string& indicator) override;
    void set_pending_status(const std::string& agent_id, const std::string& indicator, const std::string& target_status,
                            int count) override;
    void clear_pending_status(const std::string& agent_id, const std::string& indicator) override;
    int64_t insert_alert(const AlertRecord& alert) override;
    int64_t insert_heartbeat_alert_if_absent(const AlertRecord& alert) override;
    std::vector<AlertRecord> list_alerts(bool include_deleted) override;
    std::vector<AlertRecord> list_unacknowledged_alerts() override;
    std::vector<AlertRecord> query_alerts(const AlertQuery& query) override;
    std::optional<AlertRecord> get_alert(int64_t alert_id) override;
    void acknowledge_alert(int64_t alert_id, const std::string& username, int64_t acknowledged_at,
                           const std::string& note = "") override;
    void bulk_acknowledge_alerts(const std::vector<int64_t>& alert_ids, const std::string& username,
                                 int64_t acknowledged_at, const std::string& note = "") override;
    void soft_delete_alert(int64_t alert_id, int64_t deleted_at) override;
    void bulk_soft_delete_alerts(const std::vector<int64_t>& alert_ids, int64_t deleted_at) override;
    void clear_active_alerts_for_agent(const std::string& agent_id, int64_t cleared_at) override;
    void set_agent_description(const std::string& agent_id, const std::string& description) override;
    void set_agent_runbook(const std::string& agent_id, const std::string& markdown) override;
    std::vector<std::string> get_offline_unalerted_agent_ids() override;
    bool has_open_alert(const std::string& agent_id, const std::string& indicator,
                        const std::string& new_status) override;
    void archive_heartbeat_alerts_for_agent(const std::string& agent_id, int64_t deleted_at) override;
    void escalate_old_alerts(int64_t cutoff_ms, int64_t now_ms) override;
    int64_t count_metrics_in_window(const std::string& agent_id, int64_t since_ms, int64_t until_ms) override;
    int64_t create_maintenance_window(const MaintenanceWindowRecord& rec) override;
    std::vector<MaintenanceWindowRecord> list_maintenance_windows() override;
    void delete_maintenance_window(int64_t window_id) override;
    std::vector<MaintenanceWindowRecord> active_maintenance_windows(int64_t now_ms) override;
    std::string get_setting(const std::string& key, const std::string& fallback) override;
    void set_setting(const std::string& key, const std::string& value) override;
    int64_t create_silence(const SilenceRecord& rec) override;
    std::vector<SilenceRecord> list_silences() override;
    void delete_silence(int64_t silence_id) override;
    bool is_silenced(const std::string& agent_id, const std::string& indicator, int64_t now_ms) override;
    void prune_metrics_before(int64_t cutoff_ms) override;
    void prune_status_history_before(int64_t cutoff_ms) override;
    void prune_alerts_before(int64_t cutoff_ms) override;
    void prune_log_matches_before(int64_t cutoff_ms) override;
    void prune_silences_before(int64_t cutoff_ms) override;
    void prune_maintenance_windows_before(int64_t cutoff_ms) override;
    void insert_log_match(const LogMatchRecord& rec) override;
    std::vector<LogMatchRecord> list_log_matches(const std::string& agent_id, int limit) override;
    int64_t create_view(const ViewRecord& rec) override;
    std::optional<ViewRecord> get_view(int64_t view_id) override;
    std::vector<ViewRecord> list_views(int64_t user_id) override;
    void update_view(const ViewRecord& rec) override;
    void delete_view(int64_t view_id) override;

    int64_t create_runbook(const RunbookRecord& rec) override;
    std::vector<RunbookRecord> list_runbooks() override;
    void delete_runbook(int64_t runbook_id) override;
    std::optional<RunbookRecord> get_runbook(const std::string& agent_id, const std::string& indicator,
                                             const std::string& status) override;
    std::vector<RunbookRecord> get_runbook_candidates(const std::string& agent_id, const std::string& indicator,
                                                      const std::string& status) override;

private:
    void exec(const char* sql);
    // Group replacement without its own transaction, shared by set_agent_groups
    // and save_agent_configuration.
    void replace_agent_groups(const std::string& agent_id, const std::vector<int64_t>& group_ids);
    // Runs one UPDATE agents SET <column>=$1 WHERE agent_id=$2 with an int value.
    void update_agent_int(const char* sql, const char* ctx, const std::string& agent_id, int value);
    bool column_exists(const std::string& table, const std::string& column);
    void add_column_if_missing(const std::string& table, const std::string& column, const char* ddl);
    void init_schema();
    // One-time upgrade: sessions are stored as token hashes now, so rows
    // written by older versions (raw tokens) are deleted once. See
    // session_tokens_hashed_setting.
    void migrate_session_tokens();
    void bootstrap_defaults();
    void backfill_view_groups();

    postgres::Connection conn_; // owned handle: closed even if the constructor throws
};

} // namespace thewatcher::server

#endif // HAVE_LIBPQ
