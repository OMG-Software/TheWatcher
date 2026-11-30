#pragma once

#include "store.hpp"

#include <functional>
#include <memory>
#include <mutex>

namespace thewatcher::server
{

// Makes any Store safe to share between threads by holding one mutex for the
// whole of every call. A multi-statement operation (a transaction inside the
// inner store) therefore runs without any other call interleaving, and the
// single database connection is only ever used by one thread at a time.
//
// It implements the full Store interface, so adding a virtual method to Store
// without forwarding it here fails to compile: a new method cannot forget the
// lock. Every forwarder takes the lock through lock_for_call(__func__). Inner
// stores must never call back into this wrapper.
class SynchronizedStore final : public Store
{
public:
    // What a call is doing with the store's lock, as reported to the observer.
    enum class LockEvent
    {
        Waiting,  // another call holds the lock; this one is about to block
        Acquired, // this call now holds the lock and is about to run
    };
    using LockObserver = std::function<void(const char* method, LockEvent event)>;

    explicit SynchronizedStore(std::unique_ptr<Store> inner)
        : inner_(std::move(inner))
    {
    }

    // Test seam, set before the store is shared between threads: runs on the
    // calling thread with the method's name each time a call has to wait for
    // the lock and each time it takes it, so a test can prove that two calls
    // really overlapped instead of inferring it from timing. An Acquired event
    // runs with the lock held, so the observer must not call into this store.
    // Empty in production.
    void set_lock_observer(LockObserver observer)
    {
        lock_observer_ = std::move(observer);
    }

    void upsert_agent(const AgentRecord& rec) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->upsert_agent(rec);
    }

    std::optional<AgentRecord> get_agent(const std::string& agent_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_agent(agent_id);
    }

    std::vector<AgentRecord> list_agents() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_agents();
    }

    std::vector<AgentRecord> list_approved_agents() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_approved_agents();
    }

    std::vector<AgentRecord> list_pending_agents() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_pending_agents();
    }

    void approve_agent(const std::string& agent_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->approve_agent(agent_id);
    }

    bool reject_agent(const std::string& agent_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->reject_agent(agent_id);
    }

    bool approve_pending_agent(const std::string& agent_id, const std::vector<int64_t>& group_ids) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->approve_pending_agent(agent_id, group_ids);
    }

    void delete_agent(const std::string& agent_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_agent(agent_id);
    }

    void mark_agents_offline_before(int64_t cutoff_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->mark_agents_offline_before(cutoff_ms);
    }

    void mark_agent_offline(const std::string& agent_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->mark_agent_offline(agent_id);
    }

    void set_agent_maintenance(const std::string& agent_id, bool maintenance, const std::string& reason,
                               int64_t until_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_maintenance(agent_id, maintenance, reason, until_ms);
    }

    void set_agent_thresholds(const AgentRecord& rec) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_thresholds(rec);
    }

    void set_agent_collector_config(const std::string& agent_id, const CollectorConfig& config) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_collector_config(agent_id, config);
    }

    void touch_agent(const std::string& agent_id, int64_t last_seen_ms, bool connected,
                     const std::string& ip_address = {}) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->touch_agent(agent_id, last_seen_ms, connected, ip_address);
    }

    void set_agent_collection_interval(const std::string& agent_id, int seconds) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_collection_interval(agent_id, seconds);
    }

    void set_agent_heartbeat_interval(const std::string& agent_id, int seconds) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_heartbeat_interval(agent_id, seconds);
    }

    void set_agent_process_limit(const std::string& agent_id, int limit) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_process_limit(agent_id, limit);
    }

    bool save_agent_configuration(const std::string& agent_id, const AgentConfigUpdate& update) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->save_agent_configuration(agent_id, update);
    }

    std::vector<GroupRecord> list_groups() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_groups();
    }

    int64_t create_group(const std::string& name) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_group(name);
    }

    std::optional<int64_t> create_group_if_absent(const std::string& name) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_group_if_absent(name);
    }

    std::vector<int64_t> get_agent_groups(const std::string& agent_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_agent_groups(agent_id);
    }

    void set_agent_groups(const std::string& agent_id, const std::vector<int64_t>& group_ids) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_groups(agent_id, group_ids);
    }

    std::optional<UserRecord> get_user_by_username(const std::string& username) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_user_by_username(username);
    }

    std::vector<UserRecord> list_users() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_users();
    }

    int64_t create_user(const std::string& username, const std::string& password_hash, const std::string& role) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_user(username, password_hash, role);
    }

    void set_user_groups(int64_t user_id, const std::vector<int64_t>& group_ids) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_user_groups(user_id, group_ids);
    }

    std::vector<int64_t> get_user_groups(int64_t user_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_user_groups(user_id);
    }

    int disable_user(int64_t user_id, const UserScope& scope = {}) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->disable_user(user_id, scope);
    }

    int enable_user(int64_t user_id, const UserScope& scope = {}) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->enable_user(user_id, scope);
    }

    int delete_user(int64_t user_id, const UserScope& scope = {}) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_user(user_id, scope);
    }

    int update_user_access(int64_t user_id, const std::optional<std::string>& role,
                           const std::optional<std::vector<int64_t>>& group_ids, const UserScope& scope = {}) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->update_user_access(user_id, role, group_ids, scope);
    }

    void update_user_password(int64_t user_id, const std::string& password_hash) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->update_user_password(user_id, password_hash);
    }

    void create_session(const SessionRecord& session) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_session(session);
    }

    std::optional<SessionRecord> get_session(const std::string& token, int64_t now_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_session(token, now_ms);
    }

    void delete_session(const std::string& token) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_session(token);
    }

    int delete_sessions_for_user(int64_t user_id, const std::string& keep_token = "") override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_sessions_for_user(user_id, keep_token);
    }

    int delete_expired_sessions(int64_t now_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_expired_sessions(now_ms);
    }

    bool create_session_if_credentials_current(const SessionRecord& session, const std::string& password_hash) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_session_if_credentials_current(session, password_hash);
    }

    std::optional<int> update_user_password_and_revoke_sessions(int64_t user_id, const std::string& password_hash,
                                                                const std::string& keep_token = "") override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->update_user_password_and_revoke_sessions(user_id, password_hash, keep_token);
    }

    PasswordChangeResult update_user_password_if_current_and_revoke_sessions(int64_t user_id,
                                                                             const std::string& expected_hash,
                                                                             const std::string& new_hash,
                                                                             const std::string& caller_token,
                                                                             const WallClock& clock) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->update_user_password_if_current_and_revoke_sessions(user_id, expected_hash, new_hash,
                                                                           caller_token, clock);
    }

    std::optional<int> enable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope = {}) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->enable_user_and_revoke_sessions(user_id, scope);
    }

    int disable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope = {}) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->disable_user_and_revoke_sessions(user_id, scope);
    }

    void insert_metrics(const MetricsRow& row) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->insert_metrics(row);
    }

    std::vector<MetricsRow> get_metrics(const std::string& agent_id, int limit = 100) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_metrics(agent_id, limit);
    }

    std::vector<MetricsRow> get_metrics_in_window(const std::string& agent_id, int64_t since_ms, int64_t until_ms,
                                                  int limit = kMetricsWindowLimit) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_metrics_in_window(agent_id, since_ms, until_ms, limit);
    }

    std::vector<MetricsRow> latest_metrics() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->latest_metrics();
    }

    void insert_status_history(const StatusHistoryRow& row) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->insert_status_history(row);
    }

    std::vector<StatusHistoryRow> latest_status_per_indicator(const std::string& agent_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->latest_status_per_indicator(agent_id);
    }

    std::vector<IndicatorStatusRow> latest_indicator_status_all() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->latest_indicator_status_all();
    }

    std::optional<StatusHistoryRow> latest_status_for_indicator(const std::string& agent_id,
                                                                const std::string& indicator) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->latest_status_for_indicator(agent_id, indicator);
    }

    std::vector<StatusHistoryRow> list_status_history(const std::string& agent_id, int limit = 100) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_status_history(agent_id, limit);
    }

    std::optional<PendingStatusRecord> get_pending_status(const std::string& agent_id,
                                                          const std::string& indicator) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_pending_status(agent_id, indicator);
    }

    void set_pending_status(const std::string& agent_id, const std::string& indicator, const std::string& target_status,
                            int count) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_pending_status(agent_id, indicator, target_status, count);
    }

    void clear_pending_status(const std::string& agent_id, const std::string& indicator) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->clear_pending_status(agent_id, indicator);
    }

    int64_t insert_alert(const AlertRecord& alert) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->insert_alert(alert);
    }

    int64_t insert_heartbeat_alert_if_absent(const AlertRecord& alert) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->insert_heartbeat_alert_if_absent(alert);
    }

    std::vector<AlertRecord> list_alerts(bool include_deleted = false) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_alerts(include_deleted);
    }

    std::vector<AlertRecord> query_alerts(const AlertQuery& query) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->query_alerts(query);
    }

    std::optional<AlertRecord> get_alert(int64_t alert_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_alert(alert_id);
    }

    std::vector<AlertRecord> list_unacknowledged_alerts() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_unacknowledged_alerts();
    }

    void acknowledge_alert(int64_t alert_id, const std::string& username, int64_t acknowledged_at,
                           const std::string& note = "") override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->acknowledge_alert(alert_id, username, acknowledged_at, note);
    }

    void bulk_acknowledge_alerts(const std::vector<int64_t>& alert_ids, const std::string& username,
                                 int64_t acknowledged_at, const std::string& note = "") override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->bulk_acknowledge_alerts(alert_ids, username, acknowledged_at, note);
    }

    void soft_delete_alert(int64_t alert_id, int64_t deleted_at) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->soft_delete_alert(alert_id, deleted_at);
    }

    void bulk_soft_delete_alerts(const std::vector<int64_t>& alert_ids, int64_t deleted_at) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->bulk_soft_delete_alerts(alert_ids, deleted_at);
    }

    void clear_active_alerts_for_agent(const std::string& agent_id, int64_t cleared_at) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->clear_active_alerts_for_agent(agent_id, cleared_at);
    }

    void set_agent_description(const std::string& agent_id, const std::string& description) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_description(agent_id, description);
    }

    void set_agent_runbook(const std::string& agent_id, const std::string& markdown) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_agent_runbook(agent_id, markdown);
    }

    std::vector<std::string> get_offline_unalerted_agent_ids() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_offline_unalerted_agent_ids();
    }

    bool has_open_alert(const std::string& agent_id, const std::string& indicator,
                        const std::string& new_status) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->has_open_alert(agent_id, indicator, new_status);
    }

    void archive_heartbeat_alerts_for_agent(const std::string& agent_id, int64_t deleted_at) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->archive_heartbeat_alerts_for_agent(agent_id, deleted_at);
    }

    void escalate_old_alerts(int64_t cutoff_ms, int64_t now_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->escalate_old_alerts(cutoff_ms, now_ms);
    }

    int64_t count_metrics_in_window(const std::string& agent_id, int64_t since_ms, int64_t until_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->count_metrics_in_window(agent_id, since_ms, until_ms);
    }

    int64_t create_maintenance_window(const MaintenanceWindowRecord& rec) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_maintenance_window(rec);
    }

    std::vector<MaintenanceWindowRecord> list_maintenance_windows() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_maintenance_windows();
    }

    void delete_maintenance_window(int64_t window_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_maintenance_window(window_id);
    }

    std::vector<MaintenanceWindowRecord> active_maintenance_windows(int64_t now_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->active_maintenance_windows(now_ms);
    }

    std::string get_setting(const std::string& key, const std::string& fallback = "") override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_setting(key, fallback);
    }

    void set_setting(const std::string& key, const std::string& value) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->set_setting(key, value);
    }

    int64_t create_silence(const SilenceRecord& rec) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_silence(rec);
    }

    std::vector<SilenceRecord> list_silences() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_silences();
    }

    void delete_silence(int64_t silence_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_silence(silence_id);
    }

    bool is_silenced(const std::string& agent_id, const std::string& indicator, int64_t now_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->is_silenced(agent_id, indicator, now_ms);
    }

    void prune_metrics_before(int64_t cutoff_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->prune_metrics_before(cutoff_ms);
    }

    void prune_status_history_before(int64_t cutoff_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->prune_status_history_before(cutoff_ms);
    }

    void prune_alerts_before(int64_t cutoff_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->prune_alerts_before(cutoff_ms);
    }

    void prune_log_matches_before(int64_t cutoff_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->prune_log_matches_before(cutoff_ms);
    }

    void prune_silences_before(int64_t cutoff_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->prune_silences_before(cutoff_ms);
    }

    void prune_maintenance_windows_before(int64_t cutoff_ms) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->prune_maintenance_windows_before(cutoff_ms);
    }

    void insert_log_match(const LogMatchRecord& rec) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->insert_log_match(rec);
    }

    std::vector<LogMatchRecord> list_log_matches(const std::string& agent_id, int limit = 200) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_log_matches(agent_id, limit);
    }

    int64_t create_view(const ViewRecord& rec) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_view(rec);
    }

    std::optional<ViewRecord> get_view(int64_t view_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_view(view_id);
    }

    std::vector<ViewRecord> list_views(int64_t user_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_views(user_id);
    }

    void update_view(const ViewRecord& rec) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->update_view(rec);
    }

    void delete_view(int64_t view_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_view(view_id);
    }

    int64_t create_runbook(const RunbookRecord& rec) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->create_runbook(rec);
    }

    std::vector<RunbookRecord> list_runbooks() override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->list_runbooks();
    }

    void delete_runbook(int64_t runbook_id) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->delete_runbook(runbook_id);
    }

    std::optional<RunbookRecord> get_runbook(const std::string& agent_id, const std::string& indicator,
                                             const std::string& status) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_runbook(agent_id, indicator, status);
    }

    std::vector<RunbookRecord> get_runbook_candidates(const std::string& agent_id, const std::string& indicator,
                                                      const std::string& status) override
    {
        const auto lock = lock_for_call(__func__);
        return inner_->get_runbook_candidates(agent_id, indicator, status);
    }

private:
    // Takes the store's lock for one call of `method`. The lock is only ever
    // held by a unique_lock, so it is released however the call ends: a free
    // lock is taken at once, a held one by a blocking unique_lock that
    // replaces the empty one. Production and tests take the same path; only
    // the reporting is skipped without an observer.
    std::unique_lock<std::mutex> lock_for_call(const char* method)
    {
        std::unique_lock<std::mutex> lock(mutex_, std::try_to_lock);
        if (!lock.owns_lock())
        {
            report(method, LockEvent::Waiting);
            lock = std::unique_lock<std::mutex>(mutex_);
        }
        report(method, LockEvent::Acquired);
        return lock;
    }

    void report(const char* method, LockEvent event) const
    {
        if (lock_observer_)
            lock_observer_(method, event);
    }

    std::unique_ptr<Store> inner_;
    std::mutex mutex_;
    LockObserver lock_observer_;
};

} // namespace thewatcher::server
