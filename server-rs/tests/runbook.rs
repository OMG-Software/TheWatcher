//! Runbook URL validation (#11) and resolution (#53), and the runbooks alerts
//! carry (port of the runbook scenarios of
//! `server_tests/runbook_indicator_test.cpp`; the indicator-name helpers are
//! covered with `src/indicators.rs`).

mod support;

use std::sync::Arc;

use support::engine::{add_runbook, memory_store, metrics_with_cpu};
use thewatcher::metrics::DiskMetrics;
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::alert_pipeline::{
    AlertOutcome, AlertPipeline, AlertRequest, build_webhook_payload, log_match_request,
};
use thewatcher_server::indicators;
use thewatcher_server::offline_alerts::OfflineAlerts;
use thewatcher_server::runbook::{is_valid_runbook_url, resolve_runbook_url};
use thewatcher_server::status_engine::StatusEngine;
use thewatcher_server::store::{AgentRecord, AlertRecord, SilenceRecord, Store};

fn insert_agent(store: &dyn Store, agent_id: &str, runbook_markdown: &str) {
    store
        .upsert_agent(&AgentRecord {
            agent_id: agent_id.to_string(),
            hostname: "host".to_string(),
            platform: "linux".to_string(),
            approved: true,
            first_seen: 1,
            last_seen: 1,
            runbook_markdown: runbook_markdown.to_string(),
            ..AgentRecord::default()
        })
        .expect("insert an agent");
}

fn resolve(store: &dyn Store, agent_id: &str, indicator: &str, status: &str) -> String {
    resolve_runbook_url(store, agent_id, indicator, status).expect("resolve the runbook")
}

fn with_disk(usage: f64) -> thewatcher::metrics::SystemMetrics {
    let mut metrics = thewatcher::metrics::SystemMetrics::default();
    metrics.cpu.usage_percent = 10.0;
    metrics.memory.usage_percent = 10.0;
    metrics.disks.push(DiskMetrics {
        mount_point: "/".to_string(),
        usage_percent: usage,
        ..DiskMetrics::default()
    });
    metrics
}

#[test]
fn given_a_store_and_metrics_when_evaluated_then_the_kind_of_every_recorded_indicator_is_listed() {
    // GIVEN a store and metrics with CPU, memory, a disk and a network interface
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-kinds", "");
    let mut engine = StatusEngine::new(Arc::clone(&store));
    let mut metrics = metrics_with_cpu(10.0);
    metrics.disks[0].mount_point = "/data".to_string();

    // WHEN the metrics are evaluated
    engine
        .evaluate_metrics("agent-kinds", &metrics, 1000)
        .expect("evaluate");

    // THEN the kind of every recorded indicator is a known kind
    let rows = store.list_status_history("agent-kinds", 100).expect("history");
    assert!(!rows.is_empty());
    for row in &rows {
        assert!(
            indicators::is_known_kind(indicators::kind_of(&row.indicator)),
            "indicator: {}",
            row.indicator
        );
    }
    // The per-mount and per-interface names carry their qualifier.
    assert!(rows.iter().any(|row| row.indicator == "disk:/data"));
    assert!(rows.iter().any(|row| row.indicator == "network:eth0"));
}

#[test]
fn given_a_disk_kind_silence_when_the_disk_goes_critical_then_the_status_changes_but_no_alert_is_raised() {
    // GIVEN an agent with a 'disk' silence and a disk that fills up
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-silence", "");
    let mut engine = StatusEngine::new(Arc::clone(&store));
    store
        .create_silence(&SilenceRecord {
            agent_id: "agent-silence".to_string(),
            indicator: "disk".to_string(),
            reason: "planned work".to_string(),
            until_ms: 10_000_000,
            created_by: "admin".to_string(),
            created_at: 1,
            tenant_id: GLOBAL_TENANT_ID,
            ..SilenceRecord::default()
        })
        .expect("create a silence");

    // WHEN the disk goes critical
    engine
        .evaluate_metrics("agent-silence", &with_disk(10.0), 1000)
        .expect("evaluate");
    engine
        .evaluate_metrics("agent-silence", &with_disk(99.0), 2000)
        .expect("evaluate");

    // THEN the status changes but no alert is raised for it
    let alerts = store.list_alerts(true).expect("alerts");
    assert!(alerts.iter().all(|alert| alert.indicator != "disk:/"));
    let history = store
        .latest_status_for_indicator("agent-silence", "disk:/")
        .expect("status")
        .expect("a status row");
    assert_eq!(history.new_status, "red");
}

#[test]
fn given_candidate_urls_when_validated_then_web_urls_are_valid() {
    // GIVEN candidate URLs
    // WHEN validated
    // THEN web URLs are valid
    assert!(is_valid_runbook_url("https://wiki.example.com/runbooks/cpu"));
    assert!(is_valid_runbook_url("http://wiki.local:8080/x?y=1#z"));
    assert!(is_valid_runbook_url("HTTPS://Wiki.Example.com/"));
}

#[test]
fn given_candidate_urls_when_validated_then_script_data_file_and_relative_urls_are_rejected() {
    // GIVEN candidate URLs
    // WHEN validated
    // THEN script, data, file and relative URLs are rejected
    for url in [
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "data:text/html,<script>1</script>",
        "file:///etc/passwd",
        "ftp://example.com/x",
        "//example.com/x",
        "/runbooks/cpu",
        "",
    ] {
        assert!(!is_valid_runbook_url(url), "{url}");
    }
}

#[test]
fn given_candidate_urls_when_validated_then_malformed_authorities_are_rejected() {
    // GIVEN candidate URLs
    // WHEN validated
    // THEN malformed authorities are rejected
    for url in [
        "https://:",
        "https://@x",
        "https://u:p@host",
        "https://?bad",
        "https://host:0",
        "https://host:65536",
        "https://host:",
        "https://host:80a",
        "https://[::1",
        "https://[]/x",
        "https://ho_st%/x",
        "httpx://host/x",
        "https:/host/x",
    ] {
        assert!(!is_valid_runbook_url(url), "{url}");
    }
}

#[test]
fn given_candidate_urls_when_validated_then_hosts_with_ports_ipv4_and_bracketed_ipv6_are_valid() {
    // GIVEN candidate URLs
    // WHEN validated
    // THEN hosts with ports, IPv4 and bracketed IPv6 are valid
    for url in [
        "HTTPS://Host/x",
        "http://wiki.local/p",
        "https://host:65535/x",
        "http://10.0.0.5:8080",
        "https://[::1]:8443/x",
        "https://wiki.example.com?q=1",
    ] {
        assert!(is_valid_runbook_url(url), "{url}");
    }
}

#[test]
fn given_candidate_urls_when_validated_then_urls_without_a_host_with_whitespace_or_too_long_are_rejected() {
    // GIVEN candidate URLs
    // WHEN validated
    // THEN URLs without a host, with whitespace or control characters, or too long are rejected
    let too_long = format!("https://example.com/{}", "a".repeat(3000));
    for url in [
        "https://",
        "https:///path",
        " https://example.com",
        "https://exa mple.com",
        "https://example.com/\n",
        too_long.as_str(),
    ] {
        assert!(!is_valid_runbook_url(url), "{url:?}");
    }
}

fn store_with_wildcards() -> Arc<dyn Store> {
    // GIVEN an agent and runbooks at every level of the precedence
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-a", "");
    add_runbook(store.as_ref(), "", "*", "red", "https://wiki/global-wildcard");
    add_runbook(store.as_ref(), "agent-a", "*", "red", "https://wiki/agent-wildcard");
    store
}

#[test]
fn given_the_global_and_agent_wildcards_when_resolved_then_the_agents_own_wildcard_wins() {
    // GIVEN only the global and agent wildcards
    let store = store_with_wildcards();

    // WHEN resolved
    // THEN the agent's own wildcard wins over the global wildcard
    assert_eq!(
        resolve(store.as_ref(), "agent-a", "cpu", "red"),
        "https://wiki/agent-wildcard"
    );
}

#[test]
fn given_the_global_and_agent_wildcards_when_another_agent_resolves_then_it_sees_the_global_wildcard() {
    // GIVEN only the global and agent wildcards
    let store = store_with_wildcards();
    insert_agent(store.as_ref(), "agent-b", "");

    // WHEN another agent resolves
    // THEN it only sees the global wildcard
    assert_eq!(
        resolve(store.as_ref(), "agent-b", "cpu", "red"),
        "https://wiki/global-wildcard"
    );
}

#[test]
fn given_a_global_kind_runbook_when_resolved_then_it_beats_the_global_wildcard_but_not_the_agents_wildcard() {
    // GIVEN a global runbook added for the indicator kind
    let store = store_with_wildcards();
    add_runbook(store.as_ref(), "", "disk", "red", "https://wiki/global-disk");
    insert_agent(store.as_ref(), "agent-b", "");

    // WHEN resolved
    // THEN it beats the global wildcard but not the agent's own wildcard
    assert_eq!(
        resolve(store.as_ref(), "agent-a", "disk:/", "red"),
        "https://wiki/agent-wildcard"
    );
    assert_eq!(
        resolve(store.as_ref(), "agent-b", "disk:/", "red"),
        "https://wiki/global-disk"
    );
}

#[test]
fn given_agent_kind_and_exact_runbooks_when_resolved_then_exact_beats_kind_and_kind_beats_wildcard() {
    // GIVEN the agent also has a runbook for the indicator kind and an exact mount
    let store = store_with_wildcards();
    add_runbook(store.as_ref(), "agent-a", "disk", "red", "https://wiki/agent-disk");
    add_runbook(
        store.as_ref(),
        "agent-a",
        "disk:/data",
        "red",
        "https://wiki/agent-disk-data",
    );

    // WHEN resolved
    // THEN exact beats kind, and kind beats wildcard
    assert_eq!(
        resolve(store.as_ref(), "agent-a", "disk:/data", "red"),
        "https://wiki/agent-disk-data"
    );
    assert_eq!(
        resolve(store.as_ref(), "agent-a", "disk:/", "red"),
        "https://wiki/agent-disk"
    );
    assert_eq!(
        resolve(store.as_ref(), "agent-a", "memory", "red"),
        "https://wiki/agent-wildcard"
    );
}

#[test]
fn given_a_status_with_no_runbook_when_resolved_then_no_link_is_returned() {
    // GIVEN runbooks for red only
    let store = store_with_wildcards();

    // WHEN a yellow alert resolves
    // THEN no link is returned
    assert!(resolve(store.as_ref(), "agent-a", "cpu", "yellow").is_empty());
}

#[test]
fn given_an_invalid_exact_url_and_a_valid_wildcard_when_resolved_then_the_invalid_url_is_skipped() {
    // GIVEN an invalid agent-specific exact URL and a valid global wildcard
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-a", "");
    add_runbook(store.as_ref(), "agent-a", "cpu", "red", "javascript:alert(1)");
    add_runbook(store.as_ref(), "", "*", "red", "https://wiki/global-wildcard");

    // WHEN resolved
    // THEN the invalid higher-precedence URL is skipped and the wildcard is used
    assert_eq!(
        resolve(store.as_ref(), "agent-a", "cpu", "red"),
        "https://wiki/global-wildcard"
    );
}

#[test]
fn given_a_runbook_named_like_a_prefix_of_another_indicator_when_resolved_then_it_does_not_match() {
    // GIVEN a runbook for a custom indicator named like a prefix of another
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-a", "");
    add_runbook(store.as_ref(), "", "Auth", "red", "https://wiki/auth");

    // WHEN resolved
    // THEN it does not match the alert indicator Auth:Failure
    assert!(resolve(store.as_ref(), "agent-a", "Auth:Failure", "red").is_empty());
    assert_eq!(resolve(store.as_ref(), "agent-a", "Auth", "red"), "https://wiki/auth");
}

#[test]
fn given_a_stored_runbook_that_is_not_http_when_resolved_then_it_is_never_attached() {
    // GIVEN a stored runbook whose URL is not http(s), as an old database could hold
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-a", "");
    add_runbook(store.as_ref(), "", "cpu", "red", "javascript:alert(1)");

    // WHEN resolved
    // THEN it is never attached to an alert
    assert!(resolve(store.as_ref(), "agent-a", "cpu", "red").is_empty());
}

fn alert_on_full_disk() -> (Arc<dyn Store>, AlertRecord) {
    // GIVEN an agent with a markdown runbook and a global 'disk' link
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-rb", "# Disk full\nClear /var/log");
    add_runbook(store.as_ref(), "", "disk", "red", "https://wiki/disk");
    let mut engine = StatusEngine::new(Arc::clone(&store));

    // WHEN the disk mount goes critical
    engine
        .evaluate_metrics("agent-rb", &with_disk(10.0), 1000)
        .expect("evaluate");
    engine
        .evaluate_metrics("agent-rb", &with_disk(99.0), 2000)
        .expect("evaluate");

    let alert = store
        .list_alerts(false)
        .expect("alerts")
        .into_iter()
        .find(|alert| alert.indicator == "disk:/")
        .expect("an alert on disk:/");
    (store, alert)
}

#[test]
fn given_a_kind_level_runbook_when_the_disk_goes_critical_then_the_stored_alert_links_it() {
    let (_store, alert) = alert_on_full_disk();

    // THEN the stored alert links the kind-level runbook
    assert_eq!(alert.runbook_url, "https://wiki/disk");
}

#[test]
fn given_a_disk_alert_when_the_webhook_payload_is_built_then_it_carries_the_link_and_the_markdown_runbook() {
    let (store, alert) = alert_on_full_disk();

    // THEN the webhook payload carries both the link and the agent's markdown runbook
    let payload = build_webhook_payload(store.as_ref(), &alert, 7).expect("payload");
    assert_eq!(payload["alert_id"], 7);
    assert_eq!(payload["indicator"], "disk:/");
    assert_eq!(payload["runbook_url"], "https://wiki/disk");
    assert_eq!(payload["runbook_markdown"], "# Disk full\nClear /var/log");
}

#[test]
fn given_an_alert_on_an_agent_with_no_runbook_when_the_payload_is_built_then_the_runbook_fields_are_empty() {
    // GIVEN an alert on an agent with no runbook of any kind
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-none", "");
    let alert = AlertRecord {
        agent_id: "agent-none".to_string(),
        indicator: "cpu".to_string(),
        ..AlertRecord::default()
    };

    // WHEN the webhook payload is built
    let payload = build_webhook_payload(store.as_ref(), &alert, 1).expect("payload");

    // THEN the webhook payload has empty runbook fields
    assert_eq!(payload["runbook_url"], "");
    assert_eq!(payload["runbook_markdown"], "");
}

fn offline_agent_with_runbooks() -> (Arc<dyn Store>, Arc<AlertPipeline>) {
    // GIVEN an offline agent with runbooks for Heartbeat and for a log indicator
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-x", "");
    add_runbook(store.as_ref(), "agent-x", "Heartbeat", "red", "https://wiki/offline");
    add_runbook(store.as_ref(), "", "syslog", "amber", "https://wiki/syslog");
    let pipeline = Arc::new(AlertPipeline::new(Arc::clone(&store)));
    (store, pipeline)
}

fn find_alert(store: &dyn Store, indicator: &str) -> Option<AlertRecord> {
    store
        .list_alerts(true)
        .expect("alerts")
        .into_iter()
        .find(|alert| alert.indicator == indicator)
}

#[test]
fn given_an_offline_agent_when_the_offline_scan_raises_the_alert_then_it_is_a_red_heartbeat_alert_with_the_runbook_link()
 {
    let (store, pipeline) = offline_agent_with_runbooks();

    // WHEN the offline scan raises the alert
    let offline = OfflineAlerts::new(Arc::clone(&store), pipeline, 60).expect("read the operator-disconnected agents");
    assert_eq!(offline.raise_for_offline_agents(5000).expect("scan"), 1);
    let alert = find_alert(store.as_ref(), "Heartbeat").expect("a Heartbeat alert");

    // THEN it is a red Heartbeat alert with the agent's runbook link
    assert_eq!(alert.agent_id, "agent-x");
    assert_eq!(alert.old_status, "green");
    assert_eq!(alert.new_status, "red");
    assert_eq!(alert.created_at, 5000);
    assert_eq!(alert.runbook_url, "https://wiki/offline");
}

#[test]
fn given_a_log_match_on_the_matching_indicator_when_raised_then_it_carries_the_log_runbook_link_and_message() {
    let (store, pipeline) = offline_agent_with_runbooks();

    // WHEN a log match on the matching indicator and severity is raised
    let outcome = pipeline
        .raise(&log_match_request(
            "agent-x",
            "syslog",
            "amber",
            "/var/log/syslog",
            "oops",
            6000,
        ))
        .expect("raise");
    assert_eq!(outcome, AlertOutcome::Raised);
    let alert = find_alert(store.as_ref(), "syslog").expect("a syslog alert");

    // THEN it carries the log runbook link and the message
    assert_eq!(alert.new_status, "amber");
    assert_eq!(alert.runbook_url, "https://wiki/syslog");
    assert_eq!(alert.message, "Log match in /var/log/syslog: oops");
}

#[test]
fn given_a_log_match_with_a_severity_no_runbook_covers_when_raised_then_the_link_is_empty() {
    let (store, pipeline) = offline_agent_with_runbooks();

    // WHEN a log match has a severity no runbook covers
    pipeline
        .raise(&log_match_request("agent-x", "syslog", "red", "/p", "x", 6000))
        .expect("raise");

    // THEN the link is empty
    let alert = find_alert(store.as_ref(), "syslog").expect("a syslog alert");
    assert!(alert.runbook_url.is_empty());
}

#[test]
fn given_a_matched_line_longer_than_200_characters_when_the_request_is_built_then_only_the_first_200_are_kept() {
    // GIVEN a matched line of 500 characters
    // WHEN the log-match request is built
    let request = log_match_request("agent-x", "syslog", "amber", "/p", &"z".repeat(500), 6000);

    // THEN only the first 200 characters are kept
    assert_eq!(request.message, format!("Log match in /p: {}", "z".repeat(200)));
}

#[test]
fn given_an_invalid_stored_url_and_a_valid_wildcard_when_a_log_match_is_raised_then_the_pipeline_links_the_fallback() {
    // GIVEN a runbook whose stored URL is not http(s) and a valid global wildcard
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-y", "");
    add_runbook(store.as_ref(), "agent-y", "syslog", "amber", "javascript:alert(1)");
    add_runbook(store.as_ref(), "", "*", "amber", "https://wiki/fallback");
    let pipeline = AlertPipeline::new(Arc::clone(&store));

    // WHEN a log match is raised
    pipeline
        .raise(&log_match_request("agent-y", "syslog", "amber", "/p", "x", 7000))
        .expect("raise");

    // THEN the pipeline skips the invalid URL and links the valid fallback
    let alerts = store.list_alerts(true).expect("alerts");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].runbook_url, "https://wiki/fallback");
}

#[test]
fn given_a_disk_kind_silence_when_alerts_are_raised_then_the_pipelines_single_check_applies_the_kind_rule() {
    // GIVEN an agent with a 'disk' kind silence
    let store = memory_store();
    insert_agent(store.as_ref(), "agent-z", "");
    store
        .create_silence(&SilenceRecord {
            agent_id: "agent-z".to_string(),
            indicator: "disk".to_string(),
            reason: "planned".to_string(),
            until_ms: 10_000_000,
            created_by: "admin".to_string(),
            created_at: 1,
            tenant_id: GLOBAL_TENANT_ID,
            ..SilenceRecord::default()
        })
        .expect("create a silence");
    let pipeline = AlertPipeline::new(Arc::clone(&store));
    let request = |indicator: &str| AlertRequest {
        agent_id: "agent-z".to_string(),
        indicator: indicator.to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        message: "full".to_string(),
        created_at: 5000,
        ..AlertRequest::default()
    };

    // WHEN a per-mount disk alert and a memory alert are raised
    // THEN the kind rule silences the first and not the second
    assert_eq!(
        pipeline.raise(&request("disk:/")).expect("raise"),
        AlertOutcome::SuppressedSilence
    );
    assert_eq!(pipeline.raise(&request("memory")).expect("raise"), AlertOutcome::Raised);
}

#[test]
fn given_bracketed_hosts_that_are_not_ipv6_addresses_when_validated_then_they_are_rejected() {
    // GIVEN URLs whose brackets hold hex digits, colons and dots but no IPv6 address (PR #203 review)
    // WHEN validated
    // THEN they are rejected: the link would not work
    for url in [
        "http://[::::]/runbook",
        "http://[dead:beef]/runbook",
        "http://[1:2:3:4:5:6:7:8:9]/x",
        "http://[1::2::3]/x",
        "http://[::1.2.3]/x",
        "http://[12345::1]/x",
    ] {
        assert!(!is_valid_runbook_url(url), "{url}");
    }
}

#[test]
fn given_bracketed_ipv6_addresses_in_their_usual_forms_when_validated_then_they_are_valid() {
    // GIVEN URLs with full, compressed and IPv4-embedded IPv6 addresses
    // WHEN validated
    // THEN they are valid
    for url in [
        "http://[::1]/rb",
        "https://[2001:db8::1]:8443/rb",
        "http://[2001:0db8:0000:0000:0000:ff00:0042:8329]/rb",
        "http://[::ffff:192.0.2.1]/rb",
        "http://[FE80::1]/rb",
    ] {
        assert!(is_valid_runbook_url(url), "{url}");
    }
}
