//! The fleet health digest (port of `server/report_generator.{hpp,cpp}`): its
//! JSON, its schedule and the notification handed to the worker (issues #49
//! and #137).

use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use crate::json as nlohmann;
use crate::notification_worker::{Notification, NotificationKind};
use crate::status_engine::{IndicatorStatus, status_from_string};
use crate::stdlib_parse::stoll_whole;
use crate::store::{Store, StoreResult};
use crate::webhook::{mask_webhook_url, parse_webhook_url};

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// Digest schedule read from a tenant's `reports.*` settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportSchedule {
    pub weekly: bool,
    /// UTC hour of day, 0-23.
    pub hour: i32,
    /// 0 = Sunday ... 6 = Saturday; weekly only.
    pub day_of_week: i32,
}

impl Default for ReportSchedule {
    fn default() -> Self {
        Self {
            weekly: false,
            hour: 8,
            day_of_week: 1,
        }
    }
}

struct AgentAge {
    agent_id: String,
    oldest_alert_ms: i64,
    alert_count: i32,
}

/// Builds the tenant's fleet health summary JSON payload from current store
/// state: its approved agents and their open alerts (ADR-0018).
pub fn build_report_json(store: &dyn Store, tenant_id: i64, now_ms: i64) -> StoreResult<Value> {
    let agents: Vec<_> = store
        .list_approved_agents()?
        .into_iter()
        .filter(|agent| agent.tenant_id == tenant_id)
        .collect();
    let tenant_agents: HashSet<String> = store
        .list_agents()?
        .into_iter()
        .filter(|agent| agent.tenant_id == tenant_id)
        .map(|agent| agent.agent_id)
        .collect();
    let alerts: Vec<_> = store
        .list_unacknowledged_alerts()?
        .into_iter()
        .filter(|alert| tenant_agents.contains(&alert.agent_id))
        .collect();

    let total = i32::try_from(agents.len()).unwrap_or(i32::MAX);
    let mut offline = 0;
    let mut maintenance = 0;
    for agent in &agents {
        if agent.maintenance {
            maintenance += 1;
        } else if !agent.connected {
            offline += 1;
        }
    }

    // Alert counts by severity
    let (mut yellow_count, mut amber_count, mut red_count) = (0, 0, 0);
    for alert in &alerts {
        match status_from_string(&alert.new_status) {
            IndicatorStatus::Red => red_count += 1,
            IndicatorStatus::Amber => amber_count += 1,
            IndicatorStatus::Yellow => yellow_count += 1,
            _ => {}
        }
    }

    // Top-5 agents by oldest unacknowledged alert
    let mut agent_age_map: HashMap<&str, AgentAge> = HashMap::new();
    for alert in &alerts {
        let age = agent_age_map.entry(&alert.agent_id).or_insert_with(|| AgentAge {
            agent_id: alert.agent_id.clone(),
            oldest_alert_ms: 0,
            alert_count: 0,
        });
        age.alert_count += 1;
        if age.oldest_alert_ms == 0 || alert.created_at < age.oldest_alert_ms {
            age.oldest_alert_ms = alert.created_at;
        }
    }
    let mut sorted_agents: Vec<AgentAge> = agent_age_map.into_values().collect();
    // The C++ sorted an unordered_map's contents by age alone, so ties came
    // out in no defined order; the agent id makes them stable.
    sorted_agents.sort_by(|a, b| {
        a.oldest_alert_ms
            .cmp(&b.oldest_alert_ms)
            .then_with(|| a.agent_id.cmp(&b.agent_id))
    });
    sorted_agents.truncate(5);

    // Build agent lookup for names
    let agent_names: HashMap<&str, &str> = agents
        .iter()
        .map(|agent| {
            let name = if agent.hostname.is_empty() {
                agent.agent_id.as_str()
            } else {
                agent.hostname.as_str()
            };
            (agent.agent_id.as_str(), name)
        })
        .collect();

    let top5: Vec<Value> = sorted_agents
        .iter()
        .map(|age| {
            let age_seconds = (now_ms - age.oldest_alert_ms) / 1000;
            json!({
                "agent_id": age.agent_id,
                "name": agent_names.get(age.agent_id.as_str()).copied().unwrap_or(age.agent_id.as_str()),
                "alert_count": age.alert_count,
                "oldest_alert_age_seconds": age_seconds,
            })
        })
        .collect();

    Ok(json!({
        "generated_at": now_ms,
        "agents": {
            "total": total,
            "online": total - offline - maintenance,
            "offline": offline,
            "maintenance": maintenance,
        },
        "alerts": {
            "total": i32::try_from(alerts.len()).unwrap_or(i32::MAX),
            "red": red_count,
            "amber": amber_count,
            "yellow": yellow_count,
        },
        "top_agents_by_alert_age": top5,
    }))
}

/// Builds the tenant's digest notification for its `reports.webhook_url`.
/// Returns `None` when it has no URL or the URL fails the webhook security
/// check (logged).
pub fn build_report_notification(store: &dyn Store, tenant_id: i64, now_ms: i64) -> StoreResult<Option<Notification>> {
    let webhook_url = store.get_tenant_setting(tenant_id, "reports.webhook_url", "")?;
    if webhook_url.is_empty() {
        log::debug!("Tenant {tenant_id} has no reports.webhook_url, skipping report");
        return Ok(None);
    }

    let Some(target) = parse_webhook_url(&webhook_url) else {
        log::warn!(
            "Reports: invalid or private webhook URL of tenant {tenant_id}: {}",
            mask_webhook_url(&webhook_url)
        );
        return Ok(None);
    };

    Ok(Some(Notification {
        kind: NotificationKind::ReportDigest,
        tenant_id,
        url: webhook_url,
        target,
        // Strings are always valid UTF-8 here (agent text is decoded lossily,
        // #56), so serialising cannot fail.
        body: nlohmann::dump(&build_report_json(store, tenant_id, now_ms)?),
        tag: now_ms,
        timeout_seconds: 5,
        // The scheduler retries with backoff.
        max_attempts: 1,
    }))
}

/// Parses a tenant setting that must be one whole number within `[min, max]`;
/// otherwise (empty, trailing junk, out of range) the fallback.
fn whole_number_setting(
    store: &dyn Store,
    tenant_id: i64,
    key: &str,
    fallback: i64,
    min: i64,
    max: i64,
) -> StoreResult<i64> {
    let text = store.get_tenant_setting(tenant_id, key, "")?;
    Ok(match stoll_whole(&text) {
        Some(value) if (min..=max).contains(&value) => value,
        _ => fallback,
    })
}

fn int_setting(store: &dyn Store, tenant_id: i64, key: &str, fallback: i32, min: i32, max: i32) -> StoreResult<i32> {
    let value = whole_number_setting(
        store,
        tenant_id,
        key,
        i64::from(fallback),
        i64::from(min),
        i64::from(max),
    )?;
    Ok(i32::try_from(value).unwrap_or(fallback))
}

/// Floor division (`b` is positive) so times before 1970 still land in the
/// right day.
fn floor_div(a: i64, b: i64) -> i64 {
    a.div_euclid(b)
}

fn hour_of_day(ms: i64) -> i32 {
    i32::try_from(floor_div(ms, HOUR_MS) - floor_div(ms, DAY_MS) * 24).unwrap_or(0)
}

/// 0 = Sunday. 1970-01-01 was a Thursday (4).
fn day_of_week(ms: i64) -> i32 {
    let days = floor_div(ms, DAY_MS);
    i32::try_from(((days % 7) + 7 + 4) % 7).unwrap_or(0)
}

fn in_slot(schedule: &ReportSchedule, ms: i64) -> bool {
    hour_of_day(ms) == schedule.hour && (!schedule.weekly || day_of_week(ms) == schedule.day_of_week)
}

/// Reads the tenant's `reports.schedule`, `reports.hour` and
/// `reports.day_of_week`. A missing, malformed or out-of-range value falls
/// back to its default.
pub fn load_report_schedule(store: &dyn Store, tenant_id: i64) -> StoreResult<ReportSchedule> {
    Ok(ReportSchedule {
        weekly: store.get_tenant_setting(tenant_id, "reports.schedule", "daily")? == "weekly",
        hour: int_setting(store, tenant_id, "reports.hour", 8, 0, 23)?,
        day_of_week: int_setting(store, tenant_id, "reports.day_of_week", 1, 0, 6)?,
    })
}

/// Reads the tenant's `reports.last_sent_ms`. Only a whole, non-negative
/// number counts; anything else (empty, "123junk", negative) is treated as
/// never sent (0).
pub fn load_report_last_sent_ms(store: &dyn Store, tenant_id: i64) -> StoreResult<i64> {
    whole_number_setting(store, tenant_id, "reports.last_sent_ms", 0, 0, i64::MAX)
}

/// True when a digest is due: now is inside the scheduled UTC hour (and day for
/// weekly), and the last digest was sent at least one period minus an hour ago.
/// `last_sent_ms == 0` means never sent.
pub fn report_due(schedule: &ReportSchedule, last_sent_ms: i64, now_ms: i64) -> bool {
    if !in_slot(schedule, now_ms) {
        return false;
    }
    // One hour short of the period, so a digest sent late in its slot does not
    // push the next one out of the following slot.
    let min_gap_ms = (if schedule.weekly { 7 * DAY_MS } else { DAY_MS }) - HOUR_MS;
    last_sent_ms <= 0 || now_ms - last_sent_ms >= min_gap_ms
}

/// Start of the first scheduled slot strictly after `after_ms`.
pub fn next_report_time_ms(schedule: &ReportSchedule, after_ms: i64) -> i64 {
    // Slots start on the hour, so walk hour starts: at most 7 days of hours.
    let mut candidate = (floor_div(after_ms, HOUR_MS) + 1) * HOUR_MS;
    // A valid schedule has a slot within a week; the bound only stops a
    // schedule with an hour outside 0-23 from looping for ever.
    for _ in 0..7 * 24 {
        if in_slot(schedule, candidate) {
            break;
        }
        candidate += HOUR_MS;
    }
    candidate
}

/// Delay before retrying a failed digest, doubling from one minute to 15
/// minutes. `failures` is the number of consecutive failures so far (>= 1).
pub fn report_retry_delay_ms(failures: i32) -> i64 {
    const BASE_MS: i64 = 60_000;
    const MAX_MS: i64 = 15 * 60_000;
    let mut delay = BASE_MS;
    let mut i = 1;
    while i < failures && delay < MAX_MS {
        delay *= 2;
        i += 1;
    }
    delay.min(MAX_MS)
}
