//! Alert listings: paging, the keyset cursor and query validation (port of the
//! alert listing scenarios of `server_tests/api_validation_test.cpp`).

mod support;

use serde_json::Value;
use support::api::{ApiFixture, Level};
use support::api_config::{AccessWorld, add_alert, approved_agent};

struct Listing {
    fx: ApiFixture,
    ids: Vec<i64>,
}

/// Five alerts of agent a1 (created at 100..500), the first one acknowledged
/// when `acknowledge_first`, and an admin session.
fn five_alerts(acknowledge_first: bool) -> Listing {
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    let ids: Vec<i64> = (1..=5).map(|i| add_alert(fx.store.as_ref(), "a1", i * 100)).collect();
    if acknowledge_first {
        fx.store.acknowledge_alert(ids[0], "someone", 1000, "").unwrap();
    }
    Listing { fx, ids }
}

impl Listing {
    fn get(&self, path: &str) -> support::api::ApiReply {
        self.fx.request("GET", path, "admin", None)
    }

    fn cursor(&self, index: usize) -> String {
        format!(
            "before_created_at={}&before_alert_id={}",
            (index + 1) * 100,
            self.ids[index]
        )
    }
}

fn alert_ids(body: &Value) -> Vec<i64> {
    body.as_array()
        .unwrap()
        .iter()
        .map(|alert| alert["alert_id"].as_i64().unwrap())
        .collect()
}

#[test]
fn given_five_alerts_when_a_page_of_two_is_requested_with_an_offset_then_the_second_and_third_newest_come_back() {
    // GIVEN five alerts, one acknowledged
    let l = five_alerts(true);

    // WHEN a page of two alerts is requested
    let res = l.get("/api/alerts?limit=2&offset=1");

    // THEN the second and third newest alerts come back
    assert_eq!(res.status, 200);
    assert_eq!(alert_ids(&res.body), vec![l.ids[3], l.ids[2]]);
}

#[test]
fn given_five_alerts_when_unacknowledged_ones_are_listed_then_the_acknowledged_one_is_left_out() {
    // GIVEN five alerts, one acknowledged
    let l = five_alerts(true);

    // WHEN unacknowledged alerts are listed
    let res = l.get("/api/alerts/unacknowledged");

    // THEN the acknowledged one is left out
    assert_eq!(res.status, 200);
    assert_eq!(res.body.as_array().unwrap().len(), 4);
}

#[test]
fn given_an_archived_alert_when_listed_with_and_without_include_archived_then_only_the_flag_shows_it() {
    // GIVEN five alerts, one archived
    let l = five_alerts(false);
    l.fx.store.soft_delete_alert(l.ids[4], 2000).unwrap();

    // WHEN the list is read with and without include_archived=1, and unacknowledged with it
    let plain = l.get("/api/alerts");
    let with_archived = l.get("/api/alerts?include_archived=1");
    let unacknowledged = l.get("/api/alerts/unacknowledged?include_archived=1");

    // THEN only the flag on the full list shows it
    assert_eq!(plain.body.as_array().unwrap().len(), 4);
    assert_eq!(with_archived.body.as_array().unwrap().len(), 5);
    assert_eq!(unacknowledged.body.as_array().unwrap().len(), 4);
}

#[test]
fn given_alerts_of_two_tenants_when_viewers_list_then_each_sees_only_their_own_tenants_alerts() {
    // GIVEN an alert on a tenant A agent, one on a tenant B agent
    let w = AccessWorld::new();
    let alert_a = add_alert(w.store(), "agent-a", 100);
    let alert_b = add_alert(w.store(), "agent-b", 200);

    // WHEN a tenant A viewer, a tenant B operator and a global viewer list the alerts
    let tenant_a = w.fx.request("GET", "/api/alerts", "a_viewer", None);
    let tenant_b = w.fx.request("GET", "/api/alerts", "b_op", None);
    let global = w.fx.request("GET", "/api/alerts", "global_viewer", None);

    // THEN each sees only their tenant's alert, and the global viewer (no agents there) none
    assert_eq!(alert_ids(&tenant_a.body), vec![alert_a]);
    assert_eq!(alert_ids(&tenant_b.body), vec![alert_b]);
    assert!(global.body.as_array().unwrap().is_empty());
}

#[test]
fn given_alerts_of_two_tenants_when_unacknowledged_ones_are_listed_then_only_the_callers_tenant_comes_back() {
    // GIVEN an unacknowledged alert on each tenant's agent
    let w = AccessWorld::new();
    let alert_a = add_alert(w.store(), "agent-a", 100);
    add_alert(w.store(), "agent-b", 200);

    // WHEN a tenant A viewer lists the unacknowledged alerts, archived ones included
    let res =
        w.fx.request("GET", "/api/alerts/unacknowledged?include_archived=1", "a_viewer", None);

    // THEN only the tenant A alert comes back
    assert_eq!(alert_ids(&res.body), vec![alert_a]);
}

#[test]
fn given_an_admin_when_a_query_value_is_malformed_then_every_alert_listing_is_400_with_a_json_error() {
    // GIVEN an admin session
    let l = five_alerts(false);

    // WHEN limit, offset or the cursor are malformed
    // THEN each is a 400 with an {"error": ...} body
    for url in [
        "/api/alerts?limit=abc",
        "/api/alerts?limit=0",
        "/api/alerts?offset=-1",
        "/api/alerts/unacknowledged?limit=abc",
    ] {
        let res = l.get(url);
        assert_eq!(res.status, 400, "{url}");
        assert!(
            res.body["error"].as_str().is_some_and(|message| !message.is_empty()),
            "{url}"
        );
    }
}

#[test]
fn given_an_admin_when_a_limit_is_huge_then_it_saturates_while_zero_negative_and_malformed_stay_400() {
    // GIVEN an admin session
    let l = five_alerts(false);

    // WHEN huge positive limits and bad ones are used
    // THEN huge positive limits clamp, while zero, negative and malformed ones stay 400
    assert_eq!(l.get("/api/alerts?limit=2147483648").status, 200);
    assert_eq!(l.get("/api/alerts?limit=99999999999999999999999").status, 200);
    for bad in ["0", "00", "-1", "abc", ""] {
        assert_eq!(l.get(&format!("/api/alerts?limit={bad}")).status, 400, "{bad}");
    }
}

// ── Keyset cursor ────────────────────────────────────────────────────────────

#[test]
fn given_five_alerts_when_a_page_is_requested_after_the_third_oldest_then_the_next_older_alert_comes_back() {
    // GIVEN five alerts and an admin session
    let l = five_alerts(false);

    // WHEN a page is requested after the third oldest alert
    let res = l.get(&format!("/api/alerts?limit=1&{}", l.cursor(2)));

    // THEN the next older alert comes back
    assert_eq!(res.status, 200);
    assert_eq!(alert_ids(&res.body), vec![l.ids[1]]);
}

#[test]
fn given_a_cursor_alert_acknowledged_meanwhile_when_the_next_page_is_read_then_older_alerts_follow_without_a_skip() {
    // GIVEN five alerts and an admin session
    let l = five_alerts(false);

    // WHEN the alert at the cursor is acknowledged before the next page is read
    l.fx.store.acknowledge_alert(l.ids[2], "someone", 1000, "").unwrap();
    let res = l.get(&format!("/api/alerts/unacknowledged?{}", l.cursor(2)));

    // THEN the older alerts still follow without a skip or repeat
    assert_eq!(res.status, 200);
    assert_eq!(alert_ids(&res.body), vec![l.ids[1], l.ids[0]]);
}

#[test]
fn given_a_newer_alert_arriving_when_the_next_page_is_read_then_the_page_holds_the_same_older_alerts() {
    // GIVEN five alerts and an admin session
    let l = five_alerts(false);

    // WHEN a newer alert arrives before the next page is read
    add_alert(l.fx.store.as_ref(), "a1", 900);
    let res = l.get(&format!("/api/alerts?{}", l.cursor(2)));

    // THEN the page holds the same older alerts
    let page = alert_ids(&res.body);
    assert_eq!(page.len(), 2);
    assert_eq!(page[0], l.ids[1]);
}

#[test]
fn given_alerts_sharing_a_created_at_when_paged_by_cursor_then_the_alert_id_breaks_the_tie() {
    // GIVEN five alerts and an admin session
    let l = five_alerts(false);

    // WHEN alerts share a created_at
    let tie_a = add_alert(l.fx.store.as_ref(), "a1", 700);
    let tie_b = add_alert(l.fx.store.as_ref(), "a1", 700);
    let res = l.get(&format!("/api/alerts?before_created_at=700&before_alert_id={tie_b}"));

    // THEN the alert id breaks the tie
    let page = alert_ids(&res.body);
    assert_eq!(page.len(), 6);
    assert_eq!(page[0], tie_a);
}

#[test]
fn given_an_incomplete_malformed_or_offset_combined_cursor_when_listed_then_each_is_a_400() {
    // GIVEN five alerts and an admin session
    let l = five_alerts(false);

    // WHEN the cursor is incomplete, malformed or combined with offset
    // THEN each is a 400
    for bad in [
        "before_created_at=100",
        "before_alert_id=1",
        "before_created_at=100&before_alert_id=0",
        "before_created_at=-1&before_alert_id=1",
        "before_created_at=abc&before_alert_id=1",
        "before_created_at=100&before_alert_id=1x",
        "before_created_at=99999999999999999999&before_alert_id=1",
        "before_created_at=&before_alert_id=1",
        "before_created_at=100&before_alert_id=1&offset=0",
    ] {
        assert_eq!(l.get(&format!("/api/alerts?{bad}")).status, 400, "{bad}");
        assert_eq!(l.get(&format!("/api/alerts/unacknowledged?{bad}")).status, 400, "{bad}");
    }
}

#[test]
fn given_a_cursor_beyond_int32_when_listed_then_it_is_accepted() {
    // GIVEN five alerts and an admin session
    let l = five_alerts(false);

    // WHEN a created_at beyond int32 is used
    // THEN it is accepted
    assert_eq!(
        l.get("/api/alerts?before_created_at=1790000000000&before_alert_id=1")
            .status,
        200
    );
}

#[test]
fn given_half_a_cursor_when_listed_then_the_error_says_the_two_go_together() {
    // GIVEN five alerts and an admin session
    let l = five_alerts(false);

    // WHEN only one half of the cursor is sent
    let res = l.get("/api/alerts?before_created_at=100");

    // THEN the message says they go together
    assert_eq!(
        res.body["error"],
        "before_created_at and before_alert_id must be given together"
    );
}
