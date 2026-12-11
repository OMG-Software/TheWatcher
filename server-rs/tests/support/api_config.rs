//! Fixtures for the alert, settings, silence, view and runbook route tests
//! (the `AccessWorld` of `server_tests/api_access_test.cpp` and the helpers of
//! `server_tests/api_validation_test.cpp`), built on [`ApiFixture`].

use serde_json::Value;
use thewatcher_server::store::{AgentRecord, AlertRecord, Store, ViewRecord};

use super::api::{ApiFixture, Level, now_ms};

/// A world of three tenants with one user per interesting level:
/// - the global tenant: `admin`, `g_op` and `global_viewer`, and no agents;
/// - tenant A: `a_admin`, `a_op` and `a_viewer`, and agent `agent-a`;
/// - tenant B: `b_op`, and agent `agent-b`.
///
/// Tenant A's users stand for "in scope" and tenant B's records for "another
/// tenant's". A global user reaches only the global tenant's records until it
/// selects another tenant (a later phase of ADR-0018).
pub struct AccessWorld {
    pub fx: ApiFixture,
    pub tenant_a: i64,
    pub tenant_b: i64,
}

impl Default for AccessWorld {
    fn default() -> Self {
        Self::new()
    }
}

impl AccessWorld {
    pub fn new() -> Self {
        let fx = ApiFixture::new();
        let tenant_a = fx.add_tenant("Tenant A");
        let tenant_b = fx.add_tenant("Tenant B");
        fx.add_user("admin", Level::Admin);
        fx.add_user("global_viewer", Level::Viewer);
        fx.add_user("g_op", Level::Operator);
        fx.add_user_in(tenant_a, "a_admin", Level::Admin);
        fx.add_user_in(tenant_a, "a_op", Level::Operator);
        fx.add_user_in(tenant_a, "a_viewer", Level::Viewer);
        fx.add_user_in(tenant_b, "b_op", Level::Operator);
        fx.add_agent_in(tenant_a, "agent-a", true);
        fx.add_agent_in(tenant_b, "agent-b", true);
        Self { fx, tenant_a, tenant_b }
    }

    pub fn store(&self) -> &dyn Store {
        self.fx.store.as_ref()
    }

    /// Stores a view of the owner's tenant straight in the database, bypassing
    /// the API.
    pub fn add_view(&self, name: &str, owner: &str, is_public: bool, agent_ids: &[&str]) -> i64 {
        let owner = self
            .store()
            .get_user_by_login(owner)
            .expect("read the owner")
            .expect("the owner exists");
        self.store()
            .create_view(&ViewRecord {
                tenant_id: owner.tenant_id,
                name: name.to_string(),
                owner_user_id: owner.user_id,
                is_public,
                agent_ids: agent_ids.iter().map(ToString::to_string).collect(),
                created_at: now_ms(),
                ..ViewRecord::default()
            })
            .expect("create view")
    }
}

/// The sorted `name` of every view in a list response.
pub fn view_names(views: &Value) -> Vec<String> {
    let mut names: Vec<String> = views
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|view| view["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// An approved, connected agent of the global tenant.
pub fn approved_agent(agent_id: &str) -> AgentRecord {
    AgentRecord {
        agent_id: agent_id.to_string(),
        hostname: format!("{agent_id}-host"),
        platform: "linux".to_string(),
        curve_public_key_z85: format!("{agent_id}-key"),
        approved: true,
        connected: true,
        ..AgentRecord::default()
    }
}

/// Stores an open red cpu alert and returns its id.
pub fn add_alert(store: &dyn Store, agent_id: &str, created_at: i64) -> i64 {
    store
        .insert_alert(&AlertRecord {
            agent_id: agent_id.to_string(),
            indicator: "cpu".to_string(),
            old_status: "green".to_string(),
            new_status: "red".to_string(),
            message: "cpu red".to_string(),
            created_at,
            ..AlertRecord::default()
        })
        .expect("insert alert")
}

/// Sends `method` to `path` as `as_user` with a raw body and Content-Type;
/// the status (0: no answer).
pub fn send_raw(fx: &ApiFixture, method: &str, path: &str, as_user: &str, content_type: &str, body: &str) -> u16 {
    let cookie = format!("tw_session=token-{as_user}");
    let headers = [("Cookie", cookie.as_str())];
    fx.client
        .send(method, path, &headers, Some((content_type, body.as_bytes())))
        .map_or(0, |reply| reply.status)
}
