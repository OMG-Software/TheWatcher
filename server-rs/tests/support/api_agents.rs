//! Fixture helpers of the agent, maintenance and command route tests (port of
//! the helpers at the top of `server_tests/api_access_test.cpp`,
//! `api_server_test.cpp` and `api_validation_test.cpp`).

use std::sync::Arc;

use serde_json::{Value, json};
use thewatcher::collector_config::CollectorConfig;
use thewatcher_server::api::{ApiServer, DEFAULT_LOGIN_IP_WINDOW_MS, DEFAULT_LOGIN_LOCKOUT_MS, PendingCommand};
use thewatcher_server::json::ToJson;
use thewatcher_server::store::{AgentRecord, Store, make_store};
use thewatcher_server::zap::ZapHandler;

use super::api::{ApiFixture, ApiReply, HttpClient, HttpReply, login_as_default_admin};

/// A stored agent (`agent()` of `api_server_test.cpp`): host name
/// `<id>-host`, platform linux, not connected.
pub fn stored_agent(agent_id: &str, key: &str, approved: bool) -> AgentRecord {
    AgentRecord {
        agent_id: agent_id.to_string(),
        hostname: format!("{agent_id}-host"),
        platform: "linux".to_string(),
        curve_public_key_z85: key.to_string(),
        approved,
        ..AgentRecord::default()
    }
}

/// An approved agent that is online (`approved_agent()` of
/// `api_validation_test.cpp`). Command routes refuse an agent that is not
/// connected (409, #54) before they look at the body; tests about the body
/// need it online.
pub fn online_agent(agent_id: &str) -> AgentRecord {
    AgentRecord {
        connected: true,
        ..stored_agent(agent_id, &format!("{agent_id}-key"), true)
    }
}

/// The body of a Configure save with `interval` and the default collector config.
pub fn collector_body(interval: i64, extra: Value) -> Value {
    let mut body = json!({
        "collection_interval": interval,
        "process_limit": 10,
        "collector_config": CollectorConfig::default().to_json(),
    });
    if let (Some(map), Value::Object(more)) = (body.as_object_mut(), extra) {
        map.extend(more);
    }
    body
}

/// The `config_revision` of `agent_id` in a `GET /api/agents` answer ("" when absent).
pub fn revision_of(listed: &ApiReply, agent_id: &str) -> String {
    listed
        .body
        .as_array()
        .into_iter()
        .flatten()
        .find(|agent| agent["agent_id"] == agent_id)
        .and_then(|agent| agent["config_revision"].as_str())
        .unwrap_or("")
        .to_string()
}

/// The default admin signed in on the fixture's own client.
pub fn sign_in_default_admin(fx: &mut ApiFixture) {
    assert!(login_as_default_admin(&mut fx.client), "the default admin signs in");
}

/// POSTs `body` as JSON with the fixture client's session.
pub fn post(fx: &ApiFixture, path: &str, body: &Value) -> HttpReply {
    fx.client
        .post_json(path, &[], &body.to_string())
        .expect("the server answers")
}

/// POSTs `text` with `content_type` and the fixture client's session.
pub fn post_raw(fx: &ApiFixture, path: &str, content_type: &str, text: &str) -> HttpReply {
    fx.client
        .send("POST", path, &[], Some((content_type, text.as_bytes())))
        .expect("the server answers")
}

pub fn get(fx: &ApiFixture, path: &str) -> HttpReply {
    fx.client.get(path, &[]).expect("the server answers")
}

pub fn delete(fx: &ApiFixture, path: &str) -> HttpReply {
    fx.client.delete(path, &[]).expect("the server answers")
}

/// The commands queued for the ZeroMQ thread so far.
pub fn queued(fx: &ApiFixture) -> Vec<PendingCommand> {
    fx.api.drain_commands()
}

/// An API server that has no connectivity check installed, so commands depend
/// on the persisted `connected` flag (as in a fixture that never called
/// `set_connectivity_check`). Fields drop in order: the server stops before
/// the ZAP handler, the store and the ZeroMQ context.
pub struct PersistedConnectivityApi {
    pub api: ApiServer,
    pub store: Arc<dyn Store>,
    pub client: HttpClient,
    _zap: Arc<ZapHandler>,
    _ctx: zmq::Context,
}

impl PersistedConnectivityApi {
    /// A started server over a fresh in-memory store; the default admin is signed in.
    pub fn new() -> Self {
        let ctx = zmq::Context::new();
        let zap = Arc::new(ZapHandler::new(&ctx).expect("bind the ZAP endpoint"));
        let store =
            make_store("sqlite", ":memory:", &crate::support::initial_admin_password).expect("open an in-memory store");
        let api = ApiServer::new(
            Arc::clone(&store),
            Arc::clone(&zap),
            "127.0.0.1",
            0,
            DEFAULT_LOGIN_LOCKOUT_MS,
            DEFAULT_LOGIN_IP_WINDOW_MS,
        )
        .expect("construct the API server");
        api.start().expect("start the API server");
        let mut client = HttpClient::new(api.port());
        assert!(login_as_default_admin(&mut client), "the default admin signs in");
        Self {
            api,
            store,
            client,
            _zap: zap,
            _ctx: ctx,
        }
    }

    pub fn post(&self, path: &str, body: &str) -> HttpReply {
        self.client.post_json(path, &[], body).expect("the server answers")
    }
}

impl Default for PersistedConnectivityApi {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PersistedConnectivityApi {
    fn drop(&mut self) {
        self.api.stop();
    }
}
