//! Helpers shared by the server's integration tests. Each test binary uses
//! only some of them.
#![allow(dead_code)]

pub mod agent_peer;
pub mod api;
pub mod api_agents;
pub mod api_config;
pub mod background_call;
pub mod captured_log;
pub mod engine;
pub mod enrollment_client;
pub mod faulty_sqlite;
pub mod http_listener;
pub mod payload;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod server_fixture;
pub mod server_runner;
pub mod store_backend;
pub mod timing;

/// The password a test database's built-in admin starts with. A real server
/// generates one and keeps it beside its config (ADR-0016); a test has to know
/// it. Like a generated one, it must be replaced at the first sign-in.
pub const INITIAL_ADMIN_PASSWORD: &str = "initial-admin-password-for-tests";

/// Gives [`INITIAL_ADMIN_PASSWORD`] to `make_store` when it creates the
/// built-in admin of a new test database.
pub fn initial_admin_password() -> anyhow::Result<String> {
    Ok(INITIAL_ADMIN_PASSWORD.to_string())
}
