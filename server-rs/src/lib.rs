//! The TheWatcherServer binary's library: the Rust port of the C++ server in
//! `server/`, a direct replacement (same CLI, config file, REST API, database
//! schema, wire protocol and CURVE/ZAP behaviour) for Linux and Windows.
//!
//! Each module names the C++ file it ports. Behaviour that is part of the
//! contract (messages, status codes, defaults, limits) is kept exactly; where
//! Rust differs (no exceptions, strings are always UTF-8) the module says how
//! the C++ behaviour is reproduced.

pub mod access;
pub mod agent_id;
pub mod alert_pipeline;
pub mod api;
pub mod app;
pub mod cli;
pub mod command_ack;
pub mod config;
pub mod dsn_redaction;
pub mod indicators;
pub mod initial_password;
pub mod json;
pub mod json_syntax;
pub mod logins;
pub mod metric_series;
pub mod notification_worker;
pub mod offline_alerts;
pub mod peer_address;
pub mod report_generator;
pub mod retention;
pub mod runbook;
pub mod server;
pub mod session_token;
pub mod setting_parse;
pub mod sodium;
pub mod status_engine;
pub mod stdlib_parse;
pub mod store;
pub mod validation;
pub mod view_config;
pub mod webhook;
pub mod zap;
