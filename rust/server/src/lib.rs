//! The TheWatcherServer binary's library: the Rust port of the C++ server in
//! `server/`, a direct replacement (same CLI, config file, REST API, database
//! schema, wire protocol and CURVE/ZAP behaviour) for Linux and Windows.
//!
//! Each module names the C++ file it ports. Behaviour that is part of the
//! contract (messages, status codes, defaults, limits) is kept exactly; where
//! Rust differs (no exceptions, strings are always UTF-8) the module says how
//! the C++ behaviour is reproduced.

pub mod agent_id;
pub mod cli;
pub mod config;
pub mod dsn_redaction;
pub mod indicators;
pub mod json;
pub mod peer_address;
pub mod session_token;
pub mod setting_parse;
pub mod sodium;
pub mod store;
pub mod validation;
pub mod view_config;
