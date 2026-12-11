//! TheWatcher's shared library (Rust implementation, Linux and Windows).
//!
//! Mirrors the C++ `common/` code and the agent's `thewatcher` namespace: the
//! wire protocol and its CBOR codecs, CURVE key handling, the
//! `TheWatcherAgent.conf` reader and writer, the collectors, text safety and
//! the log file sink. Nothing here opens a network socket; the ZeroMQ data
//! plane lives in the `thewatcher-agent` and `thewatcher-server` crates.
//!
//! Every wire format and file format here must stay byte-compatible with the
//! C++ agent (`common/`, `agent/`): the Rust server talks to both agents, and
//! either agent can take over the other's config file.

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
compile_error!("TheWatcher in Rust supports Linux and Windows. Build the C++ agent in agent/ for other platforms.");

pub mod collector_config;
pub mod collectors;
pub mod commands;
pub mod config;
pub mod crypto;
pub mod limits;
pub mod log_pattern;
pub mod log_settings;
pub mod log_target;
pub mod logging;
pub mod metrics;
pub mod outbox;
pub mod proto;
pub mod secure_file;
pub mod stop;
pub mod sysinfo;
pub mod text_safety;
pub mod version;
