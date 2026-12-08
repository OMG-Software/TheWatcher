//! The TheWatcherAgent binary's runtime: enrollment, the ZeroMQ data plane,
//! the runtime threads, the command line and the Windows service.

pub mod app;
pub mod cli;
mod clock;
pub mod collector_set;
pub mod enrollment;
pub mod runtime;
pub mod service_definition;

// Shared with the server (thewatcher-host); re-exported under their old paths.
#[cfg(windows)]
pub use thewatcher_host::service;
pub use thewatcher_host::{signals, zmq_settings};
