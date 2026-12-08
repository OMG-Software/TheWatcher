//! The TheWatcherAgent binary's runtime: enrollment, the ZeroMQ data plane,
//! the runtime threads, the command line and the Windows service.

pub mod app;
pub mod cli;
mod clock;
pub mod collector_set;
pub mod enrollment;
pub mod runtime;
#[cfg(windows)]
pub mod service;
pub mod service_definition;
pub mod signals;
pub mod zmq_settings;
