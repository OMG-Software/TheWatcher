//! What hosts a TheWatcher process, shared by the agent and the server.
//!
//! - [`signals`]: Ctrl-C, SIGINT and SIGTERM become a stop request.
//! - [`service_definition`] and, on Windows, [`service`]: register, remove and
//!   run under the Service Control Manager.
//! - [`zmq_settings`]: the SEC-02 socket limits, the issue #143 liveness
//!   settings and the `EINTR` retry that every ZeroMQ call goes through.
//!
//! Both binaries keep the C++ programs' service names, command lines and exit
//! codes; what differs between them (the service's display name, the options
//! it forwards) stays in each binary's crate.

pub mod service_definition;
pub mod signals;
pub mod zmq_settings;

#[cfg(windows)]
pub mod service;
