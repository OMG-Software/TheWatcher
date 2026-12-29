//! What `--install-service` registers with the Windows Service Control
//! Manager, as plain data (port of the definition built in `agent/main.cpp`
//! and the quoting in `common/windows_service.cpp`).
//!
//! Nothing here touches the SCM, so it builds and is tested on every platform;
//! `thewatcher_host::service` (Windows only) turns a [`ServiceDefinition`] into
//! a real service.
//!
//! Recovery is not part of the definition: the C++ agent registers no failure
//! actions, and the Windows installer sets them with `sc.exe failure ...
//! restart` and the failure flag (ADR-0004), so the SCM restarts the agent only
//! after a non-zero exit.

use crate::cli::Options;
// The generic types and the quoting live in thewatcher-host, shared with the server.
pub use thewatcher_host::service_definition::{
    ServiceDefinition, StartType, absolute_path_argument, build_service_command_line, quote_windows_argument,
};

/// The display name shown in `services.msc`.
pub const DISPLAY_NAME: &str = "TheWatcher Agent";
/// The description shown in `services.msc`.
pub const DESCRIPTION: &str = "TheWatcher monitoring agent";

/// The definition `--install-service` registers for these options.
/// `executable_path` is the running executable. The options that the service
/// must keep using (config, log level, log directory and the process-only overrides of issue
/// #150, and `--insecure`) are forwarded, so they apply on every start.
pub fn service_definition(options: &Options, executable_path: &str) -> ServiceDefinition {
    let mut arguments = vec![
        "--service".to_string(),
        "--service-name".to_string(),
        options.service_name.clone(),
    ];
    let forwarded = [
        ("--config", &options.config_path),
        ("--log-level", &options.log_level),
        ("--log-dir", &options.log_dir),
        ("--server", &options.server),
        ("--enrollment", &options.enrollment),
        ("--server-key", &options.server_key),
    ];
    for (flag, value) in forwarded {
        if let Some(value) = value {
            arguments.push(flag.to_string());
            arguments.push(value.clone());
        }
    }
    if options.insecure {
        arguments.push("--insecure".to_string());
    }
    ServiceDefinition {
        name: options.service_name.clone(),
        display_name: DISPLAY_NAME.to_string(),
        description: DESCRIPTION.to_string(),
        start_type: StartType::Automatic,
        account: None,
        executable_path: executable_path.to_string(),
        arguments,
    }
}
