//! Windows service: run under the Service Control Manager, install and
//! uninstall (port of `common/windows_service.*`).
//!
//! Exit status follows ADR-0004: a stop request, a service stop or the
//! process ending itself (the agent's `DISCONNECT` command) reports `STOPPED` with no
//! error and the process exits 0, so the recovery actions the installer sets
//! do not restart it. A failing worker reports a service-specific error and the
//! process exits 1, which they do restart.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use anyhow::Context as _;
use thewatcher::stop::StopSource;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{Error as ServiceError, define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS};

use crate::service_definition::{ServiceDefinition, StartType};

/// How long the SCM waits for a start or stop to finish (as in the C++ programs).
const PENDING_WAIT_HINT: Duration = Duration::from_secs(30);

/// The status reported for `state`: only a running service accepts stop and
/// shutdown, and a pending state tells the SCM how long to wait.
pub fn service_status(state: ServiceState, exit_code: ServiceExitCode) -> ServiceStatus {
    let pending = matches!(state, ServiceState::StartPending | ServiceState::StopPending);
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code,
        checkpoint: 0,
        wait_hint: if pending { PENDING_WAIT_HINT } else { Duration::ZERO },
        process_id: None,
    }
}

/// Answers a control request from the SCM. Stop and shutdown call
/// `on_stop_pending` (to report `STOP_PENDING`) and then request the stop;
/// interrogate is acknowledged and everything else is not implemented.
pub fn handle_control(
    control: &ServiceControl,
    stop: &StopSource,
    on_stop_pending: impl FnOnce(),
) -> ServiceControlHandlerResult {
    match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            log::info!("Stop requested by Service Control Manager");
            on_stop_pending();
            stop.request_stop();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }
}

/// The `windows-service` description of `definition`.
pub fn service_info(definition: &ServiceDefinition) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(&definition.name),
        display_name: OsString::from(&definition.display_name),
        service_type: ServiceType::OWN_PROCESS,
        start_type: match definition.start_type {
            StartType::Automatic => ServiceStartType::AutoStart,
            StartType::OnDemand => ServiceStartType::OnDemand,
        },
        error_control: ServiceErrorControl::Normal,
        executable_path: PathBuf::from(&definition.executable_path),
        launch_arguments: definition.arguments.iter().map(OsString::from).collect(),
        dependencies: Vec::new(),
        account_name: definition.account.as_ref().map(OsString::from),
        account_password: None,
    }
}

fn windows_error_code(error: &ServiceError) -> Option<i32> {
    match error {
        ServiceError::Winapi(io_error) => io_error.raw_os_error(),
        _ => None,
    }
}

fn is_windows_error(error: &ServiceError, code: u32) -> bool {
    windows_error_code(error) == i32::try_from(code).ok()
}

/// Registers the service. Returns the exit status: 0 on success and 1 when
/// the service already exists. Any other failure is an error.
pub fn install(definition: &ServiceDefinition) -> anyhow::Result<u8> {
    log::info!("Installing Windows service name={}", definition.name);
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE)
        .context("OpenSCManager failed")?;
    let service = match manager.create_service(
        &service_info(definition),
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(service) => service,
        Err(error) if is_windows_error(&error, ERROR_SERVICE_EXISTS) => {
            log::warn!("Service already exists: {}", definition.name);
            eprintln!("Service already exists: {}", definition.name);
            return Ok(1);
        }
        Err(error) => return Err(error).context("CreateService failed"),
    };

    if !definition.description.is_empty() {
        // The description is cosmetic: the service works without it.
        if let Err(error) = service.set_description(&definition.description) {
            log::warn!("Could not set the service description: {error}");
        }
    }

    log::info!("Installed service: {}", definition.name);
    println!("Installed service: {}", definition.name);
    println!("Command: {}", definition.command_line());
    Ok(0)
}

/// Stops and deletes the service. Returns the exit status: 0 on success and
/// 1 when the service does not exist. Any other failure is an error.
pub fn uninstall(name: &str) -> anyhow::Result<u8> {
    log::info!("Uninstalling Windows service name={name}");
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).context("OpenSCManager failed")?;
    let service = match manager.open_service(
        name,
        ServiceAccess::DELETE | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(service) => service,
        Err(error) if is_windows_error(&error, ERROR_SERVICE_DOES_NOT_EXIST) => {
            log::warn!("Service does not exist: {name}");
            eprintln!("Service does not exist: {name}");
            return Ok(1);
        }
        Err(error) => return Err(error).context("OpenService failed"),
    };

    // A service that is not running cannot be stopped; deleting it still works.
    let _ = service.stop();
    service.delete().context("DeleteService failed")?;

    log::info!("Uninstalled service: {name}");
    println!("Uninstalled service: {name}");
    Ok(0)
}

type Worker = Box<dyn FnOnce() -> anyhow::Result<()> + Send>;

/// What the dispatcher's `service_main` needs. The SCM calls it on a thread of
/// its own with no context pointer, so it is handed over through a static.
struct Pending {
    name: String,
    stop: StopSource,
    worker: Worker,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
/// Set by `service_main` when the worker fails, so the process exits non-zero.
static FAILED: Mutex<bool> = Mutex::new(false);

fn locked<T>(mutex: &'static Mutex<T>) -> MutexGuard<'static, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    let Some(pending) = locked(&PENDING).take() else {
        return;
    };
    let failed = !run_registered(pending);
    *locked(&FAILED) = failed;
}

/// Registers with the SCM, reports the state changes around the worker and
/// returns whether the worker finished without failing.
fn run_registered(pending: Pending) -> bool {
    let Pending { name, stop, worker } = pending;
    // The control handler reports STOP_PENDING, and only exists before the
    // status handle does, so the handle reaches it through a cell.
    let status_cell: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
    let handler_cell = Arc::clone(&status_cell);
    let handler_stop = stop.clone();
    let registered = service_control_handler::register(&name, move |control| {
        handle_control(&control, &handler_stop, || {
            if let Some(handle) = handler_cell.get() {
                let _ = handle.set_service_status(service_status(ServiceState::StopPending, ServiceExitCode::NO_ERROR));
            }
        })
    });
    let handle = match registered {
        Ok(handle) => handle,
        Err(error) => {
            thewatcher::logging::critical(
                "service",
                &format!("Cannot register the service control handler: {error}"),
            );
            return false;
        }
    };
    let _ = status_cell.set(handle);
    let report = |state, exit_code| {
        if let Err(error) = handle.set_service_status(service_status(state, exit_code)) {
            log::warn!("Could not report the service state: {error}");
        }
    };

    report(ServiceState::StartPending, ServiceExitCode::NO_ERROR);
    report(ServiceState::Running, ServiceExitCode::NO_ERROR);

    log::info!("Service started");
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(worker));
    let failure = match outcome {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(format!("Service failed: {error:#}")),
        Err(_) => Some("Service failed with an unhandled exception".to_string()),
    };
    match failure {
        None => {
            log::info!("Service stopped");
            report(ServiceState::Stopped, ServiceExitCode::NO_ERROR);
            true
        }
        Some(message) => {
            thewatcher::logging::critical("service", &message);
            // ERROR_SERVICE_SPECIFIC_ERROR with a code of 1.
            report(ServiceState::Stopped, ServiceExitCode::ServiceSpecific(1));
            false
        }
    }
}

/// Runs `worker` as the service `name` and blocks until the service has
/// stopped. A stop from the SCM requests `stop`; the worker should return
/// once `stop` is requested, or earlier when the process ends itself. Returns
/// the process exit status: 0, or 1 when the worker failed. Fails when not
/// started by the SCM (for example from a console).
pub fn run(
    name: &str,
    stop: StopSource,
    worker: impl FnOnce() -> anyhow::Result<()> + Send + 'static,
) -> anyhow::Result<u8> {
    log::info!("Starting Windows service dispatcher name={name}");
    *locked(&FAILED) = false;
    *locked(&PENDING) = Some(Pending {
        name: name.to_string(),
        stop,
        worker: Box::new(worker),
    });
    if let Err(error) = service_dispatcher::start(name, ffi_service_main) {
        *locked(&PENDING) = None;
        return Err(error).context("StartServiceCtrlDispatcher failed");
    }
    Ok(u8::from(*locked(&FAILED)))
}
