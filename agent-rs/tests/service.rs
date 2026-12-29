//! Behaviour of the Windows service pieces that do not need the Service
//! Control Manager: the status the agent reports, how it answers a control
//! request, and how a definition maps onto the service API. Installing and
//! running a real service is not tested here.

#![cfg(windows)]

use std::cell::Cell;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use thewatcher::stop::StopSource;
use thewatcher_agent::cli::{Invocation, parse_args};
use thewatcher_agent::service::{handle_control, service_info, service_status};
use thewatcher_agent::service_definition::service_definition;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_control_handler::ServiceControlHandlerResult;

#[test]
fn given_the_four_states_when_status_is_built_then_pending_states_have_a_wait_hint_and_only_running_accepts_controls() {
    // GIVEN each state the agent reports
    let cases = [
        (ServiceState::StartPending, Duration::from_secs(30), false),
        (ServiceState::Running, Duration::ZERO, true),
        (ServiceState::StopPending, Duration::from_secs(30), false),
        (ServiceState::Stopped, Duration::ZERO, false),
    ];
    for (state, wait_hint, accepts) in cases {
        // WHEN the status is built
        let status = service_status(state, ServiceExitCode::NO_ERROR);
        // THEN it is an own-process service with the C++ wait hint and controls
        assert_eq!(status.service_type, ServiceType::OWN_PROCESS);
        assert_eq!(status.current_state, state);
        assert_eq!(status.wait_hint, wait_hint, "{state:?}");
        assert_eq!(status.checkpoint, 0);
        let expected = if accepts {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        };
        assert_eq!(status.controls_accepted, expected, "{state:?}");
    }
}

#[test]
fn given_a_failure_when_stopped_is_reported_then_the_exit_code_is_carried() {
    // GIVEN a service-specific failure
    // WHEN the stopped status is built
    let status = service_status(ServiceState::Stopped, ServiceExitCode::ServiceSpecific(1));
    // THEN the SCM sees the error, which is what triggers the recovery actions
    assert_eq!(status.exit_code, ServiceExitCode::ServiceSpecific(1));
    assert_eq!(
        service_status(ServiceState::Stopped, ServiceExitCode::NO_ERROR).exit_code,
        ServiceExitCode::NO_ERROR
    );
}

#[test]
fn given_a_stop_or_shutdown_control_when_handled_then_stop_pending_is_reported_and_the_stop_requested() {
    for control in [ServiceControl::Stop, ServiceControl::Shutdown] {
        // GIVEN a stop source
        let stop = StopSource::new();
        let pending_reported = Cell::new(false);
        // WHEN the SCM sends the control
        let result = handle_control(&control, &stop, || pending_reported.set(true));
        // THEN STOP_PENDING is reported, the stop is requested and the SCM is told it worked
        assert!(pending_reported.get(), "{control:?}");
        assert!(stop.stop_requested(), "{control:?}");
        assert!(matches!(result, ServiceControlHandlerResult::NoError), "{control:?}");
    }
}

#[test]
fn given_other_controls_when_handled_then_the_stop_is_not_requested() {
    // GIVEN a stop source
    let stop = StopSource::new();
    // WHEN interrogate arrives
    let interrogate = handle_control(&ServiceControl::Interrogate, &stop, || panic!("not stopping"));
    // THEN it is acknowledged
    assert!(matches!(interrogate, ServiceControlHandlerResult::NoError));
    // AND pause, continue and the rest are not implemented
    for control in [
        ServiceControl::Pause,
        ServiceControl::Continue,
        ServiceControl::ParamChange,
    ] {
        let result = handle_control(&control, &stop, || panic!("not stopping"));
        assert!(
            matches!(result, ServiceControlHandlerResult::NotImplemented),
            "{control:?}"
        );
    }
    assert!(!stop.stop_requested());
}

#[test]
fn given_a_definition_when_mapped_to_the_service_api_then_every_field_is_carried_over() {
    // GIVEN the definition for an install with a config path
    let parsed = match parse_args(["--install-service", "--config", r"C:\ProgramData\TheWatcher\a.conf"]) {
        Ok(Invocation::Run(options)) => *options,
        other => panic!("{other:?}"),
    };
    let definition = service_definition(&parsed, r"C:\Program Files\TheWatcher\agent\TheWatcherAgent.exe");
    // WHEN mapped
    let info = service_info(&definition);
    // THEN it is an own-process, auto-start, normal-error service as LocalSystem with the same arguments
    assert_eq!(info.name, OsString::from("TheWatcherAgent"));
    assert_eq!(info.display_name, OsString::from("TheWatcher Agent"));
    assert_eq!(info.service_type, ServiceType::OWN_PROCESS);
    assert_eq!(info.start_type, ServiceStartType::AutoStart);
    assert_eq!(info.error_control, ServiceErrorControl::Normal);
    assert_eq!(
        info.executable_path,
        PathBuf::from(r"C:\Program Files\TheWatcher\agent\TheWatcherAgent.exe")
    );
    assert_eq!(
        info.launch_arguments,
        [
            "--service",
            "--service-name",
            "TheWatcherAgent",
            "--config",
            r"C:\ProgramData\TheWatcher\a.conf"
        ]
        .map(OsString::from)
        .to_vec()
    );
    assert!(info.dependencies.is_empty());
    assert_eq!(info.account_name, None);
    assert_eq!(info.account_password, None);
}
