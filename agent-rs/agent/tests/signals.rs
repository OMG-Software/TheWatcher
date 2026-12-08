//! Behaviour of the stop signals: a signal or console event becomes a stop
//! request, and unregistering gives the process its default handling back.
//!
//! One registration at a time per process, so the OS-level tests live in one
//! test function each.

#[cfg(unix)]
use std::time::Duration;

use thewatcher::stop::StopSource;
use thewatcher_agent::signals::SignalGuard;

#[cfg(unix)]
/// Long enough for a watcher thread to wake, short enough to fail fast.
const GRACE: Duration = Duration::from_secs(10);

#[cfg(unix)]
#[test]
fn given_a_registered_guard_when_sigint_then_sigterm_arrive_then_each_requests_the_stop() {
    // GIVEN a guard registered for a stop source
    let stop = StopSource::new();
    let token = stop.token();
    let guard = SignalGuard::register(stop.clone()).expect("register");
    assert!(!stop.stop_requested());
    // WHEN the process is sent SIGINT (what Ctrl-C does)
    // SAFETY: kill with our own pid and a valid signal number has no memory effects.
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
    // THEN the first one requests the stop, and the process is still alive
    assert!(token.wait_for(GRACE));
    drop(guard);

    // GIVEN a second guard and a stop source that has not been requested
    let stop = StopSource::new();
    let token = stop.token();
    let _guard = SignalGuard::register(stop).expect("register again");
    // WHEN the process is sent SIGTERM (what systemd does)
    // SAFETY: as above.
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
    // THEN it requests the stop too
    assert!(token.wait_for(GRACE));
}

#[cfg(windows)]
#[test]
fn given_a_console_event_when_it_is_handled_then_the_ending_events_request_the_stop() {
    use thewatcher_agent::signals::handle_console_event;
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    };

    // GIVEN each console event that ends a process
    for event in [
        CTRL_C_EVENT,
        CTRL_BREAK_EVENT,
        CTRL_CLOSE_EVENT,
        CTRL_LOGOFF_EVENT,
        CTRL_SHUTDOWN_EVENT,
    ] {
        let stop = StopSource::new();
        // WHEN the handler's callback runs for it
        let handled = handle_console_event(&stop, event);
        // THEN the event is handled and the stop is requested
        assert!(handled, "event {event}");
        assert!(stop.stop_requested(), "event {event}");
    }
    // AND an unknown event is left to the next handler
    let stop = StopSource::new();
    assert!(!handle_console_event(&stop, 99));
    assert!(!stop.stop_requested());
}

#[cfg(windows)]
#[test]
fn given_a_guard_when_a_second_registers_then_it_is_refused_until_the_first_is_dropped() {
    // GIVEN a registered guard
    let first = SignalGuard::register(StopSource::new()).expect("register");
    // WHEN a second guard registers
    let second = SignalGuard::register(StopSource::new());
    // THEN it is refused; once the first is dropped, registering works again
    assert_eq!(second.expect_err("refused").kind(), std::io::ErrorKind::AlreadyExists);
    drop(first);
    drop(SignalGuard::register(StopSource::new()).expect("register again"));
}
