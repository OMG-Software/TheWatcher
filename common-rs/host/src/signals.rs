//! Ctrl-C, SIGINT and SIGTERM request a stop (port of
//! `common/signal_guard.*` and `common/stop_relay.hpp`).
//!
//! [`SignalGuard::register`] ties the process's termination signals to a
//! [`StopSource`]. The guard unregisters when it is dropped, which gives the
//! signals their default action back: a second Ctrl-C after the guard is gone
//! ends the process.
//!
//! The C++ programs also blocked SIGINT and SIGTERM in every thread but one, and
//! the agent's console-mode Ctrl-C did nothing on Linux (project bug list). This port
//! installs plain handlers and leaves every thread's signal mask alone, so the
//! first Ctrl-C always reaches the watcher thread. A signal may therefore
//! interrupt a blocking call on any thread; ZeroMQ calls must be retried on
//! `EINTR`, as `common/zmq_retry.hpp` does in C++.
//!
//! The `StopSource` is the relay of `common/stop_relay.hpp`: a stop requested
//! before the worker exists is remembered, so the worker stops as soon as it
//! looks.

use std::io;

use thewatcher::stop::StopSource;

/// Requests a stop on `stop` while it is alive; unregisters on drop.
#[derive(Debug)]
pub struct SignalGuard {
    // Held for its Drop, which unregisters.
    _registration: imp::Registration,
}

impl SignalGuard {
    /// Registers SIGINT and SIGTERM (Linux), or Ctrl-C, Ctrl-Break, console
    /// close, logoff and shutdown (Windows console). Fails if the operating
    /// system refuses, and on Windows if another guard is alive.
    pub fn register(stop: StopSource) -> io::Result<Self> {
        Ok(Self {
            _registration: imp::Registration::new(stop)?,
        })
    }
}

#[cfg(unix)]
mod imp {
    use std::io;
    use std::thread::{self, JoinHandle};

    use signal_hook::consts::{SIGINT, SIGTERM};
    use signal_hook::iterator::{Handle, Signals};
    use thewatcher::stop::StopSource;

    /// A watcher thread that turns each signal into a stop request. The
    /// request is made on this thread, not in the handler, so it may lock.
    #[derive(Debug)]
    pub struct Registration {
        handle: Handle,
        watcher: Option<JoinHandle<()>>,
    }

    impl Registration {
        pub fn new(stop: StopSource) -> io::Result<Self> {
            let mut signals = Signals::new([SIGINT, SIGTERM])?;
            let handle = signals.handle();
            let watcher = thread::Builder::new().name("signals".to_string()).spawn(move || {
                // Ends when `handle.close()` is called. Every signal is
                // consumed, so a second Ctrl-C never stays pending.
                for _signal in signals.forever() {
                    stop.request_stop();
                }
            })?;
            Ok(Self {
                handle,
                watcher: Some(watcher),
            })
        }
    }

    impl Drop for Registration {
        fn drop(&mut self) {
            self.handle.close();
            if let Some(watcher) = self.watcher.take() {
                // A panic in the watcher has nothing left to report.
                let _ = watcher.join();
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::sync::{Mutex, MutexGuard};

    use thewatcher::stop::StopSource;
    use windows_sys::Win32::Foundation::{FALSE, TRUE};
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, SetConsoleCtrlHandler,
    };

    /// The stop the registered handler requests. The OS calls the handler on a
    /// thread of its own with no context pointer, so it has to be global.
    static ACTIVE: Mutex<Option<StopSource>> = Mutex::new(None);

    fn active() -> MutexGuard<'static, Option<StopSource>> {
        ACTIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Requests the stop for the console events that end a process and
    /// returns whether the event was handled.
    pub fn handle_console_event(stop: &StopSource, event: u32) -> bool {
        match event {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
                stop.request_stop();
                true
            }
            _ => false,
        }
    }

    unsafe extern "system" fn console_handler(event: u32) -> i32 {
        let handled = active().as_ref().is_some_and(|stop| handle_console_event(stop, event));
        if handled { TRUE } else { FALSE }
    }

    #[derive(Debug)]
    pub struct Registration {
        _private: (),
    }

    impl Registration {
        pub fn new(stop: StopSource) -> io::Result<Self> {
            let mut active = active();
            if active.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a signal guard is already registered",
                ));
            }
            // SAFETY: `console_handler` is a valid handler routine for the life of the process.
            if unsafe { SetConsoleCtrlHandler(Some(console_handler), TRUE) } == 0 {
                return Err(io::Error::last_os_error());
            }
            *active = Some(stop);
            Ok(Self { _private: () })
        }
    }

    impl Drop for Registration {
        fn drop(&mut self) {
            // SAFETY: removes the routine added in `new`.
            unsafe { SetConsoleCtrlHandler(Some(console_handler), FALSE) };
            *active() = None;
        }
    }
}

/// Handles a Windows console control event for `stop`, as the registered
/// handler does. Public so tests can drive it without a console.
#[cfg(windows)]
pub fn handle_console_event(stop: &StopSource, event: u32) -> bool {
    imp::handle_console_event(stop, event)
}
