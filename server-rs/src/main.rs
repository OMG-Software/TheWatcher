//! TheWatcherServer entry point.

// The binary keeps the C++ server's name so packages and services need no change.
#![allow(non_snake_case)]

use std::process::ExitCode;

fn main() -> ExitCode {
    thewatcher_server::app::run(std::env::args_os().map(|arg| arg.to_string_lossy().into_owned()))
}
