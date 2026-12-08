//! Helpers shared by the server's integration tests. Each test binary uses
//! only some of them.
#![allow(dead_code)]

#[cfg(feature = "postgres")]
pub mod postgres;
pub mod store_backend;
