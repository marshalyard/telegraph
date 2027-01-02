//! What marshalyard's components share, so that each does the common things the same way.
//!
//! Only what two components need is here.

pub mod access;
pub mod client;
pub mod config;
pub mod connection;
pub mod deletion;
mod files;
pub mod guard;
pub mod identity;
pub mod issuer;
pub mod live;
pub mod log;
pub mod metrics;
pub mod openapi;
pub mod outside;
pub mod process;
pub mod records;
pub mod server;
#[cfg(feature = "store")]
pub mod store;
mod taken;
pub mod tenant;
#[cfg(feature = "testing")]
pub mod testing;
pub mod trace;
