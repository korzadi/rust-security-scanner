//! Core contracts and shared foundations for Rust Security Scanner (RSS).

pub mod config;
pub mod error;
pub mod exit_codes;
pub mod logging;
pub mod paths;
pub mod redact;
pub mod version;

pub use config::Config;
pub use error::{ErrorCategory, Result, RssError};
