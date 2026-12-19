//! Software composition analysis engine for Rust Security Scanner (RSS).
//!
//! Inventories supported Cargo (crates.io) and npm dependencies from
//! repository manifests and lockfiles, matches them against OSV advisories
//! with explicit freshness metadata and a bounded local cache, and reports
//! vulnerabilities with remediation guidance and provenance.

pub mod advisory;
pub mod cache;
pub mod client;
pub mod engine;
pub mod inventory;
pub mod rules;
pub mod version;

pub use engine::{ScaEngine, SCA_LIMITATIONS};
pub use rules::{rule_catalog, rules, ENGINE_NAME};
