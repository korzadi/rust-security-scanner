//! Report exporters, finding filters and the CI exit policy for Rust
//! Security Scanner (RSS).
//!
//! The canonical interchange format is the versioned JSON `ScanReport`
//! produced by the core; this crate renders it as SARIF 2.1.0 and standalone
//! HTML, evaluates `[policy]` filters, and decides whether a scan must fail
//! CI. Reports are expected to be redacted before export.

pub mod filter;
pub mod html;
pub mod policy;
pub mod sarif;

pub use filter::{glob_match, FailThreshold, FindingFilter};
pub use html::{escape_attr, escape_text};
pub use policy::{evaluate, PolicyOutcome};
pub use sarif::{
    render as render_sarif, uri_encode, SarifLog, SARIF_SCHEMA, SARIF_VERSION, TOOL_NAME,
};
