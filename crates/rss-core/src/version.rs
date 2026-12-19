//! Product and schema version constants.

/// Human-readable product name.
pub const PRODUCT_NAME: &str = "Rust Security Scanner";

/// Short product abbreviation.
pub const PRODUCT_SHORT_NAME: &str = "RSS";

/// Version of the canonical report/finding schema.
pub const SCHEMA_VERSION: &str = "1.0.0";

/// Version of the scanner engine crate.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version identifier for the bundled deterministic rule catalogue.
pub const RULE_SET_VERSION: &str = "2026.12.1";
