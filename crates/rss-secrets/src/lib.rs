//! Secret detection engine for Rust Security Scanner (RSS).
//!
//! Ships deterministic credential patterns, generic secret assignment detection
//! and an optional documented high-entropy string heuristic. Raw secret values
//! are never emitted in findings or diagnostics; only truncated SHA-256
//! fingerprints and redacted evidence are retained.

pub mod engine;
pub mod rules;

pub use engine::{
    scan_source_file, shannon_entropy, SecretsEngine, MAX_ENTROPY_CANDIDATE_LEN,
    MIN_ENTROPY_DISTINCT_CHARS, SECRET_LIMITATIONS,
};
pub use rules::{rule_catalog, rule_definitions, rules, RuleDefinition, ENGINE_NAME};
