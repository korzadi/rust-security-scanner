//! Static application security testing engine for Rust Security Scanner (RSS).
//!
//! Ships a narrow, documented set of deterministic pattern rules for Rust,
//! JavaScript/TypeScript and Python. Source files are lexed with lightweight
//! language-aware comment and string masking before regular-expression matching
//! so comments and string literals are not mistaken for executable constructs.
//! The engine never executes project code, build scripts or external tools.

pub mod engine;
pub mod lexer;
pub mod rules;

pub use engine::{
    scan_source_file, SastEngine, MAX_SAST_FINDINGS, MAX_SNIPPET_CHARS, SAST_LIMITATIONS,
};
pub use lexer::Language;
pub use rules::{rule_catalog, rule_definitions, rules, RuleDefinition, ENGINE_NAME};
