//! Core contracts and shared foundations for Rust Security Scanner (RSS).

pub mod cancel;
pub mod clock;
pub mod config;
pub mod context;
pub mod discovery;
pub mod engine;
pub mod error;
pub mod exit_codes;
pub mod logging;
pub mod model;
pub mod orchestrator;
pub mod paths;
pub mod redact;
pub mod repository;
pub mod version;

pub use cancel::CancellationToken;
pub use config::Config;
pub use context::{ScanContext, ScanLimits, ScanRequest, ScanTarget};
pub use discovery::{
    discover_repository, discover_repository_with_cancellation, DiscoveredFile, DiscoveryReport,
    DiscoverySummary, UnsupportedFile,
};
pub use engine::{Engine, EngineOutput, ScanInput};
pub use error::{ErrorCategory, Result, RssError};
pub use model::{
    Confidence, Diagnostic, DiagnosticLevel, EngineRunInfo, EngineStatus, Evidence, Finding,
    FindingCategory, FindingStatus, Location, RuleCatalog, RuleMetadata, ScanReport, ScanStatus,
    ScanSummary, Severity,
};
pub use orchestrator::ScanOrchestrator;
pub use redact::Redactor;
pub use repository::{
    DiscoveredFileKind, RepositorySnapshot, SkipReason, SkippedEntry, SkippedEntryKind, SourceFile,
};
