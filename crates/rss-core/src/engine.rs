//! Analysis engine contract and output aggregation types.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::context::{ScanContext, ScanTarget};
use crate::error::Result;
use crate::model::{Dependency, Diagnostic, Finding, RuleMetadata};
use crate::repository::RepositorySnapshot;

/// Inputs prepared before engines run. Repository scans receive a bounded
/// snapshot; URL scans use an empty input.
#[derive(Debug, Clone, Default)]
pub struct ScanInput {
    pub repository: Option<Arc<RepositorySnapshot>>,
}

impl ScanInput {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn repository(snapshot: Arc<RepositorySnapshot>) -> Self {
        Self {
            repository: Some(snapshot),
        }
    }

    pub fn snapshot(&self) -> Option<&RepositorySnapshot> {
        self.repository.as_deref()
    }
}

/// Serializable result returned by an analysis engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineOutput {
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub diagnostics: Vec<Diagnostic>,
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl EngineOutput {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_finding(mut self, finding: Finding) -> Self {
        self.findings.push(finding);
        self
    }

    pub fn with_diagnostic(mut self, diagnostic: Diagnostic) -> Self {
        self.diagnostics.push(diagnostic);
        self
    }

    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }
}

/// A deterministic analysis engine. Engines must not expose raw secrets in
/// findings, diagnostics or metadata; the orchestrator applies redaction again.
#[async_trait]
pub trait Engine: Send + Sync {
    /// Stable engine identifier.
    fn name(&self) -> &'static str;

    /// Engine version.
    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Short human-readable description for capabilities output.
    fn description(&self) -> &'static str {
        ""
    }

    /// Rule metadata shipped by this engine.
    fn rules(&self) -> Vec<RuleMetadata> {
        Vec::new()
    }

    /// Whether this engine supports the given target type.
    fn applies_to(&self, target: &ScanTarget) -> bool;

    /// Execute bounded analysis. Long-running loops must call
    /// `ctx.checkpoint()` so cancellation and deadlines are honored.
    async fn analyze(&self, ctx: &ScanContext, input: &ScanInput) -> Result<EngineOutput>;
}
