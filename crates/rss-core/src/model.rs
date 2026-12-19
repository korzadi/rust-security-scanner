//! Versioned scan, rule, finding and report contracts.
//!
//! These structures are serialized to JSON with a stable schema version and are
//! shared by the CLI, reporting, cloud API, agent and MCP layers.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, RssError};
use crate::redact::Redactor;
use crate::version::{ENGINE_VERSION, PRODUCT_NAME, RULE_SET_VERSION, SCHEMA_VERSION};

macro_rules! string_enum {
    ($name:ident, $($variant:ident => $text:literal),+ $(,)?) => {
        impl $name {
            /// Stable lowercase wire identifier.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = RssError;

            fn from_str(value: &str) -> Result<Self> {
                match value.trim().to_ascii_lowercase().as_str() {
                    $($text => Ok(Self::$variant),)+
                    other => Err(RssError::InvalidInput(format!(
                        "invalid {} value '{}'",
                        stringify!($name),
                        other
                    ))),
                }
            }
        }
    };
}

/// Finding severity. Ordered from informational (lowest) to critical (highest).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

string_enum!(Severity,
    Informational => "informational",
    Low => "low",
    Medium => "medium",
    High => "high",
    Critical => "critical",
);

/// Confidence in a finding, independent from severity.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    #[default]
    Medium,
    High,
}

string_enum!(Confidence, Low => "low", Medium => "medium", High => "high");

/// Analysis category that produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    Sast,
    Sca,
    Secret,
    Dast,
}

string_enum!(FindingCategory,
    Sast => "sast",
    Sca => "sca",
    Secret => "secret",
    Dast => "dast",
);

impl FindingCategory {
    /// Uppercase badge used in stable finding identifiers.
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Sast => "SAST",
            Self::Sca => "SCA",
            Self::Secret => "SECRET",
            Self::Dast => "DAST",
        }
    }
}

/// Workflow status of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    #[default]
    New,
    Confirmed,
    Accepted,
    Resolved,
}

string_enum!(FindingStatus,
    New => "new",
    Confirmed => "confirmed",
    Accepted => "accepted",
    Resolved => "resolved",
);

/// High-level lifecycle state of a scan job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    #[default]
    Queued,
    Validating,
    Running,
    Completed,
    CompletedWithErrors,
    Failed,
    Cancelled,
}

string_enum!(ScanStatus,
    Queued => "queued",
    Validating => "validating",
    Running => "running",
    Completed => "completed",
    CompletedWithErrors => "completed_with_errors",
    Failed => "failed",
    Cancelled => "cancelled",
);

impl ScanStatus {
    /// Whether the lifecycle may transition from `self` to `next`.
    pub fn can_transition_to(self, next: Self) -> bool {
        use ScanStatus::{
            Cancelled, Completed, CompletedWithErrors, Failed, Queued, Running, Validating,
        };
        match self {
            Queued => matches!(next, Validating | Running | Cancelled | Failed),
            Validating => matches!(next, Running | Failed | Cancelled),
            Running => matches!(next, Completed | CompletedWithErrors | Failed | Cancelled),
            Completed | CompletedWithErrors | Failed | Cancelled => false,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::CompletedWithErrors | Self::Failed | Self::Cancelled
        )
    }
}

/// Diagnostic severity, ordered Info < Warning < Error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLevel {
    Info,
    Warning,
    Error,
}

string_enum!(DiagnosticLevel,
    Info => "info",
    Warning => "warning",
    Error => "error",
);

/// Location of a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Location {
    File {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_line: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_line: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        column: Option<u32>,
    },
    Url {
        url: String,
    },
    Package {
        ecosystem: String,
        name: String,
        version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        manifest_path: Option<String>,
    },
    Other {
        description: String,
    },
}

impl Location {
    pub fn file(path: impl Into<String>, line: Option<u32>) -> Self {
        Self::File {
            path: path.into(),
            start_line: line,
            end_line: line,
            column: None,
        }
    }

    pub fn url(url: impl Into<String>) -> Self {
        Self::Url { url: url.into() }
    }

    pub fn package(
        ecosystem: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
        manifest_path: Option<String>,
    ) -> Self {
        Self::Package {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
            manifest_path,
        }
    }

    /// File path for policy path filters, when this is a file location.
    pub fn path(&self) -> Option<&str> {
        match self {
            Self::File { path, .. } => Some(path),
            Self::Package { manifest_path, .. } => manifest_path.as_deref(),
            Self::Url { .. } | Self::Other { .. } => None,
        }
    }

    /// Short human-readable location string.
    pub fn display(&self) -> String {
        match self {
            Self::File {
                path,
                start_line,
                column,
                ..
            } => match (start_line, column) {
                (Some(line), Some(column)) => format!("{path}:{line}:{column}"),
                (Some(line), None) => format!("{path}:{line}"),
                _ => path.clone(),
            },
            Self::Url { url } => url.clone(),
            Self::Package {
                ecosystem,
                name,
                version,
                ..
            } => format!("{ecosystem}:{name}@{version}"),
            Self::Other { description } => description.clone(),
        }
    }

    fn redact_in_place(&mut self, redactor: &Redactor) {
        match self {
            Self::File { path, .. } => *path = redactor.redact_text(path),
            Self::Url { url } => *url = redactor.redact_url(url),
            Self::Package {
                ecosystem,
                name,
                version,
                manifest_path,
            } => {
                *ecosystem = redactor.redact_text(ecosystem);
                *name = redactor.redact_text(name);
                *version = redactor.redact_text(version);
                if let Some(path) = manifest_path {
                    *path = redactor.redact_text(path);
                }
            }
            Self::Other { description } => *description = redactor.redact_text(description),
        }
    }
}

/// Redacted evidence supporting a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// One-line summary that never contains raw secret values.
    pub summary: String,
    /// Redacted excerpts supporting the finding.
    #[serde(default)]
    pub snippets: Vec<String>,
    /// Stable structured attributes (fingerprints, advisory IDs, flags).
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl Evidence {
    pub fn new(summary: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            snippets: Vec::new(),
            attributes: BTreeMap::new(),
        }
    }

    pub fn with_snippet(mut self, snippet: impl Into<String>) -> Self {
        self.snippets.push(snippet.into());
        self
    }

    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    fn redact_in_place(&mut self, redactor: &Redactor) {
        self.summary = redactor.redact_text(&self.summary);
        for snippet in &mut self.snippets {
            *snippet = redactor.redact_text(snippet);
        }
        for value in self.attributes.values_mut() {
            *value = redactor.redact_text(value);
        }
    }
}

/// Metadata describing a deterministic detection rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMetadata {
    pub id: String,
    pub title: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub engine: String,
    pub description: String,
    pub remediation: String,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default = "default_rule_version")]
    pub rule_version: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_rule_version() -> String {
    "1.0.0".to_string()
}

impl RuleMetadata {
    /// Construct rule metadata with a stable `1.0.0` rule version.
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        category: FindingCategory,
        severity: Severity,
        confidence: Confidence,
        description: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            category,
            severity,
            confidence,
            engine: String::new(),
            description: description.into(),
            remediation: remediation.into(),
            references: Vec::new(),
            rule_version: default_rule_version(),
            tags: Vec::new(),
        }
    }

    pub fn with_engine(mut self, engine: impl Into<String>) -> Self {
        self.engine = engine.into();
        self
    }

    pub fn with_reference(mut self, reference: impl Into<String>) -> Self {
        self.references.push(reference.into());
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    pub fn with_rule_version(mut self, version: impl Into<String>) -> Self {
        self.rule_version = version.into();
        self
    }

    /// Validate rule metadata before it is exposed or used to build findings.
    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty()
            || !self.id.starts_with("RSS-")
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return Err(RssError::InvalidInput(format!(
                "rule id '{}' must start with RSS- and use uppercase letters, digits and hyphens",
                self.id
            )));
        }
        if self.title.trim().is_empty() {
            return Err(RssError::InvalidInput(format!(
                "rule '{}' has an empty title",
                self.id
            )));
        }
        if self.description.trim().is_empty() {
            return Err(RssError::InvalidInput(format!(
                "rule '{}' has an empty description",
                self.id
            )));
        }
        if self.remediation.trim().is_empty() {
            return Err(RssError::InvalidInput(format!(
                "rule '{}' has empty remediation guidance",
                self.id
            )));
        }
        if self.engine.trim().is_empty() {
            return Err(RssError::InvalidInput(format!(
                "rule '{}' has no engine name",
                self.id
            )));
        }
        if self.rule_version.trim().is_empty() {
            return Err(RssError::InvalidInput(format!(
                "rule '{}' has no rule version",
                self.id
            )));
        }
        Ok(())
    }
}

/// Versioned rule catalogue with unique rule identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCatalog {
    pub rule_set_version: String,
    pub rules: Vec<RuleMetadata>,
}

impl RuleCatalog {
    pub fn new(rules: Vec<RuleMetadata>) -> Self {
        Self {
            rule_set_version: RULE_SET_VERSION.to_string(),
            rules,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.rule_set_version.trim().is_empty() {
            return Err(RssError::InvalidInput(
                "rule set version must not be empty".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !seen.insert(rule.id.as_str()) {
                return Err(RssError::InvalidInput(format!(
                    "duplicate rule id '{}'",
                    rule.id
                )));
            }
        }
        Ok(())
    }

    pub fn find(&self, rule_id: &str) -> Option<&RuleMetadata> {
        self.rules.iter().find(|rule| rule.id == rule_id)
    }
}

/// A normalized, redactable finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub description: String,
    pub location: Location,
    pub evidence: Evidence,
    pub remediation: String,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub status: FindingStatus,
    #[serde(default)]
    pub first_seen: String,
    #[serde(default)]
    pub last_seen: String,
    pub engine_version: String,
    pub rule_version: String,
}

impl Finding {
    /// Build a finding from validated rule metadata.
    ///
    /// `discriminator` distinguishes findings sharing the same rule and location
    /// (for example a secret fingerprint or an advisory identifier).
    pub fn from_rule(
        rule: &RuleMetadata,
        location: Location,
        evidence: Evidence,
        discriminator: Option<&str>,
    ) -> Self {
        let id = Self::deterministic_id(&rule.id, rule.category, &location, discriminator);
        Self {
            id,
            rule_id: rule.id.clone(),
            category: rule.category,
            severity: rule.severity,
            confidence: rule.confidence,
            title: rule.title.clone(),
            description: rule.description.clone(),
            location,
            evidence,
            remediation: rule.remediation.clone(),
            references: rule.references.clone(),
            status: FindingStatus::New,
            first_seen: String::new(),
            last_seen: String::new(),
            engine_version: ENGINE_VERSION.to_string(),
            rule_version: rule.rule_version.clone(),
        }
    }

    /// Deterministic, stable finding identifier derived from non-secret fields.
    pub fn deterministic_id(
        rule_id: &str,
        category: FindingCategory,
        location: &Location,
        discriminator: Option<&str>,
    ) -> String {
        let location_key = serde_json::to_string(location).unwrap_or_else(|_| location.display());
        let preimage = format!(
            "{}|{}|{}|{}|{}",
            SCHEMA_VERSION,
            category.as_str(),
            rule_id,
            location_key,
            discriminator.unwrap_or("")
        );
        let digest = Sha256::digest(preimage.as_bytes());
        let hex = hex::encode(digest);
        format!("RSS-{}-{}", category.badge(), &hex[..16])
    }

    /// Set first/last seen timestamps when not already populated.
    pub fn ensure_timestamps(&mut self, timestamp: &str) {
        if self.first_seen.is_empty() {
            self.first_seen = timestamp.to_string();
        }
        if self.last_seen.is_empty() {
            self.last_seen = timestamp.to_string();
        }
    }

    /// Apply centralized redaction to every free-form field (defense in depth).
    pub fn redact_in_place(&mut self, redactor: &Redactor) {
        self.title = redactor.redact_text(&self.title);
        self.description = redactor.redact_text(&self.description);
        self.remediation = redactor.redact_text(&self.remediation);
        self.location.redact_in_place(redactor);
        self.evidence.redact_in_place(redactor);
        for reference in &mut self.references {
            *reference = redactor.redact_text(reference);
        }
    }
}

/// Structured diagnostic emitted during discovery or analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub level: DiagnosticLevel,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

impl Diagnostic {
    pub fn new(
        level: DiagnosticLevel,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            level,
            code: code.into(),
            message: message.into(),
            engine: None,
            context: None,
        }
    }

    pub fn info(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(DiagnosticLevel::Info, code, message)
    }

    pub fn warning(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(DiagnosticLevel::Warning, code, message)
    }

    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(DiagnosticLevel::Error, code, message)
    }

    pub fn with_engine(mut self, engine: impl Into<String>) -> Self {
        self.engine = Some(engine.into());
        self
    }

    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }

    pub fn redact_in_place(&mut self, redactor: &Redactor) {
        self.code = redactor.redact_text(&self.code);
        self.message = redactor.redact_text(&self.message);
        if let Some(context) = &mut self.context {
            *context = redactor.redact_text(context);
        }
    }
}

/// Dependency inventory entry reported by SCA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub advisory_ids: Vec<String>,
}

impl Dependency {
    pub fn redact_in_place(&mut self, redactor: &Redactor) {
        self.ecosystem = redactor.redact_text(&self.ecosystem);
        self.name = redactor.redact_text(&self.name);
        self.version = redactor.redact_text(&self.version);
        if let Some(license) = &mut self.license {
            *license = redactor.redact_text(license);
        }
        if let Some(path) = &mut self.manifest_path {
            *path = redactor.redact_text(path);
        }
        for advisory in &mut self.advisory_ids {
            *advisory = redactor.redact_text(advisory);
        }
    }
}

/// Execution status of one engine in a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineStatus {
    Completed,
    Failed,
    TimedOut,
    Cancelled,
    Skipped,
}

string_enum!(EngineStatus,
    Completed => "completed",
    Failed => "failed",
    TimedOut => "timed_out",
    Cancelled => "cancelled",
    Skipped => "skipped",
);

/// Engine metadata recorded per scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineRunInfo {
    pub engine: String,
    pub version: String,
    pub status: EngineStatus,
    pub findings_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Aggregate finding and engine counts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub informational: usize,
    pub engines_completed: usize,
    pub engines_with_errors: usize,
    pub engines_skipped: usize,
}

impl ScanSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self {
            total: findings.len(),
            ..Self::default()
        };
        for finding in findings {
            match finding.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                Severity::Informational => summary.informational += 1,
            }
        }
        summary
    }
}

/// Tool identity and versions embedded in every report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
    pub rule_set_version: String,
}

impl Default for ToolInfo {
    fn default() -> Self {
        Self {
            name: PRODUCT_NAME.to_string(),
            version: ENGINE_VERSION.to_string(),
            rule_set_version: RULE_SET_VERSION.to_string(),
        }
    }
}

/// Canonical scan report shared by CLI and cloud.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub scan_id: String,
    pub tool: ToolInfo,
    pub target: crate::context::ScanTarget,
    pub status: ScanStatus,
    pub started_at: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub engines: Vec<EngineRunInfo>,
    pub summary: ScanSummary,
    pub findings: Vec<Finding>,
    pub diagnostics: Vec<Diagnostic>,
    pub dependencies: Vec<Dependency>,
    pub metadata: BTreeMap<String, String>,
    pub limitations: Vec<String>,
}

impl ScanReport {
    /// Default limitations disclosed in every report.
    pub fn default_limitations() -> Vec<String> {
        vec![
            "RSS is an assessment tool; a clean scan does not prove that an application is secure or free of vulnerabilities.".to_string(),
            "Deterministic rules can produce false positives and false negatives; coverage is limited to documented engines, rules, ecosystems and languages.".to_string(),
        ]
    }

    /// Redact every free-form field before serialization, persistence or return.
    pub fn redact_in_place(&mut self, redactor: &Redactor) {
        self.target = self.target.redacted();
        for finding in &mut self.findings {
            finding.redact_in_place(redactor);
        }
        for diagnostic in &mut self.diagnostics {
            diagnostic.redact_in_place(redactor);
        }
        for dependency in &mut self.dependencies {
            dependency.redact_in_place(redactor);
        }
        for value in self.metadata.values_mut() {
            *value = redactor.redact_text(value);
        }
        for limitation in &mut self.limitations {
            *limitation = redactor.redact_text(limitation);
        }
        for engine in &mut self.engines {
            if let Some(message) = &mut engine.message {
                *message = redactor.redact_text(message);
            }
        }
    }

    /// Stable deterministic ordering and de-duplication of findings.
    pub fn sort_findings(&mut self) {
        sort_and_deduplicate_findings(&mut self.findings);
    }
}

/// Sort findings deterministically and remove duplicate finding IDs.
///
/// Order: severity (highest first), category, rule id, location display, id.
pub fn sort_and_deduplicate_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.category.as_str().cmp(right.category.as_str()))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
            .then_with(|| left.location.display().cmp(&right.location.display()))
            .then_with(|| left.id.cmp(&right.id))
    });
    let mut seen = std::collections::BTreeSet::new();
    findings.retain(|finding| seen.insert(finding.id.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::ScanTarget;

    fn sample_rule() -> RuleMetadata {
        RuleMetadata::new(
            "RSS-TEST-001",
            "Synthetic test rule",
            FindingCategory::Sast,
            Severity::High,
            Confidence::High,
            "Test description",
            "Test remediation",
        )
        .with_engine("test")
        .with_reference("https://example.test/rule")
    }

    #[test]
    fn severity_ordering_is_critical_highest() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Low > Severity::Informational);
        assert!(Confidence::High > Confidence::Medium);
        assert!(Confidence::Medium > Confidence::Low);
    }

    #[test]
    fn enum_wire_values_are_stable() {
        assert_eq!(
            serde_json::to_string(&Severity::Critical).unwrap(),
            "\"critical\""
        );
        assert_eq!(
            serde_json::to_string(&Confidence::High).unwrap(),
            "\"high\""
        );
        assert_eq!(
            serde_json::to_string(&FindingCategory::Secret).unwrap(),
            "\"secret\""
        );
        assert_eq!(
            serde_json::to_string(&FindingStatus::New).unwrap(),
            "\"new\""
        );
        assert_eq!(
            serde_json::to_string(&ScanStatus::CompletedWithErrors).unwrap(),
            "\"completed_with_errors\""
        );
        assert_eq!("High".parse::<Severity>().unwrap(), Severity::High);
        assert!("bogus".parse::<Severity>().is_err());
    }

    #[test]
    fn rule_validation_rejects_bad_metadata() {
        let rule = sample_rule();
        rule.validate().unwrap();

        let mut bad = sample_rule();
        bad.id = "bad-id".into();
        assert!(bad.validate().is_err());

        let mut no_engine = sample_rule();
        no_engine.engine.clear();
        assert!(no_engine.validate().is_err());

        let mut no_remediation = sample_rule();
        no_remediation.remediation.clear();
        assert!(no_remediation.validate().is_err());
    }

    #[test]
    fn rule_catalog_rejects_duplicates() {
        let rule = sample_rule();
        let catalog = RuleCatalog::new(vec![rule.clone(), rule]);
        assert!(catalog.validate().is_err());
        let valid = RuleCatalog::new(vec![sample_rule()]);
        valid.validate().unwrap();
        assert!(valid.find("RSS-TEST-001").is_some());
    }

    #[test]
    fn finding_ids_are_deterministic_and_do_not_embed_discriminator() {
        let rule = sample_rule();
        let location = Location::file("src/main.rs", Some(10));
        let evidence = Evidence::new("summary");
        let first = Finding::from_rule(
            &rule,
            location.clone(),
            evidence.clone(),
            Some("secret-fingerprint"),
        );
        let second = Finding::from_rule(
            &rule,
            location.clone(),
            evidence.clone(),
            Some("secret-fingerprint"),
        );
        let third = Finding::from_rule(&rule, location, evidence, Some("other"));
        assert_eq!(first.id, second.id);
        assert_ne!(first.id, third.id);
        assert!(first.id.starts_with("RSS-SAST-"));
        assert_eq!(first.id.len(), "RSS-SAST-".len() + 16);
        assert!(!first.id.contains("secret-fingerprint"));
    }

    #[test]
    fn finding_serialization_is_stable_and_versioned() {
        let mut rule = sample_rule();
        rule.rule_version = "2.1.0".into();
        let finding = Finding::from_rule(
            &rule,
            Location::file("src/lib.rs", Some(42)),
            Evidence::new("Example evidence")
                .with_attribute("fingerprint", "sha256:0000000000000000"),
            None,
        );
        let json = serde_json::to_value(&finding).unwrap();
        for field in [
            "id",
            "rule_id",
            "category",
            "severity",
            "confidence",
            "title",
            "description",
            "location",
            "evidence",
            "remediation",
            "references",
            "status",
            "first_seen",
            "last_seen",
            "engine_version",
            "rule_version",
        ] {
            assert!(json.get(field).is_some(), "missing field {field}");
        }
        assert_eq!(json["severity"], "high");
        assert_eq!(json["confidence"], "high");
        assert_eq!(json["rule_version"], "2.1.0");
        let roundtrip: Finding = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip, finding);
    }

    #[test]
    fn scan_report_roundtrips_and_redacts() {
        let rule = sample_rule();
        let finding = Finding::from_rule(
            &rule,
            Location::file("src/lib.rs", Some(1)),
            Evidence::new("found token AKIAIOSFODNN7EXAMPLE"),
            None,
        );
        let report = ScanReport {
            schema_version: SCHEMA_VERSION.into(),
            scan_id: "scan-test".into(),
            tool: ToolInfo::default(),
            target: ScanTarget::repository("fixture"),
            status: ScanStatus::Completed,
            started_at: "2026-01-01T00:00:00Z".into(),
            completed_at: "2026-01-01T00:00:01Z".into(),
            duration_ms: 1000,
            engines: vec![EngineRunInfo {
                engine: "test".into(),
                version: "0.1.0".into(),
                status: EngineStatus::Completed,
                findings_count: 1,
                message: None,
            }],
            summary: ScanSummary::from_findings(std::slice::from_ref(&finding)),
            findings: vec![finding],
            diagnostics: vec![Diagnostic::warning("test.warning", "warning")],
            dependencies: vec![Dependency {
                ecosystem: "npm".into(),
                name: "example".into(),
                version: "1.0.0".into(),
                direct: true,
                license: Some("MIT".into()),
                manifest_path: Some("package-lock.json".into()),
                advisory_ids: vec!["GHSA-xxxx".into()],
            }],
            metadata: BTreeMap::from([("advisory_status".into(), "fresh".into())]),
            limitations: ScanReport::default_limitations(),
        };
        let mut redacted = report.clone();
        redacted.redact_in_place(&Redactor::new());
        let json = serde_json::to_string(&redacted).unwrap();
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(json.contains("[REDACTED:aws_access_key:"));
        let roundtrip: ScanReport = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.schema_version, SCHEMA_VERSION);
        assert_eq!(roundtrip.findings.len(), 1);
        assert_eq!(roundtrip.summary.total, 1);
        assert_eq!(roundtrip.summary.high, 1);
    }

    #[test]
    fn lifecycle_transitions_are_bounded() {
        assert!(ScanStatus::Queued.can_transition_to(ScanStatus::Running));
        assert!(ScanStatus::Running.can_transition_to(ScanStatus::Completed));
        assert!(ScanStatus::Running.can_transition_to(ScanStatus::Cancelled));
        assert!(!ScanStatus::Completed.can_transition_to(ScanStatus::Running));
        assert!(!ScanStatus::Failed.can_transition_to(ScanStatus::Completed));
        assert!(ScanStatus::Cancelled.is_terminal());
        assert!(!ScanStatus::Running.is_terminal());
    }

    #[test]
    fn findings_sort_by_severity_then_deterministic_keys() {
        let mut rule = sample_rule();
        rule.id = "RSS-TEST-001".into();
        let mut low = Finding::from_rule(
            &rule,
            Location::file("b.rs", None),
            Evidence::new("low"),
            None,
        );
        low.severity = Severity::Low;
        let mut high_rule = sample_rule();
        high_rule.id = "RSS-TEST-002".into();
        high_rule.severity = Severity::Critical;
        let critical = Finding::from_rule(
            &high_rule,
            Location::file("a.rs", None),
            Evidence::new("critical"),
            None,
        );
        let mut report = ScanReport {
            schema_version: SCHEMA_VERSION.into(),
            scan_id: "scan-sort".into(),
            tool: ToolInfo::default(),
            target: ScanTarget::repository("fixture"),
            status: ScanStatus::Completed,
            started_at: String::new(),
            completed_at: String::new(),
            duration_ms: 0,
            engines: Vec::new(),
            summary: ScanSummary::default(),
            findings: vec![low, critical],
            diagnostics: Vec::new(),
            dependencies: Vec::new(),
            metadata: BTreeMap::new(),
            limitations: Vec::new(),
        };
        report.sort_findings();
        assert_eq!(report.findings[0].severity, Severity::Critical);
    }
}
