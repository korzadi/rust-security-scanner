//! SARIF 2.1.0 export.
//!
//! Renders a redacted `ScanReport` as a SARIF 2.1.0 log that GitHub code
//! scanning and compatible consumers accept. All dynamic text passes through
//! the exporter verbatim into JSON strings (JSON string escaping handles
//! hostile content); file paths are converted to URI references with
//! percent-encoding so untrusted filenames cannot break the document.

use std::collections::BTreeMap;

use serde::Serialize;

use rss_core::model::{Finding, Location, ScanReport, ScanStatus, Severity};

/// SARIF schema referenced by exported documents.
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// SARIF format version emitted by this exporter.
pub const SARIF_VERSION: &str = "2.1.0";
/// Tool name recorded in the driver.
pub const TOOL_NAME: &str = "Rust Security Scanner";

/// A complete SARIF 2.1.0 log for one scan report.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub invocations: Vec<SarifInvocation>,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    pub information_uri: String,
    #[serde(rename = "rules")]
    pub rules: Vec<SarifRule>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifInvocation {
    #[serde(rename = "executionSuccessful")]
    pub execution_successful: bool,
    #[serde(rename = "endTimeUtc", skip_serializing_if = "Option::is_none")]
    pub end_time_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(rename = "fullDescription")]
    pub full_description: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    pub default_configuration: SarifRuleConfiguration,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help_uri: Option<String>,
    pub properties: SarifRuleProperties,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifRuleConfiguration {
    pub level: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifRuleProperties {
    pub category: String,
    pub confidence: String,
    #[serde(rename = "ruleVersion")]
    pub rule_version: String,
    pub engine: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub level: String,
    pub message: SarifMessage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints")]
    pub partial_fingerprints: BTreeMap<String, String>,
    pub properties: SarifResultProperties,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifRegion {
    #[serde(rename = "startLine", skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SarifResultProperties {
    pub category: String,
    pub confidence: String,
    pub severity: String,
    #[serde(rename = "rssFindingId")]
    pub rss_finding_id: String,
}

/// Map an RSS severity to a SARIF level.
pub fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Informational => "note",
    }
}

/// Percent-encode a file path or URL into a URI reference. Unreserved
/// characters and `/` are kept; backslashes become `/`; everything else
/// (spaces, quotes, control and non-ASCII characters) is UTF-8
/// percent-encoded.
pub fn uri_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.replace('\\', "/").bytes() {
        let keep =
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~' | b':');
        if keep {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn rule_name(finding: &Finding) -> String {
    // SARIF rule names are identifiers; derive a stable PascalCase-ish name
    // from the stable rule id (RSS-SAST-001 -> RSS_SAST_001).
    finding
        .rule_id
        .chars()
        .map(|c| if c == '-' { '_' } else { c })
        .collect()
}

/// Render the scan report as a SARIF log. The report is expected to be
/// redacted already; the exporter performs no additional redaction.
pub fn render(report: &ScanReport) -> SarifLog {
    let mut rules: BTreeMap<String, SarifRule> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());
    for finding in &report.findings {
        rules
            .entry(finding.rule_id.clone())
            .or_insert_with(|| SarifRule {
                id: finding.rule_id.clone(),
                name: rule_name(finding),
                short_description: SarifMessage {
                    text: finding.title.clone(),
                },
                full_description: SarifMessage {
                    text: finding.description.clone(),
                },
                default_configuration: SarifRuleConfiguration {
                    level: sarif_level(finding.severity).to_string(),
                },
                help_uri: finding.references.first().cloned(),
                properties: SarifRuleProperties {
                    category: finding.category.to_string(),
                    confidence: finding.confidence.to_string(),
                    rule_version: finding.rule_version.clone(),
                    engine: finding.engine_version.clone(),
                },
            });
        results.push(SarifResult {
            rule_id: finding.rule_id.clone(),
            level: sarif_level(finding.severity).to_string(),
            message: SarifMessage {
                text: format!("{}: {}", finding.title, finding.evidence.summary),
            },
            locations: sarif_locations(&finding.location),
            partial_fingerprints: {
                let mut fingerprints = BTreeMap::new();
                fingerprints.insert("rssFindingId/v1".to_string(), finding.id.clone());
                if let Some(fingerprint) = finding.evidence.attributes.get("fingerprint") {
                    fingerprints.insert("rssSecretFingerprint/v1".to_string(), fingerprint.clone());
                }
                fingerprints
            },
            properties: SarifResultProperties {
                category: finding.category.to_string(),
                confidence: finding.confidence.to_string(),
                severity: finding.severity.to_string(),
                rss_finding_id: finding.id.clone(),
            },
        });
    }

    SarifLog {
        schema: SARIF_SCHEMA.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: TOOL_NAME.to_string(),
                    version: report.tool.version.clone(),
                    information_uri: "https://github.com/korzadi/rust-security-scanner".to_string(),
                    rules: rules.into_values().collect(),
                },
            },
            invocations: vec![SarifInvocation {
                execution_successful: matches!(
                    report.status,
                    ScanStatus::Completed | ScanStatus::CompletedWithErrors
                ),
                end_time_utc: Some(report.completed_at.clone()),
            }],
            results,
        }],
    }
}

fn sarif_locations(location: &Location) -> Vec<SarifLocation> {
    match location {
        Location::File {
            path, start_line, ..
        } => {
            vec![location_with(uri_encode(path), *start_line)]
        }
        Location::Url { url } => vec![location_with(uri_encode(url), None)],
        Location::Package { manifest_path, .. } => match manifest_path {
            Some(path) => vec![location_with(uri_encode(path), None)],
            None => Vec::new(),
        },
        Location::Other { .. } => Vec::new(),
    }
}

fn location_with(uri: String, start_line: Option<u32>) -> SarifLocation {
    SarifLocation {
        physical_location: SarifPhysicalLocation {
            artifact_location: SarifArtifactLocation { uri },
            region: start_line.map(|line| SarifRegion {
                start_line: Some(line),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use rss_core::model::{ScanSummary, ToolInfo};

    fn empty_report() -> ScanReport {
        ScanReport {
            schema_version: rss_core::version::SCHEMA_VERSION.to_string(),
            scan_id: "scan-test".into(),
            tool: ToolInfo::default(),
            target: rss_core::ScanTarget::repository("fixture"),
            status: ScanStatus::Completed,
            started_at: "2026-01-01T00:00:00Z".into(),
            completed_at: "2026-01-01T00:00:01Z".into(),
            duration_ms: 1_000,
            engines: Vec::new(),
            summary: ScanSummary::default(),
            findings: Vec::new(),
            diagnostics: Vec::new(),
            dependencies: Vec::new(),
            metadata: std::collections::BTreeMap::new(),
            limitations: Vec::new(),
        }
    }

    use super::*;
    use rss_core::model::{Confidence, Evidence, FindingCategory};

    fn finding(path: &str, line: Option<u32>) -> Finding {
        let rule = test_rule();
        let mut finding = Finding::from_rule(
            &rule,
            Location::File {
                path: path.to_string(),
                start_line: line,
                end_line: line,
                column: None,
            },
            Evidence::new("synthetic evidence"),
            None,
        );
        finding.ensure_timestamps("2026-01-01T00:00:00Z");
        finding
    }

    fn test_rule() -> rss_core::model::RuleMetadata {
        rss_core::model::RuleMetadata::new(
            "RSS-TEST-001",
            "Synthetic rule",
            FindingCategory::Sast,
            Severity::High,
            Confidence::High,
            "Synthetic description",
            "Synthetic remediation",
        )
        .with_engine("test")
    }

    #[test]
    fn levels_map_to_sarif_scale() {
        assert_eq!(sarif_level(Severity::Critical), "error");
        assert_eq!(sarif_level(Severity::High), "error");
        assert_eq!(sarif_level(Severity::Medium), "warning");
        assert_eq!(sarif_level(Severity::Low), "note");
        assert_eq!(sarif_level(Severity::Informational), "note");
    }

    #[test]
    fn uri_encoding_escapes_hostile_paths() {
        assert_eq!(uri_encode("src/lib.rs"), "src/lib.rs");
        assert_eq!(uri_encode("my file.rs"), "my%20file.rs");
        assert_eq!(uri_encode("quote\"file.rs"), "quote%22file.rs");
        assert_eq!(uri_encode("<script>.rs"), "%3Cscript%3E.rs");
        assert_eq!(uri_encode("back\\slash.rs"), "back/slash.rs");
        assert_eq!(uri_encode("café.rs"), "caf%C3%A9.rs");
        assert_eq!(uri_encode("ctrl\x01char.rs"), "ctrl%01char.rs");
    }

    #[test]
    fn sarif_document_is_valid_and_complete() {
        let log = render(&fixture_report());
        assert_eq!(log.version, "2.1.0");
        assert_eq!(log.runs.len(), 1);
        let run = &log.runs[0];
        assert_eq!(run.tool.driver.name, TOOL_NAME);
        assert_eq!(run.results.len(), 2);
        assert_eq!(run.tool.driver.rules.len(), 1);
        let rule = &run.tool.driver.rules[0];
        assert_eq!(rule.id, "RSS-TEST-001");
        assert_eq!(rule.default_configuration.level, "error");
        let result = &run.results[0];
        assert_eq!(result.rule_id, "RSS-TEST-001");
        assert_eq!(result.level, "error");
        assert!(result.locations[0]
            .physical_location
            .artifact_location
            .uri
            .starts_with("src/"));
        assert_eq!(
            result.partial_fingerprints.get("rssFindingId/v1"),
            Some(&result.properties.rss_finding_id)
        );
        assert!(run.invocations[0].execution_successful);
    }

    #[test]
    fn sarif_json_has_stable_required_fields() {
        let json = serde_json::to_string(&render(&fixture_report())).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["$schema"], SARIF_SCHEMA);
        assert_eq!(value["version"], "2.1.0");
        let result = &value["runs"][0]["results"][0];
        for field in ["ruleId", "level", "message", "partialFingerprints"] {
            assert!(result.get(field).is_some(), "missing {field}");
        }
        assert_eq!(result["level"], "error");
        assert_eq!(
            value["runs"][0]["tool"]["driver"]["rules"][0]["id"],
            "RSS-TEST-001"
        );
    }

    #[test]
    fn failed_scans_mark_invocation_unsuccessful() {
        let mut report = fixture_report();
        report.status = ScanStatus::Failed;
        let log = render(&report);
        assert!(!log.runs[0].invocations[0].execution_successful);
    }

    #[test]
    fn rendering_is_deterministic() {
        let first = serde_json::to_string(&render(&fixture_report())).unwrap();
        let second = serde_json::to_string(&render(&fixture_report())).unwrap();
        assert_eq!(first, second);
    }

    fn fixture_report() -> ScanReport {
        let mut report = empty_report();
        report.status = ScanStatus::Completed;
        report.findings = vec![
            finding("src/lib.rs", Some(12)),
            finding("weird \"path\" <>&.rs", None),
        ];
        report
    }
}
