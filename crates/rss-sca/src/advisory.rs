//! OSV advisory data model and deterministic package/version matching.
//!
//! The structures are a tolerant subset of the OSV schema sufficient for
//! Cargo and npm advisory matching. Unknown fields are ignored. Matching only
//! uses explicit affected version lists and `SEMVER` ranges; other range types
//! are reported explicitly by the caller.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use rss_core::model::Severity;

use crate::inventory::Ecosystem;
use crate::version::{range_intervals, AffectedInterval, IntervalEnd, SemVer};

/// Maximum advisory identifier length accepted from the remote source.
pub const MAX_ADVISORY_ID_LEN: usize = 128;

/// Maximum advisory summary length retained in evidence.
pub const MAX_SUMMARY_CHARS: usize = 500;

/// Tolerant representation of an OSV vulnerability record.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OsvAdvisory {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub modified: Option<String>,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub withdrawn: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub severity: Vec<OsvSeverity>,
    #[serde(default)]
    pub affected: Vec<OsvAffected>,
    #[serde(default)]
    pub references: Vec<OsvReference>,
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
}

/// OSV severity vector entry (not evaluated numerically by this release).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvSeverity {
    #[serde(rename = "type", default)]
    pub severity_type: String,
    #[serde(default)]
    pub score: String,
}

/// OSV affected package entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OsvAffected {
    #[serde(default)]
    pub package: OsvPackage,
    #[serde(default)]
    pub severity: Vec<OsvSeverity>,
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub ecosystem_specific: Option<serde_json::Value>,
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
}

/// OSV package identity inside an affected entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvPackage {
    #[serde(default)]
    pub ecosystem: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub purl: Option<String>,
}

/// OSV affected range.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvRange {
    #[serde(rename = "type", default)]
    pub range_type: String,
    #[serde(default)]
    pub events: Vec<BTreeMap<String, String>>,
}

/// OSV advisory reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvReference {
    #[serde(rename = "type", default)]
    pub reference_type: String,
    #[serde(default)]
    pub url: String,
}

/// Evidence extracted from an advisory match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryMatch {
    pub advisory_id: String,
    pub severity: Severity,
    pub severity_source: String,
    pub affected_ranges: Vec<String>,
    pub fixed_versions: Vec<String>,
    pub remediation_version: Option<String>,
    pub aliases: Vec<String>,
    pub summary: Option<String>,
    pub references: Vec<String>,
    pub advisory_modified: Option<String>,
    pub advisory_published: Option<String>,
}

/// Result of evaluating one advisory against one package version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdvisoryEvaluation {
    pub matched: Option<AdvisoryMatch>,
    pub withdrawn: bool,
    pub unsupported_range_types: BTreeSet<String>,
    pub unparseable_ranges: bool,
    pub unparseable_installed_version: bool,
}

/// Validate an advisory identifier before using it in URLs or cache keys.
pub fn is_valid_advisory_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ADVISORY_ID_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

/// Map an OSV severity label to a finding severity.
pub fn severity_from_label(label: &str) -> Option<Severity> {
    match label.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "moderate" | "medium" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "none" | "info" | "informational" => Some(Severity::Informational),
        _ => None,
    }
}

/// Normalize advisory summary text for evidence (`None` when empty).
pub fn sanitize_summary(summary: &str) -> Option<String> {
    let mut cleaned = String::new();
    let mut last_space = false;
    for character in summary.chars() {
        let mapped = if character.is_control() || character.is_whitespace() {
            ' '
        } else {
            character
        };
        if mapped == ' ' {
            if !cleaned.is_empty() && !last_space {
                cleaned.push(' ');
            }
            last_space = true;
        } else {
            cleaned.push(mapped);
            last_space = false;
        }
        if cleaned.chars().count() >= MAX_SUMMARY_CHARS {
            break;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn severity_from_value(value: Option<&serde_json::Value>) -> Option<Severity> {
    let label = value?.as_object()?.get("severity")?.as_str()?;
    severity_from_label(label)
}

fn sanitize_references(references: &[OsvReference]) -> Vec<String> {
    let mut output = Vec::new();
    for reference in references {
        if output.len() >= 5 {
            break;
        }
        let raw = reference.url.trim();
        if raw.len() > 2_048 || raw.chars().any(char::is_control) {
            continue;
        }
        let Ok(parsed) = url::Url::parse(raw) else {
            continue;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            continue;
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            continue;
        }
        let normalized = parsed.to_string();
        if !output.contains(&normalized) {
            output.push(normalized);
        }
    }
    output
}

fn sanitize_aliases(aliases: &[String]) -> Vec<String> {
    let mut output = Vec::new();
    for alias in aliases {
        if output.len() >= 20 {
            break;
        }
        let trimmed = alias.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.chars().any(char::is_control)
            || output.iter().any(|existing: &String| existing == trimmed)
        {
            continue;
        }
        output.push(trimmed.to_string());
    }
    output
}

fn version_equals(candidate: &str, installed_raw: &str, installed: Option<&SemVer>) -> bool {
    if candidate.trim() == installed_raw.trim() {
        return true;
    }
    match (SemVer::parse(candidate), installed) {
        (Some(left), Some(right)) => &left == right,
        _ => false,
    }
}

fn describe_versions(versions: &[String]) -> String {
    if versions.is_empty() {
        return "listed versions: (empty)".to_string();
    }
    let shown = versions
        .iter()
        .take(5)
        .map(|value| value.trim())
        .collect::<Vec<_>>()
        .join(", ");
    if versions.len() > 5 {
        format!(
            "listed versions: {shown} (+{} more)",
            versions.len().saturating_sub(5)
        )
    } else {
        format!("listed versions: {shown}")
    }
}

/// Evaluate whether `advisory` affects the exact package name and version.
pub fn evaluate_advisory(
    ecosystem: Ecosystem,
    package_name: &str,
    installed_version: &str,
    advisory: &OsvAdvisory,
) -> AdvisoryEvaluation {
    let mut evaluation = AdvisoryEvaluation::default();
    if advisory
        .withdrawn
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
    {
        evaluation.withdrawn = true;
        return evaluation;
    }

    let osv_ecosystem = ecosystem.osv_name();
    let installed = SemVer::parse(installed_version);
    let mut matched_ranges: BTreeSet<String> = BTreeSet::new();
    let mut fixed_candidates: BTreeMap<SemVer, String> = BTreeMap::new();
    let mut matched_any = false;
    let mut matched_severity: Option<Severity> = None;

    for affected in &advisory.affected {
        if !affected
            .package
            .ecosystem
            .eq_ignore_ascii_case(osv_ecosystem)
            || affected.package.name != package_name
        {
            continue;
        }

        let mut entry_matched = false;
        let mut explicit_match = false;
        if affected
            .versions
            .iter()
            .any(|candidate| version_equals(candidate, installed_version, installed.as_ref()))
        {
            explicit_match = true;
            entry_matched = true;
            matched_ranges.insert(describe_versions(&affected.versions));
        }

        let mut matched_interval_fixed = false;
        for range in &affected.ranges {
            let range_type = range.range_type.trim().to_ascii_uppercase();
            if range_type != "SEMVER" {
                evaluation
                    .unsupported_range_types
                    .insert(if range_type.is_empty() {
                        "(missing)".to_string()
                    } else {
                        range_type
                    });
                continue;
            }
            let intervals = range_intervals(&range.events);
            if intervals.is_empty() {
                if !range.events.is_empty() {
                    evaluation.unparseable_ranges = true;
                }
                continue;
            }
            let Some(installed_semver) = installed.as_ref() else {
                evaluation.unparseable_installed_version = true;
                continue;
            };
            let matching_intervals: Vec<&AffectedInterval> = intervals
                .iter()
                .filter(|interval| interval.contains(installed_semver))
                .collect();
            if matching_intervals.is_empty() {
                continue;
            }
            entry_matched = true;
            for interval in matching_intervals {
                let description = interval.describe();
                if let Some(IntervalEnd::Fixed(fixed)) = &interval.end {
                    if fixed > installed_semver {
                        fixed_candidates.insert(fixed.clone(), fixed.to_string());
                        matched_interval_fixed = true;
                    }
                }
                matched_ranges.insert(description);
            }
        }

        if explicit_match && !matched_interval_fixed {
            if let Some(installed_semver) = installed.as_ref() {
                for range in &affected.ranges {
                    if !range.range_type.trim().eq_ignore_ascii_case("SEMVER") {
                        continue;
                    }
                    for event in &range.events {
                        if let Some(fixed_text) = event.get("fixed") {
                            if let Some(fixed) = SemVer::parse(fixed_text) {
                                if &fixed > installed_semver {
                                    fixed_candidates.insert(fixed.clone(), fixed.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        if entry_matched {
            matched_any = true;
            if matched_severity.is_none() {
                matched_severity = severity_from_value(affected.database_specific.as_ref())
                    .or_else(|| severity_from_value(affected.ecosystem_specific.as_ref()));
            }
        }
    }

    if !matched_any {
        return evaluation;
    }

    let (severity, severity_source) = if let Some(severity) = matched_severity {
        (
            severity,
            "advisory database_specific/ecosystem_specific severity".to_string(),
        )
    } else if let Some(severity) = severity_from_value(advisory.database_specific.as_ref()) {
        (severity, "advisory database_specific severity".to_string())
    } else {
        (
            Severity::Medium,
            "default medium (no published severity label)".to_string(),
        )
    };

    let fixed_versions: Vec<String> = fixed_candidates.into_values().collect();
    let remediation_version = fixed_versions.first().cloned();
    let advisory_id = advisory.id.trim().to_string();
    evaluation.matched = Some(AdvisoryMatch {
        advisory_id,
        severity,
        severity_source,
        affected_ranges: matched_ranges.into_iter().collect(),
        fixed_versions,
        remediation_version,
        aliases: sanitize_aliases(&advisory.aliases),
        summary: advisory.summary.as_deref().and_then(sanitize_summary),
        references: sanitize_references(&advisory.references),
        advisory_modified: advisory
            .modified
            .as_ref()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        advisory_published: advisory
            .published
            .as_ref()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
    });
    evaluation
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn advisory(value: serde_json::Value) -> OsvAdvisory {
        serde_json::from_value(value).expect("valid advisory fixture")
    }

    fn convert_advisory(value: serde_json::Value) -> OsvAdvisory {
        advisory(value)
    }

    fn ghsa_fixture() -> OsvAdvisory {
        advisory(json!({
            "id": "GHSA-test-1234-abcd",
            "modified": "2026-01-02T03:04:05Z",
            "published": "2025-12-01T00:00:00Z",
            "summary": "Test advisory for synthetic fixture package",
            "aliases": ["CVE-2025-0001"],
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {
                    "package": {"ecosystem": "crates.io", "name": "fixture-crate"},
                    "ranges": [{
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.2.4"}
                        ]
                    }],
                    "versions": ["0.9.0"]
                },
                {
                    "package": {"ecosystem": "crates.io", "name": "other-crate"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]
                }
            ],
            "references": [
                {"type": "ADVISORY", "url": "https://example.test/advisories/GHSA-test-1234-abcd"}
            ]
        }))
    }

    #[test]
    fn matches_affected_semver_range_and_extracts_remediation() {
        let advisory = ghsa_fixture();
        let result = evaluate_advisory(Ecosystem::Cargo, "fixture-crate", "1.2.3", &advisory);
        let matched = result.matched.expect("vulnerable version matches");
        assert_eq!(matched.advisory_id, "GHSA-test-1234-abcd");
        assert_eq!(matched.severity, Severity::High);
        assert_eq!(
            matched.affected_ranges,
            vec![">= 0.0.0, < 1.2.4".to_string()]
        );
        assert_eq!(matched.fixed_versions, vec!["1.2.4".to_string()]);
        assert_eq!(matched.remediation_version.as_deref(), Some("1.2.4"));
        assert_eq!(matched.aliases, vec!["CVE-2025-0001".to_string()]);
        assert_eq!(matched.references.len(), 1);
    }

    #[test]
    fn does_not_match_fixed_or_unrelated_versions_or_packages() {
        let advisory = ghsa_fixture();
        assert!(
            evaluate_advisory(Ecosystem::Cargo, "fixture-crate", "1.2.4", &advisory)
                .matched
                .is_none()
        );
        assert!(
            evaluate_advisory(Ecosystem::Cargo, "fixture-crate", "2.0.0", &advisory)
                .matched
                .is_none()
        );
        assert!(
            evaluate_advisory(Ecosystem::Cargo, "missing-crate", "1.0.0", &advisory)
                .matched
                .is_none()
        );
        assert!(
            evaluate_advisory(Ecosystem::Npm, "fixture-crate", "1.0.0", &advisory)
                .matched
                .is_none()
        );
    }

    #[test]
    fn matches_explicit_version_list_and_zero_range() {
        let advisory = ghsa_fixture();
        let listed = evaluate_advisory(Ecosystem::Cargo, "fixture-crate", "0.9.0", &advisory);
        let matched = listed.matched.expect("explicit version matches");
        assert!(matched
            .affected_ranges
            .iter()
            .any(|range| range.starts_with("listed versions:")));

        let zero = convert_advisory(json!({
            "id": "OSV-TEST-1",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "@scope/demo"},
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"last_affected": "1.5.0"}]
                }]
            }]
        }));
        let result = evaluate_advisory(Ecosystem::Npm, "@scope/demo", "1.5.0", &zero);
        let matched = result.matched.expect("last_affected is inclusive");
        assert_eq!(matched.severity, Severity::Medium);
        assert!(matched.severity_source.contains("default medium"));
        assert!(matched.fixed_versions.is_empty());
        assert!(matched.remediation_version.is_none());
        assert!(
            evaluate_advisory(Ecosystem::Npm, "@scope/demo", "1.5.1", &zero)
                .matched
                .is_none()
        );
    }

    #[test]
    fn withdrawn_advisories_are_never_matched() {
        let mut advisory = ghsa_fixture();
        advisory.withdrawn = Some("2026-02-01T00:00:00Z".into());
        let result = evaluate_advisory(Ecosystem::Cargo, "fixture-crate", "1.0.0", &advisory);
        assert!(result.withdrawn);
        assert!(result.matched.is_none());
    }

    #[test]
    fn unsupported_range_types_and_bad_versions_are_reported() {
        let unsupported = advisory(json!({
            "id": "OSV-GIT-1",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "demo"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}]
            }]
        }));
        let result = evaluate_advisory(Ecosystem::Npm, "demo", "1.0.0", &unsupported);
        assert!(result.matched.is_none());
        assert!(result.unsupported_range_types.contains("GIT"));

        let bad_range = advisory(json!({
            "id": "OSV-BAD-1",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "demo"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "not-semver"}]}]
            }]
        }));
        let result = evaluate_advisory(Ecosystem::Npm, "demo", "1.0.0", &bad_range);
        assert!(result.unparseable_ranges);
        assert!(result.matched.is_none());

        let range = advisory(json!({
            "id": "OSV-BAD-2",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "demo"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]
            }]
        }));
        let result = evaluate_advisory(Ecosystem::Npm, "demo", "not-a-version", &range);
        assert!(result.unparseable_installed_version);
        assert!(result.matched.is_none());
    }

    #[test]
    fn references_and_identifiers_are_validated() {
        assert!(is_valid_advisory_id("GHSA-abcd-1234-efgh"));
        assert!(is_valid_advisory_id("ALSA-2024:1234"));
        assert!(!is_valid_advisory_id(""));
        assert!(!is_valid_advisory_id("../../etc/passwd"));
        assert!(!is_valid_advisory_id("has space"));
        let advisory = advisory(json!({
            "id": "OSV-URL-1",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "demo"},
                "versions": ["1.0.0"]
            }],
            "references": [
                {"url": "javascript:alert(1)"},
                {"url": "https://user:pass@example.test/leak"},
                {"url": "https://example.test/good"}
            ]
        }));
        let matched = evaluate_advisory(Ecosystem::Npm, "demo", "1.0.0", &advisory)
            .matched
            .unwrap();
        assert_eq!(
            matched.references,
            vec!["https://example.test/good".to_string()]
        );
    }
}
