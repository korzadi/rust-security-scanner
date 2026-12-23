//! CI exit policy evaluation.
//!
//! Combines the finding filter with the `[policy].fail_on` severity
//! threshold to decide whether a scan must fail CI (exit code `1`).

use rss_core::config::PolicyConfig;
use rss_core::error::Result;
use rss_core::model::{Finding, ScanReport};

use crate::filter::{FailThreshold, FindingFilter};

/// Outcome of the CI exit policy for one scan report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyOutcome {
    /// Findings that pass the filter and meet the failure threshold.
    pub failing_findings: Vec<Finding>,
    /// Whether the scan must fail CI.
    pub should_fail: bool,
}

impl PolicyOutcome {
    /// Number of findings that caused the policy failure.
    pub fn failure_count(&self) -> usize {
        self.failing_findings.len()
    }
}

/// Evaluate the configured exit policy against a scan report. Reports keep
/// all findings; only the exit decision is filtered.
pub fn evaluate(report: &ScanReport, policy: &PolicyConfig) -> Result<PolicyOutcome> {
    let threshold = FailThreshold::parse(&policy.fail_on)?;
    let filter = FindingFilter::from_config(policy)?;
    let failing_findings = match threshold {
        FailThreshold::None => Vec::new(),
        FailThreshold::AtLeast(minimum) => report
            .findings
            .iter()
            .filter(|finding| finding.severity >= minimum && filter.applies(finding))
            .cloned()
            .collect(),
    };
    Ok(PolicyOutcome {
        should_fail: !failing_findings.is_empty(),
        failing_findings,
    })
}

#[cfg(test)]
mod tests {
    use rss_core::model::{ScanStatus, ScanSummary, ToolInfo};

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
    use rss_core::model::{Confidence, Evidence, FindingCategory, Location, RuleMetadata};

    fn finding(severity: rss_core::model::Severity, path: &str) -> Finding {
        let rule = RuleMetadata::new(
            "RSS-TEST-001",
            "Title",
            FindingCategory::Sast,
            severity,
            Confidence::High,
            "Description",
            "Remediation",
        )
        .with_engine("test");
        Finding::from_rule(
            &rule,
            Location::file(path, Some(1)),
            Evidence::new("evidence"),
            None,
        )
    }

    fn report(findings: Vec<Finding>) -> ScanReport {
        let mut report = empty_report();
        report.findings = findings;
        report
    }

    #[test]
    fn empty_reports_never_fail() {
        let outcome = evaluate(&report(Vec::new()), &PolicyConfig::default()).unwrap();
        assert!(!outcome.should_fail);
        assert_eq!(outcome.failure_count(), 0);
    }

    #[test]
    fn default_policy_fails_on_high_and_critical_only() {
        let policy = PolicyConfig::default();
        let outcome = evaluate(
            &report(vec![
                finding(rss_core::model::Severity::Medium, "src/a.rs"),
                finding(rss_core::model::Severity::High, "src/b.rs"),
                finding(rss_core::model::Severity::Critical, "src/c.rs"),
            ]),
            &policy,
        )
        .unwrap();
        assert!(outcome.should_fail);
        assert_eq!(outcome.failure_count(), 2);
    }

    #[test]
    fn threshold_none_never_fails() {
        let policy = PolicyConfig {
            fail_on: "none".into(),
            ..Default::default()
        };
        let outcome = evaluate(
            &report(vec![finding(
                rss_core::model::Severity::Critical,
                "src/a.rs",
            )]),
            &policy,
        )
        .unwrap();
        assert!(!outcome.should_fail);
        assert!(outcome.failing_findings.is_empty());
    }

    #[test]
    fn medium_threshold_catches_medium_findings() {
        let policy = PolicyConfig {
            fail_on: "medium".into(),
            ..Default::default()
        };
        let outcome = evaluate(
            &report(vec![finding(rss_core::model::Severity::Medium, "src/a.rs")]),
            &policy,
        )
        .unwrap();
        assert!(outcome.should_fail);
        assert_eq!(outcome.failure_count(), 1);
    }

    #[test]
    fn ignored_rules_do_not_fail_the_build() {
        let policy = PolicyConfig {
            ignore_rules: vec!["RSS-TEST-001".into()],
            ..Default::default()
        };
        let outcome = evaluate(
            &report(vec![finding(
                rss_core::model::Severity::Critical,
                "src/a.rs",
            )]),
            &policy,
        )
        .unwrap();
        assert!(!outcome.should_fail);
    }

    #[test]
    fn ignored_paths_do_not_fail_the_build() {
        let policy = PolicyConfig {
            ignore_paths: vec!["generated/*".into()],
            ..Default::default()
        };
        let outcome = evaluate(
            &report(vec![
                finding(rss_core::model::Severity::Critical, "generated/out.rs"),
                finding(rss_core::model::Severity::Critical, "src/hand.rs"),
            ]),
            &policy,
        )
        .unwrap();
        assert!(outcome.should_fail);
        assert_eq!(outcome.failure_count(), 1);
        assert_eq!(
            outcome.failing_findings[0].location.path(),
            Some("src/hand.rs")
        );
    }

    #[test]
    fn low_confidence_findings_are_excluded_from_policy() {
        let policy = PolicyConfig {
            min_confidence: "high".into(),
            ..Default::default()
        };
        let rule = RuleMetadata::new(
            "RSS-TEST-001",
            "Title",
            FindingCategory::Sast,
            rss_core::model::Severity::Critical,
            Confidence::Low,
            "Description",
            "Remediation",
        )
        .with_engine("test");
        let low_confidence = Finding::from_rule(
            &rule,
            Location::file("src/a.rs", Some(1)),
            Evidence::new("evidence"),
            None,
        );
        let outcome = evaluate(&report(vec![low_confidence]), &policy).unwrap();
        assert!(!outcome.should_fail);
    }
}
