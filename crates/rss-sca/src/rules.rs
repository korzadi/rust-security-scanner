//! SCA rule metadata, stable identifiers and rule catalogue.

use std::sync::OnceLock;

use rss_core::model::{Confidence, FindingCategory, RuleCatalog, RuleMetadata, Severity};

/// Stable engine name for SCA findings and metadata.
pub const ENGINE_NAME: &str = "sca";

/// Rule version assigned to every SCA rule in this release.
pub const RULE_VERSION: &str = "1.0.0";

/// Stable SCA rule identifiers.
pub mod ids {
    pub const CRITICAL: &str = "RSS-SCA-001";
    pub const HIGH: &str = "RSS-SCA-002";
    pub const MEDIUM: &str = "RSS-SCA-003";
    pub const LOW: &str = "RSS-SCA-004";
    pub const INFORMATIONAL: &str = "RSS-SCA-005";
}

fn rule(
    id: &str,
    title: &str,
    severity: Severity,
    severity_label: &str,
    confidence: Confidence,
) -> RuleMetadata {
    RuleMetadata::new(
        id,
        title,
        FindingCategory::Sca,
        severity,
        confidence,
        format!(
            "Matches an installed Cargo or npm dependency version against an OSV advisory whose affected package, ecosystem and SEMVER range or explicit version list include that version. Severity is {severity_label}, taken from the advisory's published severity bucket when available and otherwise defaulting per documented rules. Confidence is high because matching requires exact package identity plus version-range evidence, but the advisory data source may be stale or incomplete."
        ),
        "Upgrade the affected package to a fixed version listed in the advisory (or the lowest listed fixed version above the installed version), regenerate the lockfile, rerun the scan, and deploy the update. If no fixed version is available, apply the vendor mitigation, evaluate compensating controls, or replace the dependency.",
    )
    .with_engine(ENGINE_NAME)
    .with_rule_version(RULE_VERSION)
    .with_reference("https://osv.dev/")
    .with_reference("https://ossf.github.io/osv-schema/")
    .with_tag("sca")
    .with_tag("dependency")
    .with_tag("vulnerability")
    .with_tag("severity-rationale")
    .with_tag(severity_label)
}

fn definitions() -> Vec<RuleMetadata> {
    vec![
        rule(
            ids::CRITICAL,
            "Vulnerable dependency with critical advisory",
            Severity::Critical,
            "critical",
            Confidence::High,
        ),
        rule(
            ids::HIGH,
            "Vulnerable dependency with high advisory",
            Severity::High,
            "high",
            Confidence::High,
        ),
        rule(
            ids::MEDIUM,
            "Vulnerable dependency with medium advisory",
            Severity::Medium,
            "medium",
            Confidence::High,
        ),
        rule(
            ids::LOW,
            "Vulnerable dependency with low advisory",
            Severity::Low,
            "low",
            Confidence::High,
        ),
        rule(
            ids::INFORMATIONAL,
            "Vulnerable dependency with informational advisory",
            Severity::Informational,
            "informational",
            Confidence::High,
        ),
    ]
}

struct RuleSet {
    rules: Vec<RuleMetadata>,
    catalog: RuleCatalog,
}

static RULE_SET: OnceLock<RuleSet> = OnceLock::new();

fn rule_set() -> &'static RuleSet {
    RULE_SET.get_or_init(|| {
        let rules = definitions();
        let catalog = RuleCatalog::new(rules.clone());
        RuleSet { rules, catalog }
    })
}

/// Shipped SCA rule metadata in stable identifier order.
pub fn rules() -> Vec<RuleMetadata> {
    rule_set().rules.clone()
}

/// Versioned SCA rule catalogue.
pub fn rule_catalog() -> RuleCatalog {
    rule_set().catalog.clone()
}

/// Rule metadata for an advisory severity bucket.
pub fn metadata_for_severity(severity: Severity) -> RuleMetadata {
    let id = match severity {
        Severity::Critical => ids::CRITICAL,
        Severity::High => ids::HIGH,
        Severity::Medium => ids::MEDIUM,
        Severity::Low => ids::LOW,
        Severity::Informational => ids::INFORMATIONAL,
    };
    rule_set()
        .rules
        .iter()
        .find(|rule| rule.id == id)
        .cloned()
        .expect("severity bucket must have a defined SCA rule")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_validates_with_unique_ordered_rules() {
        let catalog = rule_catalog();
        catalog.validate().unwrap();
        assert_eq!(catalog.rules.len(), 5);
        assert_eq!(
            catalog.rule_set_version,
            rss_core::version::RULE_SET_VERSION
        );
        for (index, rule) in catalog.rules.iter().enumerate() {
            assert_eq!(rule.category, FindingCategory::Sca);
            assert_eq!(rule.engine, ENGINE_NAME);
            assert_eq!(rule.rule_version, RULE_VERSION);
            assert_eq!(rule.confidence, Confidence::High);
            if index > 0 {
                assert!(catalog.rules[index - 1].id < rule.id);
            }
        }
    }

    #[test]
    fn severity_mapping_selects_distinct_rules() {
        assert_eq!(metadata_for_severity(Severity::Critical).id, ids::CRITICAL);
        assert_eq!(metadata_for_severity(Severity::High).id, ids::HIGH);
        assert_eq!(metadata_for_severity(Severity::Medium).id, ids::MEDIUM);
        assert_eq!(metadata_for_severity(Severity::Low).id, ids::LOW);
        assert_eq!(
            metadata_for_severity(Severity::Informational).id,
            ids::INFORMATIONAL
        );
        for severity in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Informational,
        ] {
            let rule = metadata_for_severity(severity);
            assert_eq!(rule.severity, severity);
        }
    }
}
