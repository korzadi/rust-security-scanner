//! Finding filters driven by `[policy]` configuration.
//!
//! Filters decide which findings count toward the CI exit policy. They never
//! remove findings from reports: reports stay complete so triage information
//! is never hidden by configuration.

use std::collections::{BTreeSet, HashSet};

use rss_core::config::PolicyConfig;
use rss_core::error::{Result, RssError};
use rss_core::model::{Confidence, Finding, FindingCategory, FindingStatus, Severity};

/// A compiled finding filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingFilter {
    min_confidence: Confidence,
    ignore_rules: BTreeSet<String>,
    ignore_paths: Vec<String>,
    only_categories: Option<HashSet<FindingCategory>>,
    ignore_statuses: HashSet<FindingStatus>,
}

impl FindingFilter {
    /// Compile the `[policy]` configuration. Unknown values are rejected by
    /// configuration validation before this point.
    pub fn from_config(policy: &PolicyConfig) -> Result<Self> {
        let min_confidence = policy
            .min_confidence
            .parse::<Confidence>()
            .map_err(|_| RssError::Config("policy.min_confidence is invalid".into()))?;
        let only_categories =
            if policy.only_categories.is_empty() {
                None
            } else {
                let mut categories = HashSet::new();
                for value in &policy.only_categories {
                    categories.insert(value.parse::<FindingCategory>().map_err(|_| {
                        RssError::Config("policy.only_categories is invalid".into())
                    })?);
                }
                Some(categories)
            };
        let mut ignore_statuses = HashSet::new();
        for value in &policy.ignore_statuses {
            ignore_statuses.insert(
                value
                    .parse::<FindingStatus>()
                    .map_err(|_| RssError::Config("policy.ignore_statuses is invalid".into()))?,
            );
        }
        Ok(Self {
            min_confidence,
            ignore_rules: policy.ignore_rules.iter().cloned().collect(),
            ignore_paths: policy.ignore_paths.clone(),
            only_categories,
            ignore_statuses,
        })
    }

    /// Whether the finding counts toward the exit policy.
    pub fn applies(&self, finding: &Finding) -> bool {
        if finding.confidence < self.min_confidence {
            return false;
        }
        if self.ignore_rules.contains(&finding.rule_id) {
            return false;
        }
        if self.ignore_statuses.contains(&finding.status) {
            return false;
        }
        if let Some(categories) = &self.only_categories {
            if !categories.contains(&finding.category) {
                return false;
            }
        }
        if let Some(path) = finding.location.path() {
            if self
                .ignore_paths
                .iter()
                .any(|pattern| glob_match(pattern, path))
            {
                return false;
            }
        }
        true
    }
}

/// Minimal glob matching: `*` matches any sequence (including `/`) and `?`
/// matches exactly one character; everything else is literal.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_inner(pattern.as_bytes(), text.as_bytes())
}

fn glob_match_inner(pattern: &[u8], text: &[u8]) -> bool {
    match (pattern.first(), text.first()) {
        (None, None) => true,
        (Some(b'*'), _) => {
            glob_match_inner(&pattern[1..], text)
                || (!text.is_empty() && glob_match_inner(pattern, &text[1..]))
        }
        (Some(b'?'), Some(_)) => glob_match_inner(&pattern[1..], &text[1..]),
        (Some(p), Some(t)) if p == t => glob_match_inner(&pattern[1..], &text[1..]),
        _ => false,
    }
}

/// Severity threshold for the CI exit policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailThreshold {
    /// Never fail on findings.
    None,
    /// Fail when at least one filtered finding is at or above this severity.
    AtLeast(Severity),
}

impl FailThreshold {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(FailThreshold::None),
            other => Ok(FailThreshold::AtLeast(other.parse::<Severity>().map_err(
                |_| RssError::Config("policy.fail_on is invalid".into()),
            )?)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rss_core::model::{Evidence, Location};

    fn finding(
        rule_id: &str,
        severity: Severity,
        confidence: Confidence,
        category: FindingCategory,
        path: Option<&str>,
    ) -> Finding {
        let rule = rss_core::model::RuleMetadata::new(
            rule_id,
            "Title",
            category,
            severity,
            confidence,
            "Description",
            "Remediation",
        )
        .with_engine("test");
        let location = match path {
            Some(path) => Location::file(path, Some(1)),
            None => Location::url("https://example.test/"),
        };
        Finding::from_rule(&rule, location, Evidence::new("evidence"), None)
    }

    fn filter() -> FindingFilter {
        FindingFilter::from_config(&PolicyConfig::default()).unwrap()
    }

    #[test]
    fn default_policy_accepts_high_confidence_findings() {
        let f = filter();
        let finding = finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::High,
            FindingCategory::Sast,
            Some("src/lib.rs"),
        );
        assert!(f.applies(&finding));
    }

    #[test]
    fn min_confidence_excludes_lower_confidence() {
        let policy = PolicyConfig {
            min_confidence: "medium".into(),
            ..Default::default()
        };
        let f = FindingFilter::from_config(&policy).unwrap();
        let low = finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::Low,
            FindingCategory::Sast,
            Some("src/lib.rs"),
        );
        assert!(!f.applies(&low));
        let medium = finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::Medium,
            FindingCategory::Sast,
            Some("src/lib.rs"),
        );
        assert!(f.applies(&medium));
    }

    #[test]
    fn ignore_rules_and_statuses_are_respected() {
        let policy = PolicyConfig {
            ignore_rules: vec!["RSS-TEST-001".into()],
            ..Default::default()
        };
        let f = FindingFilter::from_config(&policy).unwrap();
        assert!(!f.applies(&finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::High,
            FindingCategory::Sast,
            Some("src/lib.rs")
        )));

        let policy = PolicyConfig {
            ignore_statuses: vec!["accepted".into()],
            ..Default::default()
        };
        let f = FindingFilter::from_config(&policy).unwrap();
        let mut accepted = finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::High,
            FindingCategory::Sast,
            Some("src/lib.rs"),
        );
        accepted.status = FindingStatus::Accepted;
        assert!(!f.applies(&accepted));
    }

    #[test]
    fn ignore_paths_use_globs_and_require_paths() {
        let policy = PolicyConfig {
            ignore_paths: vec!["vendor/*".into()],
            ..Default::default()
        };
        let f = FindingFilter::from_config(&policy).unwrap();
        assert!(!f.applies(&finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::High,
            FindingCategory::Sast,
            Some("vendor/lib/lib.rs")
        )));
        assert!(f.applies(&finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::High,
            FindingCategory::Sast,
            Some("src/lib.rs")
        )));
        // URL findings have no path; path filters must not hide them.
        assert!(f.applies(&finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::High,
            FindingCategory::Dast,
            None
        )));
    }

    #[test]
    fn only_categories_narrows_scope() {
        let policy = PolicyConfig {
            only_categories: vec!["dast".into()],
            ..Default::default()
        };
        let f = FindingFilter::from_config(&policy).unwrap();
        assert!(f.applies(&finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::High,
            FindingCategory::Dast,
            Some("src/lib.rs")
        )));
        assert!(!f.applies(&finding(
            "RSS-TEST-001",
            Severity::High,
            Confidence::High,
            FindingCategory::Sast,
            Some("src/lib.rs")
        )));
    }

    #[test]
    fn glob_semantics() {
        assert!(glob_match("*", "anything/at/all"));
        assert!(glob_match("src/*.rs", "src/main.rs"));
        assert!(glob_match("src/*.rs", "src/deep/main.rs"));
        assert!(glob_match("vendor/*", "vendor/deep/nested/file.rs"));
        assert!(!glob_match("src/*.rs", "other/main.rs"));
        assert!(glob_match("f?o", "foo"));
        assert!(!glob_match("f?o", "fooo"));
        assert!(glob_match("exact", "exact"));
    }

    #[test]
    fn fail_threshold_parses_and_orders() {
        assert_eq!(FailThreshold::parse("none").unwrap(), FailThreshold::None);
        assert_eq!(
            FailThreshold::parse("high").unwrap(),
            FailThreshold::AtLeast(Severity::High)
        );
        assert_eq!(
            FailThreshold::parse("CRITICAL").unwrap(),
            FailThreshold::AtLeast(Severity::Critical)
        );
        assert!(FailThreshold::parse("bogus").is_err());
    }
}
