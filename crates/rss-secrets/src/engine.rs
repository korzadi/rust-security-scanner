//! Deterministic secret detection engine.
//!
//! The engine never places raw secret values in findings, diagnostics or
//! metadata. Evidence contains only redacted descriptions, locations, rule
//! metadata and truncated SHA-256 fingerprints for correlation.

use std::collections::BTreeSet;

use async_trait::async_trait;
use regex::RegexSet;
use rss_core::config::SecretsConfig;
use rss_core::context::{ScanContext, ScanTarget};
use rss_core::engine::{Engine, EngineOutput, ScanInput};
use rss_core::error::{Result, RssError};
use rss_core::model::{Diagnostic, Evidence, Finding, Location, RuleMetadata};
use rss_core::redact::Redactor;
use rss_core::repository::{DiscoveredFileKind, SourceFile};

use crate::rules::{self, compiled_rule_set, CompiledRule, ENGINE_NAME};

/// Maximum length of a quoted literal considered by the entropy heuristic.
pub const MAX_ENTROPY_CANDIDATE_LEN: usize = 4_096;

/// Minimum number of distinct characters for an entropy candidate.
pub const MIN_ENTROPY_DISTINCT_CHARS: usize = 10;

/// Engine limitations included in every scan report when this engine runs.
pub const SECRET_LIMITATIONS: &str = "Secret detection runs deterministic patterns plus an optional entropy heuristic; it cannot prove a repository is free of secrets.\n\
Secret pattern coverage is limited to the documented rule catalogue; unsupported provider formats and custom encoding are not detected.\n\
The entropy heuristic evaluates quoted ASCII token-like strings in source and text files only, excludes manifests and lockfiles, and is controlled by secrets.entropy_enabled, entropy_min_length and entropy_threshold.\n\
Findings never include raw secret values: only rule metadata, file/line/column location and a truncated SHA-256 fingerprint are reported.\n\
Binary, non-UTF-8, oversized, excluded or skipped files are not analyzed; see discovery and exclusion diagnostics.\n\
Deterministic rules can produce false positives and false negatives; every finding must be reviewed before revocation or rotation decisions.";

/// Matcher behavior for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatcherKind {
    /// Match the full regex match as one secret value.
    Pattern,
    /// Match a secret-like assignment and inspect the captured literal value.
    Assignment,
    /// Match quoted literals and evaluate the entropy heuristic.
    Entropy,
}

impl MatcherKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pattern => "pattern",
            Self::Assignment => "assignment_pattern",
            Self::Entropy => "entropy_heuristic",
        }
    }
}

/// Deterministic secret detection engine.
#[derive(Debug, Clone, Copy, Default)]
pub struct SecretsEngine;

impl SecretsEngine {
    pub fn new() -> Self {
        Self
    }

    /// Shipped rule metadata.
    pub fn rules(&self) -> Vec<RuleMetadata> {
        rules::rules()
    }
}

#[async_trait]
impl Engine for SecretsEngine {
    fn name(&self) -> &'static str {
        ENGINE_NAME
    }

    fn description(&self) -> &'static str {
        "Deterministic credential patterns, generic secret assignments and an optional high-entropy string heuristic."
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        rules::rules()
    }

    fn applies_to(&self, target: &ScanTarget) -> bool {
        target.is_repository()
    }

    async fn analyze(&self, ctx: &ScanContext, input: &ScanInput) -> Result<EngineOutput> {
        ctx.checkpoint()?;
        let snapshot = input.snapshot().ok_or_else(|| {
            RssError::InvalidInput("secrets engine requires a repository snapshot".into())
        })?;
        let config = &ctx.config.secrets;
        let redactor = ctx.redactor();
        let rule_set = compiled_rule_set();
        let mut output = EngineOutput::new();

        let known_ids: BTreeSet<&str> = rule_set
            .rules
            .iter()
            .map(|rule| rule.metadata.id.as_str())
            .collect();
        let mut excluded_rules: BTreeSet<&str> = BTreeSet::new();
        for configured in &config.exclusions {
            if known_ids.contains(configured.as_str()) {
                excluded_rules.insert(configured.as_str());
            } else {
                output.diagnostics.push(
                    Diagnostic::warning(
                        "secrets.unknown_exclusion",
                        format!(
                            "configured secret rule exclusion '{}' is not a known rule identifier and was ignored",
                            redactor.redact_text(configured)
                        ),
                    )
                    .with_engine(ENGINE_NAME),
                );
            }
        }
        if !excluded_rules.is_empty() {
            let listed = excluded_rules
                .iter()
                .copied()
                .collect::<Vec<_>>()
                .join(", ");
            output.diagnostics.push(
                Diagnostic::warning(
                    "secrets.exclusions_configured",
                    format!("configured secret rule exclusions are active: {listed}"),
                )
                .with_engine(ENGINE_NAME),
            );
        }
        if !config.entropy_enabled {
            output.diagnostics.push(
                Diagnostic::info(
                    "secrets.entropy_disabled",
                    "the high-entropy string heuristic is disabled by configuration",
                )
                .with_engine(ENGINE_NAME),
            );
        }
        let path_excludes = build_path_excludes(&config.exclude_paths)?;

        let mut files_scanned = 0usize;
        let mut excluded_files = 0usize;
        let mut findings = Vec::new();
        let mut files_scanned_for_entropy = 0usize;

        for file in &snapshot.files {
            ctx.checkpoint()?;
            if path_excludes.is_match(&file.relative_path) {
                excluded_files += 1;
                continue;
            }
            files_scanned += 1;
            if entropy_file_kind_allowed(file.kind) {
                files_scanned_for_entropy += 1;
            }
            let file_findings = detect_in_text(
                &file.relative_path,
                &file.content,
                file.kind,
                config,
                &excluded_rules,
                &mut || ctx.checkpoint(),
            )?;
            findings.extend(file_findings);
        }

        if excluded_files > 0 {
            output.diagnostics.push(
                Diagnostic::warning(
                    "secrets.paths_excluded",
                    format!(
                        "{excluded_files} file(s) were excluded from secret analysis by secrets.exclude_paths"
                    ),
                )
                .with_engine(ENGINE_NAME),
            );
        }

        let rules_evaluated = rule_set
            .rules
            .iter()
            .filter(|rule| !excluded_rules.contains(rule.metadata.id.as_str()))
            .count();
        output = output
            .with_metadata("secrets.rules_evaluated", rules_evaluated.to_string())
            .with_metadata("secrets.files_scanned", files_scanned.to_string())
            .with_metadata(
                "secrets.files_entropy_eligible",
                files_scanned_for_entropy.to_string(),
            )
            .with_metadata("secrets.excluded_files", excluded_files.to_string())
            .with_metadata(
                "secrets.entropy_enabled",
                config.entropy_enabled.to_string(),
            )
            .with_metadata("limitations", SECRET_LIMITATIONS.to_string())
            .with_metadata(
                "secrets.rule_set_version",
                rss_core::version::RULE_SET_VERSION,
            );
        output.findings = findings;
        Ok(output)
    }
}

fn entropy_file_kind_allowed(kind: DiscoveredFileKind) -> bool {
    matches!(
        kind,
        DiscoveredFileKind::Source
            | DiscoveredFileKind::OtherText
            | DiscoveredFileKind::UnsupportedSource
    )
}

fn build_path_excludes(patterns: &[String]) -> Result<RegexSet> {
    let regexes: Vec<String> = patterns
        .iter()
        .map(|pattern| rss_core::discovery::glob_to_regex(pattern))
        .collect();
    RegexSet::new(regexes)
        .map_err(|err| RssError::Config(format!("invalid secrets.exclude_paths pattern: {err}")))
}

/// A line-local candidate before overlap resolution and finding construction.
#[derive(Debug)]
struct Candidate {
    rule_index: usize,
    start: usize,
    end: usize,
    line: u32,
    column: u32,
    value: String,
    priority: u8,
}

fn priority(kind: MatcherKind) -> u8 {
    match kind {
        MatcherKind::Pattern => 100,
        MatcherKind::Assignment => 50,
        MatcherKind::Entropy => 20,
    }
}

/// Detect findings in one file without exposing matched values.
pub(crate) fn detect_in_text(
    relative_path: &str,
    content: &str,
    file_kind: DiscoveredFileKind,
    config: &SecretsConfig,
    excluded_rules: &BTreeSet<&str>,
    checkpoint: &mut dyn FnMut() -> Result<()>,
) -> Result<Vec<Finding>> {
    let rule_set = compiled_rule_set();
    let redactor = Redactor::new();
    let mut findings = Vec::new();

    for (line_index, line) in content.lines().enumerate() {
        checkpoint()?;
        let line_number = u32::try_from(line_index + 1).unwrap_or(u32::MAX);
        let mut candidates: Vec<Candidate> = Vec::new();

        for (rule_index, rule) in rule_set.rules.iter().enumerate() {
            if excluded_rules.contains(rule.metadata.id.as_str()) {
                continue;
            }
            if rule.kind == MatcherKind::Entropy && !entropy_file_kind_allowed(file_kind) {
                continue;
            }
            collect_line_candidates(rule_index, rule, line, line_number, config, &mut candidates);
        }

        candidates.sort_by(|left, right| {
            right
                .priority
                .cmp(&left.priority)
                .then_with(|| left.start.cmp(&right.start))
                .then_with(|| left.end.cmp(&right.end))
                .then_with(|| {
                    rule_set.rules[left.rule_index]
                        .metadata
                        .id
                        .cmp(&rule_set.rules[right.rule_index].metadata.id)
                })
        });

        let mut selected: Vec<Candidate> = Vec::new();
        for candidate in candidates {
            let overlaps = selected
                .iter()
                .any(|existing| candidate.start < existing.end && candidate.end > existing.start);
            if !overlaps {
                selected.push(candidate);
            }
        }
        selected.sort_by(|left, right| {
            left.start
                .cmp(&right.start)
                .then_with(|| left.end.cmp(&right.end))
                .then_with(|| {
                    rule_set.rules[left.rule_index]
                        .metadata
                        .id
                        .cmp(&rule_set.rules[right.rule_index].metadata.id)
                })
        });

        for candidate in selected {
            let rule = &rule_set.rules[candidate.rule_index];
            let fingerprint = redactor.fingerprint(&candidate.value);
            let location = Location::File {
                path: relative_path.to_string(),
                start_line: Some(candidate.line),
                end_line: Some(candidate.line),
                column: Some(candidate.column),
            };
            let evidence = Evidence::new(format!(
                "Detected {}; the raw value is withheld and represented only by a truncated fingerprint.",
                rule.metadata.title
            ))
            .with_attribute("fingerprint", fingerprint.clone())
            .with_attribute("detection", rule.kind.as_str())
            .with_attribute("rule_version", rule.metadata.rule_version.clone());
            let finding =
                Finding::from_rule(&rule.metadata, location, evidence, Some(&fingerprint));
            findings.push(finding);
        }
    }

    Ok(findings)
}

fn collect_line_candidates(
    rule_index: usize,
    rule: &CompiledRule,
    line: &str,
    line_number: u32,
    config: &SecretsConfig,
    candidates: &mut Vec<Candidate>,
) {
    match rule.kind {
        MatcherKind::Pattern => {
            for matched in rule.regex.find_iter(line) {
                if matched.as_str().is_empty() {
                    continue;
                }
                let column = column_at(line, matched.start());
                candidates.push(Candidate {
                    rule_index,
                    start: matched.start(),
                    end: matched.end(),
                    line: line_number,
                    column,
                    value: matched.as_str().to_string(),
                    priority: priority(rule.kind),
                });
            }
        }
        MatcherKind::Assignment => {
            for captures in rule.regex.captures_iter(line) {
                let Some(whole) = captures.get(0) else {
                    continue;
                };
                let value = if let Some(group) = captures.get(2) {
                    (group.as_str(), true)
                } else if let Some(group) = captures.get(3) {
                    (group.as_str(), true)
                } else if let Some(group) = captures.get(4) {
                    (group.as_str(), false)
                } else {
                    continue;
                };
                let (value, quoted) = value;
                if !quoted && has_expression_continuation(line, whole.end()) {
                    continue;
                }
                if value.chars().any(char::is_whitespace) || looks_like_placeholder(value) {
                    continue;
                }
                if !quoted && is_uppercase_reference(value) {
                    continue;
                }
                let column = column_at(line, whole.start());
                candidates.push(Candidate {
                    rule_index,
                    start: whole.start(),
                    end: whole.end(),
                    line: line_number,
                    column,
                    value: value.to_string(),
                    priority: priority(rule.kind),
                });
            }
        }
        MatcherKind::Entropy => {
            if !config.entropy_enabled {
                return;
            }
            for captures in rule.regex.captures_iter(line) {
                let Some(whole) = captures.get(0) else {
                    continue;
                };
                let Some(group) = captures
                    .get(1)
                    .or_else(|| captures.get(2))
                    .or_else(|| captures.get(3))
                else {
                    continue;
                };
                let value = group.as_str();
                if !is_entropy_candidate(value, config) {
                    continue;
                }
                let column = column_at(line, group.start());
                candidates.push(Candidate {
                    rule_index,
                    start: whole.start(),
                    end: whole.end(),
                    line: line_number,
                    column,
                    value: value.to_string(),
                    priority: priority(rule.kind),
                });
            }
        }
    }
}

/// Returns true when an unquoted assignment value is immediately followed by
/// syntax that indicates an expression, member access, index or call rather
/// than a literal secret (for example `config.secret` or `get_secret()`).
fn has_expression_continuation(line: &str, end: usize) -> bool {
    let Some(next) = line.get(end..).and_then(|rest| rest.chars().next()) else {
        return false;
    };
    next.is_ascii_alphanumeric()
        || matches!(
            next,
            '_' | '+' | '/' | '=' | '.' | ',' | ';' | ':' | '(' | '[' | '-'
        )
}

fn column_at(line: &str, byte_offset: usize) -> u32 {
    let clamped = byte_offset.min(line.len());
    let characters = line
        .get(..clamped)
        .map(|prefix| prefix.chars().count())
        .unwrap_or(clamped);
    u32::try_from(characters + 1).unwrap_or(u32::MAX)
}

/// Filter obvious placeholders, references and template expressions.
fn looks_like_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("[redacted")
        || lower.starts_with("${")
        || lower.starts_with("{{")
        || lower.starts_with('<')
        || lower.starts_with("$")
        || lower.starts_with('%')
    {
        return true;
    }
    if lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("replace_me")
        || lower.contains("replace-me")
        || lower.contains("replaceme")
        || lower.contains("your_")
        || lower.contains("your-")
        || lower.contains("dummy")
        || lower.contains("example")
        || lower.contains("sample")
        || lower.contains("not_a_secret")
        || lower.contains("not-a-secret")
        || lower.starts_with("process.env")
        || lower.starts_with("os.environ")
        || lower.starts_with("std::env")
        || lower.starts_with("system.getenv")
        || lower.starts_with("getenv")
    {
        return true;
    }
    let distinct: BTreeSet<char> = value.chars().collect();
    distinct.len() <= 2
}

fn is_uppercase_reference(value: &str) -> bool {
    value
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Whether a quoted literal satisfies the documented entropy heuristic.
pub(crate) fn is_entropy_candidate(value: &str, config: &SecretsConfig) -> bool {
    if !config.entropy_enabled {
        return false;
    }
    let length = value.chars().count();
    if length < config.entropy_min_length || length > MAX_ENTROPY_CANDIDATE_LEN {
        return false;
    }
    if !value.is_ascii()
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-')
        })
    {
        return false;
    }
    let has_lower = value.bytes().any(|byte| byte.is_ascii_lowercase());
    let has_upper = value.bytes().any(|byte| byte.is_ascii_uppercase());
    let has_digit = value.bytes().any(|byte| byte.is_ascii_digit());
    if !(has_lower && has_upper && has_digit) {
        return false;
    }
    let distinct: BTreeSet<char> = value.chars().collect();
    if distinct.len() < MIN_ENTROPY_DISTINCT_CHARS {
        return false;
    }
    if looks_like_placeholder(value) {
        return false;
    }
    shannon_entropy(value) >= config.entropy_threshold
}

/// Shannon entropy in bits per character over ASCII bytes.
pub fn shannon_entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 128];
    let mut total = 0usize;
    for byte in value.bytes() {
        if byte < 128 {
            counts[byte as usize] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

/// Convenience helper used by tests and embedders that already hold a SourceFile.
pub fn scan_source_file(file: &SourceFile, config: &SecretsConfig) -> Result<Vec<Finding>> {
    detect_in_text(
        &file.relative_path,
        &file.content,
        file.kind,
        config,
        &BTreeSet::new(),
        &mut || Ok(()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{ids, rule_definitions, RULE_VERSION};
    use rss_core::cancel::CancellationToken;
    use rss_core::config::Config;
    use rss_core::context::{ScanContext, ScanRequest};
    use rss_core::model::{Confidence, DiagnosticLevel, Severity};
    use rss_core::repository::RepositorySnapshot;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn detect(
        path: &str,
        content: &str,
        kind: DiscoveredFileKind,
        config: &SecretsConfig,
    ) -> Vec<Finding> {
        detect_in_text(
            path,
            content,
            kind,
            config,
            &BTreeSet::new(),
            &mut || Ok(()),
        )
        .unwrap()
    }

    fn rule_ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    fn context(config: Config) -> ScanContext {
        ScanContext::new(
            "scan-secrets-test",
            &ScanRequest::repository("fixture"),
            config,
            CancellationToken::new(),
        )
        .unwrap()
    }

    #[test]
    fn every_rule_has_positive_and_negative_detection() {
        let rule_set = compiled_rule_set();
        for definition in rule_definitions() {
            let rule_id = definition.id();
            // Isolate the rule under test so another rule matching the sample
            // cannot mask a regression in this rule's matcher.
            let only_rule = || {
                let mut set = BTreeSet::new();
                for other in &rule_set.rules {
                    if other.metadata.id != rule_id {
                        set.insert(other.metadata.id.as_str());
                    }
                }
                set
            };
            let config = SecretsConfig::default();
            let positive = detect_in_text(
                "fixture.txt",
                definition.positive_fixture,
                DiscoveredFileKind::OtherText,
                &config,
                &only_rule(),
                &mut || Ok(()),
            )
            .unwrap();
            assert!(
                !positive.is_empty(),
                "rule {rule_id} did not match its positive fixture: {}",
                definition.positive_fixture
            );
            assert!(positive.iter().all(|finding| finding.rule_id == rule_id));

            for negative in definition.negative_fixtures {
                let findings = detect_in_text(
                    "fixture.txt",
                    negative,
                    DiscoveredFileKind::OtherText,
                    &config,
                    &only_rule(),
                    &mut || Ok(()),
                )
                .unwrap();
                assert!(
                    findings.is_empty(),
                    "rule {rule_id} matched negative fixture: {negative}"
                );
            }
        }
    }

    #[test]
    fn metadata_and_severity_are_separated_and_stable() {
        let catalog = rules::rule_catalog();
        catalog.validate().unwrap();
        let metadata: BTreeMap<&str, &RuleMetadata> = catalog
            .rules
            .iter()
            .map(|rule| (rule.id.as_str(), rule))
            .collect();
        assert_eq!(metadata[ids::AWS_ACCESS_KEY].severity, Severity::Critical);
        assert_eq!(metadata[ids::AWS_ACCESS_KEY].confidence, Confidence::High);
        assert_eq!(metadata[ids::JWT].severity, Severity::Medium);
        assert_eq!(metadata[ids::JWT].confidence, Confidence::Medium);
        assert_eq!(metadata[ids::SECRET_ASSIGNMENT].severity, Severity::Medium);
        assert_eq!(
            metadata[ids::HIGH_ENTROPY_STRING].confidence,
            Confidence::Medium
        );
        for rule in &catalog.rules {
            rule.validate().unwrap();
            assert_eq!(rule.rule_version, RULE_VERSION);
        }
    }

    #[test]
    fn strong_pattern_wins_over_overlapping_generic_assignment() {
        let mut content = String::from("github_token = \"ghp_");
        content.push_str("1234567890abcdefghijklmnopqrstuvwxyzABCD");
        content.push_str("\"\n");
        let findings = detect(
            "fixture.txt",
            &content,
            DiscoveredFileKind::OtherText,
            &SecretsConfig::default(),
        );
        assert_eq!(rule_ids(&findings), vec![ids::GITHUB_TOKEN]);
        let finding = &findings[0];
        assert!(finding.evidence.summary.contains("withheld"));
        assert!(finding
            .evidence
            .attributes
            .get("fingerprint")
            .is_some_and(|fp| fp.starts_with("sha256:")));
        assert!(!serde_json::to_string(&finding).unwrap().contains("ghp_"));
    }

    #[test]
    fn generic_assignment_ignores_placeholders_and_variables() {
        let content = "\
password = \"changeme\"
password = \"correct horse battery staple\"
API_KEY = \"${API_KEY}\"
secret = get_secret()
api_key = config.secret
TOKEN=ALL_UPPERCASE_REFERENCE
password = \"short\"
DATABASE_PASSWORD=\"synthetic-password-8f3k2\"
";
        let findings = detect(
            "config.env",
            content,
            DiscoveredFileKind::OtherText,
            &SecretsConfig::default(),
        );
        assert_eq!(rule_ids(&findings), vec![ids::SECRET_ASSIGNMENT]);
        let location = find_location(&findings[0]);
        assert_eq!(location, ("config.env".to_string(), 8, 1));
        let json = serde_json::to_string(&findings).unwrap();
        assert!(!json.contains("synthetic-password-8f3k2"));
    }

    fn find_location(finding: &Finding) -> (String, u32, u32) {
        match &finding.location {
            Location::File {
                path,
                start_line,
                column,
                ..
            } => (path.clone(), start_line.unwrap(), column.unwrap()),
            _ => panic!("expected file location"),
        }
    }

    #[test]
    fn entropy_thresholds_are_enforced() {
        let high = "Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE";
        assert!(shannon_entropy(high) > 4.5);
        let config = SecretsConfig::default();
        assert!(is_entropy_candidate(high, &config));
        assert!(!is_entropy_candidate(
            "Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE",
            &SecretsConfig {
                entropy_enabled: false,
                ..SecretsConfig::default()
            }
        ));
        assert!(!is_entropy_candidate(
            high,
            &SecretsConfig {
                entropy_min_length: high.len() + 1,
                ..SecretsConfig::default()
            }
        ));
        assert!(!is_entropy_candidate(
            high,
            &SecretsConfig {
                entropy_threshold: 6.0,
                ..SecretsConfig::default()
            }
        ));
        // Human strings, URLs, lowercase hex digests and short values are rejected.
        for negative in [
            "this is a human readable string with several words",
            "https://example.com/some/path/resource?x=1",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
            "Xk9mQ2vR7pL4wT8nB3",
        ] {
            assert!(!is_entropy_candidate(negative, &config), "{negative}");
        }
    }

    #[test]
    fn entropy_skips_manifest_and_lockfile_kinds() {
        let content = "let opaque = \"Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE\";";
        let config = SecretsConfig::default();
        let source = detect("src/lib.rs", content, DiscoveredFileKind::Source, &config);
        assert_eq!(rule_ids(&source), vec![ids::HIGH_ENTROPY_STRING]);
        for kind in [
            DiscoveredFileKind::Manifest,
            DiscoveredFileKind::Lockfile,
            DiscoveredFileKind::UnsupportedManifest,
            DiscoveredFileKind::UnsupportedLockfile,
        ] {
            let findings = detect("manifest", content, kind, &config);
            assert!(findings.is_empty(), "entropy must skip {kind:?}");
        }
        let disabled = SecretsConfig {
            entropy_enabled: false,
            ..SecretsConfig::default()
        };
        assert!(detect("src/lib.rs", content, DiscoveredFileKind::Source, &disabled).is_empty());
    }

    #[test]
    fn findings_never_contain_raw_secret_values() {
        let definitions = rule_definitions();
        for definition in &definitions {
            let findings = detect(
                "fixture.txt",
                definition.positive_fixture,
                DiscoveredFileKind::OtherText,
                &SecretsConfig::default(),
            );
            assert!(!findings.is_empty());
            let json = serde_json::to_string(&findings).unwrap();
            // The raw positive fixture contains the secret value; its JSON form
            // must not contain the artifact token from the fixture.
            let tokens: Vec<&str> = definition
                .positive_fixture
                .split(|c: char| c.is_whitespace() || "\"'=:,;()[]{}".contains(c))
                .filter(|token| token.len() >= 12)
                .collect();
            for token in tokens {
                assert!(
                    !json.contains(token),
                    "rule {} leaked raw token in finding JSON: {json}",
                    definition.id()
                );
            }
        }
    }

    #[test]
    fn findings_are_deterministic_and_order_stable() {
        let content = "\
first line AKIAIOSFODNN7EXAMPLE
second line AKIAIOSFODNN7EXAMPLE
glpat-abcdefghijklmnopqrstuvwxyz123456
";
        let config = SecretsConfig::default();
        let first = detect(
            "src/keys.txt",
            content,
            DiscoveredFileKind::OtherText,
            &config,
        );
        let second = detect(
            "src/keys.txt",
            content,
            DiscoveredFileKind::OtherText,
            &config,
        );
        assert_eq!(first, second);
        assert_eq!(
            rule_ids(&first),
            vec![ids::AWS_ACCESS_KEY, ids::AWS_ACCESS_KEY, ids::GITLAB_TOKEN]
        );
        assert_ne!(first[0].id, first[1].id);
        assert_eq!(find_location(&first[0]), ("src/keys.txt".into(), 1, 12));
        assert_eq!(find_location(&first[1]), ("src/keys.txt".into(), 2, 13));
    }

    #[test]
    fn cancellation_is_honored_during_analysis() {
        let context = context(Config::default());
        context.cancellation.cancel();
        let engine = SecretsEngine::new();
        let snapshot = std::sync::Arc::new(RepositorySnapshot::new(PathBuf::from("/tmp/x")));
        let input = ScanInput::repository(snapshot);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime
            .block_on(engine.analyze(&context, &input))
            .unwrap_err();
        assert!(matches!(error, RssError::Cancelled));
    }

    #[tokio::test]
    async fn exclusions_produce_visible_warnings_and_suppress_rule() {
        let mut config = Config::default();
        config.secrets.exclusions = vec![
            ids::AWS_ACCESS_KEY.to_string(),
            "RSS-SECRET-999".to_string(),
            "AKIAIOSFODNN7EXAMPLE".to_string(),
        ];
        config.secrets.exclude_paths = vec!["ignored/**".to_string()];
        config.secrets.entropy_enabled = false;
        let mut snapshot = RepositorySnapshot::new(PathBuf::from("/tmp/fixture"));
        snapshot.files.push(SourceFile::new(
            "src/a.rs",
            "let key = \"AKIAIOSFODNN7EXAMPLE\";\nlet blob = \"Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE\";\n",
            DiscoveredFileKind::Source,
            Some("rust".into()),
            None,
        ));
        snapshot.files.push(SourceFile::new(
            "ignored/b.rs",
            "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD\n",
            DiscoveredFileKind::Source,
            Some("rust".into()),
            None,
        ));
        let ctx = context(config);
        let engine = SecretsEngine::new();
        let input = ScanInput::repository(std::sync::Arc::new(snapshot));
        let output = engine.analyze(&ctx, &input).await.unwrap();
        assert!(output.findings.is_empty());
        assert_eq!(
            output.metadata.get("secrets.excluded_files"),
            Some(&"1".to_string())
        );
        let codes: Vec<&str> = output
            .diagnostics
            .iter()
            .map(|diag| diag.code.as_str())
            .collect();
        assert!(codes.contains(&"secrets.exclusions_configured"));
        assert!(codes.contains(&"secrets.unknown_exclusion"));
        assert!(codes.contains(&"secrets.paths_excluded"));
        assert!(codes.contains(&"secrets.entropy_disabled"));
        let warning = output
            .diagnostics
            .iter()
            .find(|diag| diag.code == "secrets.exclusions_configured")
            .unwrap();
        assert_eq!(warning.level, DiagnosticLevel::Warning);
        assert!(warning.message.contains(ids::AWS_ACCESS_KEY));
        let redacted_warning = output
            .diagnostics
            .iter()
            .find(|diag| {
                diag.code == "secrets.unknown_exclusion"
                    && diag.message.contains("[REDACTED:aws_access_key:")
            })
            .expect("unknown exclusion containing a secret must be redacted, not echoed raw");
        assert!(!redacted_warning.message.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(
            output
                .diagnostics
                .iter()
                .find(|diag| diag.code == "secrets.entropy_disabled")
                .unwrap()
                .level
                == DiagnosticLevel::Info
        );
        let json = serde_json::to_string(&output).unwrap();
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!json.contains("Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE"));
        assert!(!json.contains("1234567890abcdefghijklmnopqrstuvwxyzABCD"));
    }

    #[tokio::test]
    async fn engine_requires_repository_snapshot_and_applies_to_repositories() {
        let engine = SecretsEngine::new();
        assert!(engine.applies_to(&ScanTarget::repository("repo")));
        assert!(!engine.applies_to(&ScanTarget::url("https://example.test")));
        let ctx = context(Config::default());
        let error = engine.analyze(&ctx, &ScanInput::empty()).await.unwrap_err();
        assert!(error.to_string().contains("repository snapshot"));
    }
}
