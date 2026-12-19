//! Secret detection rules, metadata and compiled pattern matchers.
//!
//! Every released rule has stable metadata and explicit positive/negative test
//! fixtures. Patterns are deterministic regular expressions evaluated against
//! each line. The entropy heuristic is a separate, optional rule with
//! documented thresholds.

use std::sync::OnceLock;

use regex::Regex;
use rss_core::model::{Confidence, FindingCategory, RuleCatalog, RuleMetadata, Severity};

use crate::engine::MatcherKind;

/// Stable engine name used in findings, diagnostics and rule metadata.
pub const ENGINE_NAME: &str = "secrets";

/// Rule version assigned to every rule in this release.
pub const RULE_VERSION: &str = "1.0.0";

/// Stable rule identifier constants.
pub mod ids {
    pub const AWS_ACCESS_KEY: &str = "RSS-SECRET-001";
    pub const GITHUB_TOKEN: &str = "RSS-SECRET-002";
    pub const GITHUB_PAT: &str = "RSS-SECRET-003";
    pub const GITLAB_TOKEN: &str = "RSS-SECRET-004";
    pub const SLACK_TOKEN: &str = "RSS-SECRET-005";
    pub const STRIPE_LIVE_KEY: &str = "RSS-SECRET-006";
    pub const GOOGLE_API_KEY: &str = "RSS-SECRET-007";
    pub const JWT: &str = "RSS-SECRET-008";
    pub const PRIVATE_KEY: &str = "RSS-SECRET-009";
    pub const BEARER_TOKEN: &str = "RSS-SECRET-010";
    pub const SECRET_ASSIGNMENT: &str = "RSS-SECRET-011";
    pub const HIGH_ENTROPY_STRING: &str = "RSS-SECRET-012";
}

/// Definition of one shipped rule, including sample fixtures used by rule tests.
#[derive(Debug, Clone)]
pub struct RuleDefinition {
    pub metadata: RuleMetadata,
    pub kind: MatcherKind,
    pub pattern: &'static str,
    /// Synthetic positive sample that must trigger `metadata.id`.
    pub positive_fixture: &'static str,
    /// Synthetic negative lookalikes that must not trigger `metadata.id`.
    pub negative_fixtures: &'static [&'static str],
}

impl RuleDefinition {
    pub fn id(&self) -> &str {
        &self.metadata.id
    }
}

/// Build the documented rule definitions in stable identifier order.
pub fn rule_definitions() -> Vec<RuleDefinition> {
    vec![
        RuleDefinition {
            metadata: base_rule(
                ids::AWS_ACCESS_KEY,
                "AWS access key identifier exposed",
                Severity::Critical,
                Confidence::High,
                "Detects long-lived or temporary AWS access key identifiers (AKIA/ASIA) in repository content.",
                "Revoke the exposed access key in AWS IAM immediately and rotate any credentials that relied on it. Move credentials to a secret manager or environment injection and remove them from version history.",
                &["aws", "credential"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            positive_fixture: "aws_access_key_id=AKIAIOSFODNN7EXAMPLE",
            negative_fixtures: &[
                "aws_access_key_id=AKIA1234NOTAKEY",
                "example_access_key=AKIAIOSFODNN7EXAMPLE_SHORT",
                "text AKIA lowercase 1234567890",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::GITHUB_TOKEN,
                "GitHub token exposed",
                Severity::Critical,
                Confidence::High,
                "Detects GitHub personal access, OAuth, user, server and refresh tokens with ghp/gho/ghu/ghs/ghr prefixes.",
                "Revoke the exposed token in GitHub settings, issue a replacement with minimal scopes, and audit token usage. Remove the token from source and history.",
                &["github", "credential"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b",
            positive_fixture: "github_token = \"ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD\"",
            negative_fixtures: &[
                "github_token = \"ghp_short\"",
                "github_token = \"ghp_1234567890abcdefghijklmnopqrstuv\"",
                "ordinary identifier ghs_ is not a token",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::GITHUB_PAT,
                "GitHub fine-grained personal access token exposed",
                Severity::Critical,
                Confidence::High,
                "Detects GitHub fine-grained personal access tokens with the github_pat_ prefix.",
                "Revoke the exposed fine-grained token in GitHub settings, create a narrowly scoped replacement, and remove the old value from source and history.",
                &["github", "credential"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
            positive_fixture: "github_pat_11AAAAAA0bbbbbbbbbbcccccccccccccccccccccccccc",
            negative_fixtures: &[
                "github_pat_short",
                "github_token_11AAAAAA0bbbbbbbbbbcccccccccccccccccccccccccc",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::GITLAB_TOKEN,
                "GitLab token exposed",
                Severity::Critical,
                Confidence::High,
                "Detects GitLab personal, project and group access tokens with the glpat- prefix.",
                "Revoke the token in GitLab user or project settings, rotate dependent automation, and remove it from repository content and history.",
                &["gitlab", "credential"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"\bglpat-[A-Za-z0-9_-]{20,}\b",
            positive_fixture: "glpat-abcdefghijklmnopqrstuvwxyz123456",
            negative_fixtures: &[
                "glpat-short",
                "glpat_abcdefghijklmnopqrstuvwxyz123456",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::SLACK_TOKEN,
                "Slack token exposed",
                Severity::High,
                Confidence::High,
                "Detects Slack API tokens with xoxb, xoxa, xoxp, xoxr or xoxs prefixes.",
                "Revoke the exposed Slack token, issue a least-privilege replacement, and remove it from source and logs.",
                &["slack", "credential"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            positive_fixture: "xoxb-1234567890-abcdefghij",
            negative_fixtures: &["xoxb-short", "xoxz-1234567890-abcdefghij"],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::STRIPE_LIVE_KEY,
                "Stripe live secret key exposed",
                Severity::Critical,
                Confidence::High,
                "Detects Stripe live-mode secret and restricted API keys with sk_live or rk_live prefixes.",
                "Roll the exposed Stripe key immediately in the Stripe dashboard, update deployed secrets, and review recent API activity for unauthorized use.",
                &["stripe", "credential"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b",
            positive_fixture: "sk_live_1234567890abcdefghijklmnop",
            negative_fixtures: &[
                "sk_test_1234567890abcdefghijklmnop",
                "sk_live_short",
                "pk_live_1234567890abcdefghijklmnop",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::GOOGLE_API_KEY,
                "Google API key exposed",
                Severity::High,
                Confidence::High,
                "Detects Google API keys with the AIza prefix and 35 character suffix.",
                "Restrict and rotate the exposed API key in the Google Cloud console, restrict it to required APIs and origins, and remove it from source and history.",
                &["google", "credential"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"\bAIza[0-9A-Za-z_-]{35}\b",
            positive_fixture: "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            negative_fixtures: &[
                "AIzaShortKey1234",
                "AIzaSyA1234567890abcdefghijklmnopqrstuvEXTRA",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::JWT,
                "JSON Web Token exposed",
                Severity::Medium,
                Confidence::Medium,
                "Detects compact JSON Web Tokens with a base64url header, payload and signature segment.",
                "Treat the token as compromised, expire or revoke the session or signing key, and avoid embedding JWTs in source, build artifacts or logs.",
                &["jwt", "token"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            positive_fixture: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuv",
            negative_fixtures: &[
                "eyJhbGciOiJIUzI1NiJ9.short.abcdefghijklmnopqrstuv",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
                "not_a_jwt.abcdefghijklmnop.abcdefghijklmnop",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::PRIVATE_KEY,
                "Private key material exposed",
                Severity::Critical,
                Confidence::High,
                "Detects PEM private key headers for RSA, EC, DSA, OpenSSH, encrypted and generic private keys.",
                "Revoke and rotate the exposed private key, remove it from repository history and artifacts, and load keys from a secret manager or protected runtime path.",
                &["private-key", "credential"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
            positive_fixture: "-----BEGIN RSA PRIVATE KEY-----",
            negative_fixtures: &[
                "-----BEGIN PUBLIC KEY-----",
                "-----BEGIN CERTIFICATE-----",
                "PRIVATE KEY mentioned only as plain documentation text",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::BEARER_TOKEN,
                "Bearer authorization token exposed",
                Severity::Medium,
                Confidence::Medium,
                "Detects hard-coded bearer authorization credentials of 16 or more token characters.",
                "Revoke the bearer token, rotate the issuing credential, and inject authorization headers at runtime instead of storing them in source.",
                &["bearer", "token"],
            ),
            kind: MatcherKind::Pattern,
            pattern: r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}",
            positive_fixture: "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
            negative_fixtures: &[
                "Authorization: Bearer short",
                "Authorization: Bearer <redacted-token-placeholder>",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::SECRET_ASSIGNMENT,
                "Generic secret assigned in source or configuration",
                Severity::Medium,
                Confidence::Medium,
                "Detects secret-like keys (password, token, secret, API key and related names) assigned a non-placeholder literal value of at least 8 characters.",
                "Remove the literal secret from source and configuration files, rotate it, and inject it from an environment or secret manager.",
                &["generic", "credential"],
            ),
            kind: MatcherKind::Assignment,
            pattern: r#"(?i)\b([a-z0-9_-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key))\b\s*[:=]\s*(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})'|([A-Za-z0-9_+/=-]{8,}))"#,
            positive_fixture: "DATABASE_PASSWORD=\"synthetic-password-8f3k2\"",
            negative_fixtures: &[
                "password = \"changeme\"",
                "password = \"correct horse battery staple\"",
                "API_KEY = \"${API_KEY}\"",
                "secret = get_secret()",
                "api_key = config.secret",
                "TOKEN=ALL_UPPERCASE_REFERENCE",
                "password = \"short\"",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::HIGH_ENTROPY_STRING,
                "High-entropy secret-like string exposed",
                Severity::Medium,
                Confidence::Medium,
                "Detects quoted ASCII token-like string literals meeting the configured minimum length and Shannon entropy threshold with mixed character classes. Files classified as manifests and lockfiles are excluded to avoid package integrity hashes.",
                "If the string is a credential, revoke it and move it to a secret manager. If it is benign high-entropy data, disable rule RSS-SECRET-012 or exclude the path with a visible configuration warning.",
                &["entropy", "heuristic", "credential"],
            ),
            kind: MatcherKind::Entropy,
            pattern: r#""([^"\\\r\n]{8,})"|'([^'\\\r\n]{8,})'|`([^`\\\r\n]{8,})`"#,
            positive_fixture: "let opaque: &str = \"Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE\";",
            negative_fixtures: &[
                "let url = \"https://example.com/some/path/to/resource?x=1\";",
                "let message = \"this is a human readable sentence without secrets\";",
                "let hex_hash = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\";",
                "let repeated = \"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\";",
                "let short_value = \"Xk9mQ2vR7pL4wT8nB3\";",
                "let placeholder = \"changeme-changeme-changeme\";",
            ],
        },
    ]
}

fn base_rule(
    id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    description: &str,
    remediation: &str,
    tags: &[&str],
) -> RuleMetadata {
    let mut metadata = RuleMetadata::new(
        id,
        title,
        FindingCategory::Secret,
        severity,
        confidence,
        description,
        remediation,
    )
    .with_engine(ENGINE_NAME)
    .with_rule_version(RULE_VERSION);
    for tag in tags {
        metadata = metadata.with_tag(*tag);
    }
    metadata
}

/// Compiled rule set shared by detection and metadata queries.
#[derive(Debug)]
pub(crate) struct RuleSet {
    pub rules: Vec<CompiledRule>,
    pub catalog: RuleCatalog,
}

/// A rule definition paired with its compiled matcher.
#[derive(Debug)]
pub(crate) struct CompiledRule {
    pub metadata: RuleMetadata,
    pub kind: MatcherKind,
    pub regex: Regex,
}

static RULE_SET: OnceLock<RuleSet> = OnceLock::new();

pub(crate) fn compiled_rule_set() -> &'static RuleSet {
    RULE_SET.get_or_init(|| {
        let definitions = rule_definitions();
        let rules: Vec<CompiledRule> = definitions
            .iter()
            .map(|definition| CompiledRule {
                metadata: definition.metadata.clone(),
                kind: definition.kind,
                regex: Regex::new(definition.pattern)
                    .expect("built-in secret detection regex must compile"),
            })
            .collect();
        let catalog = RuleCatalog::new(rules.iter().map(|rule| rule.metadata.clone()).collect());
        RuleSet { rules, catalog }
    })
}

/// Shipped rule metadata in stable identifier order.
pub fn rules() -> Vec<RuleMetadata> {
    compiled_rule_set()
        .rules
        .iter()
        .map(|rule| rule.metadata.clone())
        .collect()
}

/// Versioned rule catalogue for reports, APIs and documentation checks.
pub fn rule_catalog() -> RuleCatalog {
    compiled_rule_set().catalog.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_validates_and_ids_are_unique() {
        let catalog = rule_catalog();
        catalog.validate().unwrap();
        assert_eq!(catalog.rules.len(), 12);
        assert_eq!(
            catalog.rule_set_version,
            rss_core::version::RULE_SET_VERSION
        );
        for rule in &catalog.rules {
            assert_eq!(rule.category, FindingCategory::Secret);
            assert_eq!(rule.engine, ENGINE_NAME);
            assert_eq!(rule.rule_version, RULE_VERSION);
            assert!(!rule.description.is_empty());
            assert!(!rule.remediation.is_empty());
        }
    }

    #[test]
    fn every_definition_has_samples() {
        for definition in rule_definitions() {
            assert!(!definition.positive_fixture.is_empty());
            assert!(!definition.negative_fixtures.is_empty());
        }
    }
}
