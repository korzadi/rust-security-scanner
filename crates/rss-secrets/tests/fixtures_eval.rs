//! Positive/negative fixture evaluation and end-to-end redaction tests.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rss_core::config::Config;
use rss_core::context::{ScanRequest, ScanTarget};
use rss_core::discover_repository;
use rss_core::engine::Engine;
use rss_core::model::{FindingCategory, Location, ScanReport, ScanStatus};
use rss_core::orchestrator::ScanOrchestrator;
use rss_secrets::rules::ids;
use rss_secrets::SecretsEngine;

const SYNTHETIC_SECRETS: &[&str] = &[
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
    "github_pat_11AAAAAA0bbbbbbbbbbcccccccccccccccccccccccccc",
    "glpat-abcdefghijklmnopqrstuvwxyz123456",
    "xoxb-1234567890-abcdefghij",
    "sk_live_1234567890abcdefghijklmnop",
    "AIzaSyA1234567890abcdefghijklmnopqrstuv",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuv",
    "MIIEowIBAAKCAQEASYNTHETICONLYNOTAKEY000000000000000000000",
    "abcdefghijklmnopqrstuvwxyz012345",
    "synthetic-password-8f3k2",
    "Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE",
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

async fn run_secret_scan(root: &Path, config: Config) -> ScanReport {
    let snapshot = discover_repository(root, &config).expect("fixture discovery must succeed");
    let orchestrator = ScanOrchestrator::new(vec![Arc::new(SecretsEngine::new())]);
    orchestrator
        .run(
            ScanRequest::repository(root.to_string_lossy().to_string()),
            config,
            Some(Arc::new(snapshot)),
            rss_core::CancellationToken::new(),
        )
        .await
        .expect("orchestrated scan must return a report")
}

fn location_path(finding: &rss_core::Finding) -> String {
    match &finding.location {
        Location::File { path, .. } => path.clone(),
        other => panic!("expected file location, got {other:?}"),
    }
}

fn location_line(finding: &rss_core::Finding) -> u32 {
    match &finding.location {
        Location::File { start_line, .. } => start_line.expect("line must be present"),
        other => panic!("expected file location, got {other:?}"),
    }
}

fn assert_no_synthetic_secret(text: &str, context: &str) {
    for secret in SYNTHETIC_SECRETS {
        assert!(
            !text.contains(secret),
            "{context} leaked synthetic secret '{secret}'"
        );
    }
}

#[tokio::test]
async fn positive_corpus_recall_and_precision_are_complete() {
    let expected: [(&str, &str); 12] = [
        ("01_aws_key.txt", ids::AWS_ACCESS_KEY),
        ("02_github_token.txt", ids::GITHUB_TOKEN),
        ("03_github_pat.txt", ids::GITHUB_PAT),
        ("04_gitlab_token.txt", ids::GITLAB_TOKEN),
        ("05_slack_token.txt", ids::SLACK_TOKEN),
        ("06_stripe_live_key.txt", ids::STRIPE_LIVE_KEY),
        ("07_google_api_key.txt", ids::GOOGLE_API_KEY),
        ("08_jwt.txt", ids::JWT),
        ("09_private_key.pem", ids::PRIVATE_KEY),
        ("10_bearer.txt", ids::BEARER_TOKEN),
        ("11_assignment.env", ids::SECRET_ASSIGNMENT),
        ("12_entropy.rs", ids::HIGH_ENTROPY_STRING),
    ];
    let config = Config::default();
    let report = run_secret_scan(&fixture("positive"), config).await;

    assert_eq!(report.status, ScanStatus::Completed);
    assert_eq!(report.schema_version, rss_core::version::SCHEMA_VERSION);
    assert_eq!(report.engines.len(), 1);
    assert_eq!(report.engines[0].engine, "secrets");
    assert_eq!(report.summary.total, expected.len());
    assert_eq!(report.summary.critical, 6);
    assert_eq!(report.summary.high, 2);
    assert_eq!(report.summary.medium, 4);
    assert!(report
        .findings
        .iter()
        .all(|finding| finding.category == FindingCategory::Secret));
    assert!(report.findings.iter().all(|finding| {
        finding.engine_version == rss_core::version::ENGINE_VERSION
            && finding.rule_version == "1.0.0"
            && !finding.first_seen.is_empty()
            && !finding.last_seen.is_empty()
    }));

    let actual: BTreeSet<(String, String)> = report
        .findings
        .iter()
        .map(|finding| (location_path(finding), finding.rule_id.clone()))
        .collect();
    let expected_set: BTreeSet<(String, String)> = expected
        .iter()
        .map(|(file, rule)| ((*file).to_string(), (*rule).to_string()))
        .collect();
    assert_eq!(actual, expected_set);
    for finding in &report.findings {
        assert_eq!(location_line(finding), 1, "fixture secrets are on line 1");
        let fingerprint = finding
            .evidence
            .attributes
            .get("fingerprint")
            .expect("findings must carry a fingerprint");
        assert!(fingerprint.starts_with("sha256:"));
        assert!(!finding.evidence.snippets.iter().any(|snippet| {
            SYNTHETIC_SECRETS
                .iter()
                .any(|secret| snippet.contains(secret))
        }));
        assert!(finding.evidence.summary.contains("withheld"));
    }
    assert!(report
        .limitations
        .iter()
        .any(|line| line.contains("cannot prove a repository is free of secrets")));
    assert_eq!(
        report.metadata.get("secrets.rules_evaluated"),
        Some(&"12".to_string())
    );
    assert_eq!(
        report.metadata.get("secrets.rule_set_version"),
        Some(&rss_core::version::RULE_SET_VERSION.to_string())
    );

    let json = serde_json::to_string_pretty(&report).unwrap();
    assert_no_synthetic_secret(&json, "positive-corpus report JSON");
    assert!(json.contains("[REDACTED:") || json.contains("sha256:"));
    // Location and rule remain actionable without the secret value.
    assert!(json.contains("01_aws_key.txt"));
    assert!(json.contains(ids::AWS_ACCESS_KEY));

    let true_positives = actual.intersection(&expected_set).count();
    let false_positives = report.findings.len() - true_positives;
    let false_negatives = expected_set.len() - true_positives;
    println!(
        "secret-eval positive: expected={} detected={} true_positives={} false_positives={} false_negatives={} precision={:.3} recall={:.3}",
        expected_set.len(),
        report.findings.len(),
        true_positives,
        false_positives,
        false_negatives,
        true_positives as f64 / report.findings.len() as f64,
        true_positives as f64 / expected_set.len() as f64
    );
    assert_eq!(false_positives, 0);
    assert_eq!(false_negatives, 0);
}

#[tokio::test]
async fn negative_corpus_has_zero_false_positives() {
    let root = fixture("negative");
    let config = Config::default();
    let snapshot = discover_repository(&root, &config).unwrap();
    assert!(
        snapshot.files.len() >= 8,
        "negative corpus must cover source, docs, env and metadata files"
    );
    assert!(snapshot
        .files
        .iter()
        .any(|file| file.relative_path == "package-lock.json"
            && file.kind == rss_core::DiscoveredFileKind::Lockfile));
    let scanned_files = snapshot.files.len();
    let report = run_secret_scan(&root, config).await;
    assert_eq!(report.status, ScanStatus::Completed);
    assert!(
        report.findings.is_empty(),
        "benign corpus produced false positives: {:?}",
        report
            .findings
            .iter()
            .map(|finding| (
                location_path(finding),
                location_line(finding),
                finding.rule_id.clone()
            ))
            .collect::<Vec<_>>()
    );
    assert_eq!(report.summary.total, 0);
    let json = serde_json::to_string(&report).unwrap();
    assert_no_synthetic_secret(&json, "negative-corpus report JSON");
    let false_positives = report.findings.len();
    let files = scanned_files.max(1);
    println!(
        "secret-eval negative: files_scanned={} findings={} false_positives={} false_positive_rate={:.3}",
        scanned_files,
        report.findings.len(),
        false_positives,
        false_positives as f64 / files as f64
    );
}

#[tokio::test]
async fn exclusions_are_applied_and_visible_in_report() {
    let mut config = Config::default();
    config.secrets.exclusions = vec![ids::AWS_ACCESS_KEY.to_string()];
    config.secrets.exclude_paths = vec!["02_github_token.txt".to_string()];
    config.secrets.entropy_enabled = false;
    let report = run_secret_scan(&fixture("positive"), config).await;
    assert_eq!(report.status, ScanStatus::Completed);
    assert_eq!(report.findings.len(), 9);
    assert!(report
        .findings
        .iter()
        .all(|finding| finding.rule_id != ids::AWS_ACCESS_KEY
            && finding.rule_id != ids::GITHUB_TOKEN
            && finding.rule_id != ids::HIGH_ENTROPY_STRING));
    let codes: BTreeSet<&str> = report
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect();
    assert!(codes.contains("secrets.exclusions_configured"));
    assert!(codes.contains("secrets.paths_excluded"));
    assert!(codes.contains("secrets.entropy_disabled"));
    assert!(report
        .limitations
        .iter()
        .any(|line| line.contains("cannot prove a repository is free of secrets")));
    let json = serde_json::to_string(&report).unwrap();
    assert_no_synthetic_secret(&json, "excluded scan report JSON");
}

#[tokio::test]
async fn repository_target_matches_engine_applicability() {
    let engine = SecretsEngine::new();
    assert!(engine.applies_to(&ScanTarget::repository("fixture")));
    assert!(!engine.applies_to(&ScanTarget::url("https://example.test")));
    let report = run_secret_scan(&fixture("negative"), Config::default()).await;
    assert!(matches!(report.target, ScanTarget::Repository { .. }));
}
