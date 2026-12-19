//! Independent positive/negative fixture evaluation for the SAST engine.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rss_core::config::Config;
use rss_core::context::{ScanRequest, ScanTarget};
use rss_core::discover_repository;
use rss_core::engine::Engine;
use rss_core::model::{DiagnosticLevel, FindingCategory, Location, ScanReport, ScanStatus};
use rss_core::orchestrator::ScanOrchestrator;
use rss_sast::rules::ids;
use rss_sast::SastEngine;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

async fn run_sast_scan(root: &Path, config: Config) -> ScanReport {
    let snapshot = discover_repository(root, &config).expect("fixture discovery must succeed");
    let orchestrator = ScanOrchestrator::new(vec![Arc::new(SastEngine::new())]);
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

#[tokio::test]
async fn positive_corpus_has_complete_rule_coverage_and_precise_locations() {
    let expected: [(&str, u32, &str); 12] = [
        ("01_rust_shell_command.rs", 4, ids::RUST_SHELL_COMMAND),
        ("02_rust_tls_disabled.rs", 5, ids::RUST_TLS_DISABLED),
        ("03_rust_weak_hash.rs", 4, ids::RUST_WEAK_HASH),
        ("04_rust_unsafe_code.rs", 3, ids::RUST_UNSAFE_CODE),
        ("05_js_dynamic_code.js", 2, ids::JS_DYNAMIC_CODE),
        ("06_js_html_sink.jsx", 2, ids::JS_HTML_SINK),
        ("07_ts_tls_disabled.ts", 2, ids::JS_TLS_DISABLED),
        ("08_ts_weak_hash.ts", 2, ids::JS_WEAK_HASH),
        ("09_python_shell_command.py", 5, ids::PYTHON_SHELL_COMMAND),
        ("10_python_dynamic_code.py", 2, ids::PYTHON_DYNAMIC_CODE),
        ("11_python_tls_disabled.py", 5, ids::PYTHON_TLS_DISABLED),
        (
            "12_python_unsafe_deserialization.py",
            5,
            ids::PYTHON_UNSAFE_DESERIALIZATION,
        ),
    ];

    let config = Config::default();
    let report = run_sast_scan(&fixture("positive"), config).await;
    assert_eq!(report.status, ScanStatus::Completed);
    assert_eq!(report.schema_version, rss_core::version::SCHEMA_VERSION);
    assert_eq!(report.engines.len(), 1);
    assert_eq!(report.engines[0].engine, "sast");
    assert_eq!(report.engines[0].findings_count, 12);
    assert_eq!(report.summary.total, 12);
    assert_eq!(report.summary.high, 8);
    assert_eq!(report.summary.medium, 2);
    assert_eq!(report.summary.low, 2);
    assert!(report
        .findings
        .iter()
        .all(|finding| finding.category == FindingCategory::Sast));
    assert!(report.findings.iter().all(|finding| {
        finding.engine_version == rss_core::version::ENGINE_VERSION
            && finding.rule_version == "1.0.0"
            && !finding.first_seen.is_empty()
            && !finding.last_seen.is_empty()
            && !finding.evidence.snippets.is_empty()
            && finding
                .evidence
                .attributes
                .get("cwe")
                .is_some_and(|cwe| cwe.starts_with("CWE-"))
            && finding
                .evidence
                .attributes
                .get("detection")
                .is_some_and(|detection| detection == "language_aware_regex")
            && finding
                .references
                .iter()
                .any(|reference| reference.starts_with("https://cwe.mitre.org/"))
    }));

    let actual: BTreeSet<(String, u32, String)> = report
        .findings
        .iter()
        .map(|finding| {
            (
                location_path(finding),
                location_line(finding),
                finding.rule_id.clone(),
            )
        })
        .collect();
    let expected_set: BTreeSet<(String, u32, String)> = expected
        .iter()
        .map(|(file, line, rule)| ((*file).to_string(), *line, (*rule).to_string()))
        .collect();
    assert_eq!(actual, expected_set);

    let metadata = &report.metadata;
    assert_eq!(
        metadata.get("sast.rules_evaluated"),
        Some(&"12".to_string())
    );
    assert_eq!(metadata.get("sast.files_scanned"), Some(&"12".to_string()));
    assert_eq!(metadata.get("sast.files_rust"), Some(&"4".to_string()));
    assert_eq!(
        metadata.get("sast.files_javascript"),
        Some(&"2".to_string())
    );
    assert_eq!(
        metadata.get("sast.files_typescript"),
        Some(&"2".to_string())
    );
    assert_eq!(metadata.get("sast.files_python"), Some(&"4".to_string()));
    assert_eq!(
        metadata.get("sast.unsupported_source_files_skipped"),
        Some(&"0".to_string())
    );
    assert_eq!(metadata.get("sast.findings"), Some(&"12".to_string()));
    assert_eq!(
        metadata.get("sast.findings_truncated"),
        Some(&"false".to_string())
    );
    assert!(metadata.contains_key("sast.rule_set_version"));
    assert!(report
        .limitations
        .iter()
        .any(|line| line.contains("cannot prove an application is free of vulnerabilities")));

    let json = serde_json::to_string_pretty(&report).unwrap();
    assert!(json.contains("01_rust_shell_command.rs"));
    assert!(json.contains(ids::RUST_SHELL_COMMAND));
    assert!(json.contains("https://cwe.mitre.org/"));

    let true_positives = actual.intersection(&expected_set).count();
    let false_positives = report.findings.len() - true_positives;
    let false_negatives = expected_set.len() - true_positives;
    println!(
        "sast-eval positive: expected={} detected={} true_positives={} false_positives={} false_negatives={} precision={:.3} recall={:.3}",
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
async fn negative_corpus_has_zero_false_positives_and_reports_unsupported_language() {
    let root = fixture("negative");
    let config = Config::default();
    let snapshot = discover_repository(&root, &config).unwrap();
    assert!(
        snapshot.files.len() >= 5,
        "negative corpus must cover Rust, JavaScript, TypeScript, Python and an unsupported language"
    );
    let scanned_files = snapshot.files.len();
    let report = run_sast_scan(&root, config).await;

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
    assert_eq!(
        report.metadata.get("sast.files_scanned"),
        Some(&"4".to_string())
    );
    assert_eq!(
        report.metadata.get("sast.unsupported_source_files_skipped"),
        Some(&"1".to_string())
    );
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "sast.unsupported_source_files"
            && diagnostic.level == DiagnosticLevel::Warning
            && diagnostic.engine.as_deref() == Some("sast")
    }));

    let false_positives = report.findings.len();
    let files = scanned_files.max(1);
    println!(
        "sast-eval negative: files_scanned={} findings={} false_positives={} false_positive_rate={:.3} unsupported_skipped=1",
        scanned_files,
        report.findings.len(),
        false_positives,
        false_positives as f64 / files as f64
    );
}

#[tokio::test]
async fn repository_target_matches_engine_applicability() {
    let engine = SastEngine::new();
    assert!(engine.applies_to(&ScanTarget::repository("fixture")));
    assert!(!engine.applies_to(&ScanTarget::url("https://example.test")));
    let report = run_sast_scan(&fixture("negative"), Config::default()).await;
    assert!(matches!(report.target, ScanTarget::Repository { .. }));
}
