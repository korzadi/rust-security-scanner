//! End-to-end CLI tests for report formats and the CI exit policy.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn rss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rss")
}

fn write_file(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

/// Fixture repository whose synthetic AWS key triggers a critical finding.
fn critical_fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/config.rs",
        "pub const AWS: &str = \"AKIAIOSFODNN7EXAMPLE\";\n",
    );
    dir
}

fn write_policy(dir: &Path, policy: &str) {
    write_file(dir, ".rss.toml", &format!("[policy]\n{policy}\n"));
}

fn run_scan(dir: &Path, args: &[&str]) -> Output {
    Command::new(rss_bin())
        .current_dir(dir)
        .arg("scan")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn default_policy_fails_build_on_critical_finding() {
    let dir = critical_fixture();
    let output = run_scan(dir.path(), &["--format", "json"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "critical finding must fail the default CI policy: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "completed");
    assert!(report["summary"]["total"].as_u64().unwrap() >= 1);
}

#[test]
fn fail_on_none_exits_success_even_with_findings() {
    let dir = critical_fixture();
    write_policy(dir.path(), "fail_on = \"none\"");
    let output = run_scan(dir.path(), &[]);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn ignored_rules_neutralize_policy_failure() {
    let dir = critical_fixture();
    write_policy(dir.path(), "ignore_rules = [\"RSS-SECRET-001\"]");
    let output = run_scan(dir.path(), &["--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    // The finding remains visible in the report; only the exit is filtered.
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["summary"]["total"].as_u64().unwrap() >= 1);
}

#[test]
fn sarif_output_is_valid_and_escaped() {
    let dir = critical_fixture();
    // Hostile filename exercises URI escaping in artifact locations.
    write_file(dir.path(), "src/we\"ird <name>.rs", "fn ok() {}\n");
    let output = run_scan(dir.path(), &["--format", "sarif"]);
    assert!(
        output.status.success() || output.status.code() == Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sarif: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["$schema"].as_str().unwrap().contains("sarif"));
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for result in results {
        assert!(result["ruleId"].as_str().is_some());
        assert!(result["partialFingerprints"]["rssFindingId/v1"]
            .as_str()
            .is_some());
    }
    let serialized = serde_json::to_string(&sarif).unwrap();
    assert!(!serialized.contains("AKIAIOSFODNN7EXAMPLE"));
}

#[test]
fn html_output_is_escaped_and_self_contained() {
    let dir = tempfile::tempdir().unwrap();
    // The synthetic secret lives in a hostile filename so the finding's
    // location exercises HTML escaping end to end.
    write_file(
        dir.path(),
        "src/<script>alert(1)</script>.rs",
        "pub const AWS: &str = \"AKIAIOSFODNN7EXAMPLE\";\n",
    );
    let output = run_scan(dir.path(), &["--format", "html"]);
    let html = String::from_utf8_lossy(&output.stdout);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.trim_end().ends_with("</html>"));
    // A synthetic secret must never leak into any report format.
    assert!(!html.contains("AKIAIOSFODNN7EXAMPLE"));
    // Hostile filenames and secret values are escaped or redacted.
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(html.contains("<h2>Findings</h2>"));
    assert!(html.contains("Limitations"));
}

#[test]
fn discover_rejects_sarif_and_html_formats() {
    let dir = critical_fixture();
    for format in ["sarif", "html"] {
        let output = Command::new(rss_bin())
            .current_dir(dir.path())
            .arg("discover")
            .args(["--format", format])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("text and json"), "stderr: {stderr}");
    }
}
