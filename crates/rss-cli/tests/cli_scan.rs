use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const AWS_FIXTURE: &str = "AKIAIOSFODNN7EXAMPLE";
const GITHUB_FIXTURE: &str = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
const ENTROPY_FIXTURE: &str = "Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE";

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

fn secret_fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    // Redaction/output tests are content-focused; opt out of the CI exit
    // policy so the critical secret finding keeps exit 0 here. Exit-code
    // policy behavior is covered by cli_reporting.rs.
    write_file(dir.path(), ".rss.toml", "[policy]\nfail_on = \"none\"\n");
    write_file(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        dir.path(),
        "src/config.rs",
        "pub const AWS: &str = \"AKIAIOSFODNN7EXAMPLE\";\n",
    );
    write_file(
        dir.path(),
        "src/client.rs",
        "pub const GH: &str = \"ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD\";\n\
pub const BLOB: &str = \"Xk9mQ2vR7pL4wT8nB3sF6yH1jC5dG0aE\";\n",
    );
    write_file(
        dir.path(),
        "README.md",
        "# Fixture\n\nNo credentials are stored here in raw form.\n",
    );
    dir
}

fn run_scan(dir: &Path, args: &[&str]) -> Output {
    Command::new(rss_bin())
        .current_dir(dir)
        .arg("scan")
        .args(args)
        .output()
        .unwrap()
}

fn assert_no_fixture_secrets(text: &str, context: &str) {
    for secret in [AWS_FIXTURE, GITHUB_FIXTURE, ENTROPY_FIXTURE] {
        assert!(
            !text.contains(secret),
            "{context} leaked synthetic secret '{secret}': {text}"
        );
    }
}

#[test]
fn scan_json_reports_findings_without_raw_secret_values() {
    let fixture = secret_fixture();
    let output = run_scan(fixture.path(), &[".", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_no_fixture_secrets(&stdout, "scan JSON stdout");
    assert_no_fixture_secrets(&stderr, "scan JSON stderr");

    let report: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["status"], "completed");
    assert_eq!(report["tool"]["name"], "Rust Security Scanner");
    assert_eq!(report["target"]["type"], "repository");
    assert_eq!(report["summary"]["total"], 3);
    assert_eq!(report["summary"]["critical"], 2);
    assert_eq!(report["summary"]["medium"], 1);
    assert_eq!(report["engines"][0]["engine"], "secrets");
    assert_eq!(report["engines"][0]["status"], "completed");
    assert_eq!(report["engines"][0]["findings_count"], 3);

    let findings = report["findings"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|f| f["rule_id"] == "RSS-SECRET-001" && f["category"] == "secret"));
    assert!(findings
        .iter()
        .any(|f| f["rule_id"] == "RSS-SECRET-002" && f["severity"] == "critical"));
    assert!(findings
        .iter()
        .any(|f| f["rule_id"] == "RSS-SECRET-012" && f["severity"] == "medium"));
    for finding in findings {
        assert_eq!(finding["category"], "secret");
        assert!(finding["evidence"]["attributes"]["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"));
        assert!(finding["evidence"]["summary"]
            .as_str()
            .unwrap()
            .contains("withheld"));
    }
    assert_eq!(
        report["metadata"]["secrets.rules_evaluated"].as_str(),
        Some("12")
    );
    assert!(report["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|line| line.as_str().unwrap().contains("cannot prove")));
}

#[test]
fn scan_text_output_and_progress_are_redacted() {
    let fixture = secret_fixture();
    let output = run_scan(fixture.path(), &[".", "--progress"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_no_fixture_secrets(&stdout, "scan text stdout");
    assert_no_fixture_secrets(&stderr, "scan progress stderr");
    assert!(stdout.contains("status: completed"));
    assert!(stdout.contains("RSS-SECRET-001"));
    assert!(stdout.contains("fingerprint: sha256:"));
    assert!(stdout.contains("src/config.rs:1"));
    assert!(stderr.contains("discovering"));
    assert!(stderr.contains("running analysis engines"));
    assert!(stderr.contains("scan "));
    assert!(stderr.contains("findings=3"));
}

#[test]
fn scan_clean_repository_reports_zero_findings() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/lib.rs",
        "pub fn answer() -> u32 { 42 }\npub const PASSWORD: &str = \"changeme\";\n",
    );
    write_file(dir.path(), "README.md", "# Clean fixture\n");
    write_file(
        dir.path(),
        ".env.example",
        "API_KEY=${API_KEY}\nPASSWORD=changeme\n",
    );

    let output = run_scan(dir.path(), &[".", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["status"], "completed");
    assert_eq!(report["summary"]["total"], 0);
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    assert_eq!(report["engines"][0]["status"], "completed");
}

#[test]
fn scan_honors_exclusion_configuration_and_emits_warnings() {
    let fixture = secret_fixture();
    write_file(
        fixture.path(),
        ".rss.toml",
        "[secrets]\nentropy_enabled = false\nexclusions = [\"RSS-SECRET-001\", \"RSS-SECRET-999\"]\n\n[policy]\nfail_on = \"none\"\n",
    );
    let output = run_scan(fixture.path(), &[".", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_no_fixture_secrets(&stdout, "excluded scan JSON");

    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["summary"]["total"], 1);
    assert_eq!(report["findings"][0]["rule_id"], "RSS-SECRET-002");
    let codes: Vec<&str> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["code"].as_str())
        .collect();
    assert!(codes.contains(&"secrets.exclusions_configured"));
    assert!(codes.contains(&"secrets.unknown_exclusion"));
    assert!(codes.contains(&"secrets.entropy_disabled"));
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "secrets.exclusions_configured" && d["level"] == "warning"));
}

#[test]
fn scan_invalid_path_and_config_use_usage_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let output = run_scan(dir.path(), &["missing-directory", "--format", "json"]);
    assert_eq!(output.status.code(), Some(2));

    write_file(dir.path(), ".rss.toml", "[scan]\nmax_files = 0\n");
    let output = run_scan(dir.path(), &[".", "--format", "json"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("error:"));
}

#[test]
fn scan_repository_with_special_characters_escapes_terminal_output() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), ".rss.toml", "[policy]\nfail_on = \"none\"\n");
    let hostile_name = "bad\u{001b}[31mname.txt";
    // Reject invalid control characters on file systems if the OS refuses, but
    // this host permits them; content is synthetic and redacted either way.
    let path = dir.path().join(hostile_name);
    if fs::write(&path, format!("aws_access_key_id={AWS_FIXTURE}\n")).is_err() {
        return;
    }
    let output = run_scan(dir.path(), &[".", "--progress"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert!(!stdout.contains('\u{001b}'), "raw ESC leaked in stdout");
    assert!(!stderr.contains('\u{001b}'), "raw ESC leaked in stderr");
    assert_no_fixture_secrets(&stdout, "hostile path scan");
}
