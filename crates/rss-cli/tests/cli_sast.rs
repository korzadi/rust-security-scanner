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

fn run_scan(dir: &Path, args: &[&str]) -> Output {
    Command::new(rss_bin())
        .current_dir(dir)
        .arg("scan")
        .args(args)
        .output()
        .unwrap()
}

fn sast_fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    // Reporting tests are content-focused; opt out of the CI exit policy so
    // high-severity SAST findings keep the historical exit 0 here. Exit-code
    // policy behavior is covered by cli_reporting.rs.
    write_file(dir.path(), ".rss.toml", "[policy]\nfail_on = \"none\"\n");
    write_file(
        dir.path(),
        "src/main.rs",
        "pub fn write_pointer(pointer: *mut u8) {\n    // SAFETY: fixture only\n    unsafe { *pointer = 42; }\n}\n",
    );
    write_file(
        dir.path(),
        "src/app.js",
        "export function run(input) {\n  return eval(input);\n}\n",
    );
    write_file(
        dir.path(),
        "src/app.ts",
        "export function render(element: any, value: string) {\n  element.innerHTML = value;\n  return element;\n}\n",
    );
    write_file(
        dir.path(),
        "scripts/task.py",
        "import subprocess\n\n\ndef run(command):\n    return subprocess.run(command, shell=True, check=True)\n",
    );
    write_file(
        dir.path(),
        "service/main.go",
        "package main\n\nfunc main() {}\n",
    );
    dir
}

#[test]
fn scan_json_reports_sast_findings_locations_metadata_and_unsupported_languages() {
    let fixture = sast_fixture();
    let output = run_scan(fixture.path(), &[".", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");

    let report: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["status"], "completed");
    assert_eq!(report["summary"]["total"], 4);
    assert_eq!(report["summary"]["high"], 3);
    assert_eq!(report["summary"]["medium"], 1);

    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 4);

    let expected = [
        ("RSS-SAST-004", "src/main.rs", 3, "medium", "CWE-119"),
        ("RSS-SAST-005", "src/app.js", 2, "high", "CWE-95"),
        ("RSS-SAST-006", "src/app.ts", 2, "high", "CWE-79"),
        ("RSS-SAST-009", "scripts/task.py", 5, "high", "CWE-78"),
    ];
    for (rule_id, path, line, severity, cwe) in expected {
        let finding = findings
            .iter()
            .find(|finding| finding["rule_id"] == rule_id)
            .unwrap_or_else(|| panic!("missing {rule_id} in {findings:?}"));
        assert_eq!(finding["category"], "sast");
        assert_eq!(finding["severity"], severity);
        assert_eq!(finding["location"]["type"], "file");
        assert_eq!(finding["location"]["path"], path);
        assert_eq!(finding["location"]["start_line"], line);
        assert!(finding["location"]["column"].as_u64().unwrap() >= 1);
        assert!(finding["evidence"]["attributes"]["language"].is_string());
        assert_eq!(finding["evidence"]["attributes"]["cwe"], cwe);
        assert_eq!(
            finding["evidence"]["attributes"]["detection"],
            "language_aware_regex"
        );
        assert_eq!(finding["evidence"]["attributes"]["rule_version"], "1.0.0");
        assert!(finding["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reference| reference
                .as_str()
                .unwrap()
                .starts_with("https://cwe.mitre.org/")));
        assert!(!finding["evidence"]["snippets"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(!finding["remediation"].as_str().unwrap().is_empty());
    }

    let engines = report["engines"].as_array().unwrap();
    let sast_engine = engines
        .iter()
        .find(|engine| engine["engine"] == "sast")
        .expect("sast engine must run");
    assert_eq!(sast_engine["status"], "completed");
    assert_eq!(sast_engine["findings_count"], 4);

    let metadata = &report["metadata"];
    assert_eq!(metadata["sast.rules_evaluated"], "12");
    assert_eq!(metadata["sast.files_scanned"], "4");
    assert_eq!(metadata["sast.files_rust"], "1");
    assert_eq!(metadata["sast.files_javascript"], "1");
    assert_eq!(metadata["sast.files_typescript"], "1");
    assert_eq!(metadata["sast.files_python"], "1");
    assert_eq!(metadata["sast.unsupported_source_files_skipped"], "1");
    assert_eq!(metadata["sast.findings"], "4");
    assert_eq!(metadata["sast.findings_truncated"], "false");
    assert!(report["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|line| line
            .as_str()
            .unwrap()
            .contains("cannot prove an application is free of vulnerabilities")));

    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(diagnostics.iter().any(|diagnostic| diagnostic["code"]
        == "sast.unsupported_source_files"
        && diagnostic["level"] == "warning"
        && diagnostic["engine"] == "sast"));
}

#[test]
fn scan_text_output_reports_sast_finding_locations_and_limitations() {
    let fixture = sast_fixture();
    let output = run_scan(fixture.path(), &[".", "--progress"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert!(stdout.contains("RSS-SAST-004"));
    assert!(stdout.contains("src/main.rs:3"));
    assert!(stdout.contains("RSS-SAST-005"));
    assert!(stdout.contains("src/app.js:2"));
    assert!(stdout.contains("RSS-SAST-006"));
    assert!(stdout.contains("src/app.ts:2"));
    assert!(stdout.contains("RSS-SAST-009"));
    assert!(stdout.contains("scripts/task.py:5"));
    assert!(stdout.contains("cannot prove an application is free of vulnerabilities"));
    assert!(stdout.contains("sast.unsupported_source_files"));
    assert!(stderr.contains("running analysis engines"));
    assert!(stderr.contains("findings=4"));
}

#[test]
fn scan_clean_repository_has_zero_sast_findings() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/lib.rs", "pub fn answer() -> u32 { 42 }\n");
    write_file(dir.path(), "src/app.js", "export const answer = 42;\n");
    write_file(dir.path(), "src/app.py", "def answer():\n    return 42\n");
    write_file(dir.path(), "README.md", "# Clean fixture\n");

    let output = run_scan(dir.path(), &[".", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["status"], "completed");
    assert_eq!(report["summary"]["total"], 0);
    let sast_engine = report["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["engine"] == "sast")
        .unwrap();
    assert_eq!(sast_engine["status"], "completed");
    assert_eq!(sast_engine["findings_count"], 0);
    assert_eq!(report["metadata"]["sast.findings"], "0");
    assert_eq!(report["metadata"]["sast.files_scanned"], "3");
}

#[test]
fn scan_honors_sast_disable_configuration() {
    let fixture = sast_fixture();
    write_file(
        fixture.path(),
        ".rss.toml",
        "[scan]\ndisabled_engines = [\"sast\"]\n",
    );
    let output = run_scan(fixture.path(), &[".", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let engines: Vec<&str> = report["engines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|engine| engine["engine"].as_str().unwrap())
        .collect();
    assert!(engines.contains(&"sast"));
    let sast_engine = report["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["engine"] == "sast")
        .unwrap();
    assert_eq!(sast_engine["status"], "skipped");
    assert_eq!(sast_engine["findings_count"], 0);
    assert_eq!(report["summary"]["total"], 0);
}
