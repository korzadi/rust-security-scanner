use std::fs;
use std::path::Path;
use std::process::Command;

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

fn clean_fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "Cargo.toml", "[package]\nname = \"fixture\"\n");
    write_file(dir.path(), "Cargo.lock", "version = 3\n");
    write_file(dir.path(), "package.json", "{}\n");
    write_file(dir.path(), "package-lock.json", "{}\n");
    write_file(
        dir.path(),
        "src/main.rs",
        "fn main() { println!(\"hello\"); }\n",
    );
    write_file(dir.path(), "web/app.ts", "export const answer = 42;\n");
    write_file(dir.path(), "tools/check.py", "print('check')\n");
    write_file(dir.path(), "service/main.go", "package main\n");
    write_file(dir.path(), "README.md", "# Fixture\n");
    write_file(
        dir.path(),
        ".env",
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    );
    write_file(dir.path(), "target/ignored.rs", "fn ignored() {}\n");
    write_file(dir.path(), "debug.log", "excluded by glob\n");
    fs::write(dir.path().join("assets.bin"), [0_u8, 1, 2, 3]).unwrap(); // binary fixture
    write_file(
        dir.path(),
        ".rss.toml",
        "[scan]\nexclude_globs = [\"*.log\"]\n",
    );
    dir
}

fn parse_stdout_json(output: &std::process::Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON")
}

#[test]
fn discover_json_reports_fixture_repository_end_to_end() {
    let fixture = clean_fixture();
    let output = Command::new(rss_bin())
        .current_dir(fixture.path())
        .args(["discover", ".", "--format", "json"])
        .output()
        .unwrap();
    let report = parse_stdout_json(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["tool"]["name"], "Rust Security Scanner");
    assert_eq!(report["tool"]["version"], "0.1.0");
    assert_eq!(
        report["root"],
        fixture.path().canonicalize().unwrap().to_str().unwrap()
    );
    assert_eq!(report["summary"]["truncated"], false);
    assert_eq!(report["summary"]["total_files"], 11);
    assert_eq!(report["summary"]["supported_source_files"], 3);
    assert_eq!(report["summary"]["unsupported_source_files"], 1);
    assert_eq!(report["summary"]["manifests"], 2);
    assert_eq!(report["summary"]["lockfiles"], 2);
    assert_eq!(report["summary"]["other_text_files"], 3);
    assert_eq!(report["summary"]["unsupported_files"], 1);
    assert_eq!(report["summary"]["binary_files"], 1);
    assert_eq!(report["summary"]["excluded_directories"], 1);
    assert_eq!(report["summary"]["excluded_files"], 1);
    assert_eq!(report["languages"]["rust"], 1);
    assert_eq!(report["languages"]["typescript"], 1);
    assert_eq!(report["languages"]["python"], 1);
    assert_eq!(report["languages"]["go"], 1);
    assert_eq!(report["manifests"][0], "Cargo.toml");
    assert_eq!(report["manifests"][1], "package.json");
    assert_eq!(report["lockfiles"][0], "Cargo.lock");
    assert_eq!(report["lockfiles"][1], "package-lock.json");
    assert!(report["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|file| file["path"] == "src/main.rs"
            && file["kind"] == "source"
            && file["language"] == "rust"));
    assert!(report["unsupported"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["path"] == "service/main.go"
            && entry["kind"] == "unsupported_source"
            && entry["reason"].as_str().unwrap().contains("unsupported")));
    assert!(report["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| { entry["path"] == "assets.bin" && entry["reason"] == "binary" }));
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "discovery.unsupported_files"));
    assert!(!report["limitations"].as_array().unwrap().is_empty());
    assert!(!stdout.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!stdout.contains("AWS_ACCESS_KEY_ID"));
    assert!(!stdout.contains("fn main"));
    assert!(!stdout.contains("excluded by glob"));
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
}

#[test]
fn discover_text_progress_verbose_and_filenames_are_redacted_and_safe() {
    let fixture = tempfile::tempdir().unwrap();
    write_file(fixture.path(), "good.rs", "fn good() {}\n");
    write_file(fixture.path(), "service/main.go", "package main\n");
    write_file(
        fixture.path(),
        "AKIAIOSFODNN7EXAMPLE.rs",
        "const SYNTHETIC: &str = \"AKIAIOSFODNN7EXAMPLE\";\n",
    );
    write_file(fixture.path(), "bad\u{1b}[31m.rs", "fn ansi() {}\n");

    let output = Command::new(rss_bin())
        .args(["discover"])
        .arg(fixture.path())
        .args(["--progress", "--verbose"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(stdout.contains("repository:"));
    assert!(stdout.contains("schema_version: 1.0.0"));
    assert!(stdout.contains(
        "files: 4 (supported source: 3, manifests: 0, lockfiles: 0, other text: 0, unsupported: 1)"
    ));
    assert!(stdout.contains("bytes:"));
    assert!(stdout.contains("truncated: false"));
    assert!(stdout.contains("unsupported:"));
    assert!(stdout.contains("service/main.go"));
    assert!(stdout.contains("diagnostics:"));
    assert!(stdout.contains("limitations:"));
    assert!(stdout.contains("discovered files:"));
    assert!(stdout.contains("[REDACTED:aws_access_key:"));
    assert!(stdout.contains("bad\\u{1b}[31m.rs"));
    assert!(!stdout.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!stdout.contains('\u{1b}'));
    assert!(!stdout.contains("fn good"));
    assert!(!stdout.contains("const SYNTHETIC"));

    assert!(stderr.contains("discovering"));
    assert!(stderr
        .contains("discovery completed: 4 file(s), 1 unsupported, 0 skipped, truncated=false"));
    assert!(!stderr.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!stderr.contains("const SYNTHETIC"));
}

#[cfg(unix)]
#[test]
fn discover_never_follows_symlinks_outside_the_repository() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    write_file(root.path(), "good.rs", "fn good() {}\n");
    write_file(outside.path(), "outside.txt", "OUTSIDE_SECRET_VALUE\n");
    symlink(
        outside.path().join("outside.txt"),
        root.path().join("escape.rs"),
    )
    .unwrap();
    symlink(outside.path(), root.path().join("outside_dir")).unwrap();

    let output = Command::new(rss_bin())
        .args(["discover"])
        .arg(root.path())
        .args(["--format", "json"])
        .output()
        .unwrap();
    let report = parse_stdout_json(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let outside_path = outside.path().to_str().unwrap();

    assert_eq!(report["summary"]["total_files"], 1);
    assert_eq!(report["summary"]["skipped_entries"], 2);
    assert_eq!(report["files"].as_array().unwrap().len(), 1);
    assert_eq!(report["files"][0]["path"], "good.rs");
    assert!(report["skipped"].as_array().unwrap().iter().any(|entry| {
        entry["path"] == "escape.rs" && entry["kind"] == "symlink" && entry["reason"] == "symlink"
    }));
    assert!(!stdout.contains("OUTSIDE_SECRET_VALUE"));
    assert!(!stdout.contains(outside_path));
}

#[test]
fn discover_enforces_limits_and_flags_truncation() {
    let fixture = tempfile::tempdir().unwrap();
    write_file(fixture.path(), "a.rs", "fn a() {}\n");
    write_file(fixture.path(), "b.rs", "fn b() {}\n");
    write_file(fixture.path(), "c.rs", "fn c() {}\n");
    let config = fixture.path().join("limits.toml");
    fs::write(&config, "[scan]\nmax_files = 2\n").unwrap();

    let output = Command::new(rss_bin())
        .args(["discover"])
        .arg(fixture.path())
        .args(["--format", "json", "--config", config.to_str().unwrap()])
        .output()
        .unwrap();
    let report = parse_stdout_json(&output);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(report["summary"]["truncated"], true);
    assert_eq!(report["summary"]["total_files"], 2);
    assert_eq!(report["files"].as_array().unwrap().len(), 2);
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "discovery.max_files_exceeded"));
}

#[test]
fn discover_failures_use_documented_exit_codes() {
    let dir = tempfile::tempdir().unwrap();

    let missing = dir.path().join("does-not-exist");
    let output = Command::new(rss_bin())
        .arg("discover")
        .arg(&missing)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("error:"));

    let file = dir.path().join("plain.txt");
    fs::write(&file, "text").unwrap();
    let output = Command::new(rss_bin())
        .arg("discover")
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("not a directory"));

    let bad_config = dir.path().join("bad.toml");
    fs::write(
        &bad_config,
        "[scan]\nexclude_directories = [\"../outside\"]\n",
    )
    .unwrap();
    let output = Command::new(rss_bin())
        .arg("discover")
        .arg(dir.path())
        .args(["--config", bad_config.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("exclude_directories"));
    assert!(output.stdout.is_empty());

    let output = Command::new(rss_bin())
        .args(["discover", "--format", "xml"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn discover_rejects_unreadable_root_with_exit_code_2() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "a.rs", "fn a() {}\n");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o000)).unwrap();
    let output = Command::new(rss_bin())
        .arg("discover")
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("permission bits"));
    assert!(output.stdout.is_empty());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
}
