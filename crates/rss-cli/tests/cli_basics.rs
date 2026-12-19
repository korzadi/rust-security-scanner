use std::fs;
use std::process::Command;

fn rss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rss")
}

#[test]
fn help_and_version_are_useful() {
    let help = Command::new(rss_bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("Rust Security Scanner"));
    assert!(stdout.contains("config"));
    assert!(stdout.contains("discover"));
    assert!(stdout.contains("does not prove an application is secure"));

    let version = Command::new(rss_bin()).arg("--version").output().unwrap();
    assert!(version.status.success());
    let stdout = String::from_utf8_lossy(&version.stdout);
    assert!(stdout.contains("rss 0.1.0"));
}

#[test]
fn config_validate_accepts_valid_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("custom.toml");
    fs::write(&path, "[scan]\nmax_files = 12\n").unwrap();
    let output = Command::new(rss_bin())
        .args(["config", "validate", "--config", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("configuration valid"));
    assert!(stdout.contains("custom.toml"));
}

#[test]
fn config_validate_uses_defaults_when_no_file_exists() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(rss_bin())
        .current_dir(dir.path())
        .args(["config", "validate"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("source: defaults"));
}

#[test]
fn config_validate_rejects_unknown_field_with_exit_code_2() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.toml");
    fs::write(&path, "[scan]\nnope = 1\n").unwrap();
    let output = Command::new(rss_bin())
        .args(["config", "validate", "--config", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("configuration error"));
}

#[test]
fn config_init_writes_and_respects_force() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("out.toml");
    let output = Command::new(rss_bin())
        .args(["config", "init", "--output", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(path.is_file());
    let contents = fs::read_to_string(&path).unwrap();
    assert!(contents.contains("[scan]"));

    let again = Command::new(rss_bin())
        .args(["config", "init", "--output", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));

    let forced = Command::new(rss_bin())
        .args([
            "config",
            "init",
            "--output",
            path.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(forced.status.success());
}

#[test]
fn config_show_prints_valid_toml() {
    let output = Command::new(rss_bin())
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed = rss_core::Config::parse_str(&stdout).unwrap();
    assert_eq!(parsed, rss_core::Config::default());
}

#[test]
fn missing_subcommand_prints_help_and_fails() {
    let output = Command::new(rss_bin()).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
}
