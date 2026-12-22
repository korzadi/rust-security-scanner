//! End-to-end CLI tests for the passive web/API assessment command.

use std::collections::HashMap;
use std::process::{Command, Output};

fn rss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rss")
}

/// Serve a static HTTP response on an ephemeral loopback port.
async fn spawn_lab(headers: &[(&str, &str)]) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut response = "HTTP/1.1 200 OK\r\nConnection: close\r\n".to_string();
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("Content-Length: 2\r\n\r\nok");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buffer = vec![0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    port
}

fn write_lab_config(dir: &std::path::Path, port: u16) {
    std::fs::write(
        dir.join(".rss.toml"),
        format!("[dast]\nallow_private_targets = true\nallowed_ports = [80, 443, {port}]\n"),
    )
    .unwrap();
}

fn run_web_scan(dir: &std::path::Path, args: &[&str]) -> Output {
    Command::new(rss_bin())
        .current_dir(dir)
        .arg("web-scan")
        .args(args)
        .output()
        .unwrap()
}

#[tokio::test]
async fn web_scan_requires_explicit_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let output = run_web_scan(dir.path(), &["http://127.0.0.1:1/", "--format", "json"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("confirm-authorized"), "stderr: {stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn web_scan_reports_findings_as_json() {
    let port = spawn_lab(&[("Server", "lab/1.2.3"), ("X-Powered-By", "labengine")]).await;
    let dir = tempfile::tempdir().unwrap();
    write_lab_config(dir.path(), port);

    let url = format!("http://127.0.0.1:{port}/");
    let output = run_web_scan(
        dir.path(),
        &[
            &url,
            "--confirm-authorized",
            "--format",
            "json",
            "--progress",
        ],
    );
    assert!(
        output.status.success(),
        "stderr: {} | stdout: {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["status"], "completed");
    assert_eq!(report["summary"]["engines_completed"], 1);
    assert_eq!(report["summary"]["engines_skipped"], 3);

    let rule_ids: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rule_ids.contains(&"RSS-DAST-001"), "{rule_ids:?}");
    assert!(rule_ids.contains(&"RSS-DAST-005"));
    assert!(rule_ids.contains(&"RSS-DAST-011"));
    assert!(rule_ids.contains(&"RSS-DAST-012"));

    let engines = report["engines"].as_array().unwrap();
    let dast = engines
        .iter()
        .find(|e| e["engine"] == "dast")
        .expect("dast engine must be present");
    assert_eq!(dast["status"], "completed");

    // Progress output must not leak the raw URL query or credentials.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("password="));
}

#[tokio::test]
async fn web_scan_help_documents_authorization_flag() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(rss_bin())
        .current_dir(dir.path())
        .arg("web-scan")
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--confirm-authorized"));
    assert!(help.contains("authorized"));
}

#[tokio::test(flavor = "multi_thread")]
async fn web_scan_text_output_is_human_readable() {
    let port = spawn_lab(&[("X-Content-Type-Options", "nosniff")]).await;
    let dir = tempfile::tempdir().unwrap();
    write_lab_config(dir.path(), port);
    let url = format!("http://127.0.0.1:{port}/");
    let output = run_web_scan(dir.path(), &[&url, "--confirm-authorized"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("scan_id:"));
    assert!(stdout.contains("engines:"));
    assert!(stdout.contains("limitations:"));
    assert!(stdout.contains("RSS-DAST-001"));
    let mut seen_headers = HashMap::new();
    for line in stdout.lines() {
        if line.starts_with("  - [") {
            *seen_headers.entry(line.to_string()).or_insert(()) = ();
        }
    }
    assert!(!seen_headers.is_empty());
}
