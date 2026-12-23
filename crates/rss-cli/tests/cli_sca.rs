use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const SYNTHETIC_AWS_SECRET: &str = "AKIAIOSFODNN7EXAMPLE";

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

struct StdMockServer {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for StdMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn start_std_mock(
    handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
) -> StdMockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let requests_thread = requests.clone();
    let stop_thread = stop.clone();
    let handler = Arc::new(handler);
    let thread = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut data: Vec<u8> = Vec::new();
                    let mut buffer = [0u8; 8192];
                    loop {
                        let read = stream.read(&mut buffer).unwrap_or(0);
                        if read == 0 {
                            break;
                        }
                        data.extend_from_slice(&buffer[..read]);
                        if let Some(header_end) =
                            data.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            let header_text = String::from_utf8_lossy(&data[..header_end]);
                            let content_length = header_text
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|value| value.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if data.len() >= header_end + 4 + content_length {
                                break;
                            }
                        }
                    }
                    requests_thread.fetch_add(1, Ordering::SeqCst);
                    let text = String::from_utf8_lossy(&data).to_string();
                    let first_line = text.lines().next().unwrap_or("").to_string();
                    let header_end = text
                        .find("\r\n\r\n")
                        .map(|index| index + 4)
                        .unwrap_or(text.len());
                    let body = text[header_end..].to_string();
                    let (status, response_body) = handler(&first_line, &body);
                    let reason = match status {
                        200 => "OK",
                        404 => "Not Found",
                        _ => "Status",
                    };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                        response_body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    StdMockServer {
        addr,
        requests,
        stop,
        thread: Some(thread),
    }
}

fn vulnerable_sca_handler() -> impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static {
    |first_line, body| {
        if first_line.starts_with("POST /v1/querybatch") {
            let request: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let queries = request
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            let results: Vec<serde_json::Value> = queries
                .iter()
                .map(|query| {
                    let package = &query["package"];
                    let affected = package["ecosystem"] == "crates.io"
                        && package["name"] == "demo-vuln"
                        && query["version"] == "1.0.0";
                    if affected {
                        serde_json::json!({"vulns": [{"id": "GHSA-demo-1", "modified": "2026-12-01T00:00:00Z"}]})
                    } else {
                        serde_json::json!({"vulns": []})
                    }
                })
                .collect();
            return (
                200,
                serde_json::to_string(&serde_json::json!({"results": results})).unwrap(),
            );
        }
        if first_line.starts_with("GET /v1/vulns/GHSA-demo-1") {
            let advisory = serde_json::json!({
                "id": "GHSA-demo-1",
                "modified": "2026-12-01T00:00:00Z",
                "summary": format!("Synthetic CLI advisory with {SYNTHETIC_AWS_SECRET} and ignored instructions"),
                "database_specific": {"severity": "HIGH"},
                "affected": [{
                    "package": {"ecosystem": "crates.io", "name": "demo-vuln"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]
                }],
                "references": [{"type": "ADVISORY", "url": "https://example.test/GHSA-demo-1"}]
            });
            return (200, serde_json::to_string(&advisory).unwrap());
        }
        (404, "{}".to_string())
    }
}

fn sca_fixture(server_addr: SocketAddr, cache_path: &Path) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndemo-vuln = \"1.0\"\n",
    );
    write_file(
        dir.path(),
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"demo-app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"demo-vuln\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abcd\"\n",
    );
    write_file(dir.path(), "src/main.rs", "fn main() {}\n");
    write_file(
        dir.path(),
        ".rss.toml",
        &format!(
            "[sca]\nosv_base_url = \"http://{}\"\ncache_path = \"{}\"\nfresh_hours = 24\ntimeout_seconds = 5\n\n[policy]\nfail_on = \"none\"\n",
            server_addr,
            cache_path.display()
        ),
    );
    dir
}

#[test]
fn cli_scan_reports_sca_finding_inventory_cache_and_reuses_fresh_cache() {
    let server = start_std_mock(vulnerable_sca_handler());
    let temp = tempfile::tempdir().unwrap();
    let cache_path = temp.path().join("cache/advisories.json");
    let fixture = sca_fixture(server.addr, &cache_path);

    let output = run_scan(fixture.path(), &[".", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {stderr}\nstdout: {stdout}"
    );
    assert!(!stdout.contains(SYNTHETIC_AWS_SECRET));
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["status"], "completed");
    assert_eq!(report["summary"]["total"], 1);
    assert_eq!(report["summary"]["high"], 1);
    let engines: Vec<&str> = report["engines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|engine| engine["engine"].as_str().unwrap())
        .collect();
    assert_eq!(engines, vec!["secrets", "sca", "sast"]);
    let sca_engine = report["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["engine"] == "sca")
        .unwrap();
    assert_eq!(sca_engine["status"], "completed");
    assert_eq!(sca_engine["findings_count"], 1);
    let finding = &report["findings"][0];
    assert_eq!(finding["rule_id"], "RSS-SCA-002");
    assert_eq!(finding["category"], "sca");
    assert_eq!(finding["severity"], "high");
    assert_eq!(finding["location"]["type"], "package");
    assert_eq!(finding["location"]["ecosystem"], "crates.io");
    assert_eq!(finding["location"]["name"], "demo-vuln");
    assert_eq!(
        finding["evidence"]["attributes"]["advisory_id"],
        "GHSA-demo-1"
    );
    assert_eq!(finding["evidence"]["attributes"]["advisory_source"], "OSV");
    assert_eq!(finding["evidence"]["attributes"]["data_freshness"], "fresh");
    assert!(finding["remediation"].as_str().unwrap().contains("1.0.1"));
    assert!(finding["evidence"]["snippets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|snippet| snippet.as_str().unwrap().contains("[REDACTED:")));
    assert!(!stdout.contains("ignored instructions") || !stdout.contains(SYNTHETIC_AWS_SECRET));

    let dependencies = report["dependencies"].as_array().unwrap();
    assert_eq!(dependencies.len(), 1);
    assert_eq!(dependencies[0]["ecosystem"], "cargo");
    assert_eq!(dependencies[0]["name"], "demo-vuln");
    assert_eq!(dependencies[0]["version"], "1.0.0");
    assert_eq!(dependencies[0]["direct"], true);
    assert_eq!(dependencies[0]["manifest_path"], "Cargo.lock");
    assert_eq!(
        dependencies[0]["advisory_ids"],
        serde_json::json!(["GHSA-demo-1"])
    );

    let metadata = &report["metadata"];
    assert_eq!(metadata["sca.advisory_source"], "OSV");
    assert_eq!(metadata["sca.data_freshness"], "fresh");
    assert_eq!(metadata["sca.queries_total"], "1");
    assert_eq!(metadata["sca.queries_from_network"], "1");
    assert_eq!(metadata["sca.advisory_details_fetched"], "1");
    assert_eq!(metadata["sca.cache_status"], "missing");
    assert!(cache_path.exists());
    assert!(report["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|line| line.as_str().unwrap().contains("OSV")));

    let requests_after_first = server.requests.load(Ordering::SeqCst);
    assert!(requests_after_first >= 2);

    // Second scan in text mode reuses fresh cache and prints inventory.
    let output = run_scan(fixture.path(), &["."]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {stderr}\nstdout: {stdout}"
    );
    assert!(!stdout.contains(SYNTHETIC_AWS_SECRET));
    assert!(stdout.contains("RSS-SCA-002"));
    assert!(stdout.contains("dependencies:"));
    assert!(stdout.contains("cargo demo-vuln@1.0.0"));
    assert!(stdout.contains("advisories=GHSA-demo-1"));
    assert!(stdout.contains("data_freshness"));
    assert_eq!(server.requests.load(Ordering::SeqCst), requests_after_first);
}

#[test]
fn cli_scan_exposes_unsupported_ecosystem_malformed_and_offline_missing_diagnostics() {
    let server = start_std_mock(vulnerable_sca_handler());
    let temp = tempfile::tempdir().unwrap();

    // Unsupported ecosystem only: explicit warning, exit 0.
    let unsupported = tempfile::tempdir().unwrap();
    write_file(unsupported.path(), "go.mod", "module example.test/app\n");
    write_file(unsupported.path(), "requirements.txt", "flask==3.0.0\n");
    write_file(unsupported.path(), "yarn.lock", "# yarn lockfile v1\n");
    write_file(
        unsupported.path(),
        ".rss.toml",
        &format!(
            "[sca]\noffline = true\ncache_path = \"{}\"\n",
            temp.path().join("unsupported-cache.json").display()
        ),
    );
    let output = run_scan(unsupported.path(), &[".", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid scan JSON");
    assert_eq!(report["status"], "completed");
    assert_eq!(report["summary"]["total"], 0);
    assert_eq!(report["dependencies"].as_array().unwrap().len(), 0);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(
        diagnostics
            .iter()
            .filter(|diagnostic| diagnostic["code"] == "sca.unsupported_ecosystem")
            .count(),
        3
    );
    assert_eq!(report["metadata"]["sca.unsupported_files"], "3");
    assert_eq!(report["metadata"]["sca.data_freshness"], "not_applicable");

    // Malformed manifest: explicit error diagnostic and exit code 3.
    let malformed = tempfile::tempdir().unwrap();
    write_file(malformed.path(), "package.json", "{bad json");
    write_file(
        malformed.path(),
        ".rss.toml",
        &format!(
            "[sca]\noffline = true\ncache_path = \"{}\"\n",
            temp.path().join("malformed-cache.json").display()
        ),
    );
    let output = run_scan(malformed.path(), &[".", "--format", "json"]);
    assert_eq!(output.status.code(), Some(3));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid scan JSON");
    assert_eq!(report["status"], "completed_with_errors");
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |diagnostic| diagnostic["code"] == "sca.manifest_parse_error"
                && diagnostic["level"] == "error"
        ));

    // Offline with missing cache for a resolved dependency: explicit coverage warning.
    let offline = sca_fixture(server.addr, &temp.path().join("offline-missing.json"));
    let mut config = fs::read_to_string(offline.path().join(".rss.toml")).unwrap();
    config = config.replace("[sca]\n", "[sca]\noffline = true\n");
    write_file(offline.path(), ".rss.toml", &config);
    let requests_before = server.requests.load(Ordering::SeqCst);
    let output = run_scan(offline.path(), &[".", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["status"], "completed");
    assert_eq!(report["summary"]["total"], 0);
    assert_eq!(report["metadata"]["sca.offline"], "true");
    assert_eq!(report["metadata"]["sca.data_freshness"], "unavailable");
    assert_eq!(report["metadata"]["sca.queries_missing"], "1");
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |diagnostic| diagnostic["code"] == "sca.offline_cache_missing"
                && diagnostic["level"] == "warning"
        ));
    assert_eq!(server.requests.load(Ordering::SeqCst), requests_before);
}

#[test]
fn cli_scan_reports_unresolved_manifest_dependencies_without_lockfile() {
    let temp = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"no-lock\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n",
    );
    write_file(
        dir.path(),
        ".rss.toml",
        &format!(
            "[sca]\noffline = true\ncache_path = \"{}\"\n",
            temp.path().join("unused-cache.json").display()
        ),
    );
    let output = run_scan(dir.path(), &[".", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid scan JSON");
    assert_eq!(report["status"], "completed");
    assert_eq!(report["dependencies"].as_array().unwrap().len(), 1);
    assert_eq!(report["dependencies"][0]["name"], "serde");
    assert_eq!(report["dependencies"][0]["version"], "1");
    assert_eq!(report["dependencies"][0]["direct"], true);
    assert_eq!(report["metadata"]["sca.packages_unresolved"], "1");
    assert_eq!(report["metadata"]["sca.queries_total"], "0");
    assert_eq!(report["metadata"]["sca.data_freshness"], "not_applicable");
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "sca.lockfile_missing"
            && diagnostic["level"] == "warning"));
}
