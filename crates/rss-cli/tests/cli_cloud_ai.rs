//! End-to-end CLI tests for Cyber Core AI commands, the API server, agents and MCP.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rss_core::context::ScanTarget;
use rss_core::model::{
    Confidence, Evidence, Finding, FindingCategory, FindingStatus, Location, ScanReport,
    ScanStatus, ScanSummary, Severity, ToolInfo,
};
use serde_json::{json, Value};

const FAKE_GITHUB_TOKEN: &str = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
const MOCK_CORE_TOKEN: &str = "cli-core-test-token";
const BOOTSTRAP_TOKEN: &str = "cli-bootstrap-owner-token-0123456789";

fn rss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rss")
}

fn run_rss(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(rss_bin());
    command
        .current_dir(dir)
        .args(args)
        .env_remove("RSS_AI_API_KEY")
        .env_remove("RSS_AI_CLI_TEST_TOKEN")
        .env_remove("RSS_AI_CLI_MISSING_TOKEN")
        .env_remove("RSS_API_TOKEN")
        .env_remove("RSS_API_URL")
        .env_remove("RSS_BOOTSTRAP_TOKEN");
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().unwrap()
}

fn write_sample_report(dir: &Path) -> std::path::PathBuf {
    let finding = Finding {
        id: "RSS-AI-1".into(),
        rule_id: "rss.secret.github_token".into(),
        category: FindingCategory::Secret,
        severity: Severity::High,
        confidence: Confidence::High,
        title: "GitHub token exposed in source".into(),
        description: format!("A credential was found in source: {FAKE_GITHUB_TOKEN}"),
        location: Location::file("src/config.rs", Some(3)),
        evidence: Evidence::new(format!("token={FAKE_GITHUB_TOKEN}"))
            .with_snippet(format!("let token = \"{FAKE_GITHUB_TOKEN}\";"))
            .with_attribute("fingerprint", "sha256:abc123"),
        remediation: "Revoke the token and use a secret manager.".into(),
        references: vec!["https://example.test/rules/secret".into()],
        status: FindingStatus::New,
        first_seen: "2026-01-01T00:00:00Z".into(),
        last_seen: "2026-01-01T00:00:00Z".into(),
        engine_version: "0.1.0".into(),
        rule_version: "1".into(),
    };
    let report = ScanReport {
        schema_version: "1.0.0".into(),
        scan_id: "scan-ai-test".into(),
        tool: ToolInfo::default(),
        target: ScanTarget::repository("/tmp/example"),
        status: ScanStatus::Completed,
        started_at: "2026-01-01T00:00:00Z".into(),
        completed_at: "2026-01-01T00:00:01Z".into(),
        duration_ms: 1000,
        engines: vec![],
        summary: ScanSummary::from_findings(std::slice::from_ref(&finding)),
        findings: vec![finding],
        diagnostics: vec![],
        dependencies: vec![],
        metadata: BTreeMap::new(),
        limitations: vec![],
    };
    let path = dir.join("report.json");
    std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    path
}

fn write_ai_config(dir: &Path, name: &str, content: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

struct MockCore {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    recorded: Arc<Mutex<Vec<Value>>>,
}

impl Drop for MockCore {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn start_mock_core(missing_tools: bool) -> MockCore {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = recorded.clone();
    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let recorded = recorded_clone.clone();
                    let _ = handle_http_connection(stream, missing_tools, recorded);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    MockCore {
        base_url: format!("http://{addr}"),
        stop,
        handle: Some(handle),
        recorded,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn write_http(
    stream: &mut std::net::TcpStream,
    status: &str,
    session: Option<&str>,
    body: &str,
) -> std::io::Result<()> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(session) = session {
        response.push_str(&format!("Mcp-Session-Id: {session}\r\n"));
    }
    response.push_str("\r\n");
    response.push_str(body);
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn handle_http_connection(
    mut stream: std::net::TcpStream,
    missing_tools: bool,
    recorded: Arc<Mutex<Vec<Value>>>,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_subslice(&buffer, b"\r\n\r\n") {
            header_end = position + 4;
            break;
        }
        if buffer.len() > 128 * 1024 {
            write_http(&mut stream, "431 Request Header Fields Too Large", None, "")?;
            return Ok(());
        }
    }
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let content_length = header_text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buffer.len() < header_end + content_length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = &buffer[header_end..buffer.len().min(header_end + content_length)];
    let request_line = header_text.lines().next().unwrap_or("");
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    let authorization_ok = header_text.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("authorization")
                && value.trim() == format!("Bearer {MOCK_CORE_TOKEN}")
        })
    });
    if !path.ends_with("/mcp") {
        write_http(&mut stream, "404 Not Found", None, "")?;
        return Ok(());
    }
    if !authorization_ok {
        write_http(&mut stream, "401 Unauthorized", None, "unauthorized")?;
        return Ok(());
    }
    let request: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let method = request["method"].as_str().unwrap_or("");
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    match method {
        "initialize" => {
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "mock-cyber-core", "version": "0.1.0" }
                }
            });
            write_http(
                &mut stream,
                "200 OK",
                Some("cli-test-session"),
                &response.to_string(),
            )?;
        }
        "notifications/initialized" => {
            write_http(&mut stream, "202 Accepted", Some("cli-test-session"), "")?;
        }
        "tools/list" => {
            let tools: Vec<Value> = if missing_tools {
                vec![]
            } else {
                vec![
                    json!({ "name": "ai_explain_finding" }),
                    json!({ "name": "ai_interpret_risk" }),
                    json!({ "name": "ai_summarize_report" }),
                ]
            };
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tools }
            });
            write_http(&mut stream, "200 OK", None, &response.to_string())?;
        }
        "tools/call" => {
            recorded.lock().unwrap().push(request.clone());
            let name = request["params"]["name"].as_str().unwrap_or("");
            let structured = match name {
                "ai_explain_finding" => json!({
                    "finding_id": "RSS-AI-1",
                    "explanation": "The token is exposed in tracked source.",
                    "risk_level": "high",
                    "remediation": "Rotate the credential and use a secret store.",
                    "confidence": "high"
                }),
                "ai_interpret_risk" => json!({
                    "finding_id": "RSS-AI-1",
                    "overall_risk": "high",
                    "confidence": "high",
                    "contributing_factors": ["public exposure", "credential in repository"]
                }),
                "ai_summarize_report" => json!({
                    "summary_paragraph": "One high severity credential finding requires rotation."
                }),
                _ => {
                    let response = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32602,
                            "message": "unknown tool",
                            "data": { "code": "unknown-tool" }
                        }
                    });
                    write_http(&mut stream, "200 OK", None, &response.to_string())?;
                    return Ok(());
                }
            };
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": structured.to_string() }],
                    "structuredContent": structured,
                    "isError": false
                }
            });
            write_http(&mut stream, "200 OK", None, &response.to_string())?;
        }
        _ => {
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            });
            write_http(&mut stream, "200 OK", None, &response.to_string())?;
        }
    }
    Ok(())
}

#[test]
fn ai_disabled_by_default_and_rejects_other_providers() {
    let dir = tempfile::tempdir().unwrap();
    let report = write_sample_report(dir.path());
    let disabled_config = write_ai_config(dir.path(), "disabled.toml", "[ai]\nenabled = false\n");
    let output = run_rss(
        dir.path(),
        &[
            "ai",
            "summarize",
            report.to_str().unwrap(),
            "--config",
            disabled_config.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("disabled"), "stderr: {stderr}");

    let bad_provider = write_ai_config(
        dir.path(),
        "bad_provider.toml",
        "[ai]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"https://core.example.test\"\n",
    );
    let output = run_rss(
        dir.path(),
        &[
            "ai",
            "summarize",
            report.to_str().unwrap(),
            "--config",
            bad_provider.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cyber-core") || stderr.contains("only compatible"),
        "stderr: {stderr}"
    );

    let missing_env = write_ai_config(
        dir.path(),
        "missing_env.toml",
        "[ai]\nenabled = true\nprovider = \"cyber-core\"\nbase_url = \"https://core.example.test\"\napi_key_env = \"RSS_AI_CLI_MISSING_TOKEN\"\n",
    );
    let output = run_rss(
        dir.path(),
        &[
            "ai",
            "summarize",
            report.to_str().unwrap(),
            "--config",
            missing_env.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not set") || stderr.contains("environment variable"),
        "stderr: {stderr}"
    );

    let remote_http = write_ai_config(
        dir.path(),
        "remote_http.toml",
        "[ai]\nenabled = true\nprovider = \"cyber-core\"\nbase_url = \"http://core.example.test\"\napi_key_env = \"RSS_AI_CLI_MISSING_TOKEN\"\n",
    );
    let output = run_rss(
        dir.path(),
        &[
            "config",
            "validate",
            "--config",
            remote_http.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("https"));
}

#[test]
fn ai_commands_use_cyber_core_and_never_send_raw_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let report = write_sample_report(dir.path());
    let core = start_mock_core(false);
    let config = write_ai_config(
        dir.path(),
        "core.toml",
        &format!(
            "[ai]\nenabled = true\nprovider = \"cyber-core\"\nbase_url = \"{}\"\napi_key_env = \"RSS_AI_CLI_TEST_TOKEN\"\nallow_source_code = false\ntimeout_seconds = 5\nmax_output_tokens = 800\nmax_input_chars = 12000\n",
            core.base_url
        ),
    );
    let envs = [("RSS_AI_CLI_TEST_TOKEN", MOCK_CORE_TOKEN)];

    // Summarize (JSON output).
    let output = run_rss(
        dir.path(),
        &[
            "ai",
            "summarize",
            report.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
            "--format",
            "json",
        ],
        &envs,
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["total_findings"], 1);
    assert_eq!(summary["high_count"], 1);
    assert_eq!(summary["critical_count"], 0);
    assert_eq!(
        summary["summary_paragraph"],
        "One high severity credential finding requires rotation."
    );

    // Explain (text output).
    let output = run_rss(
        dir.path(),
        &[
            "ai",
            "explain",
            report.to_str().unwrap(),
            "--finding-id",
            "RSS-AI-1",
            "--config",
            config.to_str().unwrap(),
        ],
        &envs,
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("AI-assisted output"));
    assert!(stdout.contains("The token is exposed in tracked source."));
    assert!(stdout.contains("risk_level: high"));
    assert!(stdout.contains("Rotate the credential"));

    // Interpret risk (JSON output).
    let output = run_rss(
        dir.path(),
        &[
            "ai",
            "interpret-risk",
            report.to_str().unwrap(),
            "--finding-id",
            "RSS-AI-1",
            "--config",
            config.to_str().unwrap(),
            "--format",
            "json",
        ],
        &envs,
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let risk: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(risk["overall_risk"], "high");
    assert_eq!(risk["contributing_factors"][0], "public exposure");

    // Unknown finding id fails cleanly without contacting Cyber Core.
    let calls_before = core.recorded.lock().unwrap().len();
    let output = run_rss(
        dir.path(),
        &[
            "ai",
            "explain",
            report.to_str().unwrap(),
            "--finding-id",
            "RSS-MISSING",
            "--config",
            config.to_str().unwrap(),
        ],
        &envs,
    );
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(core.recorded.lock().unwrap().len(), calls_before);

    // Redaction: the raw token and snippets never left the machine, and snippets
    // are omitted entirely while allow_source_code = false.
    let recorded = core.recorded.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    let serialized = serde_json::to_string(&*recorded).unwrap();
    assert!(!serialized.contains(FAKE_GITHUB_TOKEN));
    assert!(serialized.contains("REDACTED"));
    for request in recorded.iter() {
        let tool = request["params"]["name"].as_str().unwrap();
        assert!(matches!(
            tool,
            "ai_explain_finding" | "ai_interpret_risk" | "ai_summarize_report"
        ));
        let arguments = &request["params"]["arguments"];
        if tool == "ai_summarize_report" {
            let findings = arguments["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0]["evidence"]["snippets"], json!([]));
        } else {
            assert_eq!(arguments["finding"]["evidence"]["snippets"], json!([]));
        }
    }
}

#[test]
fn ai_fails_closed_when_required_tool_is_not_exposed() {
    let dir = tempfile::tempdir().unwrap();
    let report = write_sample_report(dir.path());
    let core = start_mock_core(true);
    let config = write_ai_config(
        dir.path(),
        "core.toml",
        &format!(
            "[ai]\nenabled = true\nprovider = \"cyber-core\"\nbase_url = \"{}\"\napi_key_env = \"RSS_AI_CLI_TEST_TOKEN\"\nallow_source_code = false\ntimeout_seconds = 5\nmax_output_tokens = 800\nmax_input_chars = 12000\n",
            core.base_url
        ),
    );
    let output = run_rss(
        dir.path(),
        &[
            "ai",
            "summarize",
            report.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
        ],
        &[("RSS_AI_CLI_TEST_TOKEN", MOCK_CORE_TOKEN)],
    );
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("does not expose required AI tool")
            || stderr.contains("does not expose the required tool"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("ai_summarize_report"), "stderr: {stderr}");
    assert!(core.recorded.lock().unwrap().is_empty());
}

#[test]
fn mcp_and_agent_commands_report_missing_configuration_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let output = run_rss(dir.path(), &["mcp"], &[]);
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("RSS_API_URL"), "stderr: {stderr}");

    let output = run_rss(
        dir.path(),
        &[
            "agent",
            "enroll",
            "--api-url",
            "http://127.0.0.1:1",
            "--project-id",
            "proj-x",
        ],
        &[],
    );
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("RSS_API_TOKEN"), "stderr: {stderr}");

    let output = run_rss(
        dir.path(),
        &["agent", "run", "--state", "missing-agent.json", "--once"],
        &[],
    );
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
}

struct ServerChild {
    child: Child,
    base_url: String,
}

impl Drop for ServerChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn pick_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn wait_for_health(base_url: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let addr = base_url.trim_start_matches("http://");
    while Instant::now() < deadline {
        if let Ok(mut stream) = std::net::TcpStream::connect(addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let request =
                format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            if stream.write_all(request.as_bytes()).is_ok() {
                let mut response = String::new();
                if stream.read_to_string(&mut response).is_ok()
                    && response.starts_with("HTTP/1.1 200")
                {
                    return true;
                }
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

fn spawn_server(dir: &Path) -> ServerChild {
    let port = pick_port();
    let child = Command::new(rss_bin())
        .current_dir(dir)
        .args([
            "serve",
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--database",
            "cloud.sqlite3",
        ])
        .env("RSS_BOOTSTRAP_TOKEN", BOOTSTRAP_TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let base_url = format!("http://127.0.0.1:{port}");
    assert!(
        wait_for_health(&base_url, Duration::from_secs(10)),
        "rss serve did not become healthy"
    );
    ServerChild { child, base_url }
}

#[test]
fn cli_serve_agent_and_mcp_work_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let server = spawn_server(dir.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let project_id = runtime.block_on(async {
        let admin = rss_api::ApiClient::new(&server.base_url, BOOTSTRAP_TOKEN).unwrap();
        let project = admin.create_project("CLI Project", None).await.unwrap();
        let agents = admin.list_agents(Some(&project.id)).await.unwrap();
        assert!(agents.is_empty());
        project.id
    });

    // CLI agent enrollment stores credentials privately and never prints the token.
    let output = run_rss(
        dir.path(),
        &[
            "agent",
            "enroll",
            "--api-url",
            &server.base_url,
            "--project-id",
            &project_id,
            "--name",
            "cli-agent",
            "--token-env",
            "RSS_TEST_OWNER_TOKEN",
            "--output",
            "agent.json",
        ],
        &[("RSS_TEST_OWNER_TOKEN", BOOTSTRAP_TOKEN)],
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("rss_agt_"));
    assert!(stdout.contains("cli-agent") || stdout.contains("enrolled agent"));
    let state_path = dir.path().join("agent.json");
    assert!(state_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let state_text = std::fs::read_to_string(&state_path).unwrap();
    let state: Value = serde_json::from_str(&state_text).unwrap();
    let agent_token = state["token"].as_str().unwrap().to_string();
    assert!(agent_token.starts_with("rss_agt_"));
    // `rss agent run --once` heartbeats, finds an empty queue and exits cleanly.
    let output = run_rss(
        dir.path(),
        &["agent", "run", "--state", "agent.json", "--once"],
        &[],
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // `rss mcp` speaks JSON-RPC over stdio using env credentials.
    let mut child = Command::new(rss_bin())
        .current_dir(dir.path())
        .arg("mcp")
        .env("RSS_API_URL", &server.base_url)
        .env("RSS_API_TOKEN", BOOTSTRAP_TOKEN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_projects", "arguments": {} }
            })
        )
        .unwrap();
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[2]["id"], 3);
    let projects = &lines[2]["result"]["structuredContent"]["projects"];
    assert_eq!(projects.as_array().unwrap().len(), 1);
    assert_eq!(projects[0]["id"], project_id);

    // `rss agent revoke` revokes and removes the private state file.
    let output = run_rss(
        dir.path(),
        &["agent", "revoke", "--state", "agent.json"],
        &[],
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!state_path.exists());

    let revoked = runtime.block_on(async {
        let agent = rss_api::ApiClient::new(&server.base_url, &agent_token).unwrap();
        agent.agent_heartbeat().await
    });
    assert!(revoked.is_err());
}
