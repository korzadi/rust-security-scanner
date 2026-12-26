//! Tests for the Streamable HTTP MCP transport and external MCP client.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use rss_api::{ApiClient, ApiConfig, AppState, Store};
use rss_core::config::{ExternalMcpServerConfig, McpClientConfig};
use rss_core::error::RssError;
use rss_mcp::external::ExternalMcpClient;
use rss_mcp::{http_router, McpHttpConfig, McpServer, McpServerConfig};
use serde_json::{json, Value};

const ADMIN_TOKEN: &str = "mcp-http-admin-token-123456";
const HTTP_MCP_TOKEN: &str = "http-mcp-token-0123456789";
const EXT_TOKEN: &str = "external-mcp-token-123456";
const FAKE_SECRET: &str = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";

struct ApiServer {
    base_url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_api() -> ApiServer {
    let store = Store::open_in_memory().unwrap();
    store.bootstrap_admin(ADMIN_TOKEN).unwrap();
    let state = AppState::new(
        store,
        ApiConfig {
            require_verified_domains: false,
            ..ApiConfig::default()
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = rss_api::serve(listener, state).await;
    });
    let base_url = format!("http://{addr}");
    ApiServer { base_url, task }
}

struct HttpMcpServer {
    base_url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for HttpMcpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_http_mcp(
    api: &ApiServer,
    server_config: McpServerConfig,
    http_config: McpHttpConfig,
) -> HttpMcpServer {
    let server = McpServer::new(
        ApiClient::new(&api.base_url, ADMIN_TOKEN).unwrap(),
        server_config,
    );
    let router = http_router(server, http_config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    HttpMcpServer {
        base_url: format!("http://{addr}"),
        task,
    }
}

async fn http_post(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    session: Option<&str>,
    body: &str,
) -> reqwest::Response {
    let mut request = client
        .post(url)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.to_string());
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(session) = session {
        request = request.header("mcp-session-id", session);
    }
    request.send().await.unwrap()
}

#[tokio::test]
async fn http_mcp_transport_auth_sessions_rate_and_body_limits() {
    let api = start_api().await;
    let http_config = McpHttpConfig {
        auth_token: HTTP_MCP_TOKEN.to_string(),
        max_requests_per_minute: 30,
        ..Default::default()
    };
    let server = start_http_mcp(
        &api,
        McpServerConfig {
            max_request_bytes: 1024,
            ..McpServerConfig::default()
        },
        http_config,
    )
    .await;
    let url = format!("{}/mcp", server.base_url);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Authentication is mandatory.
    let no_auth = http_post(&client, &url, None, None, "{}").await;
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        no_auth
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap(),
        "Bearer"
    );
    let wrong_auth = http_post(&client, &url, Some("wrong-token-0123456789"), None, "{}").await;
    assert_eq!(wrong_auth.status(), StatusCode::UNAUTHORIZED);

    // initialize creates a session id.
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" }
        }
    })
    .to_string();
    let init = http_post(&client, &url, Some(HTTP_MCP_TOKEN), None, &init_body).await;
    assert_eq!(init.status(), StatusCode::OK);
    let session = init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(session.len() >= 16);
    let init_value: Value = init.json().await.unwrap();
    assert_eq!(init_value["result"]["serverInfo"]["name"], "rss-mcp");

    // Missing/invalid session is rejected for non-initialize methods.
    let missing = http_post(
        &client,
        &url,
        Some(HTTP_MCP_TOKEN),
        None,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }).to_string(),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
    let invalid = http_post(
        &client,
        &url,
        Some(HTTP_MCP_TOKEN),
        Some("bogus-session"),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }).to_string(),
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    // Notification returns 202 and tools/list works with the session.
    let notification = http_post(
        &client,
        &url,
        Some(HTTP_MCP_TOKEN),
        Some(&session),
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
    )
    .await;
    assert_eq!(notification.status(), StatusCode::ACCEPTED);
    let list = http_post(
        &client,
        &url,
        Some(HTTP_MCP_TOKEN),
        Some(&session),
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {} }).to_string(),
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let list_value: Value = list.json().await.unwrap();
    assert_eq!(list_value["result"]["tools"].as_array().unwrap().len(), 9);

    let call = http_post(
        &client,
        &url,
        Some(HTTP_MCP_TOKEN),
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "list_projects", "arguments": {} }
        })
        .to_string(),
    )
    .await;
    assert_eq!(call.status(), StatusCode::OK);
    let call_value: Value = call.json().await.unwrap();
    assert_eq!(call_value["result"]["isError"], false);
    assert!(call_value["result"]["structuredContent"]["projects"].is_array());

    // Malformed JSON gets a JSON-RPC parse error.
    let malformed = http_post(
        &client,
        &url,
        Some(HTTP_MCP_TOKEN),
        Some(&session),
        "{not json",
    )
    .await;
    assert_eq!(malformed.status(), StatusCode::OK);
    let malformed_value: Value = malformed.json().await.unwrap();
    assert_eq!(malformed_value["error"]["code"], -32700);

    // Enabled body limit is enforced.
    let oversized = "x".repeat(4096);
    let oversized_body = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "ping",
        "params": { "padding": oversized }
    })
    .to_string();
    let too_large = http_post(
        &client,
        &url,
        Some(HTTP_MCP_TOKEN),
        Some(&session),
        &oversized_body,
    )
    .await;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // GET is rejected with Allow; DELETE terminates the session.
    let get_response = client
        .get(&url)
        .bearer_auth(HTTP_MCP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(get_response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(get_response
        .headers()
        .get(header::ALLOW)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("POST"));
    let delete = client
        .delete(&url)
        .bearer_auth(HTTP_MCP_TOKEN)
        .header("mcp-session-id", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::NO_CONTENT);
    let after_delete = http_post(
        &client,
        &url,
        Some(HTTP_MCP_TOKEN),
        Some(&session),
        &json!({ "jsonrpc": "2.0", "id": 6, "method": "ping", "params": {} }).to_string(),
    )
    .await;
    assert_eq!(after_delete.status(), StatusCode::BAD_REQUEST);

    // Rate limit is enforced on a small-window instance.
    let limited = start_http_mcp(
        &api,
        McpServerConfig::default(),
        McpHttpConfig {
            auth_token: HTTP_MCP_TOKEN.to_string(),
            max_requests_per_minute: 2,
            ..Default::default()
        },
    )
    .await;
    let limited_url = format!("{}/mcp", limited.base_url);
    let init = http_post(
        &client,
        &limited_url,
        Some(HTTP_MCP_TOKEN),
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        })
        .to_string(),
    )
    .await;
    assert_eq!(init.status(), StatusCode::OK);
    let second = http_post(
        &client,
        &limited_url,
        Some(HTTP_MCP_TOKEN),
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {}
        })
        .to_string(),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let third = http_post(
        &client,
        &limited_url,
        Some(HTTP_MCP_TOKEN),
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "initialize",
            "params": {}
        })
        .to_string(),
    )
    .await;
    assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[derive(Default)]
struct ExternalState {
    calls: Vec<(String, Value)>,
    auth_headers: Vec<Option<String>>,
    session_headers: Vec<Option<String>>,
    tool_error: bool,
}

#[derive(Clone)]
struct ExternalMock {
    state: Arc<Mutex<ExternalState>>,
}

async fn external_mcp(
    State(mock): State<ExternalMock>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    if auth.as_deref() != Some(&format!("Bearer {EXT_TOKEN}")) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let session = headers
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let method = request["method"].as_str().unwrap_or("");
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    if method == "initialize" {
        let mut response = Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "external-mock", "version": "1" }
            }
        }))
        .into_response();
        response
            .headers_mut()
            .insert("mcp-session-id", HeaderValue::from_static("ext-session-1"));
        return response;
    }
    if method == "notifications/initialized" {
        return StatusCode::ACCEPTED.into_response();
    }
    if session.as_deref() != Some("ext-session-1") {
        return (StatusCode::BAD_REQUEST, "missing session").into_response();
    }
    {
        let mut state = mock.state.lock().unwrap();
        state.auth_headers.push(auth);
        state.session_headers.push(session);
    }
    if method == "tools/list" {
        return Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [{ "name": "echo" }, { "name": "secret_tool" }]
            }
        }))
        .into_response();
    }
    if method == "tools/call" {
        let name = request["params"]["name"].as_str().unwrap_or("");
        let arguments = request["params"]["arguments"].clone();
        mock.state
            .lock()
            .unwrap()
            .calls
            .push((name.to_string(), arguments.clone()));
        if name == "echo" {
            if arguments.get("slow").and_then(Value::as_bool) == Some(true) {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            let text = arguments
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let output = format!("echo: {text} token={FAKE_SECRET}");
            let result = if arguments.get("fail").and_then(Value::as_bool) == Some(true) {
                json!({
                    "content": [{ "type": "text", "text": format!("boom token={FAKE_SECRET}") }],
                    "isError": true
                })
            } else if arguments.get("huge").and_then(Value::as_bool) == Some(true) {
                json!({
                    "content": [{ "type": "text", "text": "x".repeat(5000) }],
                    "isError": false
                })
            } else {
                json!({
                    "content": [{ "type": "text", "text": output }],
                    "structuredContent": {
                        "reply": output,
                        "count": 2
                    },
                    "isError": false
                })
            };
            return Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response();
        }
        if name == "missing_tool" {
            return Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": "unknown tool" }
            }))
            .into_response();
        }
    }
    let _ = mock.state.lock().unwrap().tool_error;
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32601, "message": "method not found" }
    }))
    .into_response()
}

async fn start_external_mock() -> (String, ExternalMock) {
    let mock = ExternalMock {
        state: Arc::new(Mutex::new(ExternalState::default())),
    };
    let app = Router::new()
        .route("/mcp", post(external_mcp))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/mcp"), mock)
}

#[tokio::test]
async fn external_mcp_client_disabled_allowlist_redaction_audit_and_limits() {
    let (url, mock) = start_external_mock().await;
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");

    // Disabled by default and configuration validation rejects unsafe settings.
    assert!(matches!(
        ExternalMcpClient::new(&McpClientConfig::default()),
        Err(RssError::Config(_))
    ));
    let bad = McpClientConfig {
        enabled: true,
        servers: vec![ExternalMcpServerConfig {
            name: "bad".into(),
            url: "http://remote.example.test/mcp".into(),
            auth_token_env: Some("BAD ENV".into()),
            allowed_tools: vec![],
        }],
        ..Default::default()
    };
    assert!(bad.validate_config().is_err());

    let env_name = "RSS_TEST_EXTERNAL_MCP_TOKEN";
    std::env::remove_var(env_name);
    let config = McpClientConfig {
        enabled: true,
        timeout_seconds: 1,
        max_response_bytes: 2048,
        audit_log: Some(audit_path.to_string_lossy().to_string()),
        servers: vec![ExternalMcpServerConfig {
            name: "ext".into(),
            url: url.clone(),
            auth_token_env: Some(env_name.into()),
            allowed_tools: vec!["echo".into(), "missing_tool".into()],
        }],
    };
    assert!(config.validate_config().is_ok());
    // Missing token environment variable fails closed.
    let client = ExternalMcpClient::new(&config).unwrap();
    let error = client.list_tools("ext").await.unwrap_err();
    assert!(matches!(error, RssError::Unauthorized(_)));
    assert!(client.call_tool("ext", "echo", json!({})).await.is_err());
    // Denied allowlist calls do not contact the server and are audited.
    assert!(matches!(
        client
            .call_tool("ext", "secret_tool", json!({"text": "x"}))
            .await,
        Err(RssError::Forbidden(_))
    ));

    std::env::set_var(env_name, EXT_TOKEN);
    let servers = client.servers();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].name, "ext");
    assert_eq!(servers[0].allowed_tools, vec!["echo", "missing_tool"]);

    // Only exposed + allowlisted tools are listed.
    let tools = client.list_tools("ext").await.unwrap();
    assert_eq!(tools, vec!["echo"]);
    assert!(matches!(
        client.list_tools("unknown").await,
        Err(RssError::NotFound(_))
    ));

    let output = client
        .call_tool("ext", "echo", json!({ "text": "hello" }))
        .await
        .unwrap();
    assert_eq!(output.server, "ext");
    assert_eq!(output.tool, "echo");
    assert!(!output.content.contains(FAKE_SECRET));
    assert!(output.content.contains("REDACTED"));
    let structured = output.structured_content.unwrap();
    assert!(!structured.to_string().contains(FAKE_SECRET));
    assert_eq!(structured["count"], 2);
    {
        let state = mock.state.lock().unwrap();
        assert!(!state.calls.is_empty());
        let (name, args) = state.calls.last().unwrap();
        assert_eq!(name, "echo");
        assert_eq!(args["text"], "hello");
        let expected_auth = format!("Bearer {EXT_TOKEN}");
        assert_eq!(
            state.auth_headers.last().unwrap().as_deref(),
            Some(expected_auth.as_str())
        );
        assert!(state
            .session_headers
            .iter()
            .any(|session| session.as_deref() == Some("ext-session-1")));
    }

    // Non-allowlisted even if exposed by server is denied before network.
    let calls_before = mock.state.lock().unwrap().calls.len();
    assert!(matches!(
        client
            .call_tool("ext", "secret_tool", json!({"text": "x"}))
            .await,
        Err(RssError::Forbidden(_))
    ));
    assert_eq!(mock.state.lock().unwrap().calls.len(), calls_before);

    // Tool errors preserve redacted detail; invalid arguments are rejected.
    let tool_error = client
        .call_tool("ext", "echo", json!({ "text": "x", "fail": true }))
        .await
        .unwrap_err();
    assert!(matches!(tool_error, RssError::Engine { .. }));
    assert!(!tool_error.to_string().contains(FAKE_SECRET));
    assert!(tool_error.to_string().contains("REDACTED"));
    assert!(matches!(
        client.call_tool("ext", "echo", json!([1, 2])).await,
        Err(RssError::InvalidInput(_))
    ));
    assert!(matches!(
        client.call_tool("ext", "missing_tool", json!({})).await,
        Err(RssError::NotFound(_))
    ));

    // Response size limit fails closed.
    let error = client
        .call_tool("ext", "echo", json!({ "text": "x", "huge": true }))
        .await
        .unwrap_err();
    assert!(matches!(error, RssError::LimitExceeded(_)), "{error:?}");

    // Timeout is enforced.
    let error = client
        .call_tool("ext", "echo", json!({ "text": "x", "slow": true }))
        .await
        .unwrap_err();
    assert!(matches!(error, RssError::Timeout(_)), "{error:?}");

    // Audit log records outcomes without secrets or arguments.
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit.contains("\"outcome\":\"success\""));
    assert!(audit.contains("\"outcome\":\"denied\""));
    assert!(audit.contains("\"outcome\":\"error\""));
    assert!(!audit.contains(EXT_TOKEN));
    assert!(!audit.contains(FAKE_SECRET));
    assert!(!audit.contains("\"text\":\"hello\""));

    std::env::remove_var(env_name);
}

#[test]
fn mcp_client_config_validation_rules() {
    let valid = McpClientConfig {
        enabled: true,
        servers: vec![ExternalMcpServerConfig {
            name: "docs".into(),
            url: "https://mcp.example.test/mcp".into(),
            auth_token_env: Some("DOCS_TOKEN".into()),
            allowed_tools: vec!["search".into()],
        }],
        ..Default::default()
    };
    assert!(valid.validate_config().is_ok());

    let mut duplicate = valid.clone();
    duplicate.servers.push(valid.servers[0].clone());
    assert!(duplicate.validate_config().is_err());

    let mut empty_enabled = McpClientConfig {
        enabled: true,
        ..Default::default()
    };
    assert!(empty_enabled.validate_config().is_err());
    empty_enabled.enabled = false;
    assert!(empty_enabled.validate_config().is_ok());

    let mut query_url = valid.clone();
    query_url.servers[0].url = "https://mcp.example.test/mcp?x=1".into();
    assert!(query_url.validate_config().is_err());

    let mut bad_tool = valid.clone();
    bad_tool.servers[0].allowed_tools = vec!["bad tool".into()];
    assert!(bad_tool.validate_config().is_err());

    let mut bad_timeout = valid;
    bad_timeout.timeout_seconds = 0;
    assert!(bad_timeout.validate_config().is_err());
}
