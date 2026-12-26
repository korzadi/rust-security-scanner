//! Explicit, disabled-by-default MCP client for external servers.
//!
//! External servers are untrusted integrations: each server must be configured
//! explicitly with an HTTPS (or loopback HTTP) URL, optional env-sourced bearer
//! token and a non-empty tool allowlist. Redirects are disabled, responses are
//! bounded, tool output is redacted and optional JSONL audit records never
//! contain credentials or raw tool arguments.

use std::io::Write as _;
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::Method;
use rss_core::clock::now_rfc3339;
use rss_core::config::{ExternalMcpServerConfig, McpClientConfig};
use rss_core::error::{Result, RssError};
use rss_core::Redactor;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::MCP_PROTOCOL_VERSION;

/// Summary of a configured external MCP server (never includes credentials).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalServerSummary {
    pub name: String,
    pub url: String,
    pub allowed_tools: Vec<String>,
}

/// Redacted, bounded result returned by an external tool call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalToolOutput {
    pub server: String,
    pub tool: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
}

/// Client for configured external MCP servers.
#[derive(Debug, Clone)]
pub struct ExternalMcpClient {
    config: McpClientConfig,
    http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct RpcResponse {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct ToolsList {
    tools: Vec<ExternalTool>,
}

#[derive(Deserialize)]
struct ExternalTool {
    name: String,
}

#[derive(Deserialize)]
struct ToolResult {
    #[serde(default)]
    content: Vec<ToolContent>,
    #[serde(rename = "structuredContent", default)]
    structured_content: Option<Value>,
    #[serde(rename = "isError", default)]
    is_error: bool,
}

#[derive(Deserialize)]
struct ToolContent {
    #[serde(default)]
    text: Option<String>,
}

impl ExternalMcpClient {
    /// Build a client from validated configuration. Disabled configuration is
    /// rejected rather than silently ignored.
    pub fn new(config: &McpClientConfig) -> Result<Self> {
        config.validate_config()?;
        if !config.enabled {
            return Err(RssError::Config(
                "external MCP client is disabled; set mcp_client.enabled = true explicitly".into(),
            ));
        }
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(config.timeout_seconds.max(1)))
            .connect_timeout(Duration::from_secs(config.timeout_seconds.clamp(1, 10)))
            .user_agent(concat!("RustSecurityScanner/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| {
                RssError::Internal("could not initialize external MCP HTTP client".into())
            })?;
        Ok(Self {
            config: config.clone(),
            http,
        })
    }

    /// List configured servers without exposing credentials.
    pub fn servers(&self) -> Vec<ExternalServerSummary> {
        self.config
            .servers
            .iter()
            .map(|server| ExternalServerSummary {
                name: server.name.clone(),
                url: server.url.clone(),
                allowed_tools: server.allowed_tools.clone(),
            })
            .collect()
    }

    /// List tools exposed by `server_name` that are also allowed by config.
    pub async fn list_tools(&self, server_name: &str) -> Result<Vec<String>> {
        let server = self.find_server(server_name)?;
        let token = read_server_token(server)?;
        let (session, tools) = self.discover_tools(server, token.as_deref()).await?;
        let _ = session;
        Ok(tools
            .into_iter()
            .filter(|tool| server.allowed_tools.iter().any(|allowed| allowed == tool))
            .collect())
    }

    /// Call one allowlisted tool on an external server.
    pub async fn call_tool(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: Value,
    ) -> Result<ExternalToolOutput> {
        let server = self.find_server(server_name)?.clone();
        if !server
            .allowed_tools
            .iter()
            .any(|allowed| allowed == tool_name)
        {
            let _ = self.record_audit(&server.name, tool_name, "denied", Some("forbidden"));
            return Err(RssError::Forbidden(format!(
                "tool '{tool_name}' is not in the allowlist for external MCP server '{}'",
                server.name
            )));
        }
        if !arguments.is_object() {
            return Err(RssError::InvalidInput(
                "external MCP tool arguments must be a JSON object".into(),
            ));
        }
        let outcome = self.call_tool_inner(&server, tool_name, arguments).await;
        match &outcome {
            Ok(_) => self.record_audit(&server.name, tool_name, "success", None)?,
            Err(error) => {
                let _ = self.record_audit(
                    &server.name,
                    tool_name,
                    "error",
                    Some(error.category().code()),
                );
            }
        }
        outcome
    }

    async fn call_tool_inner(
        &self,
        server: &ExternalMcpServerConfig,
        tool_name: &str,
        arguments: Value,
    ) -> Result<ExternalToolOutput> {
        let token = read_server_token(server)?;
        let (session, tools) = self.discover_tools(server, token.as_deref()).await?;
        if !tools.iter().any(|tool| tool == tool_name) {
            return Err(RssError::NotFound(format!(
                "external MCP server '{}' does not expose tool '{tool_name}'",
                server.name
            )));
        }
        let (_, result) = self
            .send_rpc(
                server,
                token.as_deref(),
                "tools/call",
                json!({ "name": tool_name, "arguments": arguments }),
                Some(&session),
            )
            .await?;
        let call: ToolResult = serde_json::from_value(result).map_err(|_| {
            RssError::Serialization("external MCP tool returned an invalid result".into())
        })?;
        if call.is_error {
            let detail = call
                .content
                .iter()
                .find_map(|item| item.text.as_deref())
                .unwrap_or("tool reported an error");
            let safe: String = Redactor::new()
                .redact_text(detail)
                .chars()
                .take(256)
                .collect();
            return Err(RssError::Engine {
                engine: format!("external-mcp:{}", server.name),
                message: safe,
            });
        }
        let redactor = Redactor::new();
        let content = call
            .content
            .iter()
            .filter_map(|item| item.text.as_deref())
            .map(|text| redactor.redact_text(text))
            .collect::<Vec<_>>()
            .join("\n");
        let content = truncate_output(&content, self.config.max_response_bytes);
        let structured_content = call.structured_content.map(|mut value| {
            redactor.redact_json(&mut value);
            value
        });
        if let Some(structured) = &structured_content {
            if serde_json::to_vec(structured)
                .map(|bytes| bytes.len())
                .unwrap_or(usize::MAX)
                > self.config.max_response_bytes
            {
                return Err(RssError::LimitExceeded(
                    "external MCP tool result exceeded the configured response size".into(),
                ));
            }
        }
        Ok(ExternalToolOutput {
            server: server.name.clone(),
            tool: tool_name.to_string(),
            content,
            structured_content,
        })
    }

    async fn discover_tools(
        &self,
        server: &ExternalMcpServerConfig,
        token: Option<&str>,
    ) -> Result<(String, Vec<String>)> {
        let (headers, _) = self
            .send_rpc(
                server,
                token,
                "initialize",
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {
                        "name": "rust-security-scanner",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
                None,
            )
            .await?;
        let session = headers
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| {
                !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
            })
            .ok_or_else(|| {
                RssError::Serialization(
                    "external MCP server did not return a valid Mcp-Session-Id".into(),
                )
            })?
            .to_string();
        self.notify(server, token, "notifications/initialized", &session)
            .await?;
        let (_, result) = self
            .send_rpc(server, token, "tools/list", json!({}), Some(&session))
            .await?;
        let list: ToolsList = serde_json::from_value(result).map_err(|_| {
            RssError::Serialization("external MCP server returned an invalid tool list".into())
        })?;
        Ok((
            session,
            list.tools.into_iter().map(|tool| tool.name).collect(),
        ))
    }

    async fn send_rpc(
        &self,
        server: &ExternalMcpServerConfig,
        token: Option<&str>,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> Result<(reqwest::header::HeaderMap, Value)> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let response = self.post(server, token, &body, session).await?;
        let status = response.status();
        if matches!(status.as_u16(), 401 | 403) {
            return Err(RssError::Unauthorized(
                "external MCP server rejected the bearer token".into(),
            ));
        }
        if !status.is_success() {
            return Err(RssError::Network(format!(
                "external MCP server returned HTTP status {}",
                status.as_u16()
            )));
        }
        let headers = response.headers().clone();
        let bytes = self.read_bounded(response).await?;
        let parsed: RpcResponse = serde_json::from_slice(&bytes).map_err(|_| {
            RssError::Serialization("external MCP server returned invalid JSON".into())
        })?;
        if parsed.jsonrpc.as_deref() != Some("2.0") {
            return Err(RssError::Serialization(
                "external MCP server returned a non JSON-RPC 2.0 response".into(),
            ));
        }
        if parsed.id.as_ref().and_then(Value::as_str) != Some(id.as_str()) {
            return Err(RssError::Serialization(
                "external MCP response id did not match the request".into(),
            ));
        }
        if let Some(error) = parsed.error {
            return Err(match error.code {
                -32601 => RssError::NotFound(format!(
                    "external MCP server does not support method '{method}'"
                )),
                -32602 => RssError::InvalidInput(
                    "external MCP server rejected the tool parameters".into(),
                ),
                _ => RssError::Network(format!(
                    "external MCP server error {} for '{method}': {}",
                    error.code,
                    Redactor::new()
                        .redact_text(&error.message)
                        .chars()
                        .take(256)
                        .collect::<String>()
                )),
            });
        }
        let result = parsed.result.ok_or_else(|| {
            RssError::Serialization("external MCP server omitted the result".into())
        })?;
        Ok((headers, result))
    }

    async fn notify(
        &self,
        server: &ExternalMcpServerConfig,
        token: Option<&str>,
        method: &str,
        session: &str,
    ) -> Result<()> {
        let body = json!({ "jsonrpc": "2.0", "method": method });
        let response = self.post(server, token, &body, Some(session)).await?;
        let status = response.status();
        if matches!(status.as_u16(), 401 | 403) {
            return Err(RssError::Unauthorized(
                "external MCP server rejected the bearer token".into(),
            ));
        }
        if !status.is_success() {
            return Err(RssError::Network(format!(
                "external MCP notification failed with HTTP status {}",
                status.as_u16()
            )));
        }
        Ok(())
    }

    async fn post(
        &self,
        server: &ExternalMcpServerConfig,
        token: Option<&str>,
        body: &Value,
        session: Option<&str>,
    ) -> Result<reqwest::Response> {
        let mut request = self
            .http
            .request(Method::POST, &server.url)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(session) = session {
            request = request.header("mcp-session-id", session);
        }
        request.send().await.map_err(|error| {
            if error.is_timeout() {
                RssError::Timeout("external MCP request timed out".into())
            } else {
                RssError::Network("external MCP request failed".into())
            }
        })
    }

    async fn read_bounded(&self, mut response: reqwest::Response) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| RssError::Network("external MCP response read failed".into()))?
        {
            if bytes.len().saturating_add(chunk.len()) > self.config.max_response_bytes {
                return Err(RssError::LimitExceeded(
                    "external MCP response exceeded the configured size limit".into(),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    fn find_server(&self, name: &str) -> Result<&ExternalMcpServerConfig> {
        self.config
            .servers
            .iter()
            .find(|server| server.name == name)
            .ok_or_else(|| {
                RssError::NotFound(format!("external MCP server '{name}' is not configured"))
            })
    }

    fn record_audit(
        &self,
        server: &str,
        tool: &str,
        outcome: &str,
        error_code: Option<&str>,
    ) -> Result<()> {
        let Some(path) = &self.config.audit_log else {
            return Ok(());
        };
        let event = json!({
            "timestamp": now_rfc3339(),
            "server": server,
            "tool": tool,
            "outcome": outcome,
            "error_code": error_code,
        });
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|_| RssError::Io(std::io::Error::other("could not open MCP audit log")))?;
        writeln!(file, "{event}")
            .map_err(|_| RssError::Io(std::io::Error::other("could not write MCP audit log")))?;
        Ok(())
    }
}

fn read_server_token(server: &ExternalMcpServerConfig) -> Result<Option<String>> {
    let Some(env_name) = &server.auth_token_env else {
        return Ok(None);
    };
    let token = std::env::var(env_name).map_err(|_| {
        RssError::Unauthorized(format!(
            "external MCP token environment variable '{env_name}' is not set"
        ))
    })?;
    let token = token.trim();
    if token.is_empty() || token.len() > 512 || token.chars().any(char::is_control) {
        return Err(RssError::Unauthorized(format!(
            "external MCP token environment variable '{env_name}' is invalid"
        )));
    }
    Ok(Some(token.to_string()))
}

fn truncate_output(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}[truncated]", &text[..end])
}
