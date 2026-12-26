//! MCP server for Rust Security Scanner (RSS).
//!
//! Provides a local stdio JSON-RPC 2.0 server (Model Context Protocol) that
//! exposes controlled, scoped scanner tools backed by the RSS HTTP API.
//!
//! ## Supported tools
//!
//! - `list_projects` — list authorized projects for the configured token
//! - `get_scanner_capabilities` — local engines, rules, formats and versions
//! - `get_scan_status` — retrieve a scan job in the token scope
//! - `list_findings` — filtered, paginated findings in scope
//! - `get_finding_details` — one redacted finding
//! - `get_scan_report` — report in JSON, SARIF or HTML form
//! - `start_scan` — queue an authorized passive URL scan (requires `authorized: true`)
//! - `cancel_scan` — cancel a queued/running scan in scope
//! - `update_finding_status` — update finding workflow status in scope
//!
//! ## Security model
//!
//! The MCP server never accepts credentials through tool arguments. It uses one
//! preconfigured, scoped RSS API bearer token (typically from `RSS_API_TOKEN`)
//! for every call, and the API enforces organization/project isolation, audit
//! logging, rate limits and request limits. Tool arguments use strict schemas
//! (`additionalProperties: false`); results are bounded in size and redacted by
//! the API before return. Requests larger than the configured limit are
//! rejected without buffering unbounded input.

pub mod external;
pub mod http;

pub use external::{ExternalMcpClient, ExternalServerSummary, ExternalToolOutput};
pub use http::{http_router, serve_http, serve_http_tls, McpHttpConfig};

use std::collections::BTreeSet;
use std::sync::Arc;

use rss_api::model::{ApiFinding, ApiScanJob, FindingFilters, ScanCreateOptions};
use rss_api::ApiClient;
use rss_core::engine::Engine;
use rss_core::error::{Result, RssError};
use rss_core::model::{FindingCategory, FindingStatus, Severity};
use rss_core::version::{ENGINE_VERSION, PRODUCT_NAME, RULE_SET_VERSION, SCHEMA_VERSION};
use rss_core::Redactor;
use rss_dast::DastEngine;
use rss_sast::SastEngine;
use rss_sca::ScaEngine;
use rss_secrets::SecretsEngine;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};

/// MCP protocol version implemented by the server.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Server identifier returned during initialization.
pub const SERVER_NAME: &str = "rss-mcp";

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Limits for the MCP server.
#[derive(Debug, Clone)]
pub struct McpServerConfig {
    /// Maximum input request line size in bytes.
    pub max_request_bytes: usize,
    /// Maximum serialized tool result size in bytes.
    pub max_response_bytes: usize,
    /// Maximum page size allowed in tool arguments.
    pub max_limit: usize,
    /// Default page size for list tools.
    pub default_limit: usize,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            max_request_bytes: 1_048_576,
            max_response_bytes: 4_194_304,
            max_limit: 200,
            default_limit: 50,
        }
    }
}

/// MCP stdio server backed by the RSS HTTP API.
#[derive(Debug, Clone)]
pub struct McpServer {
    client: ApiClient,
    config: Arc<McpServerConfig>,
}

#[derive(Debug)]
struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(JSONRPC_INVALID_PARAMS, message)
    }

    fn method_not_found() -> Self {
        Self::new(JSONRPC_METHOD_NOT_FOUND, "method not found")
    }
}

#[derive(Debug)]
enum ToolError {
    InvalidParams(String),
    Failed(String),
}

impl ToolError {
    fn failed(error: RssError) -> Self {
        let message = match error {
            RssError::Config(message)
            | RssError::InvalidInput(message)
            | RssError::UnsafePath(message)
            | RssError::LimitExceeded(message)
            | RssError::NotFound(message)
            | RssError::Unauthorized(message)
            | RssError::Forbidden(message)
            | RssError::Conflict(message)
            | RssError::Timeout(message)
            | RssError::Network(message) => message,
            other => other.public_message(),
        };
        let message: String = Redactor::new()
            .redact_text(&message)
            .chars()
            .take(512)
            .collect();
        Self::Failed(message)
    }
}

/// Create a server from a scoped API client and default limits.
pub fn server_from_client(client: ApiClient) -> McpServer {
    McpServer::new(client, McpServerConfig::default())
}

/// Create a server from environment variables (`RSS_API_URL`, `RSS_API_TOKEN`).
///
/// Fails closed when either variable is missing or invalid. Credentials are
/// never accepted from MCP tool arguments.
pub fn server_from_env() -> Result<McpServer> {
    let api_url = std::env::var("RSS_API_URL")
        .map_err(|_| RssError::Config("RSS_API_URL is required for the MCP server".into()))?;
    let token = std::env::var("RSS_API_TOKEN")
        .map_err(|_| RssError::Config("RSS_API_TOKEN is required for the MCP server".into()))?;
    let client = ApiClient::new(&api_url, token)?;
    Ok(McpServer::new(client, McpServerConfig::default()))
}

impl McpServer {
    /// Build a server with an explicit client and limits.
    pub fn new(client: ApiClient, config: McpServerConfig) -> Self {
        Self {
            client,
            config: Arc::new(config),
        }
    }

    /// Access the configured limits.
    pub fn config(&self) -> &McpServerConfig {
        &self.config
    }

    /// Handle one JSON-RPC message. Returns `None` for notifications or
    /// messages that do not require a response.
    pub async fn handle_message(&self, message: Value) -> Option<Value> {
        let Some(object) = message.as_object() else {
            return Some(error_response(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "invalid request",
            ));
        };
        let id = object.get("id").cloned();
        let is_notification = id.is_none();
        let version_ok = object
            .get("jsonrpc")
            .and_then(Value::as_str)
            .is_some_and(|version| version == "2.0");
        if !version_ok {
            return if is_notification {
                None
            } else {
                Some(error_response(
                    id.unwrap_or(Value::Null),
                    JSONRPC_INVALID_REQUEST,
                    "jsonrpc must be \"2.0\"",
                ))
            };
        }
        let method = match object.get("method").and_then(Value::as_str) {
            Some(method) => method,
            None => {
                return if is_notification {
                    None
                } else {
                    Some(error_response(
                        id.unwrap_or(Value::Null),
                        JSONRPC_INVALID_REQUEST,
                        "method is required",
                    ))
                };
            }
        };
        let params = object.get("params").cloned().unwrap_or(Value::Null);
        let outcome = self.dispatch(method, params).await;
        if is_notification {
            return None;
        }
        let response_id = id.unwrap_or(Value::Null);
        Some(match outcome {
            Ok(result) => json!({
                "jsonrpc": "2.0",
                "id": response_id,
                "result": result,
            }),
            Err(error) => error_response(response_id, error.code, error.message),
        })
    }

    /// Parse and handle one newline-delimited JSON input line.
    pub async fn handle_line(&self, line: &str) -> Option<String> {
        if line.len() > self.config.max_request_bytes {
            return Some(
                error_response(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "request exceeds maximum size",
                )
                .to_string(),
            );
        }
        let message: Value = match serde_json::from_str(line) {
            Ok(message) => message,
            Err(_) => {
                return Some(
                    error_response(Value::Null, JSONRPC_PARSE_ERROR, "parse error").to_string(),
                );
            }
        };
        self.handle_message(message)
            .await
            .map(|response| response.to_string())
    }

    /// Serve newline-delimited JSON-RPC on stdin/stdout until EOF.
    pub async fn serve_stdio(&self) -> Result<()> {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut writer = BufWriter::new(tokio::io::stdout());
        loop {
            match read_bounded_line(&mut reader, self.config.max_request_bytes).await? {
                BoundedLine::Eof => break,
                BoundedLine::TooLong => {
                    let response = error_response(
                        Value::Null,
                        JSONRPC_INVALID_REQUEST,
                        "request exceeds maximum size",
                    );
                    write_json_line(&mut writer, &response).await?;
                }
                BoundedLine::Line(bytes) => {
                    let Ok(text) = String::from_utf8(bytes) else {
                        let response =
                            error_response(Value::Null, JSONRPC_PARSE_ERROR, "parse error");
                        write_json_line(&mut writer, &response).await?;
                        continue;
                    };
                    let trimmed = text.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(response) = self.handle_line(trimmed).await {
                        let value: Value = serde_json::from_str(&response).unwrap_or_else(|_| {
                            error_response(
                                Value::Null,
                                JSONRPC_PARSE_ERROR,
                                "internal response error",
                            )
                        });
                        write_json_line(&mut writer, &value).await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn dispatch(&self, method: &str, params: Value) -> std::result::Result<Value, RpcError> {
        match method {
            "initialize" => {
                let _requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(MCP_PROTOCOL_VERSION);
                Ok(json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": ENGINE_VERSION
                    },
                    "instructions": "Rust Security Scanner MCP tools. Results are scoped to the configured API token and redacted. Starting scans requires explicit target authorization."
                }))
            }
            "notifications/initialized" | "notifications/cancelled" => Ok(Value::Null),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_definitions(self.config.max_limit) })),
            "tools/call" => self.call_tool(params).await,
            "resources/list" => Ok(json!({ "resources": [] })),
            "prompts/list" => Ok(json!({ "prompts": [] })),
            _ => Err(RpcError::method_not_found()),
        }
    }

    async fn call_tool(&self, params: Value) -> std::result::Result<Value, RpcError> {
        let object = params
            .as_object()
            .ok_or_else(|| RpcError::invalid_params("params must be an object"))?;
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("tool name is required"))?;
        let arguments = object
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !arguments.is_object() {
            return Err(RpcError::invalid_params("tool arguments must be an object"));
        }
        let result = match self.execute_tool(name, arguments).await {
            Ok(value) => match self.success_result(value) {
                Ok(result) => result,
                Err(error) => self.error_result(error),
            },
            Err(ToolError::InvalidParams(message)) => {
                return Err(RpcError::invalid_params(message));
            }
            Err(ToolError::Failed(message)) => self.error_result(message),
        };
        Ok(result)
    }

    fn success_result(&self, value: Value) -> std::result::Result<Value, String> {
        let text = serde_json::to_string(&value)
            .map_err(|_| "tool result could not be serialized".to_string())?;
        if text.len() > self.config.max_response_bytes {
            return Err("tool result exceeds the configured size limit".to_string());
        }
        Ok(json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": value,
            "isError": false
        }))
    }

    fn error_result(&self, message: String) -> Value {
        let message: String = Redactor::new()
            .redact_text(&message)
            .chars()
            .take(512)
            .collect();
        json!({
            "content": [{ "type": "text", "text": message }],
            "isError": true
        })
    }

    async fn execute_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> std::result::Result<Value, ToolError> {
        match name {
            "list_projects" => {
                let args: ListProjectsArgs = parse_args(arguments)?;
                let limit = self.validate_limit(args.limit)?;
                validate_cursor(args.cursor.as_deref())?;
                let page = self
                    .client
                    .list_projects(Some(limit), args.cursor.as_deref())
                    .await
                    .map_err(ToolError::failed)?;
                Ok(json!({
                    "projects": page.items,
                    "pagination": page.pagination,
                }))
            }
            "get_scanner_capabilities" => {
                let _: EmptyArgs = parse_args(arguments)?;
                Ok(scanner_capabilities())
            }
            "get_scan_status" => {
                let args: ScanIdArgs = parse_args(arguments)?;
                validate_id(&args.scan_id, "scan_id")?;
                let scan = self
                    .client
                    .get_scan(&args.scan_id)
                    .await
                    .map_err(ToolError::failed)?;
                Ok(json!({ "scan": scan }))
            }
            "list_findings" => {
                let args: ListFindingsArgs = parse_args(arguments)?;
                let limit = self.validate_limit(args.limit)?;
                validate_cursor(args.cursor.as_deref())?;
                if let Some(scan_id) = args.scan_id.as_deref() {
                    validate_id(scan_id, "scan_id")?;
                }
                if let Some(project_id) = args.project_id.as_deref() {
                    validate_id(project_id, "project_id")?;
                }
                let severity = parse_optional::<Severity>(args.severity.as_deref(), "severity")?;
                let category =
                    parse_optional::<FindingCategory>(args.category.as_deref(), "category")?;
                let status = parse_optional::<FindingStatus>(args.status.as_deref(), "status")?;
                let filters = FindingFilters {
                    scan_id: args.scan_id,
                    project_id: args.project_id,
                    severity,
                    category,
                    status,
                };
                let page = self
                    .client
                    .list_findings(&filters, Some(limit), args.cursor.as_deref())
                    .await
                    .map_err(ToolError::failed)?;
                Ok(json!({
                    "findings": page.items,
                    "pagination": page.pagination,
                }))
            }
            "get_finding_details" => {
                let args: FindingIdArgs = parse_args(arguments)?;
                validate_id(&args.finding_id, "finding_id")?;
                let finding: ApiFinding = self
                    .client
                    .get_finding(&args.finding_id)
                    .await
                    .map_err(ToolError::failed)?;
                Ok(json!({ "finding": finding }))
            }
            "get_scan_report" => {
                let args: GetReportArgs = parse_args(arguments)?;
                validate_id(&args.scan_id, "scan_id")?;
                let format = args
                    .format
                    .unwrap_or_else(|| "json".to_string())
                    .trim()
                    .to_ascii_lowercase();
                match format.as_str() {
                    "json" => {
                        let report = self
                            .client
                            .get_scan_report_json(&args.scan_id)
                            .await
                            .map_err(ToolError::failed)?;
                        Ok(json!({
                            "scan_id": args.scan_id,
                            "format": "json",
                            "report": report,
                        }))
                    }
                    "sarif" => {
                        let report = self
                            .client
                            .get_scan_report_sarif(&args.scan_id)
                            .await
                            .map_err(ToolError::failed)?;
                        Ok(json!({
                            "scan_id": args.scan_id,
                            "format": "sarif",
                            "report": report,
                        }))
                    }
                    "html" => {
                        let html = self
                            .client
                            .get_scan_report_html(&args.scan_id)
                            .await
                            .map_err(ToolError::failed)?;
                        Ok(json!({
                            "scan_id": args.scan_id,
                            "format": "html",
                            "report": html,
                        }))
                    }
                    _ => Err(ToolError::InvalidParams(
                        "format must be json, sarif or html".into(),
                    )),
                }
            }
            "start_scan" => {
                let args: StartScanArgs = parse_args(arguments)?;
                validate_id(&args.project_id, "project_id")?;
                validate_target_url(&args.target_url)?;
                let options = args.options.unwrap_or_default();
                validate_scan_options(&options)?;
                if !args.authorized {
                    return Err(ToolError::Failed(
                        "explicit target authorization acknowledgement is required".into(),
                    ));
                }
                let scan: ApiScanJob = self
                    .client
                    .create_scan(&args.project_id, &args.target_url, options)
                    .await
                    .map_err(ToolError::failed)?;
                Ok(json!({ "scan": scan }))
            }
            "cancel_scan" => {
                let args: ScanIdArgs = parse_args(arguments)?;
                validate_id(&args.scan_id, "scan_id")?;
                let scan = self
                    .client
                    .cancel_scan(&args.scan_id)
                    .await
                    .map_err(ToolError::failed)?;
                Ok(json!({ "scan": scan }))
            }
            "update_finding_status" => {
                let args: UpdateStatusArgs = parse_args(arguments)?;
                validate_id(&args.finding_id, "finding_id")?;
                let status = args
                    .status
                    .parse::<FindingStatus>()
                    .map_err(|_| ToolError::InvalidParams("status is invalid".into()))?;
                let finding = self
                    .client
                    .update_finding_status(&args.finding_id, status)
                    .await
                    .map_err(ToolError::failed)?;
                Ok(json!({ "finding": finding }))
            }
            _ => Err(ToolError::InvalidParams(format!(
                "unknown tool '{}'",
                name.chars().take(64).collect::<String>()
            ))),
        }
    }

    fn validate_limit(&self, limit: Option<usize>) -> std::result::Result<usize, ToolError> {
        let limit = limit.unwrap_or(self.config.default_limit);
        if limit == 0 || limit > self.config.max_limit {
            return Err(ToolError::InvalidParams(format!(
                "limit must be between 1 and {}",
                self.config.max_limit
            )));
        }
        Ok(limit)
    }
}

fn validate_id(value: &str, name: &str) -> std::result::Result<(), ToolError> {
    if value.is_empty()
        || value.chars().count() > 128
        || value
            .chars()
            .any(|c| c.is_control() || !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
    {
        return Err(ToolError::InvalidParams(format!(
            "{name} must be 1-128 characters using letters, digits, '-', '_' or '.'"
        )));
    }
    Ok(())
}

fn validate_cursor(cursor: Option<&str>) -> std::result::Result<(), ToolError> {
    let Some(cursor) = cursor else {
        return Ok(());
    };
    if cursor.is_empty()
        || cursor.chars().count() > 128
        || !cursor
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(ToolError::InvalidParams(
            "cursor must be a valid pagination cursor".into(),
        ));
    }
    Ok(())
}

fn validate_target_url(value: &str) -> std::result::Result<(), ToolError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 2048 || value.chars().any(char::is_control) {
        return Err(ToolError::InvalidParams(
            "target_url must be 1-2048 characters without control characters".into(),
        ));
    }
    Ok(())
}

fn validate_scan_options(options: &ScanCreateOptions) -> std::result::Result<(), ToolError> {
    if options.tags.len() > 32 {
        return Err(ToolError::InvalidParams(
            "options.tags may contain at most 32 entries".into(),
        ));
    }
    for tag in &options.tags {
        if tag.is_empty() || tag.chars().count() > 64 || tag.chars().any(char::is_control) {
            return Err(ToolError::InvalidParams(
                "options.tags entries must be 1-64 characters without control characters".into(),
            ));
        }
    }
    if options.engines.len() > 4 {
        return Err(ToolError::InvalidParams(
            "options.engines may contain at most 4 entries".into(),
        ));
    }
    for engine in &options.engines {
        if !matches!(engine.as_str(), "secrets" | "sca" | "sast" | "dast") {
            return Err(ToolError::InvalidParams(
                "options.engines entries must be secrets, sca, sast or dast".into(),
            ));
        }
    }
    Ok(())
}

fn parse_args<T: DeserializeOwned>(arguments: Value) -> std::result::Result<T, ToolError> {
    serde_json::from_value(arguments).map_err(|error| {
        let message: String = Redactor::new()
            .redact_text(&error.to_string())
            .chars()
            .take(256)
            .collect();
        ToolError::InvalidParams(format!("invalid arguments: {message}"))
    })
}

fn parse_optional<T>(value: Option<&str>, name: &str) -> std::result::Result<Option<T>, ToolError>
where
    T: std::str::FromStr<Err = RssError>,
{
    match value {
        Some(value) => value
            .parse::<T>()
            .map(Some)
            .map_err(|_| ToolError::InvalidParams(format!("{name} is invalid"))),
        None => Ok(None),
    }
}

fn error_response(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn scanner_capabilities() -> Value {
    let engines: Vec<Box<dyn Engine>> = vec![
        Box::new(SecretsEngine::new()),
        Box::new(ScaEngine::new()),
        Box::new(SastEngine::new()),
        Box::new(DastEngine::new()),
    ];
    let engine_values: Vec<Value> = engines
        .iter()
        .map(|engine| {
            let rules = engine.rules();
            json!({
                "name": engine.name(),
                "version": engine.version(),
                "description": engine.description(),
                "rule_count": rules.len(),
                "rules": rules,
            })
        })
        .collect();
    let definitions = tool_definitions(200);
    let tool_names: Vec<&str> = definitions
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .collect();
    json!({
        "tool": {
            "name": PRODUCT_NAME,
            "version": ENGINE_VERSION,
            "schema_version": SCHEMA_VERSION,
            "rule_set_version": RULE_SET_VERSION,
        },
        "engines": engine_values,
        "report_formats": ["json", "sarif", "html"],
        "mcp_protocol_version": MCP_PROTOCOL_VERSION,
        "mcp_tools": tool_names,
        "ai": {
            "provider": "cyber-core",
            "enabled_by_default": false,
        }
    })
}

/// Tool definitions advertised through `tools/list`.
pub fn tool_definitions(max_limit: usize) -> Vec<Value> {
    let limit_schema = json!({
        "type": "integer",
        "minimum": 1,
        "maximum": max_limit,
        "description": "Maximum number of items to return"
    });
    let cursor_schema = json!({
        "type": "string",
        "maxLength": 128,
        "description": "Opaque pagination cursor from a previous response"
    });
    let scan_id_schema = json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "description": "Scan identifier (e.g. scan-...)"
    });
    let finding_id_schema = json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "description": "Finding identifier (e.g. RSS-...)"
    });
    let status_schema = json!({
        "type": "string",
        "enum": ["new", "confirmed", "accepted", "resolved"]
    });
    vec![
        json!({
            "name": "list_projects",
            "description": "List projects visible to the configured API token.",
            "inputSchema": {
                "type": "object",
                "properties": { "limit": limit_schema, "cursor": cursor_schema },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_scanner_capabilities",
            "description": "Report supported engines, rules, formats and versions.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_scan_status",
            "description": "Retrieve the status and summary of an authorized scan.",
            "inputSchema": {
                "type": "object",
                "properties": { "scan_id": scan_id_schema },
                "required": ["scan_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_findings",
            "description": "List filtered, paginated redacted findings in the token scope.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "project_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "informational"] },
                    "category": { "type": "string", "enum": ["sast", "sca", "secret", "dast"] },
                    "status": status_schema,
                    "limit": limit_schema,
                    "cursor": cursor_schema
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_finding_details",
            "description": "Retrieve one redacted finding and its evidence summary.",
            "inputSchema": {
                "type": "object",
                "properties": { "finding_id": finding_id_schema },
                "required": ["finding_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_scan_report",
            "description": "Retrieve a scan report in JSON, SARIF or HTML format.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": scan_id_schema,
                    "format": { "type": "string", "enum": ["json", "sarif", "html"], "default": "json" }
                },
                "required": ["scan_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "start_scan",
            "description": "Queue a bounded passive URL scan for an authorized project and target. Requires authorized=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "target_url": { "type": "string", "minLength": 1, "maxLength": 2048 },
                    "authorized": { "type": "boolean", "const": true },
                    "options": {
                        "type": "object",
                        "properties": {
                            "tags": { "type": "array", "maxItems": 32, "items": { "type": "string", "minLength": 1, "maxLength": 64 } },
                            "engines": { "type": "array", "maxItems": 4, "items": { "type": "string", "enum": ["secrets", "sca", "sast", "dast"] } }
                        },
                        "additionalProperties": false
                    }
                },
                "required": ["project_id", "target_url", "authorized"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "cancel_scan",
            "description": "Cancel a non-terminal scan in the token scope.",
            "inputSchema": {
                "type": "object",
                "properties": { "scan_id": scan_id_schema },
                "required": ["scan_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "update_finding_status",
            "description": "Update the workflow status of a finding in the token scope.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "finding_id": finding_id_schema,
                    "status": status_schema
                },
                "required": ["finding_id", "status"],
                "additionalProperties": false
            }
        }),
    ]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListProjectsArgs {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanIdArgs {
    scan_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingIdArgs {
    finding_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFindingsArgs {
    #[serde(default)]
    scan_id: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetReportArgs {
    scan_id: String,
    #[serde(default)]
    format: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartScanArgs {
    project_id: String,
    target_url: String,
    authorized: bool,
    #[serde(default)]
    options: Option<ScanCreateOptions>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateStatusArgs {
    finding_id: String,
    status: String,
}

enum BoundedLine {
    Eof,
    TooLong,
    Line(Vec<u8>),
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<BoundedLine> {
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let buf = reader.fill_buf().await.map_err(RssError::Io)?;
        if buf.is_empty() {
            if line.is_empty() && !too_long {
                return Ok(BoundedLine::Eof);
            }
            return Ok(if too_long {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line(line)
            });
        }
        if let Some(position) = buf.iter().position(|byte| *byte == b'\n') {
            let take = position + 1;
            if !too_long {
                if line.len() + take > max_bytes {
                    too_long = true;
                    line.clear();
                } else {
                    line.extend_from_slice(&buf[..take]);
                }
            }
            reader.consume(take);
            return Ok(if too_long {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line(line)
            });
        }
        let len = buf.len();
        if !too_long {
            if line.len() + len > max_bytes {
                too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(buf);
            }
        }
        reader.consume(len);
    }
}

async fn write_json_line<W: AsyncWriteExt + Unpin>(writer: &mut W, value: &Value) -> Result<()> {
    let mut text = serde_json::to_vec(value)?;
    text.push(b'\n');
    writer.write_all(&text).await.map_err(RssError::Io)?;
    writer.flush().await.map_err(RssError::Io)?;
    Ok(())
}

/// Return stable, deduplicated engine names (used by tests/tooling).
pub fn engine_names() -> Vec<&'static str> {
    let names = ["secrets", "sca", "sast", "dast"];
    let set: BTreeSet<&'static str> = names.into_iter().collect();
    set.into_iter().collect()
}

/// Build a JSON object from key/value pairs (small helper for tests).
pub fn json_object(pairs: impl IntoIterator<Item = (String, Value)>) -> Value {
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert(key, value);
    }
    Value::Object(map)
}
