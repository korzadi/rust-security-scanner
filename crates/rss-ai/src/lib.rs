//! Cyber Core-only AI client for Rust Security Scanner (RSS).
//!
//! AI-assisted features in RSS are exclusive to **Axyron Cyber Core**. This
//! crate speaks the Cyber Core MCP endpoint (`POST <base_url>/mcp`, JSON-RPC
//! 2.0 over HTTP with a bearer token). No other AI provider or direct hosted
//! model endpoint is supported.
//!
//! ## Behavior
//!
//! - AI is strictly opt-in; without a configured Cyber Core deployment RSS
//!   scanners work normally and AI features stay disabled.
//! - Findings are redacted and bounded before any data leaves the machine.
//! - Model output is untrusted advice, never a replacement for deterministic
//!   detection or validation.
//! - Operations fail closed: if Cyber Core does not expose the required AI
//!   tool (`ai_explain_finding`, `ai_interpret_risk`, `ai_summarize_report`),
//!   the call returns an error instead of silently degrading to another
//!   provider.
//!
//! ## Configuration
//!
//! Configure `[ai]` in `.rss.toml`:
//!
//! ```toml
//! [ai]
//! enabled = true
//! provider = "cyber-core"
//! base_url = "https://core.example.test"
//! api_key_env = "RSS_AI_API_KEY"
//! ```
//!
//! `RSS_AI_API_KEY` (or the configured environment variable) holds the Cyber
//! Core bearer token and is never stored in configuration files.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::redirect::Policy;
use rss_core::config::AiConfig;
use rss_core::error::{Result, RssError};
use rss_core::model::{Finding, Location, Severity};
use rss_core::Redactor;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::Mutex;

/// The only supported AI provider identifier.
pub const CYBER_CORE_PROVIDER: &str = "cyber-core";
/// MCP protocol version negotiated with Cyber Core.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// HTTP header carrying the MCP correlation session id.
pub const MCP_SESSION_HEADER: &str = "mcp-session-id";
/// Maximum accepted Cyber Core response body size.
pub const MAX_RESPONSE_BYTES: usize = 1_048_576;
/// Cyber Core MCP tool contract for finding explanations.
pub const TOOL_EXPLAIN_FINDING: &str = "ai_explain_finding";
/// Cyber Core MCP tool contract for risk interpretation.
pub const TOOL_INTERPRET_RISK: &str = "ai_interpret_risk";
/// Cyber Core MCP tool contract for report summaries.
pub const TOOL_SUMMARIZE_REPORT: &str = "ai_summarize_report";

/// AI finding explanation returned by Cyber Core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiFindingExplanation {
    /// The finding ID being explained.
    pub finding_id: String,
    /// Natural language explanation of the finding.
    pub explanation: String,
    /// Risk assessment (low, medium, high).
    pub risk_level: String,
    /// Remediation suggestion.
    pub remediation: String,
    /// Confidence in the explanation (low, medium, high).
    pub confidence: String,
}

/// AI risk interpretation returned by Cyber Core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiRiskInterpretation {
    /// The finding ID being interpreted.
    pub finding_id: String,
    /// Overall risk assessment.
    pub overall_risk: String,
    /// Confidence in the assessment.
    pub confidence: String,
    /// Contributing factors.
    pub contributing_factors: Vec<String>,
}

/// AI report summary returned by Cyber Core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiReportSummary {
    /// Total findings.
    pub total_findings: usize,
    /// Number of critical findings.
    pub critical_count: usize,
    /// Number of high findings.
    pub high_count: usize,
    /// Summary paragraph.
    pub summary_paragraph: String,
}

/// AI-assisted analysis provider.
///
/// The only implementation shipped by RSS is [`CyberCoreClient`].
#[async_trait]
pub trait AiProvider: Send + Sync {
    /// Provider identifier.
    fn name(&self) -> &str;

    /// Optional model hint, or the provider name when unset.
    fn model(&self) -> &str;

    /// Effective configuration.
    fn config(&self) -> &AiConfig;

    /// Explain a deterministic finding.
    async fn explain_finding(&self, finding: &Finding) -> Result<AiFindingExplanation>;

    /// Interpret the risk of a deterministic finding.
    async fn interpret_risk(&self, finding: &Finding) -> Result<AiRiskInterpretation>;

    /// Summarize a deterministic scan report.
    async fn summarize_report(&self, findings: &[Finding]) -> Result<AiReportSummary>;
}

/// Client for the Axyron Cyber Core MCP endpoint.
pub struct CyberCoreClient {
    config: AiConfig,
    endpoint: String,
    token: String,
    http: reqwest::Client,
    session: Mutex<Option<String>>,
    next_id: AtomicU64,
}

impl std::fmt::Debug for CyberCoreClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CyberCoreClient")
            .field("endpoint", &self.endpoint)
            .field("provider", &self.config.provider)
            .field("model", &self.config.model)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl CyberCoreClient {
    /// Build a client from validated AI configuration.
    ///
    /// The bearer token is read from the configured environment variable. The
    /// client performs network I/O lazily on the first AI operation.
    pub fn new(config: &AiConfig) -> Result<Self> {
        config.validate_config()?;
        if !config.enabled {
            return Err(RssError::Config(
                "AI features are disabled; enable ai.enabled only when Cyber Core is configured"
                    .into(),
            ));
        }
        if config.provider != CYBER_CORE_PROVIDER {
            return Err(RssError::Config(format!(
                "AI provider '{}' is not supported; RSS AI is only compatible with Axyron Cyber Core ('{}')",
                config.provider, CYBER_CORE_PROVIDER
            )));
        }

        let base_url = config
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| RssError::Config("ai.base_url is required".into()))?;
        let parsed = url::Url::parse(base_url)
            .map_err(|_| RssError::Config("ai.base_url must be a valid URL".into()))?;
        if !matches!(parsed.scheme(), "https" | "http") {
            return Err(RssError::Config(
                "ai.base_url must use https (http is only allowed for loopback)".into(),
            ));
        }
        if parsed.scheme() == "http" && !is_loopback_host(parsed.host_str()) {
            return Err(RssError::Config(
                "ai.base_url must use https unless targeting loopback".into(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(RssError::Config(
                "ai.base_url must not contain embedded credentials".into(),
            ));
        }
        let endpoint = mcp_endpoint(base_url);

        let env_name = config
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| RssError::Config("ai.api_key_env is required".into()))?;
        let token = std::env::var(env_name).map_err(|_| {
            RssError::Unauthorized(format!(
                "Cyber Core bearer token environment variable '{env_name}' is not set"
            ))
        })?;
        let token = token.trim();
        if token.is_empty() {
            return Err(RssError::Unauthorized(format!(
                "Cyber Core bearer token environment variable '{env_name}' is empty"
            )));
        }
        if token.chars().any(|c| c.is_control()) {
            return Err(RssError::Config(format!(
                "Cyber Core bearer token in '{env_name}' contains control characters"
            )));
        }

        let timeout = Duration::from_secs(config.timeout_seconds.max(1));
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(config.timeout_seconds.clamp(1, 10)))
            .user_agent(concat!("RustSecurityScanner/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| RssError::Internal("could not initialize HTTP client".into()))?;

        Ok(Self {
            config: config.clone(),
            endpoint,
            token: token.to_string(),
            http,
            session: Mutex::new(None),
            next_id: AtomicU64::new(1),
        })
    }

    /// Cyber Core MCP endpoint URL.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    async fn execute(&self, body: &Value, session_id: Option<&str>) -> Result<reqwest::Response> {
        let mut request = self
            .http
            .post(&self.endpoint)
            .bearer_auth(&self.token)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(body);
        if let Some(session_id) = session_id {
            request = request.header(MCP_SESSION_HEADER, session_id);
        }
        request.send().await.map_err(classify_transport)
    }

    async fn send_rpc(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<(reqwest::header::HeaderMap, Value)> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let response = self.execute(&body, session_id).await?;
        let status = response.status();
        if matches!(status.as_u16(), 401 | 403) {
            return Err(RssError::Unauthorized(format!(
                "Cyber Core rejected the bearer token (HTTP {})",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(RssError::Network(format!(
                "Cyber Core MCP request failed with HTTP {}",
                status.as_u16()
            )));
        }
        let headers = response.headers().clone();
        let bytes = read_bounded(response).await?;
        if bytes.is_empty() {
            return Err(RssError::Serialization(
                "Cyber Core returned an empty MCP response".into(),
            ));
        }
        let parsed: RpcResponse = serde_json::from_slice(&bytes)
            .map_err(|_| RssError::Serialization("Cyber Core returned invalid JSON".into()))?;
        if parsed.jsonrpc.as_deref() != Some("2.0") {
            return Err(RssError::Serialization(
                "Cyber Core returned a non JSON-RPC 2.0 response".into(),
            ));
        }
        if parsed.id.as_ref().and_then(Value::as_u64) != Some(id) {
            return Err(RssError::Serialization(
                "Cyber Core MCP response id did not match the request".into(),
            ));
        }
        if let Some(error) = parsed.error {
            return Err(map_rpc_error(method, error));
        }
        let result = parsed.result.ok_or_else(|| {
            RssError::Serialization("Cyber Core MCP response omitted the result".into())
        })?;
        Ok((headers, result))
    }

    async fn notify(&self, method: &str, session_id: &str) -> Result<()> {
        let body = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        let response = self.execute(&body, Some(session_id)).await?;
        let status = response.status();
        if matches!(status.as_u16(), 401 | 403) {
            return Err(RssError::Unauthorized(format!(
                "Cyber Core rejected the bearer token (HTTP {})",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(RssError::Network(format!(
                "Cyber Core MCP notification failed with HTTP {}",
                status.as_u16()
            )));
        }
        Ok(())
    }

    async fn ensure_session(&self) -> Result<String> {
        let mut guard = self.session.lock().await;
        if let Some(session_id) = guard.as_ref() {
            return Ok(session_id.clone());
        }
        let params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "rust-security-scanner",
                "version": env!("CARGO_PKG_VERSION"),
            },
        });
        let (headers, _result) = self.send_rpc("initialize", params, None).await?;
        let session_id = headers
            .get(MCP_SESSION_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .unwrap_or_default();
        if session_id.is_empty()
            || session_id.len() > 128
            || session_id.chars().any(|c| c.is_control())
        {
            return Err(RssError::Serialization(
                "Cyber Core did not return a valid Mcp-Session-Id header".into(),
            ));
        }
        self.notify("notifications/initialized", session_id).await?;
        let session_id = session_id.to_string();
        *guard = Some(session_id.clone());
        Ok(session_id)
    }

    async fn list_tools(&self) -> Result<Vec<String>> {
        let session_id = self.ensure_session().await?;
        let (_headers, result) = self
            .send_rpc("tools/list", json!({}), Some(&session_id))
            .await?;
        let parsed: ToolsListResult = serde_json::from_value(result).map_err(|_| {
            RssError::Serialization("Cyber Core returned an invalid tool list".into())
        })?;
        Ok(parsed.tools.into_iter().map(|tool| tool.name).collect())
    }

    async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value> {
        let tools = self.list_tools().await?;
        if !tools.iter().any(|tool| tool == name) {
            return Err(RssError::NotFound(format!(
                "Cyber Core MCP does not expose required AI tool '{name}'"
            )));
        }
        let session_id = self.ensure_session().await?;
        let (_headers, result) = self
            .send_rpc(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
                Some(&session_id),
            )
            .await?;
        let call: ToolCallResult = serde_json::from_value(result).map_err(|_| {
            RssError::Serialization("Cyber Core returned an invalid tool result".into())
        })?;
        if call.is_error {
            let code = call
                .structured_content
                .as_ref()
                .and_then(|value| value.get("code"))
                .and_then(Value::as_str);
            let detail = code
                .or_else(|| {
                    call.content
                        .iter()
                        .find_map(|item| item.text.as_deref())
                        .map(str::trim)
                })
                .unwrap_or("unknown error");
            return Err(map_cyber_core_code(
                code,
                format!("Cyber Core rejected AI tool '{name}': {detail}"),
            ));
        }
        if let Some(value) = call.structured_content {
            return Ok(value);
        }
        if let Some(text) = call.content.into_iter().find_map(|item| item.text) {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(RssError::Serialization(
                    "Cyber Core AI tool returned empty content".into(),
                ));
            }
            return Ok(match serde_json::from_str::<Value>(trimmed) {
                Ok(value) => value,
                Err(_) => Value::String(trimmed.to_string()),
            });
        }
        Err(RssError::Serialization(
            "Cyber Core AI tool returned no content".into(),
        ))
    }

    fn check_input_size(&self, arguments: &Value) -> Result<()> {
        let size = serde_json::to_string(arguments)?.len();
        if size > self.config.max_input_chars {
            return Err(RssError::LimitExceeded(format!(
                "AI request size {size} exceeds ai.max_input_chars {}",
                self.config.max_input_chars
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl AiProvider for CyberCoreClient {
    fn name(&self) -> &str {
        CYBER_CORE_PROVIDER
    }

    fn model(&self) -> &str {
        self.config
            .model
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(CYBER_CORE_PROVIDER)
    }

    fn config(&self) -> &AiConfig {
        &self.config
    }

    async fn explain_finding(&self, finding: &Finding) -> Result<AiFindingExplanation> {
        let context = finding_context(finding, self.config.allow_source_code);
        let arguments = json!({
            "finding": context,
            "max_output_tokens": self.config.max_output_tokens,
        });
        self.check_input_size(&arguments)?;
        let value = self.call_tool(TOOL_EXPLAIN_FINDING, arguments).await?;
        parse_explanation(value, &finding.id)
    }

    async fn interpret_risk(&self, finding: &Finding) -> Result<AiRiskInterpretation> {
        let context = finding_context(finding, self.config.allow_source_code);
        let arguments = json!({
            "finding": context,
            "max_output_tokens": self.config.max_output_tokens,
        });
        self.check_input_size(&arguments)?;
        let value = self.call_tool(TOOL_INTERPRET_RISK, arguments).await?;
        parse_risk_interpretation(value, &finding.id)
    }

    async fn summarize_report(&self, findings: &[Finding]) -> Result<AiReportSummary> {
        let contexts: Vec<Value> = findings
            .iter()
            .map(|finding| finding_context(finding, self.config.allow_source_code))
            .collect();
        let arguments = json!({
            "total_findings": findings.len(),
            "critical_count": count_severity(findings, Severity::Critical),
            "high_count": count_severity(findings, Severity::High),
            "findings": contexts,
            "max_output_tokens": self.config.max_output_tokens,
        });
        self.check_input_size(&arguments)?;
        let value = self.call_tool(TOOL_SUMMARIZE_REPORT, arguments).await?;
        parse_summary(value, findings)
    }
}

/// Factory for creating the Cyber Core-backed AI provider.
#[derive(Debug, Clone)]
pub struct AiProviderFactory;

impl AiProviderFactory {
    /// Create the only supported AI provider: Axyron Cyber Core.
    pub fn create(config: &AiConfig) -> Result<Box<dyn AiProvider>> {
        Ok(Box::new(CyberCoreClient::new(config)?))
    }
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("localhost" | "127.0.0.1" | "::1"))
}

fn mcp_endpoint(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.ends_with("/mcp") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/mcp")
    }
}

fn classify_transport(error: reqwest::Error) -> RssError {
    if error.is_timeout() {
        RssError::Timeout("Cyber Core MCP request timed out".into())
    } else if error.is_connect() {
        RssError::Network("could not connect to Cyber Core MCP endpoint".into())
    } else {
        RssError::Network("Cyber Core MCP request failed".into())
    }
}

async fn read_bounded(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(classify_transport)? {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(RssError::LimitExceeded(format!(
                "Cyber Core response exceeds {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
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
struct RpcError {
    code: i64,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: Option<Value>,
}

fn map_rpc_error(method: &str, error: RpcError) -> RssError {
    let data_code = error
        .data
        .as_ref()
        .and_then(|data| data.get("code"))
        .and_then(Value::as_str);
    match error.code {
        -32601 => RssError::NotFound(format!("Cyber Core MCP does not support method '{method}'")),
        -32602 if data_code == Some("unknown-tool") => RssError::NotFound(format!(
            "Cyber Core MCP does not expose the required tool for '{method}'"
        )),
        _ => map_cyber_core_code(
            data_code,
            format!(
                "Cyber Core MCP error {} for '{method}': {}",
                error.code, error.message
            ),
        ),
    }
}

fn map_cyber_core_code(code: Option<&str>, message: String) -> RssError {
    match code {
        Some("active-paid-subscription-required")
        | Some("agent-not-entitled")
        | Some("unauthorized") => RssError::Forbidden(message),
        Some("quota-exceeded") | Some("rate-limit-exceeded") => RssError::LimitExceeded(message),
        _ => RssError::Internal(message),
    }
}

#[derive(Deserialize)]
struct ToolsListResult {
    tools: Vec<McpTool>,
}

#[derive(Deserialize)]
struct McpTool {
    name: String,
}

#[derive(Deserialize)]
struct ToolCallResult {
    #[serde(default)]
    content: Vec<McpContent>,
    #[serde(rename = "structuredContent", default)]
    structured_content: Option<Value>,
    #[serde(rename = "isError", default)]
    is_error: bool,
}

#[derive(Deserialize)]
struct McpContent {
    #[serde(default)]
    text: Option<String>,
}

fn redact(redactor: &Redactor, text: &str) -> String {
    redactor.redact_text(text)
}

fn location_context(location: &Location, redactor: &Redactor) -> Value {
    match location {
        Location::File {
            path,
            start_line,
            end_line,
            column,
        } => json!({
            "type": "file",
            "path": redact(redactor, path),
            "start_line": start_line,
            "end_line": end_line,
            "column": column,
        }),
        Location::Url { url } => json!({
            "type": "url",
            "url": redact(redactor, url),
        }),
        Location::Package {
            ecosystem,
            name,
            version,
            manifest_path,
        } => json!({
            "type": "package",
            "ecosystem": redact(redactor, ecosystem),
            "name": redact(redactor, name),
            "version": redact(redactor, version),
            "manifest_path": manifest_path.as_deref().map(|value| redact(redactor, value)),
        }),
        Location::Other { description } => json!({
            "type": "other",
            "description": redact(redactor, description),
        }),
    }
}

fn finding_context(finding: &Finding, allow_snippets: bool) -> Value {
    let redactor = Redactor::new();
    let mut attributes = Map::new();
    for (key, value) in &finding.evidence.attributes {
        attributes.insert(
            redact(&redactor, key),
            Value::String(redact(&redactor, value)),
        );
    }
    let snippets: Vec<String> = if allow_snippets {
        finding
            .evidence
            .snippets
            .iter()
            .map(|snippet| redact(&redactor, snippet))
            .collect()
    } else {
        Vec::new()
    };
    json!({
        "finding_id": redact(&redactor, &finding.id),
        "rule_id": redact(&redactor, &finding.rule_id),
        "category": finding.category.as_str(),
        "severity": finding.severity.as_str(),
        "confidence": finding.confidence.as_str(),
        "title": redact(&redactor, &finding.title),
        "description": redact(&redactor, &finding.description),
        "location": location_context(&finding.location, &redactor),
        "evidence": {
            "summary": redact(&redactor, &finding.evidence.summary),
            "snippets": snippets,
            "attributes": attributes,
        },
        "remediation": redact(&redactor, &finding.remediation),
        "references": finding
            .references
            .iter()
            .map(|reference| redact(&redactor, reference))
            .collect::<Vec<_>>(),
    })
}

fn count_severity(findings: &[Finding], severity: Severity) -> usize {
    findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}

#[derive(Deserialize)]
struct RawExplanation {
    #[serde(default)]
    finding_id: Option<String>,
    explanation: String,
    risk_level: String,
    remediation: String,
    confidence: String,
}

fn parse_explanation(value: Value, finding_id: &str) -> Result<AiFindingExplanation> {
    let raw: RawExplanation = serde_json::from_value(value).map_err(|_| {
        RssError::Serialization("Cyber Core returned an invalid finding explanation".into())
    })?;
    if raw.explanation.trim().is_empty()
        || raw.risk_level.trim().is_empty()
        || raw.remediation.trim().is_empty()
        || raw.confidence.trim().is_empty()
    {
        return Err(RssError::Serialization(
            "Cyber Core returned an incomplete finding explanation".into(),
        ));
    }
    Ok(AiFindingExplanation {
        finding_id: raw.finding_id.unwrap_or_else(|| finding_id.to_string()),
        explanation: raw.explanation,
        risk_level: raw.risk_level,
        remediation: raw.remediation,
        confidence: raw.confidence,
    })
}

#[derive(Deserialize)]
struct RawRiskInterpretation {
    #[serde(default)]
    finding_id: Option<String>,
    overall_risk: String,
    confidence: String,
    #[serde(default)]
    contributing_factors: Vec<String>,
}

fn parse_risk_interpretation(value: Value, finding_id: &str) -> Result<AiRiskInterpretation> {
    let raw: RawRiskInterpretation = serde_json::from_value(value).map_err(|_| {
        RssError::Serialization("Cyber Core returned an invalid risk interpretation".into())
    })?;
    if raw.overall_risk.trim().is_empty() || raw.confidence.trim().is_empty() {
        return Err(RssError::Serialization(
            "Cyber Core returned an incomplete risk interpretation".into(),
        ));
    }
    Ok(AiRiskInterpretation {
        finding_id: raw.finding_id.unwrap_or_else(|| finding_id.to_string()),
        overall_risk: raw.overall_risk,
        confidence: raw.confidence,
        contributing_factors: raw.contributing_factors,
    })
}

fn parse_summary(value: Value, findings: &[Finding]) -> Result<AiReportSummary> {
    let mut summary = AiReportSummary {
        total_findings: findings.len(),
        critical_count: count_severity(findings, Severity::Critical),
        high_count: count_severity(findings, Severity::High),
        summary_paragraph: String::new(),
    };
    match value {
        Value::String(text) => summary.summary_paragraph = text,
        Value::Object(map) => {
            summary.summary_paragraph = map
                .get("summary_paragraph")
                .or_else(|| map.get("summary"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
        }
        other => {
            return Err(RssError::Serialization(format!(
                "Cyber Core returned an invalid report summary type: {}",
                other_type(&other)
            )))
        }
    }
    if summary.summary_paragraph.trim().is_empty() {
        return Err(RssError::Serialization(
            "Cyber Core returned an empty report summary".into(),
        ));
    }
    Ok(summary)
}

fn other_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use axum::{Json, Router};
    use rss_core::model::{Confidence, Evidence, FindingCategory, FindingStatus};
    use std::sync::{Arc, Mutex as StdMutex};

    const TEST_TOKEN: &str = "core-test-token";
    const TEST_SESSION: &str = "0123456789abcdef0123456789abcdef";

    #[derive(Debug, Clone)]
    enum ToolBehavior {
        Structured(Value),
        Error { code: &'static str },
        PlainText(String),
    }

    #[derive(Debug)]
    struct MockState {
        tools: Vec<(String, ToolBehavior)>,
        initialize_count: usize,
        notification_count: usize,
        tool_list_count: usize,
        last_arguments: Option<Value>,
        last_session: Option<String>,
    }

    #[derive(Clone)]
    struct MockServer {
        state: Arc<StdMutex<MockState>>,
    }

    impl MockServer {
        fn new() -> Self {
            Self {
                state: Arc::new(StdMutex::new(MockState {
                    tools: vec![
                        (
                            TOOL_EXPLAIN_FINDING.to_string(),
                            ToolBehavior::Structured(json!({
                                "finding_id": "finding-1",
                                "explanation": "The secret is exposed in source.",
                                "risk_level": "high",
                                "remediation": "Rotate the credential and use a secret store.",
                                "confidence": "high",
                            })),
                        ),
                        (
                            TOOL_INTERPRET_RISK.to_string(),
                            ToolBehavior::Structured(json!({
                                "finding_id": "finding-1",
                                "overall_risk": "high",
                                "confidence": "high",
                                "contributing_factors": ["public exposure"],
                            })),
                        ),
                        (
                            TOOL_SUMMARIZE_REPORT.to_string(),
                            ToolBehavior::Structured(json!({
                                "summary_paragraph": "One high severity finding was detected.",
                            })),
                        ),
                    ],
                    initialize_count: 0,
                    notification_count: 0,
                    tool_list_count: 0,
                    last_arguments: None,
                    last_session: None,
                })),
            }
        }

        fn without_tool(&self, name: &str) {
            let mut state = self.state.lock().unwrap();
            state.tools.retain(|(tool, _)| tool != name);
        }

        fn set_behavior(&self, name: &str, behavior: ToolBehavior) {
            let mut state = self.state.lock().unwrap();
            for (tool, existing) in &mut state.tools {
                if tool == name {
                    *existing = behavior.clone();
                }
            }
        }
    }

    async fn start_mock(server: MockServer) -> String {
        let app = Router::new()
            .route("/mcp", post(mock_mcp))
            .with_state(server);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    async fn mock_mcp(
        State(server): State<MockServer>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Response {
        let auth_ok = headers
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(|value| value == format!("Bearer {TEST_TOKEN}"))
            .unwrap_or(false);
        if !auth_ok {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
        let method = body.get("method").and_then(Value::as_str).unwrap_or("");
        if method == "initialize" {
            let mut state = server.state.lock().unwrap();
            state.initialize_count += 1;
            drop(state);
            let mut response = Json(json!({
                "jsonrpc": "2.0",
                "id": body.get("id").cloned().unwrap_or(Value::Null),
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": "axyron-cyber-core", "version": "0.0.0"}
                }
            }))
            .into_response();
            response
                .headers_mut()
                .insert(MCP_SESSION_HEADER, TEST_SESSION.parse().unwrap());
            return response;
        }
        if method == "notifications/initialized" {
            let mut state = server.state.lock().unwrap();
            state.notification_count += 1;
            return StatusCode::ACCEPTED.into_response();
        }
        let session = headers
            .get(MCP_SESSION_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        if method == "tools/list" {
            let mut state = server.state.lock().unwrap();
            state.tool_list_count += 1;
            let tools: Vec<Value> = state
                .tools
                .iter()
                .map(|(name, _)| json!({"name": name, "inputSchema": {"type": "object"}}))
                .collect();
            return Json(json!({
                "jsonrpc": "2.0",
                "id": body.get("id").cloned().unwrap_or(Value::Null),
                "result": {"tools": tools}
            }))
            .into_response();
        }
        if method == "tools/call" {
            let name = body
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let arguments = body
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(Value::Null);
            let mut state = server.state.lock().unwrap();
            state.last_arguments = Some(arguments);
            state.last_session = session;
            let behavior = state
                .tools
                .iter()
                .find(|(tool, _)| tool == name)
                .map(|(_, behavior)| behavior.clone());
            drop(state);
            let Some(behavior) = behavior else {
                return Json(json!({
                    "jsonrpc": "2.0",
                    "id": body.get("id").cloned().unwrap_or(Value::Null),
                    "error": {"code": -32602, "message": "unknown tool", "data": {"code": "unknown-tool"}}
                }))
                .into_response();
            };
            let result = match behavior {
                ToolBehavior::Structured(value) => json!({
                    "content": [{"type": "text", "text": value.to_string()}],
                    "structuredContent": value,
                    "isError": false,
                }),
                ToolBehavior::PlainText(text) => json!({
                    "content": [{"type": "text", "text": text}],
                    "isError": false,
                }),
                ToolBehavior::Error { code } => json!({
                    "content": [{"type": "text", "text": code}],
                    "structuredContent": {"code": code},
                    "isError": true,
                }),
            };
            return Json(json!({
                "jsonrpc": "2.0",
                "id": body.get("id").cloned().unwrap_or(Value::Null),
                "result": result
            }))
            .into_response();
        }
        Json(json!({
            "jsonrpc": "2.0",
            "id": body.get("id").cloned().unwrap_or(Value::Null),
            "error": {"code": -32601, "message": "method not found"}
        }))
        .into_response()
    }

    fn config_for(base_url: &str, env_name: &str) -> AiConfig {
        AiConfig {
            enabled: true,
            provider: CYBER_CORE_PROVIDER.into(),
            base_url: Some(base_url.into()),
            api_key_env: Some(env_name.into()),
            ..Default::default()
        }
    }

    fn sample_finding() -> Finding {
        Finding {
            id: "finding-1".into(),
            rule_id: "rss.secret.test".into(),
            category: FindingCategory::Secret,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Hardcoded credential".into(),
            description: "A credential is embedded in source.".into(),
            location: Location::file("src/config.rs", Some(12)),
            evidence: Evidence::new("secret value detected")
                .with_snippet("password = \"hunter2-secret-value\"")
                .with_attribute("fingerprint", "sha256:abc"),
            remediation: "Remove the credential and rotate it.".into(),
            references: vec!["https://example.test/secret?token=abc123456".into()],
            status: FindingStatus::New,
            first_seen: String::new(),
            last_seen: String::new(),
            engine_version: "1.0.0".into(),
            rule_version: "1".into(),
        }
    }

    #[test]
    fn default_config_is_cyber_core_only() {
        let config = AiConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.provider, CYBER_CORE_PROVIDER);
        assert!(config.validate_config().is_ok());
    }

    #[test]
    fn factory_rejects_disabled_and_non_cyber_core_providers() {
        let disabled = AiConfig::default();
        let error = CyberCoreClient::new(&disabled).unwrap_err();
        assert!(error.to_string().contains("disabled"));

        let mut other = AiConfig {
            enabled: true,
            provider: "openai-compatible".into(),
            base_url: Some("https://core.example.test".into()),
            api_key_env: Some("RSS_AI_TEST_OTHER_TOKEN".into()),
            ..Default::default()
        };
        let error = CyberCoreClient::new(&other).unwrap_err();
        assert!(error
            .to_string()
            .contains("only compatible with Axyron Cyber Core"));
        other.provider = "cyber-core".into();
        assert!(CyberCoreClient::new(&other).is_err());
    }

    #[test]
    fn factory_requires_bearer_token_environment_variable() {
        let env_name = "RSS_AI_TEST_MISSING_TOKEN_ENV";
        std::env::remove_var(env_name);
        let config = config_for("https://core.example.test", env_name);
        let error = CyberCoreClient::new(&config).unwrap_err();
        assert_eq!(error.category(), rss_core::ErrorCategory::Unauthorized);
    }

    #[test]
    fn factory_rejects_plain_http_for_remote_hosts() {
        let env_name = "RSS_AI_TEST_HTTP_TOKEN_ENV";
        std::env::set_var(env_name, TEST_TOKEN);
        let config = config_for("http://core.example.test", env_name);
        let error = CyberCoreClient::new(&config).unwrap_err();
        assert!(error.to_string().contains("https"));
        std::env::remove_var(env_name);
    }

    #[test]
    fn endpoint_normalization_appends_mcp_once() {
        assert_eq!(
            mcp_endpoint("https://core.example.test"),
            "https://core.example.test/mcp"
        );
        assert_eq!(
            mcp_endpoint("https://core.example.test/"),
            "https://core.example.test/mcp"
        );
        assert_eq!(
            mcp_endpoint("https://core.example.test/mcp"),
            "https://core.example.test/mcp"
        );
    }

    #[tokio::test]
    async fn client_performs_handshake_and_explains_finding() {
        let server = MockServer::new();
        let base_url = start_mock(server.clone()).await;
        let env_name = "RSS_AI_TEST_EXPLAIN_TOKEN";
        std::env::set_var(env_name, TEST_TOKEN);
        let client = CyberCoreClient::new(&config_for(&base_url, env_name)).unwrap();
        let finding = sample_finding();

        let explanation = client.explain_finding(&finding).await.unwrap();
        assert_eq!(explanation.finding_id, "finding-1");
        assert_eq!(explanation.risk_level, "high");
        assert_eq!(client.name(), CYBER_CORE_PROVIDER);

        let risk = client.interpret_risk(&finding).await.unwrap();
        assert_eq!(risk.overall_risk, "high");
        assert_eq!(risk.contributing_factors, vec!["public exposure"]);

        let summary = client
            .summarize_report(std::slice::from_ref(&finding))
            .await
            .unwrap();
        assert_eq!(summary.total_findings, 1);
        assert_eq!(summary.high_count, 1);
        assert_eq!(summary.critical_count, 0);
        assert!(summary.summary_paragraph.contains("high severity"));

        let state = server.state.lock().unwrap();
        assert_eq!(state.initialize_count, 1, "session must be reused");
        assert_eq!(state.notification_count, 1);
        assert_eq!(state.tool_list_count, 3);
        assert_eq!(state.last_session.as_deref(), Some(TEST_SESSION));
        let sent = state.last_arguments.as_ref().unwrap();
        assert_eq!(
            sent.pointer("/findings/0/evidence/snippets"),
            Some(&json!([]))
        );
        assert_eq!(
            sent.pointer("/findings/0/finding_id")
                .and_then(Value::as_str),
            Some("finding-1")
        );
        std::env::remove_var(env_name);
    }

    #[tokio::test]
    async fn client_sends_redacted_context_and_snippets_only_when_enabled() {
        let server = MockServer::new();
        let server_clone = server.clone();
        let base_url = start_mock(server).await;
        let env_name = "RSS_AI_TEST_REDACTION_TOKEN";
        std::env::set_var(env_name, TEST_TOKEN);
        let mut config = config_for(&base_url, env_name);
        config.allow_source_code = true;
        let client = CyberCoreClient::new(&config).unwrap();
        let finding = sample_finding();

        client.explain_finding(&finding).await.unwrap();
        let state = server_clone.state.lock().unwrap();
        let sent = state.last_arguments.as_ref().unwrap();
        let serialized = sent.to_string();
        assert!(!serialized.contains("hunter2-secret-value"));
        assert!(!serialized.contains("abc123456"));
        let snippets = sent.pointer("/finding/evidence/snippets").unwrap();
        assert_eq!(snippets.as_array().map(Vec::len), Some(1));
        assert!(snippets[0].as_str().unwrap().contains("REDACTED"));
        std::env::remove_var(env_name);
    }

    #[tokio::test]
    async fn client_fails_closed_when_ai_tool_is_not_exposed() {
        let server = MockServer::new();
        server.without_tool(TOOL_EXPLAIN_FINDING);
        let base_url = start_mock(server).await;
        let env_name = "RSS_AI_TEST_MISSING_TOOL_TOKEN";
        std::env::set_var(env_name, TEST_TOKEN);
        let client = CyberCoreClient::new(&config_for(&base_url, env_name)).unwrap();

        let error = client.explain_finding(&sample_finding()).await.unwrap_err();
        assert_eq!(error.category(), rss_core::ErrorCategory::NotFound);
        assert!(error.to_string().contains("ai_explain_finding"));
        std::env::remove_var(env_name);
    }

    #[tokio::test]
    async fn client_maps_tool_errors_and_plain_text_summaries() {
        let server = MockServer::new();
        server.set_behavior(
            TOOL_EXPLAIN_FINDING,
            ToolBehavior::Error {
                code: "active-paid-subscription-required",
            },
        );
        server.set_behavior(
            TOOL_SUMMARIZE_REPORT,
            ToolBehavior::PlainText("Plain summary from Cyber Core.".into()),
        );
        let base_url = start_mock(server).await;
        let env_name = "RSS_AI_TEST_TOOL_ERROR_TOKEN";
        std::env::set_var(env_name, TEST_TOKEN);
        let client = CyberCoreClient::new(&config_for(&base_url, env_name)).unwrap();

        let error = client.explain_finding(&sample_finding()).await.unwrap_err();
        assert_eq!(error.category(), rss_core::ErrorCategory::Forbidden);

        let summary = client.summarize_report(&[]).await.unwrap();
        assert_eq!(summary.total_findings, 0);
        assert_eq!(summary.summary_paragraph, "Plain summary from Cyber Core.");
        std::env::remove_var(env_name);
    }

    #[tokio::test]
    async fn client_rejects_invalid_bearer_token() {
        let server = MockServer::new();
        let base_url = start_mock(server).await;
        let env_name = "RSS_AI_TEST_BAD_TOKEN";
        std::env::set_var(env_name, "wrong-token");
        let client = CyberCoreClient::new(&config_for(&base_url, env_name)).unwrap();
        let error = client.explain_finding(&sample_finding()).await.unwrap_err();
        assert_eq!(error.category(), rss_core::ErrorCategory::Unauthorized);
        std::env::remove_var(env_name);
    }
}
