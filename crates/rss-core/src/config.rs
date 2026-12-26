//! Application configuration loading, defaults and validation.
//!
//! Configuration is read from an optional `.rss.toml` file. All sections are
//! optional and defaults are safe for local-first operation. Unknown fields are
//! rejected so typos cannot silently disable security controls.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, RssError};

/// Config file name discovered in the working directory and its ancestors.
pub const CONFIG_FILE_NAME: &str = ".rss.toml";

/// Maximum accepted configuration file size.
pub const MAX_CONFIG_BYTES: u64 = 1_048_576;

/// Root configuration object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub scan: ScanConfig,
    pub logging: LoggingConfig,
    pub history: HistoryConfig,
    pub secrets: SecretsConfig,
    pub sca: ScaConfig,
    pub dast: DastConfig,
    pub policy: PolicyConfig,
    pub ai: AiConfig,
    pub integrations: IntegrationsConfig,
    pub mcp_client: McpClientConfig,
}

/// Repository scanning and resource limit configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    pub max_files: usize,
    pub max_file_size_bytes: u64,
    pub max_total_bytes: u64,
    pub max_depth: usize,
    pub timeout_seconds: u64,
    /// Maximum number of analysis engines executed concurrently.
    pub engine_concurrency: usize,
    pub exclude_directories: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub disabled_engines: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_files: 5_000,
            max_file_size_bytes: 1_000_000,
            max_total_bytes: 50_000_000,
            max_depth: 32,
            timeout_seconds: 300,
            engine_concurrency: 2,
            exclude_directories: vec![
                ".git".into(),
                "target".into(),
                "node_modules".into(),
                "vendor".into(),
                "dist".into(),
                "build".into(),
                ".venv".into(),
                "__pycache__".into(),
                ".next".into(),
                ".cache".into(),
            ],
            exclude_globs: Vec::new(),
            disabled_engines: Vec::new(),
        }
    }
}

/// Log output format.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text => f.write_str("text"),
            Self::Json => f.write_str("json"),
        }
    }
}

/// Structured logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    pub format: LogFormat,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: LogFormat::Text,
        }
    }
}

/// Optional local scan history configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryConfig {
    pub enabled: bool,
    pub path: Option<String>,
    pub retention_days: u32,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            retention_days: 30,
        }
    }
}

/// Secret detection configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    pub entropy_enabled: bool,
    pub entropy_threshold: f64,
    pub entropy_min_length: usize,
    /// Rule identifiers to disable.
    pub exclusions: Vec<String>,
    /// Path glob patterns excluded from secret analysis.
    pub exclude_paths: Vec<String>,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            entropy_enabled: true,
            entropy_threshold: 4.5,
            entropy_min_length: 20,
            exclusions: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

/// Software composition analysis configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ScaConfig {
    pub offline: bool,
    pub cache_path: Option<String>,
    pub fresh_hours: u64,
    pub timeout_seconds: u64,
    pub osv_base_url: String,
}

impl Default for ScaConfig {
    fn default() -> Self {
        Self {
            offline: false,
            cache_path: None,
            fresh_hours: 24,
            timeout_seconds: 20,
            osv_base_url: "https://api.osv.dev".into(),
        }
    }
}

/// Passive web/API assessment configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct DastConfig {
    /// Explicitly permit private/loopback targets for authorized local labs.
    /// Cloud metadata addresses remain blocked regardless of this setting.
    pub allow_private_targets: bool,
    pub timeout_seconds: u64,
    pub connect_timeout_seconds: u64,
    pub max_response_bytes: u64,
    pub max_redirects: usize,
    pub max_concurrency: usize,
    pub user_agent: String,
    /// Effective ports the passive engine may contact. Defaults to the web
    /// ports only; every hop of a redirect is re-validated against this list.
    pub allowed_ports: Vec<u16>,
}

impl Default for DastConfig {
    fn default() -> Self {
        Self {
            allow_private_targets: false,
            timeout_seconds: 10,
            connect_timeout_seconds: 5,
            max_response_bytes: 65_536,
            max_redirects: 5,
            max_concurrency: 4,
            user_agent: format!("RustSecurityScanner/{}", crate::version::ENGINE_VERSION),
            allowed_ports: vec![80, 443],
        }
    }
}

/// CI exit-policy configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub fail_on: String,
    pub min_confidence: String,
    pub ignore_rules: Vec<String>,
    pub ignore_paths: Vec<String>,
    pub only_categories: Vec<String>,
    pub ignore_statuses: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            fail_on: "high".into(),
            min_confidence: "low".into(),
            ignore_rules: Vec::new(),
            ignore_paths: Vec::new(),
            only_categories: Vec::new(),
            ignore_statuses: vec!["resolved".into()],
        }
    }
}

/// Optional AI-assistance configuration. Disabled by default.
///
/// AI assistance is exclusive to Axyron Cyber Core. RSS does not support any
/// other AI provider; without a configured Cyber Core endpoint, local scanning
/// remains fully functional and AI-assisted features stay disabled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AiConfig {
    pub enabled: bool,
    /// Must be `cyber-core`.
    pub provider: String,
    /// Base URL of the Axyron Cyber Core deployment (MCP endpoint is `<base_url>/mcp`).
    pub base_url: Option<String>,
    /// Optional model hint. Cyber Core owns model selection and routing.
    pub model: Option<String>,
    /// Environment variable holding the Cyber Core bearer token; keys are never stored in config.
    pub api_key_env: Option<String>,
    /// Must be explicitly enabled before evidence snippets may be sent.
    pub allow_source_code: bool,
    pub timeout_seconds: u64,
    pub max_output_tokens: u32,
    pub max_input_chars: usize,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "cyber-core".into(),
            base_url: None,
            model: None,
            api_key_env: Some("RSS_AI_API_KEY".into()),
            allow_source_code: false,
            timeout_seconds: 30,
            max_output_tokens: 800,
            max_input_chars: 12_000,
        }
    }
}

/// External MCP client configuration. Disabled by default; each configured
/// server has an explicit URL, optional bearer-token environment variable and
/// an allowlist of tool names.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct McpClientConfig {
    pub enabled: bool,
    pub timeout_seconds: u64,
    pub max_response_bytes: usize,
    /// Optional JSONL audit log path (no arguments or credentials are logged).
    pub audit_log: Option<String>,
    pub servers: Vec<ExternalMcpServerConfig>,
}

impl Default for McpClientConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_seconds: 10,
            max_response_bytes: 1_048_576,
            audit_log: None,
            servers: Vec::new(),
        }
    }
}

/// One explicitly configured external MCP server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExternalMcpServerConfig {
    pub name: String,
    pub url: String,
    /// Environment variable holding the optional bearer token.
    pub auth_token_env: Option<String>,
    /// Tool names the operator explicitly allows RSS to call.
    pub allowed_tools: Vec<String>,
}

impl McpClientConfig {
    /// Validate external MCP client configuration outside full [`Config`] parsing.
    pub fn validate_config(&self) -> Result<()> {
        let mut errors = Vec::new();
        self.validate(&mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(RssError::Config(errors.join("; ")))
        }
    }

    fn validate(&self, errors: &mut Vec<String>) {
        if self.timeout_seconds == 0 || self.timeout_seconds > 120 {
            errors.push("mcp_client.timeout_seconds must be between 1 and 120".into());
        }
        if !(1_024..=4_194_304).contains(&self.max_response_bytes) {
            errors.push("mcp_client.max_response_bytes must be between 1024 and 4194304".into());
        }
        if let Some(path) = &self.audit_log {
            if path.trim().is_empty() || path.chars().any(char::is_control) {
                errors.push("mcp_client.audit_log must be a non-empty printable path".into());
            }
        }
        if self.servers.len() > 16 {
            errors.push("mcp_client.servers may define at most 16 servers".into());
        }
        if self.enabled && self.servers.is_empty() {
            errors.push(
                "mcp_client.servers must not be empty when mcp_client.enabled is true".into(),
            );
        }
        let mut names = std::collections::BTreeSet::new();
        for server in &self.servers {
            let name = server.name.trim();
            if name.is_empty()
                || name.len() > 64
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                errors.push(
                    "mcp_client server names must be 1-64 characters using letters, digits, '-' or '_'"
                        .into(),
                );
            } else if !names.insert(name.to_string()) {
                errors.push(format!(
                    "mcp_client.servers contains duplicate server name '{name}'"
                ));
            }
            validate_url_field(
                &format!("mcp_client server '{}' url", server.name),
                &server.url,
                is_loopback_http_url(&server.url),
                errors,
            );
            if let Ok(url) = url::Url::parse(&server.url) {
                if url.query().is_some() || url.fragment().is_some() {
                    errors.push(format!(
                        "mcp_client server '{}' url must not contain query or fragment",
                        server.name
                    ));
                }
            }
            if let Some(env_name) = &server.auth_token_env {
                if env_name.trim().is_empty()
                    || !env_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    errors.push(format!(
                        "mcp_client server '{}' auth_token_env must be a valid environment variable name",
                        server.name
                    ));
                }
            }
            if server.allowed_tools.is_empty() {
                errors.push(format!(
                    "mcp_client server '{}' allowed_tools must not be empty",
                    server.name
                ));
            }
            if server.allowed_tools.len() > 64 {
                errors.push(format!(
                    "mcp_client server '{}' allows at most 64 tools",
                    server.name
                ));
            }
            for tool in &server.allowed_tools {
                if tool.is_empty()
                    || tool.len() > 128
                    || !tool
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                {
                    errors.push(format!(
                        "mcp_client server '{}' contains an invalid tool name",
                        server.name
                    ));
                }
            }
        }
    }
}

/// Platform integration endpoints and limits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct IntegrationsConfig {
    pub github_base_url: String,
    pub gitlab_base_url: String,
    pub webhook_timeout_seconds: u64,
    pub webhook_max_retries: u32,
    /// Allow plain HTTP webhook URLs (e.g. loopback test receivers). Off by default.
    pub allow_http_webhooks: bool,
}

impl Default for IntegrationsConfig {
    fn default() -> Self {
        Self {
            github_base_url: "https://api.github.com".into(),
            gitlab_base_url: "https://gitlab.com/api/v4".into(),
            webhook_timeout_seconds: 10,
            webhook_max_retries: 2,
            allow_http_webhooks: false,
        }
    }
}

impl Config {
    /// Parse configuration from TOML text and validate it.
    pub fn parse_str(toml_text: &str) -> Result<Self> {
        let config: Config = toml::from_str(toml_text).map_err(|err| {
            let span = err
                .span()
                .map(|range| format!("{}..{}", range.start, range.end))
                .unwrap_or_else(|| "unknown".to_string());
            RssError::Config(format!(
                "invalid TOML at byte span {span}: {}",
                err.message()
            ))
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Load and validate configuration from a specific file.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let metadata = std::fs::metadata(path).map_err(|err| {
            RssError::Config(format!(
                "cannot read configuration file '{}': {}",
                path.display(),
                err.kind()
            ))
        })?;
        if !metadata.is_file() {
            return Err(RssError::Config(format!(
                "configuration path '{}' is not a regular file",
                path.display()
            )));
        }
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(RssError::Config(format!(
                "configuration file exceeds {MAX_CONFIG_BYTES} bytes"
            )));
        }
        let text = std::fs::read_to_string(path).map_err(|err| {
            RssError::Config(format!(
                "cannot read configuration file '{}': {}",
                path.display(),
                err.kind()
            ))
        })?;
        Self::parse_str(&text)
    }

    /// Search `start` (file or directory) and its ancestors for `.rss.toml`.
    pub fn discover(start: &Path) -> Result<Option<(PathBuf, Config)>> {
        let mut dir = if start.is_file() {
            start.parent().map(Path::to_path_buf)
        } else {
            Some(start.to_path_buf())
        };
        while let Some(current) = dir {
            let candidate = current.join(CONFIG_FILE_NAME);
            if candidate.is_file() {
                let config = Self::load_from_path(&candidate)?;
                return Ok(Some((candidate, config)));
            }
            dir = current.parent().map(Path::to_path_buf);
        }
        Ok(None)
    }

    /// Serialize configuration as pretty TOML.
    pub fn to_toml_string(&self) -> Result<String> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|err| RssError::Config(err.to_string()))
    }

    /// Validate all configuration values and reject unsafe or contradictory settings.
    pub fn validate(&self) -> Result<()> {
        let mut errors: Vec<String> = Vec::new();
        self.scan.validate(&mut errors);
        self.logging.validate(&mut errors);
        self.history.validate(&mut errors);
        self.secrets.validate(&mut errors);
        self.sca.validate(&mut errors);
        self.dast.validate(&mut errors);
        self.policy.validate(&mut errors);
        self.ai.validate(&mut errors);
        self.integrations.validate(&mut errors);
        self.mcp_client.validate(&mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(RssError::Config(errors.join("; ")))
        }
    }
}

fn validate_url_field(field: &str, value: &str, allow_http: bool, errors: &mut Vec<String>) {
    match url::Url::parse(value) {
        Ok(parsed) => {
            let scheme = parsed.scheme();
            let scheme_ok = scheme == "https" || (allow_http && scheme == "http");
            if !scheme_ok {
                errors.push(format!(
                    "{field} must use {}",
                    if allow_http { "http or https" } else { "https" }
                ));
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                errors.push(format!("{field} must not contain embedded credentials"));
            }
            if parsed.host_str().is_none() {
                errors.push(format!("{field} must include a host"));
            }
        }
        Err(_) => errors.push(format!("{field} must be a valid URL")),
    }
}

fn validate_identifier_list(field: &str, values: &[String], errors: &mut Vec<String>) {
    for value in values {
        if value.trim().is_empty() {
            errors.push(format!("{field} must not contain empty values"));
            break;
        }
    }
}

impl ScanConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        if self.max_files == 0 || self.max_files > 1_000_000 {
            errors.push("scan.max_files must be between 1 and 1000000".into());
        }
        if self.max_file_size_bytes == 0 || self.max_file_size_bytes > 100_000_000 {
            errors.push("scan.max_file_size_bytes must be between 1 and 100000000".into());
        }
        if self.max_total_bytes == 0 || self.max_total_bytes > 2_000_000_000 {
            errors.push("scan.max_total_bytes must be between 1 and 2000000000".into());
        }
        if self.max_depth == 0 || self.max_depth > 256 {
            errors.push("scan.max_depth must be between 1 and 256".into());
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > 86_400 {
            errors.push("scan.timeout_seconds must be between 1 and 86400".into());
        }
        if self.engine_concurrency == 0 || self.engine_concurrency > 8 {
            errors.push("scan.engine_concurrency must be between 1 and 8".into());
        }
        for dir in &self.exclude_directories {
            if dir.trim().is_empty()
                || Path::new(dir).is_absolute()
                || dir.split('/').any(|part| part == "..")
            {
                errors.push(
                    "scan.exclude_directories entries must be relative directory names".into(),
                );
                break;
            }
        }
        validate_identifier_list("scan.exclude_globs", &self.exclude_globs, errors);
        for engine in &self.disabled_engines {
            if !matches!(engine.as_str(), "secrets" | "sca" | "sast" | "dast") {
                errors.push(format!(
                    "scan.disabled_engines contains unknown engine '{engine}'"
                ));
            }
        }
    }
}

impl LoggingConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        let level = self.level.to_ascii_lowercase();
        if !matches!(
            level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace" | "off"
        ) {
            errors.push("logging.level must be error, warn, info, debug, trace or off".into());
        }
    }
}

impl HistoryConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        if self.retention_days == 0 || self.retention_days > 3_650 {
            errors.push("history.retention_days must be between 1 and 3650".into());
        }
        if let Some(path) = &self.path {
            if path.trim().is_empty() {
                errors.push("history.path must not be empty".into());
            }
        }
    }
}

impl SecretsConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        if !(3.0..=8.0).contains(&self.entropy_threshold) {
            errors.push("secrets.entropy_threshold must be between 3.0 and 8.0".into());
        }
        if !(8..=1_024).contains(&self.entropy_min_length) {
            errors.push("secrets.entropy_min_length must be between 8 and 1024".into());
        }
        validate_identifier_list("secrets.exclusions", &self.exclusions, errors);
        validate_identifier_list("secrets.exclude_paths", &self.exclude_paths, errors);
    }
}

impl ScaConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        if self.fresh_hours == 0 || self.fresh_hours > 720 {
            errors.push("sca.fresh_hours must be between 1 and 720".into());
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > 120 {
            errors.push("sca.timeout_seconds must be between 1 and 120".into());
        }
        validate_url_field("sca.osv_base_url", &self.osv_base_url, true, errors);
        if let Some(path) = &self.cache_path {
            if path.trim().is_empty() {
                errors.push("sca.cache_path must not be empty".into());
            }
        }
    }
}

impl DastConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        if self.timeout_seconds == 0 || self.timeout_seconds > 120 {
            errors.push("dast.timeout_seconds must be between 1 and 120".into());
        }
        if self.connect_timeout_seconds == 0 || self.connect_timeout_seconds > 60 {
            errors.push("dast.connect_timeout_seconds must be between 1 and 60".into());
        }
        if !(1_024..=10_485_760).contains(&self.max_response_bytes) {
            errors.push("dast.max_response_bytes must be between 1024 and 10485760".into());
        }
        if self.max_redirects > 10 {
            errors.push("dast.max_redirects must be at most 10".into());
        }
        if self.max_concurrency == 0 || self.max_concurrency > 16 {
            errors.push("dast.max_concurrency must be between 1 and 16".into());
        }
        if self.user_agent.trim().is_empty()
            || self.user_agent.len() > 200
            || self.user_agent.chars().any(|c| c.is_control())
        {
            errors.push("dast.user_agent must be 1-200 printable characters".into());
        }
        let unique_ports = self
            .allowed_ports
            .iter()
            .collect::<std::collections::BTreeSet<_>>();
        if self.allowed_ports.is_empty()
            || self.allowed_ports.len() > 8
            || self.allowed_ports.contains(&0)
            || unique_ports.len() != self.allowed_ports.len()
        {
            errors.push("dast.allowed_ports must be 1-8 unique ports between 1 and 65535".into());
        }
    }
}

impl PolicyConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        if !matches!(
            self.fail_on.as_str(),
            "critical" | "high" | "medium" | "low" | "informational" | "none"
        ) {
            errors.push(
                "policy.fail_on must be critical, high, medium, low, informational or none".into(),
            );
        }
        if !matches!(self.min_confidence.as_str(), "high" | "medium" | "low") {
            errors.push("policy.min_confidence must be high, medium or low".into());
        }
        validate_identifier_list("policy.ignore_rules", &self.ignore_rules, errors);
        validate_identifier_list("policy.ignore_paths", &self.ignore_paths, errors);
        for category in &self.only_categories {
            if !matches!(category.as_str(), "sast" | "sca" | "secret" | "dast") {
                errors.push(format!(
                    "policy.only_categories contains unknown category '{category}'"
                ));
            }
        }
        for status in &self.ignore_statuses {
            if !matches!(
                status.as_str(),
                "new" | "confirmed" | "accepted" | "resolved"
            ) {
                errors.push(format!(
                    "policy.ignore_statuses contains unknown status '{status}'"
                ));
            }
        }
    }
}

impl AiConfig {
    /// Validate AI configuration outside full [`Config`] parsing.
    pub fn validate_config(&self) -> Result<()> {
        let mut errors = Vec::new();
        self.validate(&mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(RssError::Config(errors.join("; ")))
        }
    }

    fn validate(&self, errors: &mut Vec<String>) {
        if self.provider != "cyber-core" {
            errors.push(
                "ai.provider must be cyber-core (RSS AI is only compatible with Axyron Cyber Core)"
                    .into(),
            );
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > 300 {
            errors.push("ai.timeout_seconds must be between 1 and 300".into());
        }
        if self.max_output_tokens == 0 || self.max_output_tokens > 8_192 {
            errors.push("ai.max_output_tokens must be between 1 and 8192".into());
        }
        if !(256..=200_000).contains(&self.max_input_chars) {
            errors.push("ai.max_input_chars must be between 256 and 200000".into());
        }
        if let Some(base_url) = &self.base_url {
            let allow_http = is_loopback_http_url(base_url);
            validate_url_field("ai.base_url", base_url, allow_http, errors);
        }
        if self.enabled {
            if self
                .base_url
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
            {
                errors.push("ai.base_url is required when ai.enabled is true".into());
            }
            if self
                .api_key_env
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
            {
                errors.push("ai.api_key_env is required when ai.enabled is true".into());
            }
        }
        if let Some(env_name) = &self.api_key_env {
            if env_name.trim().is_empty()
                || !env_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                errors.push("ai.api_key_env must be a valid environment variable name".into());
            }
        }
    }
}

fn is_loopback_http_url(value: &str) -> bool {
    let Ok(parsed) = url::Url::parse(value) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1"))
}

impl IntegrationsConfig {
    fn validate(&self, errors: &mut Vec<String>) {
        validate_url_field(
            "integrations.github_base_url",
            &self.github_base_url,
            false,
            errors,
        );
        validate_url_field(
            "integrations.gitlab_base_url",
            &self.gitlab_base_url,
            false,
            errors,
        );
        if self.webhook_timeout_seconds == 0 || self.webhook_timeout_seconds > 60 {
            errors.push("integrations.webhook_timeout_seconds must be between 1 and 60".into());
        }
        if self.webhook_max_retries > 5 {
            errors.push("integrations.webhook_max_retries must be at most 5".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_and_roundtrips() {
        let config = Config::default();
        config.validate().unwrap();
        let text = config.to_toml_string().unwrap();
        let parsed = Config::parse_str(&text).unwrap();
        assert_eq!(config, parsed);
        assert!(!parsed.history.enabled);
        assert!(!parsed.ai.enabled);
        assert!(!parsed.dast.allow_private_targets);
    }

    #[test]
    fn empty_document_uses_defaults() {
        let parsed = Config::parse_str("").unwrap();
        assert_eq!(parsed, Config::default());
    }

    #[test]
    fn partial_config_preserves_defaults() {
        let parsed = Config::parse_str(
            r#"
            [scan]
            max_files = 25

            [logging]
            level = "debug"
            format = "json"
            "#,
        )
        .unwrap();
        assert_eq!(parsed.scan.max_files, 25);
        assert_eq!(parsed.scan.max_depth, 32);
        assert_eq!(parsed.logging.level, "debug");
        assert_eq!(parsed.logging.format, LogFormat::Json);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let err = Config::parse_str("[scan]\nmax_filez = 10\n").unwrap_err();
        assert_eq!(err.category(), crate::ErrorCategory::Configuration);
    }

    #[test]
    fn invalid_values_are_rejected_with_field_names() {
        let err = Config::parse_str(
            r#"
            [scan]
            max_files = 0
            timeout_seconds = 0

            [dast]
            max_concurrency = 0

            [policy]
            fail_on = "bogus"
            "#,
        )
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("scan.max_files"));
        assert!(message.contains("scan.timeout_seconds"));
        assert!(message.contains("dast.max_concurrency"));
        assert!(message.contains("policy.fail_on"));
    }

    #[test]
    fn unsafe_exclude_directory_is_rejected() {
        let err = Config::parse_str("[scan]\nexclude_directories = [\"../secret\"]\n").unwrap_err();
        assert!(err.to_string().contains("exclude_directories"));
    }

    #[test]
    fn dast_allowed_ports_are_validated() {
        let err = Config::parse_str("[dast]\nallowed_ports = []\n").unwrap_err();
        assert!(err.to_string().contains("dast.allowed_ports"));

        let err = Config::parse_str("[dast]\nallowed_ports = [443, 80, 443]\n").unwrap_err();
        assert!(err.to_string().contains("dast.allowed_ports"));

        let err = Config::parse_str("[dast]\nallowed_ports = [0]\n").unwrap_err();
        assert!(err.to_string().contains("dast.allowed_ports"));

        let parsed = Config::parse_str("[dast]\nallowed_ports = [80, 8443]\n").unwrap();
        assert_eq!(parsed.dast.allowed_ports, vec![80, 8443]);
    }

    #[test]
    fn credential_urls_are_rejected() {
        let err = Config::parse_str("[sca]\nosv_base_url = \"https://user:pass@example.test\"\n")
            .unwrap_err();
        assert!(err.to_string().contains("embedded credentials"));
    }

    #[test]
    fn ai_disabled_rejects_missing_fields_only_when_enabled() {
        assert!(Config::parse_str("[ai]\nenabled = true\n").is_err());
        let err = Config::parse_str("[ai]\nenabled = true\n").unwrap_err();
        assert!(err.to_string().contains("ai.base_url"));

        let err = Config::parse_str(
            "[ai]\nenabled = true\nbase_url = \"https://core.example.test\"\napi_key_env = \"\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("ai.api_key_env"));
    }

    #[test]
    fn ai_provider_is_exclusive_to_cyber_core() {
        assert_eq!(AiConfig::default().provider, "cyber-core");

        for provider in ["openai-compatible", "ollama", "anthropic"] {
            let text = format!(
                "[ai]\nenabled = true\nprovider = \"{provider}\"\nbase_url = \"https://core.example.test\"\n"
            );
            let err = Config::parse_str(&text).unwrap_err();
            assert!(err.to_string().contains("ai.provider must be cyber-core"));
        }

        let parsed = Config::parse_str(
            "[ai]\nenabled = true\nprovider = \"cyber-core\"\nbase_url = \"https://core.example.test\"\n",
        )
        .unwrap();
        assert!(parsed.ai.enabled);
        assert_eq!(parsed.ai.provider, "cyber-core");
        assert!(parsed.ai.model.is_none());
    }

    #[test]
    fn ai_base_url_allows_loopback_http_only() {
        let loopback =
            Config::parse_str("[ai]\nenabled = true\nbase_url = \"http://127.0.0.1:8080\"\n");
        assert!(loopback.is_ok());

        let remote =
            Config::parse_str("[ai]\nenabled = true\nbase_url = \"http://core.example.test\"\n")
                .unwrap_err();
        assert!(remote.to_string().contains("ai.base_url must use https"));

        let credentials =
            Config::parse_str("[ai]\nbase_url = \"https://user:pass@core.example.test\"\n")
                .unwrap_err();
        assert!(credentials.to_string().contains("embedded credentials"));
    }

    #[test]
    fn load_from_path_enforces_size_and_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(&file, "[scan]\nmax_files = 3\n").unwrap();
        let loaded = Config::load_from_path(&file).unwrap();
        assert_eq!(loaded.scan.max_files, 3);

        let err = Config::load_from_path(dir.path()).unwrap_err();
        assert!(err.to_string().contains("not a regular file"));

        let missing = dir.path().join("missing.toml");
        let err = Config::load_from_path(&missing).unwrap_err();
        assert!(err.to_string().contains("cannot read"));
    }

    #[test]
    fn discover_finds_nearest_config() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(dir.path().join(".rss.toml"), "[scan]\nmax_files = 77\n").unwrap();
        let found = Config::discover(&nested).unwrap().unwrap();
        assert_eq!(found.0, dir.path().join(".rss.toml"));
        assert_eq!(found.1.scan.max_files, 77);
    }
}
