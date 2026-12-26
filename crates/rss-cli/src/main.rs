//! Rust Security Scanner command-line interface.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rss_agent::{AgentConfig, LocalAgent};
use rss_ai::{AiFindingExplanation, AiProviderFactory, AiReportSummary, AiRiskInterpretation};
use rss_api::{retention_cutoff_rfc3339, ApiClient, ApiConfig, AppState, OidcConfig, Store};
use rss_core::config::Config;
use rss_core::context::ScanRequest;
use rss_core::discovery::{discover_repository, DiscoveryReport};
use rss_core::engine::Engine;
use rss_core::error::{Result, RssError};
use rss_core::exit_codes;
use rss_core::model::{Location, ScanReport, ScanStatus};
use rss_core::orchestrator::ScanOrchestrator;
use rss_core::redact::Redactor;
use rss_core::CancellationToken;
use rss_dast::DastEngine;
use rss_integrations::{
    render_github_issue_body, render_github_issue_title, render_gitlab_issue_body,
    render_gitlab_issue_title, render_status_description, render_webhook_payload, CheckState,
    GitHubClient, GitHubRepo, GitLabClient, WebhookClient,
};
use rss_mcp::external::ExternalMcpClient;
use rss_mcp::McpHttpConfig;
use rss_sast::SastEngine;
use rss_sca::ScaEngine;
use rss_secrets::SecretsEngine;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "rss",
    version,
    about = "Rust Security Scanner (RSS) — local-first security analysis",
    long_about = "Rust Security Scanner inspects source repositories, dependencies, exposed secrets and authorized web targets.\n\nRSS is an assessment tool: a clean scan does not prove an application is secure."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect, validate and initialize RSS configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Discover repository files, manifests and lockfiles under resource limits.
    Discover(DiscoverArgs),
    /// Scan a local repository with enabled analysis engines.
    Scan(ScanArgs),
    /// Run passive web/API checks against an explicitly authorized URL target.
    WebScan(WebScanArgs),
    /// Run the optional RSS cloud API server locally (SQLite-backed).
    Serve(ServeArgs),
    /// Enroll, run, import into, or revoke a local RSS agent.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Run the MCP server (stdio by default, or Streamable HTTP with --http).
    Mcp(McpArgs),
    /// Run the optional external MCP client (disabled by default in configuration).
    McpClient {
        #[command(subcommand)]
        command: McpClientCommand,
    },
    /// Database encryption/backup/retention administration commands.
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    /// Retrieve an explicitly uploaded source snapshot with an owner token.
    Source {
        #[command(subcommand)]
        command: SourceCommand,
    },
    /// Send redacted findings/scans to GitHub, GitLab or signed webhooks.
    Integrate {
        #[command(subcommand)]
        command: IntegrateCommand,
    },
    /// Optional AI-assisted analysis exclusively through Axyron Cyber Core.
    Ai {
        #[command(subcommand)]
        command: AiCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Validate the effective configuration without running a scan.
    Validate(ConfigPathArgs),
    /// Print the effective configuration as TOML.
    Show(ConfigPathArgs),
    /// Write a default .rss.toml configuration file.
    Init(InitArgs),
}

#[derive(Debug, Args)]
struct ConfigPathArgs {
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Destination configuration file.
    #[arg(long, default_value = ".rss.toml")]
    output: PathBuf,
    /// Overwrite an existing file.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
    Html,
}

#[derive(Debug, Args)]
struct DiscoverArgs {
    /// Repository directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Emit progress messages on stderr (redacted, no file contents).
    #[arg(long)]
    progress: bool,
    /// List every discovered file in text output.
    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Repository directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Emit progress messages on stderr (redacted, no file contents).
    #[arg(long)]
    progress: bool,
}

#[derive(Debug, Args)]
struct WebScanArgs {
    /// URL target to assess (http or https).
    url: String,
    /// Confirm you are authorized to assess this target. Required.
    #[arg(long)]
    confirm_authorized: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Emit progress messages on stderr (redacted, no file contents).
    #[arg(long)]
    progress: bool,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// TCP address to bind (use port 0 to select an ephemeral port).
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: String,
    /// SQLite database path (created if absent).
    #[arg(long, default_value = "rss-cloud.sqlite3")]
    database: PathBuf,
    /// Environment variable containing the bootstrap owner bearer token (16-512 chars).
    #[arg(long, default_value = "RSS_BOOTSTRAP_TOKEN")]
    bootstrap_token_env: String,
    /// Maximum projects per organization.
    #[arg(long, default_value_t = 100)]
    max_projects: usize,
    /// Maximum active agents per project.
    #[arg(long, default_value_t = 50)]
    max_agents: usize,
    /// Maximum active scans per project.
    #[arg(long, default_value_t = 20)]
    max_active_scans: usize,
    /// Maximum requests per authenticated principal per minute (must be >= 1).
    #[arg(long, default_value_t = 240)]
    max_requests_per_minute: usize,
    /// TLS certificate PEM file (enables HTTPS; pair with --tls-key).
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// TLS private key PEM file (mode 0600 on Unix; pair with --tls-cert).
    #[arg(long)]
    tls_key: Option<PathBuf>,
    /// Mark login session cookies Secure (automatically true with TLS).
    #[arg(long)]
    cookie_secure: bool,
    /// Environment variable holding a 64-hex-character SQLCipher database key.
    #[arg(long, default_value = "RSS_DB_ENCRYPTION_KEY")]
    database_key_env: String,
    /// Refuse to start if database encryption is not configured.
    #[arg(long)]
    require_database_encryption: bool,
    /// Allow URL scans without verified project domains (not recommended).
    #[arg(long)]
    allow_unverified_domains: bool,
    /// Custom DNS resolver IP:PORT for domain verification TXT lookups.
    #[arg(long)]
    dns_server: Option<String>,
    /// Automatic retention purge in days (0 disables the background purge).
    #[arg(long, default_value_t = 90)]
    retention_days: u32,
    /// Directory for periodic encrypted SQLite online backups (optional).
    #[arg(long)]
    backup_dir: Option<PathBuf>,
    /// Hours between automatic backups when --backup-dir is set (1-168).
    #[arg(long, default_value_t = 24)]
    backup_interval_hours: u64,
}

#[derive(Debug, Args)]
struct McpArgs {
    /// Serve Streamable HTTP on IP:PORT instead of stdio.
    #[arg(long)]
    http: Option<String>,
    /// Environment variable holding the MCP HTTP bearer token (>=16 chars).
    #[arg(long, default_value = "RSS_MCP_HTTP_TOKEN")]
    auth_token_env: String,
    /// Maximum requests per minute on the HTTP MCP transport.
    #[arg(long, default_value_t = 240)]
    max_requests_per_minute: usize,
    /// TLS certificate PEM file for HTTPS MCP HTTP (pair with --tls-key).
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// TLS private key PEM file for HTTPS MCP HTTP (pair with --tls-cert).
    #[arg(long)]
    tls_key: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum McpClientCommand {
    /// List configured external MCP servers and their allowed tools.
    List(McpClientListArgs),
    /// Call one allowlisted tool on a configured external MCP server.
    Call(McpClientCallArgs),
}

#[derive(Debug, Args)]
struct McpClientListArgs {
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct McpClientCallArgs {
    /// Configured external server name.
    server: String,
    /// Allowlisted tool name.
    tool: String,
    /// Inline JSON object arguments.
    #[arg(long)]
    arguments: Option<String>,
    /// Path to a JSON object arguments file.
    #[arg(long)]
    arguments_file: Option<PathBuf>,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Debug, Subcommand)]
enum DbCommand {
    /// Create a consistent online backup (preserves encryption).
    Backup(DbBackupArgs),
    /// Delete scans/findings/sources/audit events older than a retention window.
    Purge(DbPurgeArgs),
}

#[derive(Debug, Args)]
struct DbBackupArgs {
    /// SQLite database path.
    #[arg(long)]
    database: PathBuf,
    /// Destination backup file (must not exist unless --force).
    #[arg(long)]
    output: PathBuf,
    /// Environment variable holding the 64-hex-character database key (if encrypted).
    #[arg(long, default_value = "RSS_DB_ENCRYPTION_KEY")]
    key_env: String,
    /// Replace an existing destination file.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct DbPurgeArgs {
    /// SQLite database path.
    #[arg(long)]
    database: PathBuf,
    /// Delete records older than this many days (1-3650).
    #[arg(long)]
    retention_days: u32,
    /// Environment variable holding the 64-hex-character database key (if encrypted).
    #[arg(long, default_value = "RSS_DB_ENCRYPTION_KEY")]
    key_env: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Debug, Subcommand)]
enum SourceCommand {
    /// Download an explicit source snapshot into a directory (owner token required).
    Get(SourceGetArgs),
}

#[derive(Debug, Args)]
struct SourceGetArgs {
    /// Scan identifier whose explicit source snapshot should be retrieved.
    scan_id: String,
    /// RSS API base URL (defaults to RSS_API_URL).
    #[arg(long)]
    api_url: Option<String>,
    /// Environment variable holding an organization/project-scoped owner token.
    #[arg(long, default_value = "RSS_API_TOKEN")]
    token_env: String,
    /// Destination directory (files are written using validated relative paths).
    #[arg(long)]
    output: PathBuf,
    /// Overwrite existing files.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Subcommand)]
enum IntegrateCommand {
    /// Create a deduplicated GitHub issue for one or all findings in a report.
    GitHubIssue(IntegrateGitHubIssueArgs),
    /// Create a GitHub commit status check from a report.
    GitHubStatus(IntegrateGitHubStatusArgs),
    /// Create a deduplicated GitLab issue for one or all findings in a report.
    GitLabIssue(IntegrateGitLabIssueArgs),
    /// Create a GitLab commit status check from a report.
    GitLabStatus(IntegrateGitLabStatusArgs),
    /// Deliver a signed/redacted scan webhook.
    Webhook(IntegrateWebhookArgs),
}

#[derive(Debug, Args)]
struct IntegrateGitHubIssueArgs {
    /// ScanReport JSON file.
    #[arg(long)]
    report: PathBuf,
    /// Repository slug owner/repo.
    #[arg(long)]
    repo: String,
    /// Create an issue only for this finding id (default: all findings).
    #[arg(long)]
    finding_id: Option<String>,
    /// Label to apply (repeatable).
    #[arg(long = "label")]
    labels: Vec<String>,
    /// Environment variable holding the GitHub token.
    #[arg(long, default_value = "GITHUB_TOKEN")]
    token_env: String,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct IntegrateGitHubStatusArgs {
    /// ScanReport JSON file.
    #[arg(long)]
    report: PathBuf,
    /// Repository slug owner/repo.
    #[arg(long)]
    repo: String,
    /// Commit SHA.
    #[arg(long)]
    sha: String,
    /// Check state: success, failure or pending (default derived from report status).
    #[arg(long)]
    state: Option<String>,
    /// Check context name.
    #[arg(long, default_value = "rss/security")]
    context: String,
    /// Optional target URL with CI details.
    #[arg(long)]
    target_url: Option<String>,
    /// Environment variable holding the GitHub token.
    #[arg(long, default_value = "GITHUB_TOKEN")]
    token_env: String,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct IntegrateGitLabIssueArgs {
    /// ScanReport JSON file.
    #[arg(long)]
    report: PathBuf,
    /// Numeric GitLab project id.
    #[arg(long)]
    project_id: String,
    /// Create an issue only for this finding id (default: all findings).
    #[arg(long)]
    finding_id: Option<String>,
    /// Label to apply (repeatable).
    #[arg(long = "label")]
    labels: Vec<String>,
    /// Environment variable holding the GitLab token.
    #[arg(long, default_value = "GITLAB_TOKEN")]
    token_env: String,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct IntegrateGitLabStatusArgs {
    /// ScanReport JSON file.
    #[arg(long)]
    report: PathBuf,
    /// Numeric GitLab project id.
    #[arg(long)]
    project_id: String,
    /// Commit SHA.
    #[arg(long)]
    sha: String,
    /// Check state: success, failure or pending (default derived from report status).
    #[arg(long)]
    state: Option<String>,
    /// Status name.
    #[arg(long, default_value = "rss/security")]
    name: String,
    /// Optional target URL with CI details.
    #[arg(long)]
    target_url: Option<String>,
    /// Environment variable holding the GitLab token.
    #[arg(long, default_value = "GITLAB_TOKEN")]
    token_env: String,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct IntegrateWebhookArgs {
    /// ScanReport JSON file.
    #[arg(long)]
    report: PathBuf,
    /// HTTPS webhook URL (plain HTTP requires config opt-in and loopback).
    #[arg(long)]
    url: String,
    /// Event name sent in X-RSS-Event.
    #[arg(long, default_value = "scan.completed")]
    event: String,
    /// Optional environment variable holding an HMAC signing secret.
    #[arg(long)]
    secret_env: Option<String>,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Enroll a new project-scoped agent and store its credentials in a private state file.
    Enroll(AgentEnrollArgs),
    /// Poll the API for authorized URL scan jobs and report redacted results.
    Run(AgentRunArgs),
    /// Scan a local repository, import the redacted report, optionally uploading source explicitly.
    Import(AgentImportArgs),
    /// Revoke the agent's credentials and remove the local state file.
    Revoke(AgentRevokeArgs),
}

#[derive(Debug, Args)]
struct AgentEnrollArgs {
    /// Base URL of the RSS API server.
    #[arg(long)]
    api_url: String,
    /// Project identifier that scopes the agent.
    #[arg(long)]
    project_id: String,
    /// Human-readable agent name.
    #[arg(long, default_value = "local-agent")]
    name: String,
    /// Environment variable holding the owner user API bearer token.
    #[arg(long, default_value = "RSS_API_TOKEN")]
    token_env: String,
    /// Private state file where the one-time agent token is stored (mode 0600 on Unix).
    #[arg(long, default_value = "rss-agent.json")]
    output: PathBuf,
    /// Replace an existing state file (the previous agent may need separate revocation).
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct AgentRunArgs {
    /// Agent credentials state file created by `rss agent enroll`.
    #[arg(long, default_value = "rss-agent.json")]
    state: PathBuf,
    /// Explicit configuration file for local scan settings. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Delay between empty queue polls (1-300 seconds).
    #[arg(long, default_value_t = 5)]
    poll_interval: u64,
    /// Heartbeat, process at most one job and exit.
    #[arg(long)]
    once: bool,
    /// Stop after processing this many jobs.
    #[arg(long)]
    max_jobs: Option<usize>,
}

#[derive(Debug, Args)]
struct AgentImportArgs {
    /// Repository directory to scan locally.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Agent credentials state file created by `rss agent enroll`.
    #[arg(long, default_value = "rss-agent.json")]
    state: PathBuf,
    /// Explicit configuration file for local scan settings. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Explicitly opt in to uploading a bounded source snapshot after the report.
    /// Never enabled by default; source is still excluded by scan discovery rules.
    #[arg(long)]
    upload_source: bool,
}

#[derive(Debug, Args)]
struct AgentRevokeArgs {
    /// Agent credentials state file created by `rss agent enroll`.
    #[arg(long, default_value = "rss-agent.json")]
    state: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum AiOutputFormat {
    Text,
    Json,
}

#[derive(Debug, Subcommand)]
enum AiCommand {
    /// Explain one finding from a ScanReport JSON file.
    Explain(AiFindingArgs),
    /// Interpret the risk of one finding from a ScanReport JSON file.
    InterpretRisk(AiFindingArgs),
    /// Summarize a ScanReport JSON file.
    Summarize(AiSummarizeArgs),
}

#[derive(Debug, Args)]
struct AiFindingArgs {
    /// Path to a ScanReport JSON file (for example `rss scan . --format json`).
    report: PathBuf,
    /// Finding identifier inside the report (for example RSS-...).
    #[arg(long)]
    finding_id: String,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = AiOutputFormat::Text)]
    format: AiOutputFormat,
}

#[derive(Debug, Args)]
struct AiSummarizeArgs {
    /// Path to a ScanReport JSON file (for example `rss scan . --format json`).
    report: PathBuf,
    /// Explicit configuration file. When omitted, searches for .rss.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = AiOutputFormat::Text)]
    format: AiOutputFormat,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentState {
    base_url: String,
    agent_id: String,
    project_id: String,
    token: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let message = Redactor::new().redact_text(&err.to_string());
            eprintln!("error: {}", safe_text(&message));
            ExitCode::from(err.exit_code())
        }
    }
}

fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Config { command } => match command {
            ConfigCommand::Validate(args) => config_validate(args),
            ConfigCommand::Show(args) => config_show(args),
            ConfigCommand::Init(args) => config_init(args),
        },
        Command::Discover(args) => discover(args),
        Command::Scan(args) => scan(args),
        Command::WebScan(args) => web_scan(args),
        Command::Serve(args) => serve(args),
        Command::Agent { command } => match command {
            AgentCommand::Enroll(args) => agent_enroll(args),
            AgentCommand::Run(args) => agent_run(args),
            AgentCommand::Import(args) => agent_import(args),
            AgentCommand::Revoke(args) => agent_revoke(args),
        },
        Command::Mcp(args) => mcp_serve(args),
        Command::McpClient { command } => match command {
            McpClientCommand::List(args) => mcp_client_list(args),
            McpClientCommand::Call(args) => mcp_client_call(args),
        },
        Command::Db { command } => match command {
            DbCommand::Backup(args) => db_backup(args),
            DbCommand::Purge(args) => db_purge(args),
        },
        Command::Source { command } => match command {
            SourceCommand::Get(args) => source_get(args),
        },
        Command::Integrate { command } => match command {
            IntegrateCommand::GitHubIssue(args) => integrate_github_issue(args),
            IntegrateCommand::GitHubStatus(args) => integrate_github_status(args),
            IntegrateCommand::GitLabIssue(args) => integrate_gitlab_issue(args),
            IntegrateCommand::GitLabStatus(args) => integrate_gitlab_status(args),
            IntegrateCommand::Webhook(args) => integrate_webhook(args),
        },
        Command::Ai { command } => match command {
            AiCommand::Explain(args) => ai_explain(args, false),
            AiCommand::InterpretRisk(args) => ai_explain(args, true),
            AiCommand::Summarize(args) => ai_summarize(args),
        },
    }
}

fn resolve_config(path: Option<&Path>) -> Result<(String, Config)> {
    match path {
        Some(path) => {
            let config = Config::load_from_path(path)?;
            Ok((path.display().to_string(), config))
        }
        None => {
            let cwd = std::env::current_dir().map_err(RssError::Io)?;
            match Config::discover(&cwd)? {
                Some((path, config)) => Ok((path.display().to_string(), config)),
                None => Ok(("defaults".to_string(), Config::default())),
            }
        }
    }
}

fn config_validate(args: ConfigPathArgs) -> Result<u8> {
    let (source, config) = resolve_config(args.config.as_deref())?;
    config.validate()?;
    println!("configuration valid (source: {})", safe_text(&source));
    Ok(exit_codes::EXIT_SUCCESS)
}

fn config_show(args: ConfigPathArgs) -> Result<u8> {
    let (_, config) = resolve_config(args.config.as_deref())?;
    let text = config.to_toml_string()?;
    print!("{text}");
    Ok(exit_codes::EXIT_SUCCESS)
}

fn config_init(args: InitArgs) -> Result<u8> {
    if args.output.exists() && !args.force {
        return Err(RssError::InvalidInput(format!(
            "configuration file '{}' already exists (use --force to overwrite)",
            args.output.display()
        )));
    }
    let config = Config::default();
    let text = config.to_toml_string()?;
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(RssError::InvalidInput(format!(
                "parent directory '{}' does not exist",
                parent.display()
            )));
        }
    }
    std::fs::write(&args.output, text)?;
    println!(
        "wrote default configuration to {}",
        safe_text(&args.output.display().to_string())
    );
    Ok(exit_codes::EXIT_SUCCESS)
}

fn discover(args: DiscoverArgs) -> Result<u8> {
    let (_, config) = resolve_config(args.config.as_deref())?;
    config.validate()?;
    let redactor = Redactor::new();

    if args.progress {
        let path = redactor.redact_text(&args.path.display().to_string());
        eprintln!("discovering {} ...", safe_text(&path));
    }

    let snapshot = discover_repository(&args.path, &config)?;
    let report = DiscoveryReport::from_snapshot(&snapshot);

    if args.progress {
        eprintln!(
            "discovery completed: {} file(s), {} unsupported, {} skipped, truncated={}",
            report.summary.total_files,
            report.summary.unsupported_files,
            report.summary.skipped_entries,
            report.summary.truncated
        );
    }

    match args.format {
        OutputFormat::Json => {
            let output = serde_json::to_string_pretty(&report)?;
            println!("{output}");
        }
        OutputFormat::Text => print_discovery_text(&report, args.verbose),
        OutputFormat::Sarif | OutputFormat::Html => {
            return Err(RssError::InvalidInput(
                "discover supports text and json output only".into(),
            ));
        }
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn scan(args: ScanArgs) -> Result<u8> {
    let (_, config) = resolve_config(args.config.as_deref())?;
    config.validate()?;
    let redactor = Redactor::new();

    if args.progress {
        let path = redactor.redact_text(&args.path.display().to_string());
        eprintln!("discovering {} ...", safe_text(&path));
    }

    let snapshot = discover_repository(&args.path, &config)?;
    if args.progress {
        eprintln!(
            "discovery completed: {} file(s) admitted, truncated={}",
            snapshot.files.len(),
            snapshot.truncated
        );
        eprintln!("running analysis engines ...");
    }

    let engines: Vec<Arc<dyn Engine>> = vec![
        Arc::new(SecretsEngine::new()),
        Arc::new(ScaEngine::new()),
        Arc::new(SastEngine::new()),
    ];
    let orchestrator = ScanOrchestrator::new(engines);
    let request = ScanRequest::repository(args.path.display().to_string());
    let cancellation = CancellationToken::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let signal_token = cancellation.clone();
    runtime.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_token.cancel();
        }
    });
    let mut report = runtime.block_on(orchestrator.run(
        request,
        config.clone(),
        Some(Arc::new(snapshot)),
        cancellation,
    ))?;
    report.redact_in_place(&redactor);

    if args.progress {
        eprintln!(
            "scan {} completed: status={}, findings={}",
            safe_text(&report.scan_id),
            report.status,
            report.summary.total
        );
    }

    emit_report_and_exit_code(args.format, &report, &config.policy, args.progress)
}

fn web_scan(args: WebScanArgs) -> Result<u8> {
    let (_, config) = resolve_config(args.config.as_deref())?;
    config.validate()?;
    let redactor = Redactor::new();

    if !args.confirm_authorized {
        return Err(RssError::Forbidden(
            "passive web/API assessment requires --confirm-authorized: you must confirm you \
             are authorized to assess this target before any network activity"
                .into(),
        ));
    }

    if args.progress {
        let target = redactor.redact_url(&args.url);
        eprintln!("validating target and network policy ...");
        eprintln!(
            "assessing {} (passive GET requests only) ...",
            safe_text(&target)
        );
    }

    let engines: Vec<Arc<dyn Engine>> = vec![
        Arc::new(SecretsEngine::new()),
        Arc::new(ScaEngine::new()),
        Arc::new(SastEngine::new()),
        Arc::new(DastEngine::new()),
    ];
    let orchestrator = ScanOrchestrator::new(engines);
    let request = ScanRequest::url(args.url.clone()).authorized(args.confirm_authorized);
    let cancellation = CancellationToken::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let signal_token = cancellation.clone();
    runtime.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_token.cancel();
        }
    });
    let mut report =
        runtime.block_on(orchestrator.run(request, config.clone(), None, cancellation))?;
    report.redact_in_place(&redactor);

    if args.progress {
        eprintln!(
            "scan {} completed: status={}, findings={}",
            safe_text(&report.scan_id),
            report.status,
            report.summary.total
        );
    }

    emit_report_and_exit_code(args.format, &report, &config.policy, args.progress)
}

fn multi_thread_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(RssError::Io)
}

fn open_store_for_cli(
    database: &Path,
    key_env: &str,
    require_encryption: bool,
) -> Result<(Store, bool)> {
    let key = std::env::var(key_env)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    match key {
        Some(key) => {
            let store = Store::open_encrypted(database, &key)?;
            Ok((store, true))
        }
        None if require_encryption => Err(RssError::Config(format!(
            "database encryption is required but environment variable '{key_env}' is not set"
        ))),
        None => {
            let store = Store::open(database)?;
            Ok((store, false))
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn oidc_config_from_env() -> Result<Option<OidcConfig>> {
    let issuer = env_nonempty("RSS_OIDC_ISSUER");
    let client_id = env_nonempty("RSS_OIDC_CLIENT_ID");
    let client_secret = env_nonempty("RSS_OIDC_CLIENT_SECRET");
    let redirect_uri = env_nonempty("RSS_OIDC_REDIRECT_URI");
    if issuer.is_none() && client_id.is_none() && client_secret.is_none() && redirect_uri.is_none()
    {
        return Ok(None);
    }
    let issuer = issuer.ok_or_else(|| RssError::Config("RSS_OIDC_ISSUER is required".into()))?;
    let client_id =
        client_id.ok_or_else(|| RssError::Config("RSS_OIDC_CLIENT_ID is required".into()))?;
    let client_secret = client_secret
        .ok_or_else(|| RssError::Config("RSS_OIDC_CLIENT_SECRET is required".into()))?;
    let redirect_uri =
        redirect_uri.ok_or_else(|| RssError::Config("RSS_OIDC_REDIRECT_URI is required".into()))?;
    let auto_provision = env_nonempty("RSS_OIDC_AUTO_PROVISION")
        .map(|value| matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let default_role = match env_nonempty("RSS_OIDC_DEFAULT_ROLE")
        .unwrap_or_else(|| "member".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "member" => rss_api::Role::Member,
        "owner" => rss_api::Role::Owner,
        _ => {
            return Err(RssError::Config(
                "RSS_OIDC_DEFAULT_ROLE must be member or owner".into(),
            ))
        }
    };
    let allowed_email_domains = env_nonempty("RSS_OIDC_ALLOWED_EMAIL_DOMAINS")
        .map(|value| {
            value
                .split(',')
                .map(|domain| domain.trim().trim_start_matches('@').to_string())
                .filter(|domain| !domain.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let config = OidcConfig {
        issuer,
        client_id,
        client_secret,
        redirect_uri,
        auto_provision,
        default_role,
        allowed_email_domains,
    };
    config.validate()?;
    Ok(Some(config))
}

fn validate_tls_pair(
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    flag_context: &str,
) -> Result<bool> {
    match (tls_cert, tls_key) {
        (Some(_), Some(_)) => Ok(true),
        (None, None) => Ok(false),
        _ => Err(RssError::Config(format!(
            "{flag_context} requires both --tls-cert and --tls-key"
        ))),
    }
}

fn serve(args: ServeArgs) -> Result<u8> {
    let bind: SocketAddr = args
        .bind
        .trim()
        .parse()
        .map_err(|_| RssError::Config("--bind must be a valid IP:port address".into()))?;
    if args.max_projects == 0
        || args.max_agents == 0
        || args.max_active_scans == 0
        || args.max_requests_per_minute == 0
    {
        return Err(RssError::Config(
            "server quotas and rate limits must be at least 1".into(),
        ));
    }
    if args.retention_days > 3650 {
        return Err(RssError::Config(
            "--retention-days must be 0 (disabled) or between 1 and 3650".into(),
        ));
    }
    if args.backup_dir.is_some() && !(1..=168).contains(&args.backup_interval_hours) {
        return Err(RssError::Config(
            "--backup-interval-hours must be between 1 and 168".into(),
        ));
    }
    let tls_enabled = validate_tls_pair(
        args.tls_cert.as_deref(),
        args.tls_key.as_deref(),
        "TLS for rss serve",
    )?;
    let dns_server = match args.dns_server.as_deref() {
        Some(value) => Some(
            value
                .parse::<SocketAddr>()
                .map_err(|_| RssError::Config("--dns-server must be a valid IP:port".into()))?,
        ),
        None => None,
    };
    let token = std::env::var(&args.bootstrap_token_env).map_err(|_| {
        RssError::Config(format!(
            "bootstrap token environment variable '{}' is not set",
            args.bootstrap_token_env
        ))
    })?;
    let token = token.trim();
    if token.is_empty() {
        return Err(RssError::Config(format!(
            "bootstrap token environment variable '{}' is empty",
            args.bootstrap_token_env
        )));
    }
    let (store, encrypted) = open_store_for_cli(
        &args.database,
        &args.database_key_env,
        args.require_database_encryption,
    )?;
    let bootstrap = store.bootstrap_admin(token)?;

    // Optional interactive admin user bootstrap from env.
    let admin_email = env_nonempty("RSS_ADMIN_EMAIL");
    let admin_password = env_nonempty("RSS_ADMIN_PASSWORD");
    match (admin_email.as_deref(), admin_password.as_deref()) {
        (Some(email), Some(password)) => {
            if store.find_user_by_email(email)?.is_none() {
                store.create_user(
                    &bootstrap.org_id,
                    email,
                    Some(password),
                    rss_api::Role::Owner,
                    None,
                )?;
                eprintln!("bootstrap admin user created for {}", safe_text(email));
            } else {
                eprintln!(
                    "bootstrap admin user already exists for {}",
                    safe_text(email)
                );
            }
        }
        (Some(_), None) => {
            return Err(RssError::Config(
                "RSS_ADMIN_EMAIL requires RSS_ADMIN_PASSWORD to also be set".into(),
            ))
        }
        (None, Some(_)) => {
            return Err(RssError::Config(
                "RSS_ADMIN_PASSWORD requires RSS_ADMIN_EMAIL to also be set".into(),
            ))
        }
        (None, None) => {}
    }

    let oidc = oidc_config_from_env()?;
    if let Some(dir) = &args.backup_dir {
        std::fs::create_dir_all(dir)?;
        if !dir.is_dir() {
            return Err(RssError::Config("--backup-dir must be a directory".into()));
        }
    }
    let api_config = ApiConfig {
        bind_addr: bind,
        max_projects: args.max_projects,
        max_agents: args.max_agents,
        max_active_scans: args.max_active_scans,
        max_requests_per_minute: args.max_requests_per_minute,
        require_verified_domains: !args.allow_unverified_domains,
        dns_server,
        cookie_secure: args.cookie_secure || tls_enabled,
        oidc,
        ..Default::default()
    };
    let state = AppState::new(store, api_config);
    let background_store = state.store.clone();
    let database = safe_text(&args.database.display().to_string());
    let token_env = args.bootstrap_token_env;
    let tls_cert = args.tls_cert.clone();
    let tls_key = args.tls_key.clone();
    let retention_days = args.retention_days;
    let backup_dir = args.backup_dir.clone();
    let backup_interval_hours = args.backup_interval_hours;
    let runtime = multi_thread_runtime()?;
    runtime.block_on(async move {
        if retention_days > 0 {
            let store = background_store.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
                loop {
                    interval.tick().await;
                    let result = retention_cutoff_rfc3339(retention_days)
                        .and_then(|cutoff| store.purge_older_than(&cutoff));
                    match result {
                        Ok(report) => {
                            if report.scans_deleted > 0
                                || report.findings_deleted > 0
                                || report.audit_events_deleted > 0
                            {
                                eprintln!(
                                    "retention purge: {} scans, {} findings, {} source uploads, {} audit events",
                                    report.scans_deleted,
                                    report.findings_deleted,
                                    report.source_uploads_deleted,
                                    report.audit_events_deleted
                                );
                            }
                        }
                        Err(error) => eprintln!(
                            "retention purge failed: {}",
                            safe_text(&error.to_string())
                        ),
                    }
                }
            });
        }
        if let Some(dir) = backup_dir {
            let store = background_store.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                    backup_interval_hours.saturating_mul(3600),
                ));
                loop {
                    interval.tick().await;
                    let millis = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|duration| duration.as_millis())
                        .unwrap_or(0);
                    let path = dir.join(format!("rss-backup-{millis}.sqlite3"));
                    match store.backup_to(&path) {
                        Ok(()) => eprintln!(
                            "database backup written: {}",
                            safe_text(&path.display().to_string())
                        ),
                        Err(error) => eprintln!(
                            "database backup failed: {}",
                            safe_text(&error.to_string())
                        ),
                    }
                }
            });
        }
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let local = listener.local_addr()?;
        let scheme = if tls_enabled { "https" } else { "http" };
        eprintln!("rss-api listening on {scheme}://{local}");
        eprintln!("dashboard: {scheme}://{local}/");
        eprintln!("database: {database} (encrypted={encrypted})");
        if retention_days > 0 {
            eprintln!("automatic retention purge: {retention_days} days");
        }
        eprintln!(
            "bootstrap token loaded from ${token_env} (stored hashed; org={}, token_id={})",
            bootstrap.org_id, bootstrap.token_id
        );
        if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
            rss_api::serve_tls(listener, state, &cert, &key).await
        } else {
            rss_api::serve(listener, state).await
        }
    })?;
    Ok(exit_codes::EXIT_SUCCESS)
}

fn write_private_file(path: &Path, content: &str, force: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(RssError::InvalidInput(format!(
                "parent directory '{}' does not exist",
                parent.display()
            )));
        }
    }
    if path.exists() {
        if !force {
            return Err(RssError::InvalidInput(format!(
                "state file '{}' already exists (use --force to replace it)",
                path.display()
            )));
        }
        std::fs::remove_file(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content)?;
    }
    Ok(())
}

fn load_agent_state(path: &Path) -> Result<(AgentState, ApiClient)> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(RssError::Config(format!(
                "agent state file '{}' was not found; run `rss agent enroll` first",
                path.display()
            )))
        }
        Err(error) => return Err(RssError::Io(error)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(RssError::Config(format!(
                "agent state file '{}' must not be accessible by group or others (chmod 600)",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;
    let text = std::fs::read_to_string(path)?;
    let state: AgentState = serde_json::from_str(&text)?;
    let client = ApiClient::new(&state.base_url, &state.token)?;
    Ok((state, client))
}

fn agent_enroll(args: AgentEnrollArgs) -> Result<u8> {
    let token = std::env::var(&args.token_env).map_err(|_| {
        RssError::Config(format!(
            "API token environment variable '{}' is not set",
            args.token_env
        ))
    })?;
    let runtime = multi_thread_runtime()?;
    let (enrollment, _client) = runtime.block_on(LocalAgent::enroll(
        &args.api_url,
        token.trim(),
        &args.project_id,
        &args.name,
    ))?;
    let state = AgentState {
        base_url: args.api_url.trim().trim_end_matches('/').to_string(),
        agent_id: enrollment.agent_id.clone(),
        project_id: enrollment.project_id.clone(),
        token: enrollment.token,
    };
    let serialized = serde_json::to_string_pretty(&state)?;
    write_private_file(&args.output, &serialized, args.force)?;
    println!(
        "enrolled agent {} for project {} (credentials saved to {}; token not displayed)",
        safe_text(&state.agent_id),
        safe_text(&state.project_id),
        safe_text(&args.output.display().to_string())
    );
    Ok(exit_codes::EXIT_SUCCESS)
}

fn agent_run(args: AgentRunArgs) -> Result<u8> {
    let (state, client) = load_agent_state(&args.state)?;
    let (_, config) = resolve_config(args.config.as_deref())?;
    config.validate()?;
    let agent_config = AgentConfig {
        poll_interval_seconds: args.poll_interval,
        scan_config: config,
        allow_source_upload: false,
    };
    let agent = LocalAgent::new(client, agent_config)?;
    let runtime = multi_thread_runtime()?;
    let cancellation = CancellationToken::new();
    let signal_token = cancellation.clone();
    runtime.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_token.cancel();
        }
    });
    eprintln!(
        "agent {} polling {} for project {}",
        safe_text(&state.agent_id),
        safe_text(&state.base_url),
        safe_text(&state.project_id)
    );
    let max_jobs = if args.once { Some(0) } else { args.max_jobs };
    match runtime.block_on(agent.run(cancellation, max_jobs)) {
        Ok(()) => {
            eprintln!("agent stopped");
            Ok(exit_codes::EXIT_SUCCESS)
        }
        Err(RssError::Cancelled) => {
            eprintln!("agent stopped by cancellation");
            Ok(exit_codes::EXIT_SUCCESS)
        }
        Err(error) => Err(error),
    }
}

fn agent_import(args: AgentImportArgs) -> Result<u8> {
    let (state, client) = load_agent_state(&args.state)?;
    let (_, config) = resolve_config(args.config.as_deref())?;
    config.validate()?;
    if args.upload_source {
        eprintln!(
            "warning: --upload-source explicitly enabled; a bounded source snapshot will be uploaded after the report"
        );
    }
    let agent_config = AgentConfig {
        poll_interval_seconds: 5,
        scan_config: config,
        allow_source_upload: args.upload_source,
    };
    let agent = LocalAgent::new(client, agent_config)?;
    let runtime = multi_thread_runtime()?;
    let job =
        runtime.block_on(agent.import_repository_with_options(&args.path, args.upload_source))?;
    eprintln!(
        "agent {} imported scan {} into project {}",
        safe_text(&state.agent_id),
        safe_text(&job.id),
        safe_text(&job.project_id)
    );
    println!("{}", serde_json::to_string_pretty(&job)?);
    Ok(exit_codes::EXIT_SUCCESS)
}

fn agent_revoke(args: AgentRevokeArgs) -> Result<u8> {
    let (state, client) = load_agent_state(&args.state)?;
    let runtime = multi_thread_runtime()?;
    runtime.block_on(client.agent_revoke_self())?;
    match std::fs::remove_file(&args.state) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(RssError::Io(error)),
    }
    println!(
        "revoked agent {} and removed local state file",
        safe_text(&state.agent_id)
    );
    Ok(exit_codes::EXIT_SUCCESS)
}

fn mcp_serve(args: McpArgs) -> Result<u8> {
    let tls_enabled = validate_tls_pair(
        args.tls_cert.as_deref(),
        args.tls_key.as_deref(),
        "TLS for rss mcp",
    )?;
    if args.http.is_none() {
        if tls_enabled {
            return Err(RssError::Config(
                "--tls-cert/--tls-key require --http on rss mcp".into(),
            ));
        }
        let server = rss_mcp::server_from_env()?;
        let runtime = multi_thread_runtime()?;
        runtime.block_on(server.serve_stdio())?;
        return Ok(exit_codes::EXIT_SUCCESS);
    }
    if args.max_requests_per_minute == 0 {
        return Err(RssError::Config(
            "--max-requests-per-minute must be at least 1".into(),
        ));
    }
    let bind: SocketAddr = args
        .http
        .as_deref()
        .unwrap_or_default()
        .trim()
        .parse()
        .map_err(|_| RssError::Config("--http must be a valid IP:port address".into()))?;
    let token = std::env::var(&args.auth_token_env).map_err(|_| {
        RssError::Config(format!(
            "MCP HTTP auth token environment variable '{}' is not set",
            args.auth_token_env
        ))
    })?;
    let token = token.trim();
    if token.len() < 16 || token.len() > 512 || !token.chars().all(|c| c.is_ascii_graphic()) {
        return Err(RssError::Config(format!(
            "MCP HTTP auth token in '{}' must be 16-512 printable non-whitespace characters",
            args.auth_token_env
        )));
    }
    let server = rss_mcp::server_from_env()?;
    let http_config = McpHttpConfig {
        auth_token: token.to_string(),
        max_requests_per_minute: args.max_requests_per_minute,
        ..Default::default()
    };
    let tls_cert = args.tls_cert;
    let tls_key = args.tls_key;
    let runtime = multi_thread_runtime()?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let local = listener.local_addr()?;
        let scheme = if tls_enabled { "https" } else { "http" };
        eprintln!("rss-mcp Streamable HTTP listening on {scheme}://{local}/mcp");
        if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
            rss_mcp::serve_http_tls(listener, server, http_config, &cert, &key).await
        } else {
            rss_mcp::serve_http(listener, server, http_config).await
        }
    })?;
    Ok(exit_codes::EXIT_SUCCESS)
}

fn ensure_text_or_json(format: OutputFormat, command: &str) -> Result<()> {
    match format {
        OutputFormat::Text | OutputFormat::Json => Ok(()),
        _ => Err(RssError::InvalidInput(format!(
            "{command} supports text and json output only"
        ))),
    }
}

fn load_report_file(path: &Path) -> Result<ScanReport> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        RssError::InvalidInput(format!(
            "could not read report '{}': {}",
            path.display(),
            error.kind()
        ))
    })?;
    let report: ScanReport = serde_json::from_str(&text).map_err(|_| {
        RssError::InvalidInput("report file is not a valid ScanReport JSON document".into())
    })?;
    if report.schema_version != rss_core::version::SCHEMA_VERSION {
        return Err(RssError::InvalidInput(format!(
            "unsupported report schema_version '{}' (expected '{}')",
            report.schema_version,
            rss_core::version::SCHEMA_VERSION
        )));
    }
    Ok(report)
}

fn read_token_env(name: &str, label: &str) -> Result<String> {
    let value = std::env::var(name).map_err(|_| {
        RssError::Config(format!(
            "{label} token environment variable '{name}' is not set"
        ))
    })?;
    let value = value.trim();
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err(RssError::Config(format!(
            "{label} token environment variable '{name}' is empty or invalid"
        )));
    }
    Ok(value.to_string())
}

fn db_backup(args: DbBackupArgs) -> Result<u8> {
    if args.output.exists() {
        if !args.force {
            return Err(RssError::InvalidInput(format!(
                "backup destination '{}' already exists (use --force to replace it)",
                args.output.display()
            )));
        }
        std::fs::remove_file(&args.output)?;
    }
    let (store, encrypted) = open_store_for_cli(&args.database, &args.key_env, false)?;
    store.backup_to(&args.output)?;
    println!(
        "backup written to {} (encrypted={})",
        safe_text(&args.output.display().to_string()),
        encrypted
    );
    Ok(exit_codes::EXIT_SUCCESS)
}

fn db_purge(args: DbPurgeArgs) -> Result<u8> {
    ensure_text_or_json(args.format, "db purge")?;
    let cutoff = retention_cutoff_rfc3339(args.retention_days)?;
    let (store, _) = open_store_for_cli(&args.database, &args.key_env, false)?;
    let report = store.purge_older_than(&cutoff)?;
    match args.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        OutputFormat::Text => {
            println!("cutoff: {}", safe_text(&report.cutoff));
            println!("scans_deleted: {}", report.scans_deleted);
            println!("findings_deleted: {}", report.findings_deleted);
            println!("source_uploads_deleted: {}", report.source_uploads_deleted);
            println!("audit_events_deleted: {}", report.audit_events_deleted);
            println!("sessions_deleted: {}", report.sessions_deleted);
        }
        OutputFormat::Sarif | OutputFormat::Html => unreachable!(),
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn validate_source_relative_path(path: &str) -> Result<PathBuf> {
    if path.is_empty()
        || path.len() > 512
        || path.chars().any(char::is_control)
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
    {
        return Err(RssError::InvalidInput(
            "source snapshot contains an unsafe path".into(),
        ));
    }
    let mut relative = PathBuf::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(RssError::InvalidInput(
                "source snapshot contains an unsafe path".into(),
            ));
        }
        relative.push(segment);
    }
    Ok(relative)
}

fn source_get(args: SourceGetArgs) -> Result<u8> {
    let api_url = args
        .api_url
        .or_else(|| env_nonempty("RSS_API_URL"))
        .ok_or_else(|| {
            RssError::Config("API URL is required via --api-url or RSS_API_URL".into())
        })?;
    let token = read_token_env(&args.token_env, "RSS API")?;
    let client = ApiClient::new(&api_url, token)?;
    let runtime = multi_thread_runtime()?;
    let snapshot = runtime.block_on(client.get_scan_source(&args.scan_id))?;
    std::fs::create_dir_all(&args.output)?;
    let root = std::fs::canonicalize(&args.output)?;
    let mut written = 0usize;
    for file in &snapshot.files {
        let relative = validate_source_relative_path(&file.path)?;
        let target = root.join(&relative);
        if let Ok(metadata) = std::fs::symlink_metadata(&target) {
            if metadata.file_type().is_symlink() {
                return Err(RssError::UnsafePath(
                    "refusing to overwrite a symbolic link in the output directory".into(),
                ));
            }
            if !args.force {
                return Err(RssError::InvalidInput(format!(
                    "output file '{}' already exists (use --force to overwrite)",
                    target.display()
                )));
            }
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
            let canonical_parent = std::fs::canonicalize(parent)?;
            if !canonical_parent.starts_with(&root) {
                return Err(RssError::UnsafePath(
                    "source path escaped the output directory".into(),
                ));
            }
        }
        if target.exists() {
            std::fs::remove_file(&target)?;
        }
        std::fs::write(&target, file.content.as_bytes())?;
        written += 1;
    }
    println!(
        "wrote {written} file(s) from scan {} into {}",
        safe_text(&snapshot.scan_id),
        safe_text(&args.output.display().to_string())
    );
    Ok(exit_codes::EXIT_SUCCESS)
}

fn mcp_client_list(args: McpClientListArgs) -> Result<u8> {
    ensure_text_or_json(args.format, "mcp-client list")?;
    let (_, config) = resolve_config(args.config.as_deref())?;
    config.validate()?;
    let client = ExternalMcpClient::new(&config.mcp_client)?;
    let runtime = multi_thread_runtime()?;
    let mut entries = Vec::new();
    for server in client.servers() {
        let exposed = runtime.block_on(client.list_tools(&server.name))?;
        entries.push(serde_json::json!({
            "name": server.name,
            "url": server.url,
            "allowed_tools": server.allowed_tools,
            "available_allowed_tools": exposed,
        }));
    }
    match args.format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({ "servers": entries }))?
            )
        }
        OutputFormat::Text => {
            for entry in &entries {
                println!(
                    "server: {}",
                    safe_text(entry["name"].as_str().unwrap_or_default())
                );
                println!(
                    "  url: {}",
                    safe_text(entry["url"].as_str().unwrap_or_default())
                );
                let allowed = entry["allowed_tools"]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_str())
                            .map(safe_text)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                println!("  allowed_tools: {}", allowed);
                let available = entry["available_allowed_tools"]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_str())
                            .map(safe_text)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                println!("  exposed_allowed_tools: {}", available);
            }
        }
        OutputFormat::Sarif | OutputFormat::Html => unreachable!(),
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn mcp_client_call(args: McpClientCallArgs) -> Result<u8> {
    ensure_text_or_json(args.format, "mcp-client call")?;
    if args.arguments.is_some() && args.arguments_file.is_some() {
        return Err(RssError::InvalidInput(
            "use either --arguments or --arguments-file, not both".into(),
        ));
    }
    let raw_arguments = match (&args.arguments, &args.arguments_file) {
        (Some(inline), None) => inline.clone(),
        (None, Some(path)) => std::fs::read_to_string(path).map_err(|error| {
            RssError::InvalidInput(format!(
                "could not read arguments file '{}': {}",
                path.display(),
                error.kind()
            ))
        })?,
        (None, None) => "{}".to_string(),
        (Some(_), Some(_)) => unreachable!(),
    };
    let arguments: serde_json::Value = serde_json::from_str(&raw_arguments).map_err(|_| {
        RssError::InvalidInput("external MCP arguments must be a JSON object".into())
    })?;
    if !arguments.is_object() {
        return Err(RssError::InvalidInput(
            "external MCP arguments must be a JSON object".into(),
        ));
    }
    let (_, config) = resolve_config(args.config.as_deref())?;
    config.validate()?;
    let client = ExternalMcpClient::new(&config.mcp_client)?;
    let runtime = multi_thread_runtime()?;
    let output = runtime.block_on(client.call_tool(&args.server, &args.tool, arguments))?;
    match args.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&output)?),
        OutputFormat::Text => {
            if let Some(structured) = &output.structured_content {
                println!("{}", serde_json::to_string_pretty(structured)?);
            } else {
                println!("{}", safe_text(&output.content));
            }
        }
        OutputFormat::Sarif | OutputFormat::Html => unreachable!(),
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn load_integration_config(config_path: Option<&Path>) -> Result<Config> {
    let (_, config) = resolve_config(config_path)?;
    config.validate()?;
    Ok(config)
}

fn selected_findings<'a>(
    report: &'a ScanReport,
    finding_id: Option<&str>,
) -> Result<Vec<&'a rss_core::model::Finding>> {
    match finding_id {
        Some(id) => report
            .findings
            .iter()
            .find(|finding| finding.id == id)
            .map(|finding| vec![finding])
            .ok_or_else(|| {
                RssError::NotFound("finding was not found in the supplied report".into())
            }),
        None => Ok(report.findings.iter().collect()),
    }
}

fn issue_results_json(results: &[(String, bool, u64, String)]) -> serde_json::Value {
    serde_json::json!({
        "results": results
            .iter()
            .map(|(finding_id, created, number, url)| serde_json::json!({
                "finding_id": finding_id,
                "created": created,
                "number": number,
                "url": url,
            }))
            .collect::<Vec<_>>()
    })
}

fn integrate_github_issue(args: IntegrateGitHubIssueArgs) -> Result<u8> {
    ensure_text_or_json(args.format, "integrate github-issue")?;
    let config = load_integration_config(args.config.as_deref())?;
    let report = load_report_file(&args.report)?;
    let token = read_token_env(&args.token_env, "GitHub")?;
    let client = GitHubClient::new(&config.integrations, &token)?;
    let repo = GitHubRepo::parse(&args.repo)?;
    let findings = selected_findings(&report, args.finding_id.as_deref())?;
    let runtime = multi_thread_runtime()?;
    let mut results = Vec::new();
    for finding in findings {
        let title = render_github_issue_title(&report, finding);
        let body = render_github_issue_body(&report, finding);
        let marker = format!("rss-finding:{}", finding.id);
        let outcome =
            runtime.block_on(client.create_issue(&repo, &title, &body, &args.labels, &marker))?;
        let created = outcome.created();
        if args.format == OutputFormat::Json {
            results.push((
                finding.id.clone(),
                created,
                outcome.number(),
                outcome.url().to_string(),
            ));
        } else {
            println!(
                "{} issue #{} for {}: {}",
                if created { "created" } else { "existing" },
                outcome.number(),
                safe_text(&finding.id),
                safe_text(outcome.url())
            );
        }
    }
    if args.format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&issue_results_json(&results))?
        );
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn integrate_gitlab_issue(args: IntegrateGitLabIssueArgs) -> Result<u8> {
    ensure_text_or_json(args.format, "integrate gitlab-issue")?;
    let config = load_integration_config(args.config.as_deref())?;
    let report = load_report_file(&args.report)?;
    let token = read_token_env(&args.token_env, "GitLab")?;
    let client = GitLabClient::new(&config.integrations, &token)?;
    let findings = selected_findings(&report, args.finding_id.as_deref())?;
    let runtime = multi_thread_runtime()?;
    let mut results = Vec::new();
    for finding in findings {
        let title = render_gitlab_issue_title(&report, finding);
        let body = render_gitlab_issue_body(&report, finding);
        let marker = format!("rss-finding:{}", finding.id);
        let outcome = runtime.block_on(client.create_issue(
            &args.project_id,
            &title,
            &body,
            &args.labels,
            &marker,
        ))?;
        let created = outcome.created();
        if args.format == OutputFormat::Json {
            results.push((
                finding.id.clone(),
                created,
                outcome.number(),
                outcome.url().to_string(),
            ));
        } else {
            println!(
                "{} issue #{} for {}: {}",
                if created { "created" } else { "existing" },
                outcome.number(),
                safe_text(&finding.id),
                safe_text(outcome.url())
            );
        }
    }
    if args.format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&issue_results_json(&results))?
        );
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn derive_check_state(report: &ScanReport, state: Option<&str>) -> Result<CheckState> {
    match state {
        Some(state) => CheckState::parse(state),
        None => Ok(if report.status == ScanStatus::Completed {
            CheckState::Success
        } else {
            CheckState::Failure
        }),
    }
}

fn integrate_github_status(args: IntegrateGitHubStatusArgs) -> Result<u8> {
    ensure_text_or_json(args.format, "integrate github-status")?;
    let config = load_integration_config(args.config.as_deref())?;
    let report = load_report_file(&args.report)?;
    let token = read_token_env(&args.token_env, "GitHub")?;
    let client = GitHubClient::new(&config.integrations, &token)?;
    let repo = GitHubRepo::parse(&args.repo)?;
    let state = derive_check_state(&report, args.state.as_deref())?;
    let runtime = multi_thread_runtime()?;
    runtime.block_on(client.create_status(
        &repo,
        &args.sha,
        state,
        &args.context,
        &render_status_description(&report),
        args.target_url.as_deref(),
    ))?;
    if args.format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "provider": "github",
                "repository": args.repo,
                "sha": args.sha,
                "state": state.github(),
                "status": "created"
            }))?
        );
    } else {
        println!(
            "created GitHub status for {} at {} ({})",
            safe_text(&args.repo),
            safe_text(&args.sha),
            state.github()
        );
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn integrate_gitlab_status(args: IntegrateGitLabStatusArgs) -> Result<u8> {
    ensure_text_or_json(args.format, "integrate gitlab-status")?;
    let config = load_integration_config(args.config.as_deref())?;
    let report = load_report_file(&args.report)?;
    let token = read_token_env(&args.token_env, "GitLab")?;
    let client = GitLabClient::new(&config.integrations, &token)?;
    let state = derive_check_state(&report, args.state.as_deref())?;
    let runtime = multi_thread_runtime()?;
    runtime.block_on(client.create_status(
        &args.project_id,
        &args.sha,
        state,
        &args.name,
        &render_status_description(&report),
        args.target_url.as_deref(),
    ))?;
    if args.format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "provider": "gitlab",
                "project_id": args.project_id,
                "sha": args.sha,
                "state": state.gitlab(),
                "status": "created"
            }))?
        );
    } else {
        println!(
            "created GitLab status for project {} at {} ({})",
            safe_text(&args.project_id),
            safe_text(&args.sha),
            state.gitlab()
        );
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn integrate_webhook(args: IntegrateWebhookArgs) -> Result<u8> {
    ensure_text_or_json(args.format, "integrate webhook")?;
    let config = load_integration_config(args.config.as_deref())?;
    let report = load_report_file(&args.report)?;
    let secret = match args.secret_env.as_deref() {
        Some(env_name) => Some(read_token_env(env_name, "webhook signing")?),
        None => None,
    };
    let client = WebhookClient::new(&config.integrations, secret.as_deref())?;
    let payload = render_webhook_payload(&report);
    let runtime = multi_thread_runtime()?;
    let delivery = runtime.block_on(client.deliver(&args.url, &args.event, &payload))?;
    if args.format == OutputFormat::Json {
        println!("{}", serde_json::to_string_pretty(&delivery)?);
    } else {
        println!(
            "webhook delivered: status={} attempts={} delivery_id={}",
            delivery.status, delivery.attempts, delivery.delivery_id
        );
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn load_ai_context(report_path: &Path, config_path: Option<&Path>) -> Result<(Config, ScanReport)> {
    let (_, config) = resolve_config(config_path)?;
    config.validate()?;
    let text = std::fs::read_to_string(report_path).map_err(|error| {
        RssError::InvalidInput(format!(
            "could not read report '{}': {}",
            report_path.display(),
            error.kind()
        ))
    })?;
    let report: ScanReport = serde_json::from_str(&text).map_err(|_| {
        RssError::InvalidInput("report file is not a valid ScanReport JSON document".into())
    })?;
    if report.schema_version != rss_core::version::SCHEMA_VERSION {
        return Err(RssError::InvalidInput(format!(
            "unsupported report schema_version '{}' (expected '{}')",
            report.schema_version,
            rss_core::version::SCHEMA_VERSION
        )));
    }
    Ok((config, report))
}

fn ai_explain(args: AiFindingArgs, interpret_risk: bool) -> Result<u8> {
    let (config, report) = load_ai_context(&args.report, args.config.as_deref())?;
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.id == args.finding_id)
        .ok_or_else(|| RssError::NotFound("finding was not found in the supplied report".into()))?;
    let provider = AiProviderFactory::create(&config.ai)?;
    let runtime = multi_thread_runtime()?;
    if interpret_risk {
        let interpretation: AiRiskInterpretation =
            runtime.block_on(provider.interpret_risk(finding))?;
        match args.format {
            AiOutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(&interpretation)?);
            }
            AiOutputFormat::Text => {
                println!("AI-assisted output (unverified advice from Cyber Core):");
                println!("finding_id: {}", safe_text(&interpretation.finding_id));
                println!("overall_risk: {}", safe_text(&interpretation.overall_risk));
                println!("confidence: {}", safe_text(&interpretation.confidence));
                println!("contributing_factors:");
                for factor in &interpretation.contributing_factors {
                    println!("  - {}", safe_text(factor));
                }
            }
        }
    } else {
        let explanation: AiFindingExplanation =
            runtime.block_on(provider.explain_finding(finding))?;
        match args.format {
            AiOutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(&explanation)?);
            }
            AiOutputFormat::Text => {
                println!("AI-assisted output (unverified advice from Cyber Core):");
                println!("finding_id: {}", safe_text(&explanation.finding_id));
                println!("explanation: {}", safe_text(&explanation.explanation));
                println!("risk_level: {}", safe_text(&explanation.risk_level));
                println!("confidence: {}", safe_text(&explanation.confidence));
                println!("remediation: {}", safe_text(&explanation.remediation));
            }
        }
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

fn ai_summarize(args: AiSummarizeArgs) -> Result<u8> {
    let (config, report) = load_ai_context(&args.report, args.config.as_deref())?;
    let provider = AiProviderFactory::create(&config.ai)?;
    let runtime = multi_thread_runtime()?;
    let summary: AiReportSummary = runtime.block_on(provider.summarize_report(&report.findings))?;
    match args.format {
        AiOutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        AiOutputFormat::Text => {
            println!("AI-assisted output (unverified advice from Cyber Core):");
            println!(
                "counts: total={} critical={} high={}",
                summary.total_findings, summary.critical_count, summary.high_count
            );
            println!("summary: {}", safe_text(&summary.summary_paragraph));
        }
    }
    Ok(exit_codes::EXIT_SUCCESS)
}

/// Emit the report in the requested format and compute the exit code from
/// the operational status and the `[policy]` CI exit rules.
fn emit_report_and_exit_code(
    format: OutputFormat,
    report: &ScanReport,
    policy: &rss_core::config::PolicyConfig,
    progress: bool,
) -> Result<u8> {
    let outcome = rss_report::evaluate(report, policy)?;
    if progress && outcome.should_fail {
        eprintln!(
            "policy: {} finding(s) meet the configured failure threshold ('{}')",
            outcome.failure_count(),
            policy.fail_on
        );
    }
    match format {
        OutputFormat::Json => {
            let output = serde_json::to_string_pretty(report)?;
            println!("{output}");
        }
        OutputFormat::Text => print_scan_text(report),
        OutputFormat::Sarif => {
            let output = serde_json::to_string_pretty(&rss_report::render_sarif(report))?;
            println!("{output}");
        }
        OutputFormat::Html => println!("{}", rss_report::html::render(report)),
    }
    // Operational failures take precedence over the findings policy: a scan
    // that did not complete cleanly must never report exit 1.
    let code = match report.status {
        ScanStatus::Completed => {
            if outcome.should_fail {
                exit_codes::EXIT_POLICY_FAILURE
            } else {
                exit_codes::EXIT_SUCCESS
            }
        }
        _ => exit_codes::EXIT_SCAN_ERROR,
    };
    Ok(code)
}

fn print_scan_text(report: &ScanReport) {
    println!("scan_id: {}", safe_text(&report.scan_id));
    println!("schema_version: {}", report.schema_version);
    println!("status: {}", report.status);
    println!("tool: {} {}", report.tool.name, report.tool.version);
    println!("started_at: {}", safe_text(&report.started_at));
    println!("completed_at: {}", safe_text(&report.completed_at));
    println!("duration_ms: {}", report.duration_ms);
    println!("target: {}", safe_text(&target_display(&report.target)));
    println!(
        "findings: {} (critical: {}, high: {}, medium: {}, low: {}, informational: {})",
        report.summary.total,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.informational
    );
    if !report.engines.is_empty() {
        println!("engines:");
        for engine in &report.engines {
            let message = engine
                .message
                .as_deref()
                .map(|value| format!(" — {}", safe_text(value)))
                .unwrap_or_default();
            println!(
                "  - {} {} [{}] findings={}{}",
                safe_text(&engine.engine),
                safe_text(&engine.version),
                engine.status,
                engine.findings_count,
                message
            );
        }
    }
    if !report.findings.is_empty() {
        println!("findings:");
        for finding in &report.findings {
            println!(
                "  - [{}] {} ({}, confidence={}, status={})",
                finding.severity,
                safe_text(&finding.rule_id),
                finding.category,
                finding.confidence,
                finding.status
            );
            println!("    title: {}", safe_text(&finding.title));
            println!(
                "    location: {}",
                safe_text(&location_display(&finding.location))
            );
            println!("    summary: {}", safe_text(&finding.evidence.summary));
            if let Some(fingerprint) = finding.evidence.attributes.get("fingerprint") {
                println!("    fingerprint: {}", safe_text(fingerprint));
            }
            println!("    remediation: {}", safe_text(&finding.remediation));
        }
    }
    if !report.dependencies.is_empty() {
        println!("dependencies:");
        for dependency in &report.dependencies {
            let advisories = if dependency.advisory_ids.is_empty() {
                "none".to_string()
            } else {
                dependency.advisory_ids.join(", ")
            };
            let path = dependency
                .manifest_path
                .as_deref()
                .map(|value| format!(", path={}", safe_text(value)))
                .unwrap_or_default();
            let license = dependency
                .license
                .as_deref()
                .map(|value| format!(", license={}", safe_text(value)))
                .unwrap_or_default();
            println!(
                "  - {} {}@{} (direct={}, advisories={}{}{})",
                safe_text(&dependency.ecosystem),
                safe_text(&dependency.name),
                safe_text(&dependency.version),
                dependency.direct,
                safe_text(&advisories),
                path,
                license
            );
        }
    }
    if !report.diagnostics.is_empty() {
        println!("diagnostics:");
        for diagnostic in &report.diagnostics {
            let engine = diagnostic
                .engine
                .as_deref()
                .map(|value| format!(" [{}]", safe_text(value)))
                .unwrap_or_default();
            println!(
                "  - [{}]{} {}: {}",
                diagnostic.level,
                engine,
                safe_text(&diagnostic.code),
                safe_text(&diagnostic.message)
            );
        }
    }
    if !report.metadata.is_empty() {
        println!("metadata:");
        for (key, value) in &report.metadata {
            println!("  - {}: {}", safe_text(key), safe_text(value));
        }
    }
    println!("limitations:");
    for limitation in &report.limitations {
        println!("  - {}", safe_text(limitation));
    }
}

fn target_display(target: &rss_core::ScanTarget) -> String {
    match target {
        rss_core::ScanTarget::Repository { path } => format!("repository: {path}"),
        rss_core::ScanTarget::Url { url } => format!("url: {url}"),
    }
}

fn location_display(location: &Location) -> String {
    location.display()
}

fn print_discovery_text(report: &DiscoveryReport, verbose: bool) {
    println!("repository: {}", safe_text(&report.root));
    println!("schema_version: {}", report.schema_version);
    println!("generated_at: {}", report.generated_at);
    println!("tool: {} {}", report.tool.name, report.tool.version);
    println!(
        "files: {} (supported source: {}, manifests: {}, lockfiles: {}, other text: {}, unsupported: {})",
        report.summary.total_files,
        report.summary.supported_source_files,
        report.summary.manifests,
        report.summary.lockfiles,
        report.summary.other_text_files,
        report.summary.unsupported_files
    );
    println!("bytes: {}", report.summary.total_bytes);
    println!(
        "skipped: {} (binary: {}, excluded files: {}, excluded directories: {})",
        report.summary.skipped_entries,
        report.summary.binary_files,
        report.summary.excluded_files,
        report.summary.excluded_directories
    );
    println!("truncated: {}", report.summary.truncated);

    if !report.languages.is_empty() {
        let languages = report
            .languages
            .iter()
            .map(|(language, count)| format!("{language}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        println!("languages: {}", safe_text(&languages));
    }
    if !report.manifests.is_empty() {
        println!("manifests:");
        for manifest in &report.manifests {
            println!("  - {}", safe_text(manifest));
        }
    }
    if !report.lockfiles.is_empty() {
        println!("lockfiles:");
        for lockfile in &report.lockfiles {
            println!("  - {}", safe_text(lockfile));
        }
    }
    if !report.unsupported.is_empty() {
        println!("unsupported:");
        for entry in &report.unsupported {
            println!(
                "  - [{}] {}: {}",
                entry.kind.as_str(),
                safe_text(&entry.path),
                safe_text(&entry.reason)
            );
        }
    }
    if !report.skipped.is_empty() {
        println!("skipped entries:");
        for entry in &report.skipped {
            println!(
                "  - [{}] {}: {}",
                entry.kind.as_str(),
                safe_text(&entry.path),
                entry.reason.as_str()
            );
        }
    }
    if verbose {
        println!("discovered files:");
        for file in &report.files {
            let mut details = file.kind.as_str().to_string();
            if let Some(language) = &file.language {
                let _ = write!(details, ", language={language}");
            }
            if let Some(ecosystem) = &file.ecosystem {
                let _ = write!(details, ", ecosystem={ecosystem}");
            }
            println!(
                "  - {} [{details}] {} bytes, {} lines",
                safe_text(&file.path),
                file.size_bytes,
                file.lines
            );
        }
    }
    if !report.diagnostics.is_empty() {
        println!("diagnostics:");
        for diagnostic in &report.diagnostics {
            let context = diagnostic
                .context
                .as_deref()
                .map(|value| format!(" ({})", safe_text(value)))
                .unwrap_or_default();
            println!(
                "  - [{}] {}: {}{}",
                diagnostic.level,
                safe_text(&diagnostic.code),
                safe_text(&diagnostic.message),
                context
            );
        }
    }
    println!("limitations:");
    for limitation in &report.limitations {
        println!("  - {}", safe_text(limitation));
    }
}

fn safe_text(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            let _ = write!(output, "\\u{{{:x}}}", character as u32);
        } else {
            output.push(character);
        }
    }
    output
}
