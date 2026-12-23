//! Rust Security Scanner command-line interface.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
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
