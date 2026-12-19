//! Rust Security Scanner command-line interface.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rss_core::config::Config;
use rss_core::discovery::{discover_repository, DiscoveryReport};
use rss_core::error::{Result, RssError};
use rss_core::exit_codes;
use rss_core::redact::Redactor;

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
    }
    Ok(exit_codes::EXIT_SUCCESS)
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
