//! Rust Security Scanner command-line interface.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use rss_core::config::Config;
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let message = Redactor::new().redact_text(&err.to_string());
            eprintln!("error: {message}");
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
    println!("configuration valid (source: {source})");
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
    println!("wrote default configuration to {}", args.output.display());
    Ok(exit_codes::EXIT_SUCCESS)
}
