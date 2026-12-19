//! Structured logging initialization with centralized redaction.

use tracing_subscriber::filter::LevelFilter;

use crate::config::LogFormat;
use crate::error::{Result, RssError};
use crate::redact::RedactingMakeWriter;

/// Initialize the global tracing subscriber writing to stderr.
///
/// Every formatted line passes through [`RedactingMakeWriter`] so secrets in
/// log messages are masked even if a caller accidentally includes one.
pub fn init_logging(level: &str, format: LogFormat) -> Result<()> {
    let filter: LevelFilter = level
        .trim()
        .to_ascii_lowercase()
        .parse()
        .map_err(|_| RssError::Config(format!("invalid logging level '{level}'")))?;

    let result = match format {
        LogFormat::Text => tracing_subscriber::fmt()
            .with_max_level(filter)
            .with_writer(RedactingMakeWriter)
            .with_ansi(false)
            .try_init()
            .map_err(|err| err.to_string()),
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_max_level(filter)
            .with_writer(RedactingMakeWriter)
            .with_ansi(false)
            .try_init()
            .map_err(|err| err.to_string()),
    };

    result.map_err(|err| RssError::Internal(format!("failed to initialize logging: {err}")))
}

/// Parse a logging level without installing a subscriber.
pub fn level_filter(level: &str) -> Result<LevelFilter> {
    level
        .trim()
        .to_ascii_lowercase()
        .parse()
        .map_err(|_| RssError::Config(format!("invalid logging level '{level}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_parsing_accepts_documented_levels() {
        for level in ["error", "warn", "info", "debug", "trace", "off"] {
            assert!(level_filter(level).is_ok(), "level {level} should parse");
        }
        assert_eq!(level_filter("INFO").unwrap(), LevelFilter::INFO);
    }

    #[test]
    fn invalid_level_is_rejected() {
        let err = init_logging("verbose", LogFormat::Text).unwrap_err();
        assert!(matches!(err, RssError::Config(_)));
    }
}
