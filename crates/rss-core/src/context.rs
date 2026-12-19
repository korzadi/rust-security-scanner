//! Scan request, target, limits and runtime context.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cancel::CancellationToken;
use crate::config::Config;
use crate::error::{Result, RssError};
use crate::redact::Redactor;
use crate::version::SCHEMA_VERSION;

/// Target of a scan. URLs are validated before any network activity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanTarget {
    Repository { path: String },
    Url { url: String },
}

impl ScanTarget {
    pub fn repository(path: impl Into<String>) -> Self {
        Self::Repository { path: path.into() }
    }

    pub fn url(url: impl Into<String>) -> Self {
        Self::Url { url: url.into() }
    }

    pub fn is_repository(&self) -> bool {
        matches!(self, Self::Repository { .. })
    }

    pub fn is_url(&self) -> bool {
        matches!(self, Self::Url { .. })
    }

    /// Validate basic syntax without performing DNS resolution or I/O.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Repository { path } => {
                if path.trim().is_empty() {
                    return Err(RssError::InvalidInput(
                        "repository path must not be empty".into(),
                    ));
                }
                if path.contains('\0') {
                    return Err(RssError::InvalidInput(
                        "repository path contains a NUL byte".into(),
                    ));
                }
                Ok(())
            }
            Self::Url { url } => {
                if url.contains('\0') {
                    return Err(RssError::InvalidInput(
                        "target URL contains a NUL byte".into(),
                    ));
                }
                let parsed = url::Url::parse(url)
                    .map_err(|_| RssError::InvalidInput("target must be a valid URL".into()))?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err(RssError::InvalidInput(
                        "target URL scheme must be http or https".into(),
                    ));
                }
                if parsed.host_str().is_none() {
                    return Err(RssError::InvalidInput(
                        "target URL must include a hostname".into(),
                    ));
                }
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    return Err(RssError::InvalidInput(
                        "target URL must not contain embedded credentials".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Redacted representation safe for reports and logs.
    pub fn redacted(&self) -> Self {
        let redactor = Redactor::new();
        match self {
            Self::Repository { path } => Self::Repository {
                path: redactor.redact_text(path),
            },
            Self::Url { url } => Self::Url {
                url: redactor.redact_url(url),
            },
        }
    }
}

/// Effective resource and timeout limits for a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanLimits {
    pub max_files: usize,
    pub max_file_size_bytes: u64,
    pub max_total_bytes: u64,
    pub max_depth: usize,
    pub timeout_seconds: u64,
    pub max_concurrency: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_files: 5_000,
            max_file_size_bytes: 1_000_000,
            max_total_bytes: 50_000_000,
            max_depth: 32,
            timeout_seconds: 300,
            max_concurrency: 2,
        }
    }
}

impl ScanLimits {
    pub fn from_config(config: &Config) -> Self {
        Self {
            max_files: config.scan.max_files,
            max_file_size_bytes: config.scan.max_file_size_bytes,
            max_total_bytes: config.scan.max_total_bytes,
            max_depth: config.scan.max_depth,
            timeout_seconds: config.scan.timeout_seconds,
            max_concurrency: config.scan.engine_concurrency,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_files == 0 || self.max_files > 1_000_000 {
            return Err(RssError::Config(
                "limits.max_files must be between 1 and 1000000".into(),
            ));
        }
        if self.max_file_size_bytes == 0 || self.max_file_size_bytes > 100_000_000 {
            return Err(RssError::Config(
                "limits.max_file_size_bytes must be between 1 and 100000000".into(),
            ));
        }
        if self.max_total_bytes == 0 || self.max_total_bytes > 2_000_000_000 {
            return Err(RssError::Config(
                "limits.max_total_bytes must be between 1 and 2000000000".into(),
            ));
        }
        if self.max_depth == 0 || self.max_depth > 256 {
            return Err(RssError::Config(
                "limits.max_depth must be between 1 and 256".into(),
            ));
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > 86_400 {
            return Err(RssError::Config(
                "limits.timeout_seconds must be between 1 and 86400".into(),
            ));
        }
        if self.max_concurrency == 0 || self.max_concurrency > 8 {
            return Err(RssError::Config(
                "limits.max_concurrency must be between 1 and 8".into(),
            ));
        }
        Ok(())
    }
}

/// Request submitted to the scan orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRequest {
    pub target: ScanTarget,
    /// Explicit acknowledgement that the requester is authorized to scan URL targets.
    #[serde(default)]
    pub authorized: bool,
}

impl ScanRequest {
    pub fn repository(path: impl Into<String>) -> Self {
        Self {
            target: ScanTarget::repository(path),
            authorized: false,
        }
    }

    pub fn url(url: impl Into<String>) -> Self {
        Self {
            target: ScanTarget::url(url),
            authorized: false,
        }
    }

    pub fn authorized(mut self, authorized: bool) -> Self {
        self.authorized = authorized;
        self
    }
}

/// Runtime context shared by engines for one scan.
#[derive(Debug, Clone)]
pub struct ScanContext {
    pub scan_id: String,
    pub schema_version: String,
    pub target: ScanTarget,
    pub limits: ScanLimits,
    pub started_at: String,
    pub started_instant: Instant,
    pub deadline: Instant,
    pub cancellation: CancellationToken,
    pub config: Config,
    pub authorized: bool,
    redactor: Redactor,
}

impl ScanContext {
    /// Create a context after validating target, authorization and limits.
    pub fn new(
        scan_id: impl Into<String>,
        request: &ScanRequest,
        config: Config,
        cancellation: CancellationToken,
    ) -> Result<Self> {
        request.target.validate()?;
        if request.target.is_url() && !request.authorized {
            return Err(RssError::Forbidden(
                "web/API scanning requires explicit authorization acknowledgement".into(),
            ));
        }
        let limits = ScanLimits::from_config(&config);
        limits.validate()?;
        let started_instant = Instant::now();
        let deadline = started_instant + Duration::from_secs(limits.timeout_seconds);
        Ok(Self {
            scan_id: scan_id.into(),
            schema_version: SCHEMA_VERSION.to_string(),
            target: request.target.clone(),
            limits,
            started_at: crate::clock::now_rfc3339(),
            started_instant,
            deadline,
            cancellation,
            config,
            authorized: request.authorized,
            redactor: Redactor::new(),
        })
    }

    pub fn redactor(&self) -> Redactor {
        self.redactor
    }

    /// Remaining time before the overall scan deadline.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Whether the scan deadline has elapsed.
    pub fn deadline_exceeded(&self) -> bool {
        Instant::now() >= self.deadline
    }

    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_instant.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Return an error if cancellation was requested.
    pub fn check_cancelled(&self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            Err(RssError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Return an error if the overall timeout has elapsed.
    pub fn check_deadline(&self) -> Result<()> {
        if self.deadline_exceeded() {
            Err(RssError::Timeout("scan timeout exceeded".into()))
        } else {
            Ok(())
        }
    }

    /// Combined cooperative checkpoint for engines and discovery loops.
    pub fn checkpoint(&self) -> Result<()> {
        self.check_cancelled()?;
        self.check_deadline()
    }

    /// Shared snapshot helper for engines that take ownership of an input clone.
    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_validation_rejects_unsafe_urls() {
        assert!(ScanTarget::url("https://example.com").validate().is_ok());
        assert!(ScanTarget::url("ftp://example.com").validate().is_err());
        assert!(ScanTarget::url("file:///etc/passwd").validate().is_err());
        assert!(ScanTarget::url("https://user:pass@example.com")
            .validate()
            .is_err());
        assert!(ScanTarget::url("not a url").validate().is_err());
        assert!(ScanTarget::repository("").validate().is_err());
        assert!(ScanTarget::repository("repo").validate().is_ok());
    }

    #[test]
    fn url_target_requires_authorization() {
        let config = Config::default();
        let request = ScanRequest::url("https://example.com");
        let err = ScanContext::new("scan-1", &request, config.clone(), CancellationToken::new())
            .unwrap_err();
        assert_eq!(err.category(), crate::ErrorCategory::Forbidden);

        let authorized = request.authorized(true);
        assert!(ScanContext::new("scan-1", &authorized, config, CancellationToken::new()).is_ok());
    }

    #[test]
    fn limits_are_derived_from_config_and_validated() {
        let mut config = Config::default();
        config.scan.max_files = 10;
        config.scan.engine_concurrency = 3;
        let limits = ScanLimits::from_config(&config);
        assert_eq!(limits.max_files, 10);
        assert_eq!(limits.max_concurrency, 3);
        limits.validate().unwrap();

        let mut bad = limits.clone();
        bad.max_files = 0;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn context_reports_remaining_time_and_checkpoint() {
        let mut config = Config::default();
        config.scan.timeout_seconds = 5;
        let context = ScanContext::new(
            "scan-1",
            &ScanRequest::repository("fixture"),
            config,
            CancellationToken::new(),
        )
        .unwrap();
        assert!(!context.deadline_exceeded());
        assert!(context.remaining() <= Duration::from_secs(5));
        context.checkpoint().unwrap();
        context.cancellation.cancel();
        assert!(matches!(context.checkpoint(), Err(RssError::Cancelled)));
    }

    #[test]
    fn target_redaction_hides_url_secrets() {
        let target = ScanTarget::url("https://example.com/path?token=supersecretvalue");
        let redacted = target.redacted();
        let text = serde_json::to_string(&redacted).unwrap();
        assert!(!text.contains("supersecretvalue"));
        assert!(text.contains("[REDACTED:query_param:"));
    }
}
